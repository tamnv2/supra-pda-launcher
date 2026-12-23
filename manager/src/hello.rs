//! Windows Hello (UserConsentVerifier) adapter for `session_gate::HelloVerifier`.
//!
//! M1 safety properties:
//! * Never runs blocking WinRT calls on the UI thread (always invoked on a worker thread).
//! * Uses `IUserConsentVerifierInterop::RequestVerificationForWindowAsync(hwnd, ...)` on
//!   Windows 11 / supported systems when a valid parent HWND is available, falling back cleanly
//!   to `UserConsentVerifier::RequestVerificationAsync` on Windows 10 or older hosts.
//! * Never calls `AllowSetForegroundWindow(ASFW_ANY)`.
//! * Temporarily lowers `WS_EX_TOPMOST` while the Hello prompt is active and restores it on exit.
//! * Enforces at most 1 active Hello attempt per lock session and binds every result to both
//!   `(unlock_attempt_id, lock_generation)` so logout/relock immediately invalidates stale results.
use crate::session_gate::{HelloOutcome, HelloStatus, HelloVerifier};
use windows::{
    core::HSTRING,
    Foundation::IAsyncOperation,
    Security::Credentials::UI::{
        UserConsentVerificationResult as R, UserConsentVerifier,
        UserConsentVerifierAvailability as A,
    },
    Win32::{Foundation::HWND, System::WinRT::IUserConsentVerifierInterop},
};

/// Pure state coordinator binding each Windows Hello request to `(unlock_attempt_id, lock_generation)`.
#[derive(Clone, Debug, Default)]
pub struct HelloAttemptTracker {
    lock_generation: u64,
    next_attempt_id: u64,
    active_attempt: Option<(u64, u64)>, // (unlock_attempt_id, lock_generation)
}
impl HelloAttemptTracker {
    pub fn lock_generation(&self) -> u64 {
        self.lock_generation
    }
    pub fn is_busy(&self) -> bool {
        self.active_attempt.is_some()
    }
    pub fn active_attempt(&self) -> Option<(u64, u64)> {
        self.active_attempt
    }
    /// Advances `lock_generation` and invalidates any in-flight Hello attempt
    /// (called on lock, relock, unlock, or logout).
    pub fn bump_generation(&mut self) -> u64 {
        self.lock_generation = self.lock_generation.wrapping_add(1);
        self.active_attempt = None;
        self.lock_generation
    }
    /// Starts at most one active Hello attempt for the current lock session.
    /// Returns `Some((unlock_attempt_id, lock_generation))` or `None` if one is already active.
    pub fn begin_attempt(&mut self) -> Option<(u64, u64)> {
        if self.active_attempt.is_some() {
            return None;
        }
        self.next_attempt_id = self.next_attempt_id.wrapping_add(1);
        let pair = (self.next_attempt_id, self.lock_generation);
        self.active_attempt = Some(pair);
        Some(pair)
    }
    /// Validates and consumes a completed Hello result.
    /// Returns `true` ONLY when both `unlock_attempt_id` and `lock_generation` match the active
    /// attempt and the session is still locked and authenticated.
    pub fn accept_result(
        &mut self,
        attempt_id: u64,
        attempt_lock_gen: u64,
        still_locked: bool,
        still_authenticated: bool,
    ) -> bool {
        let matches_active = self.active_attempt == Some((attempt_id, attempt_lock_gen));
        if matches_active {
            self.active_attempt = None;
        }
        matches_active
            && attempt_lock_gen == self.lock_generation
            && still_locked
            && still_authenticated
    }
}

/// RAII guard that temporarily suspends `WS_EX_TOPMOST` on the parent Manager HWND so the
/// system Windows Hello dialog is not obscured, and restores always-on-top on drop.
struct TopmostRestoreGuard {
    hwnd: usize,
    was_topmost: bool,
}
impl TopmostRestoreGuard {
    fn suspend_if_topmost(hwnd: usize) -> Self {
        if hwnd == 0 {
            return Self { hwnd: 0, was_topmost: false };
        }
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetWindowLongW, SetWindowPos, GWL_EXSTYLE, HWND_NOTOPMOST, SWP_NOACTIVATE, SWP_NOMOVE,
            SWP_NOSIZE, WS_EX_TOPMOST,
        };
        let raw = hwnd as *mut core::ffi::c_void;
        let ex_style = unsafe { GetWindowLongW(raw, GWL_EXSTYLE) } as u32;
        let was_topmost = (ex_style & WS_EX_TOPMOST) != 0;
        if was_topmost {
            unsafe {
                let _ = SetWindowPos(
                    raw,
                    HWND_NOTOPMOST,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                );
            }
        }
        Self { hwnd, was_topmost }
    }
}
impl Drop for TopmostRestoreGuard {
    fn drop(&mut self) {
        if self.hwnd != 0 && self.was_topmost {
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                SetWindowPos, HWND_TOPMOST, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE,
            };
            let raw = self.hwnd as *mut core::ffi::c_void;
            unsafe {
                let _ = SetWindowPos(
                    raw,
                    HWND_TOPMOST,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                );
            }
        }
    }
}

pub struct WindowsHello {
    hwnd: usize,
}
impl WindowsHello {
    pub fn for_window(hwnd: usize) -> Self {
        Self { hwnd }
    }
    fn request_for_window(hwnd: usize, prompt: &HSTRING) -> windows::core::Result<IAsyncOperation<R>> {
        let interop: IUserConsentVerifierInterop =
            windows::core::factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
        unsafe { interop.RequestVerificationForWindowAsync(HWND(hwnd as *mut _), prompt) }
    }
}
impl Default for WindowsHello {
    fn default() -> Self {
        Self { hwnd: 0 }
    }
}
impl HelloVerifier for WindowsHello {
    fn status(&self) -> HelloStatus {
        match UserConsentVerifier::CheckAvailabilityAsync().and_then(|op| op.get()) {
            Ok(A::Available) => HelloStatus::Available,
            Ok(A::NotConfiguredForUser) => HelloStatus::NotConfigured,
            Ok(A::DeviceNotPresent) | Ok(A::DisabledByPolicy) => HelloStatus::Unsupported,
            _ => HelloStatus::Error,
        }
    }
    fn verify(&self, prompt: &str) -> Result<HelloOutcome, ()> {
        let _topmost_guard = TopmostRestoreGuard::suspend_if_topmost(self.hwnd);
        let msg = HSTRING::from(prompt);
        let op = if self.hwnd != 0 {
            match Self::request_for_window(self.hwnd, &msg) {
                Ok(op) => op,
                // Windows 10 or hosts where interop is unavailable fall back cleanly.
                Err(_) => UserConsentVerifier::RequestVerificationAsync(&msg).map_err(|_| ())?,
            }
        } else {
            UserConsentVerifier::RequestVerificationAsync(&msg).map_err(|_| ())?
        };
        Ok(match op.get().map_err(|_| ())? {
            R::Verified => HelloOutcome::Verified,
            R::Canceled => HelloOutcome::Canceled,
            _ => HelloOutcome::Failed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_attempt_tracker_enforces_single_active_and_binds_attempt_and_generation() {
        let mut tracker = HelloAttemptTracker::default();
        assert!(!tracker.is_busy());
        let g1 = tracker.bump_generation();
        let (a1, lg1) = tracker.begin_attempt().expect("first attempt allowed");
        assert_eq!(lg1, g1);
        assert!(tracker.is_busy());
        // At most 1 active Hello request per lock session
        assert_eq!(tracker.begin_attempt(), None);

        // Wrong attempt_id or wrong generation is rejected
        assert!(!tracker.accept_result(a1 + 99, lg1, true, true));
        assert!(tracker.is_busy(), "mismatched attempt must not clear active slot");
        assert!(!tracker.accept_result(a1, lg1 + 1, true, true));

        // Relock or logout bumps generation and invalidates in-flight result
        let g2 = tracker.bump_generation();
        assert_ne!(g2, g1);
        assert!(!tracker.is_busy());
        assert!(!tracker.accept_result(a1, lg1, true, true));

        // New attempt on current generation succeeds only when still locked & authenticated
        let (a2, lg2) = tracker.begin_attempt().expect("second attempt allowed");
        assert_eq!(lg2, g2);
        assert!(!tracker.accept_result(a2, lg2, true, false));
        assert!(!tracker.is_busy());

        let (a3, lg3) = tracker.begin_attempt().expect("third attempt allowed");
        assert!(tracker.accept_result(a3, lg3, true, true));
        assert!(!tracker.is_busy());
    }
}
