//! Windows Hello (UserConsentVerifier) adapter for `session_gate::HelloVerifier`.
//! Calls block until the Windows Hello prompt completes: invoke from a worker thread, never the UI thread.
//! Every WinRT error maps to "unavailable/failed" so the UI can offer the fallback. The adapter has no access to SessionGate.
use crate::session_gate::{HelloOutcome, HelloStatus, HelloVerifier};
use windows::{core::HSTRING, Security::Credentials::UI::{UserConsentVerificationResult as R, UserConsentVerifier, UserConsentVerifierAvailability as A}};

pub struct WindowsHello;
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
        let op = UserConsentVerifier::RequestVerificationAsync(&HSTRING::from(prompt)).map_err(|_| ())?;
        Ok(match op.get().map_err(|_| ())? {
            R::Verified => HelloOutcome::Verified,
            R::Canceled => HelloOutcome::Canceled,
            _ => HelloOutcome::Failed,
        })
    }
}
