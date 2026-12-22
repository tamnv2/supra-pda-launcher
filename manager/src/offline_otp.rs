//! PDA V2 §06 — Offline exit/switch-employee codes, byte-compatible with the Android Launcher
//! (`OfflineUnlockCode`, `AdminOtp`, `OfflineSessionJournal`).
//!
//! * TOTP: 6 digits, 30s step, window ±2 steps (±60s), both the legacy SHA-256 fleet TOTP and the
//!   Google-Authenticator SHA-1 seed; a step at or below the last accepted step is a replay.
//! * Challenge-response: 8 digits, HMAC-SHA256 over device key + 16-digit challenge + employee.
//! * Used codes are remembered only as SHA-256 digests (cap 200, like the Launcher's `used_otps`).
//! * Comparisons are constant-time; nothing here logs or formats a secret.
use crate::{authenticator_fleet_seed, authenticator_totp, fleet_totp, offline_response};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;

pub const STEP_SECS: u64 = 30;
pub const WINDOW_STEPS: u64 = 2;
pub const MAX_USED_OTPS: usize = 200;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Accepts a 6-digit code within ±60s. Returns the accepted step so the caller can persist `last_step`.
pub fn verify_totp(fleet_key: &[u8; 32], code: &str, now_secs: u64, last_step: Option<u64>) -> Option<u64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) { return None; }
    let center = now_secs / STEP_SECS;
    let seed = zeroize::Zeroizing::new(authenticator_fleet_seed(fleet_key));
    let mut hit = None;
    for n in center.saturating_sub(WINDOW_STEPS)..=center.saturating_add(WINDOW_STEPS) {
        let legacy = ct_eq(fleet_totp(fleet_key, n).as_bytes(), code.as_bytes());
        let auth = ct_eq(authenticator_totp(seed.as_ref(), n).as_bytes(), code.as_bytes());
        if (legacy || auth) && last_step.map_or(true, |l| n > l) && hit.map_or(true, |h| n > h) { hit = Some(n); }
    }
    hit
}

/// Accepts ONLY Google-Authenticator SHA-1 TOTP derived from `authenticator_fleet_seed`
/// within ±60s (never the public `fleet_totp`). Returns the accepted step for replay protection.
pub fn verify_authenticator_totp(fleet_key: &[u8; 32], code: &str, now_secs: u64, last_step: Option<u64>) -> Option<u64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) { return None; }
    let center = now_secs / STEP_SECS;
    let seed = zeroize::Zeroizing::new(authenticator_fleet_seed(fleet_key));
    let mut hit = None;
    for n in center.saturating_sub(WINDOW_STEPS)..=center.saturating_add(WINDOW_STEPS) {
        let auth = ct_eq(authenticator_totp(seed.as_ref(), n).as_bytes(), code.as_bytes());
        if auth && last_step.map_or(true, |l| n > l) && hit.map_or(true, |h| n > h) { hit = Some(n); }
    }
    hit
}

/// 8-digit exit code the operator reads out for a `(device, challenge, employee)` request.
/// `device_secret` is the per-device HMAC secret from pairing, never `fleet_key`.
pub fn exit_response(device_secret: &[u8; 32], device_key: &str, challenge: &str, employee: &str) -> Result<String, &'static str> {
    offline_response(device_secret, device_key, challenge, employee)
}

/// Replay ledger of consumed codes (digests only).
#[derive(Default)]
pub struct UsedOtps(VecDeque<[u8; 32]>);
impl std::fmt::Debug for UsedOtps { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "UsedOtps(len={})", self.0.len()) } }
impl UsedOtps {
    fn digest(challenge: Option<&str>, code: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        match challenge { Some(c) => { h.update(b"EXE:"); h.update(c.as_bytes()); h.update(b":"); } None => h.update(b"TOTP:") }
        h.update(code.as_bytes());
        h.finalize().into()
    }
    pub fn len(&self) -> usize { self.0.len() }
    pub fn is_empty(&self) -> bool { self.0.is_empty() }
    /// Marks the code consumed. Returns false when it was already used (replay).
    pub fn consume(&mut self, challenge: Option<&str>, code: &str) -> bool {
        let d = Self::digest(challenge, code);
        if self.0.iter().any(|x| ct_eq(x, &d)) { return false; }
        self.0.push_back(d);
        while self.0.len() > MAX_USED_OTPS { self.0.pop_front(); }
        true
    }
}

/// Manager-side issuer: one challenge nonce is bound to one device and one employee.
#[derive(Default)]
pub struct ExitCodeIssuer { issued: std::collections::HashMap<(String, String), String> }
#[derive(Debug, PartialEq, Eq)]
pub enum IssueError { Invalid, NonceBoundToOtherEmployee }
impl ExitCodeIssuer {
    pub fn issue(&mut self, device_secret: &[u8; 32], device_key: &str, challenge: &str, employee: &str) -> Result<String, IssueError> {
        let code = exit_response(device_secret, device_key, challenge, employee).map_err(|_| IssueError::Invalid)?;
        let slot = (device_key.to_owned(), challenge.to_owned());
        match self.issued.get(&slot) {
            Some(prev) if prev != employee => return Err(IssueError::NonceBoundToOtherEmployee),
            _ => { self.issued.insert(slot, employee.to_owned()); }
        }
        if self.issued.len() > 1024 { self.issued.clear(); self.issued.insert((device_key.to_owned(), challenge.to_owned()), employee.to_owned()); }
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn exit_response_matches_launcher_java_vector() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let dev = "a".repeat(64);
        assert_eq!(exit_response(&key, &dev, "0123456789012345", "NV001").unwrap(), "00370867");
        // This vector is the random per-device key provisioned into the Launcher
        // Keystore by pairing; the fleet key is a different secret.
        assert_ne!(exit_response(&[9u8; 32], &dev, "0123456789012345", "NV001").unwrap(), "00370867");
        assert!(exit_response(&key, &dev, "123", "NV001").is_err());
        assert!(exit_response(&key, &dev, "0123456789012345", "bad code!").is_err());
    }
    #[test] fn totp_accepts_plus_minus_60s_and_rejects_beyond() {
        let key = [9u8; 32]; let now = 1_000_000u64; let n = now / STEP_SECS;
        for d in [-2i64, -1, 0, 1, 2] {
            let c = fleet_totp(&key, (n as i64 + d) as u64);
            assert_eq!(verify_totp(&key, &c, now, None), Some((n as i64 + d) as u64), "delta {d}");
        }
        assert_eq!(verify_totp(&key, &fleet_totp(&key, n + 3), now, None), None);
        assert_eq!(verify_totp(&key, &fleet_totp(&key, n - 3), now, None), None);
    }
    #[test] fn authenticator_seed_codes_are_accepted_and_replay_is_blocked() {
        let key = [4u8; 32]; let now = 600_000u64; let n = now / STEP_SECS;
        let seed = authenticator_fleet_seed(&key); let c = authenticator_totp(&seed, n);
        let step = verify_totp(&key, &c, now, None).unwrap();
        assert_eq!(verify_totp(&key, &c, now, Some(step)), None);
        assert_eq!(verify_totp(&key, "12ab56", now, None), None);
        assert_eq!(verify_totp(&key, "12345", now, None), None);
    }
    #[test] fn used_otps_block_replay_cap_and_hold_no_plaintext() {
        let mut u = UsedOtps::default();
        assert!(u.consume(Some("0123456789012345"), "00370867")); assert!(!u.consume(Some("0123456789012345"), "00370867"));
        assert!(u.consume(Some("9999999999999999"), "00370867"), "same code, other challenge is a different nonce");
        assert!(u.consume(None, "123456")); assert!(!u.consume(None, "123456"));
        for i in 0..300 { u.consume(None, &format!("{i:06}")); }
        assert_eq!(u.len(), MAX_USED_OTPS);
        assert!(!format!("{u:?}").contains("123456"));
    }
    #[test] fn issuer_binds_nonce_to_one_employee() {
        let key = [1u8; 32]; let dev = "b".repeat(64); let ch = "1111222233334444";
        let mut i = ExitCodeIssuer::default();
        let a = i.issue(&key, &dev, ch, "NV001").unwrap();
        assert_eq!(i.issue(&key, &dev, ch, "NV001").unwrap(), a);
        assert_eq!(i.issue(&key, &dev, ch, "NV002"), Err(IssueError::NonceBoundToOtherEmployee));
        assert_eq!(i.issue(&key, "zz", ch, "NV001"), Err(IssueError::Invalid));
    }
    #[test] fn strict_authenticator_totp_rejects_public_fleet_totp_and_replays() {
        let key = [11u8; 32]; let now = 600_000u64; let n = now / STEP_SECS;
        let seed = authenticator_fleet_seed(&key);
        let auth_code = authenticator_totp(&seed, n);
        let legacy_code = fleet_totp(&key, n);
        if legacy_code != auth_code {
            assert_eq!(verify_authenticator_totp(&key, &legacy_code, now, None), None, "must reject public fleet_totp");
        }
        let step = verify_authenticator_totp(&key, &auth_code, now, None).expect("authenticator code must succeed");
        assert_eq!(step, n);
        assert_eq!(verify_authenticator_totp(&key, &auth_code, now, Some(step)), None, "same step replay must be rejected");
        let older = authenticator_totp(&seed, n - 1);
        assert_eq!(verify_authenticator_totp(&key, &older, now, Some(step)), None, "older step replay must be rejected");
    }
}
