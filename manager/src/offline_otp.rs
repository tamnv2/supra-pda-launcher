//! PDA V2 §06 — Offline exit/switch-employee codes, byte-compatible with the Android Launcher
//! (`OfflineUnlockCode`, `AdminOtp`, `OfflineSessionJournal`).
//!
//! * TOTP: 6 digits, 30s step, window ±2 steps (±60s), both the legacy SHA-256 fleet TOTP and the
//!   Google-Authenticator SHA-1 seed; a step at or below the last accepted step is a replay.
//! * Challenge-response: 8 digits, HMAC-SHA256 over device key + 16-digit challenge + employee.
//! * Used codes are remembered only as SHA-256 digests (cap 200, like the Launcher's `used_otps`).
//! * Comparisons are constant-time; nothing here logs or formats a secret.
use crate::{authenticator_fleet_seed, authenticator_totp, fleet_totp, offline_response};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use zeroize::Zeroizing;

pub const STEP_SECS: u64 = 30;
pub const STEP_MS: u64 = 30_000;
pub const WINDOW_STEPS: u64 = 2;
pub const MAX_USED_OTPS: usize = 200;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn is_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Decodes a 64-char hex string into a zeroizing 32-byte key buffer.
pub fn decode_hex_32(hex: &str) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if hex.len() != 64 { return Err("invalid key hex length"); }
    let mut out = Zeroizing::new([0u8; 32]);
    let bytes = hex.as_bytes();
    for i in 0..32 {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            b'A'..=b'F' => bytes[i * 2] - b'A' + 10,
            _ => return Err("invalid key hex"),
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            b'A'..=b'F' => bytes[i * 2 + 1] - b'A' + 10,
            _ => return Err("invalid key hex"),
        };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn rfc4226_truncate_6(digest: &[u8; 32]) -> String {
    let offset = (digest[31] & 0x0f) as usize;
    let bin_code = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    format!("{:06}", bin_code % 1_000_000)
}

/// V2.1 L6 Device TOTP (6 digits, zero-padded):
/// `HMAC-SHA256(device_otp_key, "SUPRA-PDA-OTP-V21-TOTP\n<device_key>\n<otp_key_version>\n" || uint64_be(step))`
/// followed by RFC 4226 dynamic truncation modulo 1,000,000.
pub fn v21_device_totp(
    device_otp_key: &[u8; 32],
    device_key: &str,
    otp_key_version: u64,
    step: u64,
) -> Result<String, &'static str> {
    if !is_hex_64(device_key) || otp_key_version == 0 {
        return Err("invalid v21 totp input");
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(device_otp_key).map_err(|_| "invalid key")?;
    let prefix = format!("SUPRA-PDA-OTP-V21-TOTP\n{device_key}\n{otp_key_version}\n");
    mac.update(prefix.as_bytes());
    mac.update(&step.to_be_bytes());
    let digest: [u8; 32] = mac.finalize().into_bytes().into();
    Ok(rfc4226_truncate_6(&digest))
}

/// V2.1 L6 Device TOTP from `trusted_time_ms` (`step = floor(trusted_time_ms / 30000)`).
pub fn v21_device_totp_at_ms(
    device_otp_key: &[u8; 32],
    device_key: &str,
    otp_key_version: u64,
    trusted_time_ms: u64,
) -> Result<String, &'static str> {
    v21_device_totp(device_otp_key, device_key, otp_key_version, trusted_time_ms / STEP_MS)
}

/// Verifies a V2.1 6-digit Device TOTP within ±2 steps (±60s) with strict replay fence (`step > last_step`).
pub fn verify_v21_device_totp(
    device_otp_key: &[u8; 32],
    device_key: &str,
    otp_key_version: u64,
    code: &str,
    trusted_time_ms: u64,
    last_step: Option<u64>,
) -> Option<u64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let center = trusted_time_ms / STEP_MS;
    let mut hit = None;
    for n in center.saturating_sub(WINDOW_STEPS)..=center.saturating_add(WINDOW_STEPS) {
        let Ok(expected) = v21_device_totp(device_otp_key, device_key, otp_key_version, n) else {
            return None;
        };
        if ct_eq(expected.as_bytes(), code.as_bytes())
            && last_step.map_or(true, |l| n > l)
            && hit.map_or(true, |h| n > h)
        {
            hit = Some(n);
        }
    }
    hit
}

/// V2.1 L6 Recovery 4-to-6 (`CLOCK_UNTRUSTED`):
/// `HMAC-SHA256(device_otp_key, "SUPRA-PDA-OTP-V21-REC4\n<device_key>\n<serial>\n<otp_key_version>\n<challenge_4_digits>")`
/// followed by RFC 4226 dynamic truncation modulo 1,000,000, zero-padded to 6 digits.
pub fn v21_recovery_4to6(
    device_otp_key: &[u8; 32],
    device_key: &str,
    serial: &str,
    otp_key_version: u64,
    challenge_4_digits: &str,
) -> Result<String, &'static str> {
    let serial = serial.trim();
    if !is_hex_64(device_key)
        || serial.is_empty()
        || otp_key_version == 0
        || challenge_4_digits.len() != 4
        || !challenge_4_digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("invalid v21 recovery input");
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(device_otp_key).map_err(|_| "invalid key")?;
    let msg = format!("SUPRA-PDA-OTP-V21-REC4\n{device_key}\n{serial}\n{otp_key_version}\n{challenge_4_digits}");
    mac.update(msg.as_bytes());
    let digest: [u8; 32] = mac.finalize().into_bytes().into();
    Ok(rfc4226_truncate_6(&digest))
}

/// Purpose binding for V2.2 4-to-6 offline recovery OTP (`SUPRA-PDA-OTP-V22-REC4P`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtpPurpose {
    ExitSession,
    Admin,
}
impl OtpPurpose {
    pub fn wire(self) -> &'static str {
        match self {
            Self::ExitSession => "EXIT_SESSION",
            Self::Admin => "ADMIN",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::ExitSession => "Thoát phiên nhân viên",
            Self::Admin => "Quản trị thiết bị",
        }
    }
}

/// V2.2 Purpose-Bound Recovery 4-to-6 (clock-independent, offline):
/// `HMAC-SHA256(device_otp_key, "SUPRA-PDA-OTP-V22-REC4P\n<purpose>\n<device_key>\n<serial>\n<otp_key_version>\n<challenge_4_digits>")`
/// followed by RFC 4226 dynamic truncation modulo 1,000,000, zero-padded to 6 digits.
pub fn v22_recovery_4to6_purpose(
    device_otp_key: &[u8; 32],
    purpose: OtpPurpose,
    device_key: &str,
    serial: &str,
    otp_key_version: u64,
    challenge_4_digits: &str,
) -> Result<String, &'static str> {
    let serial = serial.trim();
    if !is_hex_64(device_key)
        || serial.is_empty()
        || otp_key_version == 0
        || challenge_4_digits.len() != 4
        || !challenge_4_digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("invalid v22 purpose recovery input");
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(device_otp_key).map_err(|_| "invalid key")?;
    let msg = format!(
        "SUPRA-PDA-OTP-V22-REC4P\n{}\n{device_key}\n{serial}\n{otp_key_version}\n{challenge_4_digits}",
        purpose.wire()
    );
    mac.update(msg.as_bytes());
    let digest: [u8; 32] = mac.finalize().into_bytes().into();
    Ok(rfc4226_truncate_6(&digest))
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
    #[test] fn v21_contract_otp_vectors_all_five_arrays_match_100_percent() {
        let raw = include_str!("../../contracts/pda-v21/otp-vectors.json");
        let root: serde_json::Value = serde_json::from_str(raw).expect("parse otp-vectors.json");

        // 1. totp (legacy fleet SHA-256 + authenticator SHA-1)
        let totp_arr = root["totp"].as_array().expect("totp array");
        assert!(!totp_arr.is_empty());
        for v in totp_arr {
            let key = decode_hex_32(v["secret_hex"].as_str().unwrap()).unwrap();
            let ms = v["trusted_time_ms"].as_u64().unwrap();
            let step = v["step"].as_u64().unwrap();
            assert_eq!(ms / STEP_MS, step, "id={}", v["id"]);
            let legacy = fleet_totp(&key, step);
            assert_eq!(legacy, v["expected_legacy"].as_str().unwrap(), "legacy id={}", v["id"]);
            let seed = authenticator_fleet_seed(&key);
            let auth = authenticator_totp(&seed, step);
            assert_eq!(auth, v["expected_authenticator"].as_str().unwrap(), "auth id={}", v["id"]);
        }

        // 2. offline_exit (8-digit OfflineUnlockCode)
        let exit_arr = root["offline_exit"].as_array().expect("offline_exit array");
        assert!(!exit_arr.is_empty());
        for v in exit_arr {
            let key = decode_hex_32(v["secret_hex"].as_str().unwrap()).unwrap();
            let code = exit_response(
                &key,
                v["device_key"].as_str().unwrap(),
                v["challenge"].as_str().unwrap(),
                v["employee_code"].as_str().unwrap(),
            ).unwrap();
            assert_eq!(code.len(), 8);
            assert_eq!(code, v["expected_code"].as_str().unwrap(), "exit id={}", v["id"]);
        }

        // 3. legacy_admin_recovery (6-digit SUPRA-PDA-ADMIN-RECOVERY-V2)
        let legacy_rec = root["legacy_admin_recovery"].as_array().expect("legacy_admin_recovery array");
        assert!(!legacy_rec.is_empty());
        for v in legacy_rec {
            let key = decode_hex_32(v["fleet_key_hex"].as_str().unwrap()).unwrap();
            let code = crate::admin_recovery(
                &key,
                v["device_key"].as_str().unwrap(),
                v["challenge_4_digits"].as_str().unwrap(),
            ).unwrap();
            assert_eq!(code.len(), 6);
            assert_eq!(code, v["expected_code"].as_str().unwrap(), "legacy_rec id={}", v["id"]);
        }

        // 4. v21_device_totp (6-digit per-device TOTP with leading zero preservation)
        let v21_totp = root["v21_device_totp"].as_array().expect("v21_device_totp array");
        assert!(!v21_totp.is_empty());
        for v in v21_totp {
            let key = decode_hex_32(v["device_otp_key_hex"].as_str().unwrap()).unwrap();
            let dk = v["device_key"].as_str().unwrap();
            let ver = v["otp_key_version"].as_u64().unwrap();
            let ms = v["trusted_time_ms"].as_u64().unwrap();
            let step = v["step"].as_u64().unwrap();
            let expected = v["expected_code"].as_str().unwrap();
            assert_eq!(v21_device_totp(&key, dk, ver, step).unwrap(), expected, "v21_totp id={}", v["id"]);
            assert_eq!(v21_device_totp_at_ms(&key, dk, ver, ms).unwrap(), expected, "v21_totp_ms id={}", v["id"]);
            assert_eq!(verify_v21_device_totp(&key, dk, ver, expected, ms, None), Some(step));
            assert_eq!(verify_v21_device_totp(&key, dk, ver, expected, ms, Some(step)), None, "replay must fail");
        }

        // 5. v21_recovery_4to6 (6-digit CLOCK_UNTRUSTED recovery with leading zero preservation)
        let v21_rec = root["v21_recovery_4to6"].as_array().expect("v21_recovery_4to6 array");
        assert!(!v21_rec.is_empty());
        for v in v21_rec {
            let key = decode_hex_32(v["device_otp_key_hex"].as_str().unwrap()).unwrap();
            let code = v21_recovery_4to6(
                &key,
                v["device_key"].as_str().unwrap(),
                v["serial"].as_str().unwrap(),
                v["otp_key_version"].as_u64().unwrap(),
                v["challenge_4_digits"].as_str().unwrap(),
            ).unwrap();
            assert_eq!(code.len(), 6);
            assert_eq!(code, v["expected_code"].as_str().unwrap(), "v21_rec id={}", v["id"]);
        }

        // 6. v22_recovery_4to6_purpose (EXIT_SESSION vs ADMIN)
        let v22_arr = root["v22_recovery_4to6_purpose"].as_array().expect("v22_recovery_4to6_purpose array");
        assert!(v22_arr.len() >= 4);
        for v in v22_arr {
            let key = decode_hex_32(v["device_otp_key_hex"].as_str().unwrap()).unwrap();
            let dk = v["device_key"].as_str().unwrap();
            let serial = v["serial"].as_str().unwrap();
            let ver = v["otp_key_version"].as_u64().unwrap();
            let ch4 = v["challenge_4_digits"].as_str().unwrap();
            let purpose = match v["purpose"].as_str().unwrap() {
                "EXIT_SESSION" => OtpPurpose::ExitSession,
                "ADMIN" => OtpPurpose::Admin,
                other => panic!("unexpected purpose {other}"),
            };
            let code = v22_recovery_4to6_purpose(&key, purpose, dk, serial, ver, ch4).unwrap();
            assert_eq!(code, v["expected_code"].as_str().unwrap(), "v22 id={}", v["id"]);
            let other_purpose = match purpose {
                OtpPurpose::ExitSession => OtpPurpose::Admin,
                OtpPurpose::Admin => OtpPurpose::ExitSession,
            };
            let other_code = v22_recovery_4to6_purpose(&key, other_purpose, dk, serial, ver, ch4).unwrap();
            assert_ne!(code, other_code, "EXIT_SESSION and ADMIN must never match");
            let legacy_rec4 = v21_recovery_4to6(&key, dk, serial, ver, ch4).unwrap();
            assert_ne!(code, legacy_rec4, "purpose-bound code must differ from unscoped REC4");
        }
    }
    #[test] fn v21_otp_rejects_invalid_inputs() {
        let key = [0x42u8; 32];
        let dk = "a".repeat(64);
        assert!(v21_device_totp(&key, "short", 1, 0).is_err());
        assert!(v21_device_totp(&key, &dk, 0, 0).is_err());
        assert!(v21_recovery_4to6(&key, &dk, "", 1, "0001").is_err());
        assert!(v21_recovery_4to6(&key, &dk, "SN-1", 0, "0001").is_err());
        assert!(v21_recovery_4to6(&key, &dk, "SN-1", 1, "123").is_err());
        assert!(v21_recovery_4to6(&key, &dk, "SN-1", 1, "12ab").is_err());
    }
}
