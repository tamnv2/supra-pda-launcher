//! Clock-independent response generator; not a complete management application.
//! Callers must authorize operators and protect device secrets before use.
pub mod store;
pub mod directory;
pub mod relay;

use hmac::{Hmac, Mac};
use sha2::Sha256;

pub fn offline_response(
    device_secret: &[u8; 32],
    device_key: &str,
    challenge: &str,
    employee_code: &str,
) -> Result<String, &'static str> {
    if device_key.len() != 64
        || !device_key.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || challenge.len() != 16
        || !challenge.bytes().all(|b| b.is_ascii_digit())
        || employee_code.is_empty()
        || employee_code.len() > 64
        || !employee_code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("invalid unlock input");
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(device_secret).map_err(|_| "invalid key")?;
    mac.update(format!("SUPRA-PDA-UNLOCK-V1\n{device_key}\n{challenge}\n{employee_code}").as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut value = 0u64;
    for b in &digest[..8] {
        value = (value * 256 + u64::from(*b)) % 100_000_000;
    }
    Ok(format!("{value:08}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn java_compatible_vector() {
        let key = core::array::from_fn(|i| i as u8);
        let device = "a".repeat(64);
        let challenge = "0123456789012345";
        assert_eq!(offline_response(&key, &device, challenge, "NV001").unwrap(), "00370867");
        assert_ne!(offline_response(&key, &device, challenge, "NV002").unwrap(), "00370867");
        assert_ne!(offline_response(&key, &"b".repeat(64), challenge, "NV001").unwrap(), "00370867");
        assert!(offline_response(&key, &device, "123", "NV001").is_err());
    }
}
