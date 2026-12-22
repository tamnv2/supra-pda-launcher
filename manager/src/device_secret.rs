//! Manager-only DPAPI storage for the random per-device Offline OTP HMAC
//! secret provisioned during pairing. It is never derived from the fleet key.
use supra_pda_manager_core::store::Store;
use zeroize::Zeroizing;

const DEVICE_SECRET_PREFIX: &str = "manager_device_offline_secret_v1:";

fn valid_device_key(device_key: &str) -> bool {
    device_key.len() == 64 && device_key.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn device_secret_key(device_key: &str) -> String { format!("{DEVICE_SECRET_PREFIX}{device_key}") }

pub fn save_device_secret(store: &Store, device_key: &str, secret: &[u8; 32]) -> Result<(), String> {
    if !valid_device_key(device_key) { return Err("Mã thiết bị PDA không hợp lệ".into()); }
    let blob = crate::vault::protect_local(secret).map_err(|_| "Không bảo vệ được khóa Offline OTP thiết bị".to_string())?;
    store.save_setting(&device_secret_key(device_key), &blob).map_err(|_| "Không lưu được khóa Offline OTP thiết bị".into())
}
pub fn load_device_secret(store: &Store, device_key: &str) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
    if !valid_device_key(device_key) { return Err("Mã thiết bị PDA không hợp lệ".into()); }
    let Some(blob) = store.setting(&device_secret_key(device_key)).map_err(|_| "Lỗi SQLite")? else { return Ok(None); };
    if blob.is_empty() { return Ok(None); }
    let plain = Zeroizing::new(crate::vault::unprotect_local(&blob).map_err(|_| "Không mở được khóa Offline OTP thiết bị".to_string())?);
    if plain.len() != 32 { return Err("Khóa Offline OTP thiết bị bị lỗi".into()); }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&plain);
    Ok(Some(Zeroizing::new(secret)))
}
pub fn clear_device_secret(store: &Store, device_key: &str) -> Result<(), String> {
    if !valid_device_key(device_key) { return Err("Mã thiết bị PDA không hợp lệ".into()); }
    store.save_setting(&device_secret_key(device_key), b"").map_err(|_| "Không xóa được khóa Offline OTP thiết bị".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn device_secret_is_stored_protected_and_never_derived_from_fleet_key() {
        let store = Store::open(":memory:").unwrap();
        let dev = "a".repeat(64);
        let secret: [u8; 32] = core::array::from_fn(|i| i as u8);
        assert!(load_device_secret(&store, &dev).unwrap().is_none());
        save_device_secret(&store, &dev, &secret).unwrap();
        let raw = store.setting(&device_secret_key(&dev)).unwrap().unwrap();
        assert!(!raw.windows(secret.len()).any(|w| w == secret));
        assert_eq!(load_device_secret(&store, &dev).unwrap().unwrap().as_ref(), &secret);
        assert!(save_device_secret(&store, "zz", &secret).is_err());
        assert!(load_device_secret(&store, "zz").is_err());
        clear_device_secret(&store, &dev).unwrap();
        assert!(load_device_secret(&store, &dev).unwrap().is_none());
    }
    #[test] fn device_secret_load_rejects_corrupt_blob() {
        let store = Store::open(":memory:").unwrap();
        let dev = "b".repeat(64);
        store.save_setting(&device_secret_key(&dev), b"not-a-dpapi-blob").unwrap();
        assert!(load_device_secret(&store, &dev).is_err());
    }
}