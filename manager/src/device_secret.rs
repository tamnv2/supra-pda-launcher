//! Manager-only DPAPI storage for the random per-device Offline OTP HMAC
//! secret provisioned during pairing. It is never derived from the fleet key.
use rand::{rngs::OsRng,RngCore};
use sha2::{Digest,Sha256};
use std::sync::Mutex;
use supra_pda_manager_core::store::Store;
use zeroize::Zeroizing;

const DEVICE_SECRET_PREFIX: &str = "manager_device_offline_secret_v1:";
/// Distinct DPAPI namespace for V2.1/V2.2 per-device REC4P OTP keys confirmed by the PDA.
/// Strictly separate from the legacy physical-pairing secret (`DEVICE_SECRET_PREFIX`).
const V21_OTP_KEY_PREFIX: &str = "manager_v21_otp_key_v1:";

fn normalize_serial_key(raw: &str) -> String {
    raw.trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == ':')
        .collect()
}

fn v21_otp_storage_key(base_url: &str, operator: &str, device_key: &str) -> Result<String, String> {
    if !valid_device_key(device_key) {
        return Err("Mã thiết bị PDA không hợp lệ".into());
    }
    let op = operator.trim().to_ascii_lowercase();
    if op.is_empty() || op.len() > 64 {
        return Err("Thiếu tài khoản vận hành hợp lệ".into());
    }
    let env_norm = base_url.trim().trim_end_matches('/').to_ascii_lowercase();
    if env_norm.is_empty() {
        return Err("Thiếu môi trường máy chủ hợp lệ".into());
    }
    let env_hash = crate::vault::hex(&Sha256::digest(env_norm.as_bytes()));
    Ok(format!("{V21_OTP_KEY_PREFIX}{}:{op}:{device_key}", &env_hash[..16]))
}

pub struct V21OtpKeyRecord {
    pub device_key: String,
    pub serial: String,
    pub otp_key_version: u64,
    pub secret: Zeroizing<[u8; 32]>,
    pub saved_at_ms: u64,
}

/// Persist an active PDA-confirmed V2.1/V2.2 per-device REC4P key using Windows DPAPI,
/// scoped to (Windows user via DPAPI, environment/host, operator, device_key, serial, key_version).
pub fn save_v21_otp_key(
    store: &Store,
    base_url: &str,
    operator: &str,
    device_key: &str,
    serial: &str,
    otp_key_version: u64,
    secret: &[u8; 32],
    saved_at_ms: u64,
) -> Result<(), String> {
    let storage_key = v21_otp_storage_key(base_url, operator, device_key)?;
    let serial_trimmed = serial.trim();
    if serial_trimmed.is_empty() || otp_key_version == 0 {
        return Err("Thông tin khóa OTP thiết bị không hợp lệ".into());
    }
    let mut secret_hex = Zeroizing::new(String::with_capacity(64));
    append_hex(&mut secret_hex, secret);
    let payload = Zeroizing::new(
        serde_json::json!({
            "v": 1,
            "env": base_url.trim().trim_end_matches('/').to_ascii_lowercase(),
            "operator": operator.trim().to_ascii_lowercase(),
            "device_key": device_key,
            "serial": serial_trimmed,
            "serial_norm": normalize_serial_key(serial_trimmed),
            "otp_key_version": otp_key_version,
            "secret_hex": secret_hex.as_str(),
            "saved_at_ms": saved_at_ms,
        })
        .to_string()
        .into_bytes(),
    );
    let blob = crate::vault::protect_local(&payload)
        .map_err(|_| "Không bảo vệ được khóa REC4P cục bộ".to_owned())?;
    store
        .save_setting(&storage_key, &blob)
        .map_err(|_| "Không lưu được khóa REC4P cục bộ".to_owned())
}

/// Load a persisted DPAPI REC4P key ONLY if environment, operator, device_key,
/// normalized serial (when known), and key version (when known > 0) all match.
pub fn load_v21_otp_key(
    store: &Store,
    base_url: &str,
    operator: &str,
    device_key: &str,
    expected_serial: Option<&str>,
    expected_key_version: Option<u64>,
) -> Result<Option<V21OtpKeyRecord>, String> {
    let storage_key = v21_otp_storage_key(base_url, operator, device_key)?;
    let Some(blob) = store.setting(&storage_key).map_err(|_| "Lỗi SQLite")? else {
        return Ok(None);
    };
    if blob.is_empty() {
        return Ok(None);
    }
    let plain = Zeroizing::new(
        crate::vault::unprotect_local(&blob)
            .map_err(|_| "Không giải mã được khóa REC4P cục bộ".to_owned())?,
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&plain).map_err(|_| "Dữ liệu khóa REC4P cục bộ bị lỗi".to_owned())?;
    let env_norm = base_url.trim().trim_end_matches('/').to_ascii_lowercase();
    let op_norm = operator.trim().to_ascii_lowercase();
    if parsed.get("v").and_then(serde_json::Value::as_u64) != Some(1)
        || parsed.get("env").and_then(serde_json::Value::as_str) != Some(env_norm.as_str())
        || parsed.get("operator").and_then(serde_json::Value::as_str) != Some(op_norm.as_str())
        || parsed.get("device_key").and_then(serde_json::Value::as_str) != Some(device_key)
    {
        return Ok(None);
    }
    let serial = parsed
        .get("serial")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let serial_norm = parsed
        .get("serial_norm")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let version = parsed
        .get("otp_key_version")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    if serial.is_empty() || version == 0 {
        return Ok(None);
    }
    if let Some(exp_ser) = expected_serial.map(str::trim).filter(|s| !s.is_empty()) {
        if normalize_serial_key(exp_ser) != serial_norm {
            return Ok(None);
        }
    }
    if let Some(exp_ver) = expected_key_version.filter(|v| *v > 0) {
        if version != exp_ver {
            return Ok(None);
        }
    }
    let hex_str = parsed
        .get("secret_hex")
        .and_then(serde_json::Value::as_str)
        .ok_or("Thiếu khóa REC4P trong bản lưu cục bộ")?;
    let secret = supra_pda_manager_core::offline_otp::decode_hex_32(hex_str)
        .map_err(|_| "Khóa REC4P cục bộ không hợp lệ".to_owned())?;
    let saved_at_ms = parsed
        .get("saved_at_ms")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    Ok(Some(V21OtpKeyRecord {
        device_key: device_key.to_owned(),
        serial,
        otp_key_version: version,
        secret,
        saved_at_ms,
    }))
}

pub fn erase_v21_otp_key(store: &Store, base_url: &str, operator: &str, device_key: &str) -> Result<(), String> {
    let storage_key = v21_otp_storage_key(base_url, operator, device_key)?;
    store
        .erase_setting(&storage_key)
        .map_err(|_| "Không xóa được khóa REC4P cục bộ".to_owned())
}

fn valid_device_key(device_key: &str) -> bool {
    device_key.len() == 64 && device_key.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn device_secret_key(device_key: &str) -> String { format!("{DEVICE_SECRET_PREFIX}{device_key}") }

fn protect_device_secret(secret:&[u8;32])->Result<Vec<u8>,String>{
    crate::vault::protect_local(secret).map_err(|_|"Không bảo vệ được khóa Offline OTP thiết bị".into())
}

#[cfg(test)]
pub fn save_device_secret(store: &Store, device_key: &str, secret: &[u8; 32]) -> Result<(), String> {
    if !valid_device_key(device_key) { return Err("Mã thiết bị PDA không hợp lệ".into()); }
    let blob = protect_device_secret(secret)?;
    store.save_setting(&device_secret_key(device_key), &blob).map_err(|_| "Không lưu được khóa Offline OTP thiết bị".into())
}
pub fn load_device_secret(store: &Store, device_key: &str) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
    if !valid_device_key(device_key) { return Err("Mã thiết bị PDA không hợp lệ".into()); }
    let Some(blob) = store.setting(&device_secret_key(device_key)).map_err(|_| "Lỗi SQLite")? else { return Ok(None); };
    if blob.is_empty() { return Ok(None); }
    let plain = Zeroizing::new(crate::vault::unprotect_local(&blob).map_err(|_| "Không mở được khóa Offline OTP thiết bị".to_string())?);
    if plain.len() != 32 { return Err("Khóa Offline OTP thiết bị bị lỗi".into()); }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&plain);
    Ok(Some(secret))
}
pub fn revoke_device_secret(store:&Store, device_key:&str)->Result<(),String>{
    if !valid_device_key(device_key){return Err("DeviceKey không hợp lệ".into());}
    let active=store.erase_setting(&device_secret_key(device_key));
    let pending=store.erase_setting(&pending_key(device_key));
    active.and(pending).map_err(|_|"Không xóa được khóa Offline OTP của PDA".into())
}

fn pending_key(device_key:&str)->String{format!("manager_offline_pairing_pending_v1:{device_key}")}

fn load_pending(store:&Store,device_key:&str)->Result<Option<Zeroizing<Vec<u8>>>,String>{
    let Some(blob)=store.setting(&pending_key(device_key)).map_err(|_|"Không đọc được bản ghép nối")? else{return Ok(None);};
    if blob.is_empty(){return Ok(None);}
    let plain=Zeroizing::new(crate::vault::unprotect_local(&blob).map_err(|_|"Không mở được bản ghép nối")?);
    if plain.len()!=64{return Err("Bản ghép nối PDA không hợp lệ".into());}
    Ok(Some(plain))
}

/// Save the draft before relay enrollment, so retrying after a timeout uses
/// the same credential digest. Only the digest is sent to the relay.
pub fn prepare_pairing(store:&Store,device_key:&str)->Result<String,String>{
    if !valid_device_key(device_key){return Err("DeviceKey không hợp lệ".into());}
    if store.setting(&device_secret_key(device_key)).map_err(|_|"Không đọc được trạng thái khóa PDA")?.is_some_and(|blob|!blob.is_empty()){
        return Err("PDA đã có khóa Offline OTP. Thu hồi khóa cục bộ trước khi ghép lại.".into());
    }
    if let Some(pending)=load_pending(store,device_key)?{
        return Ok(credential_digest(&pending));
    }
    let mut pending=Zeroizing::new(vec![0u8;64]);
    OsRng.try_fill_bytes(&mut pending).map_err(|_|"Không tạo được khóa ghép nối an toàn")?;
    if pending[..32]==pending[32..]{return Err("Không tạo được hai khóa ghép nối độc lập".into());}
    let blob=crate::vault::protect_local(&pending).map_err(|_|"Không bảo vệ được bản ghép nối")?;
    store.save_setting(&pending_key(device_key),&blob).map_err(|_|"Không lưu được bản ghép nối")?;
    Ok(credential_digest(&pending))
}

fn append_hex(out:&mut String,bytes:&[u8]){
    const HEX:&[u8;16]=b"0123456789abcdef";
    for byte in bytes{
        out.push(HEX[(byte>>4) as usize] as char);
        out.push(HEX[(byte&15) as usize] as char);
    }
}

fn credential_digest(pending:&[u8])->String{
    let mut token=Zeroizing::new(String::with_capacity(64));
    append_hex(&mut token,&pending[..32]);
    crate::vault::hex(&Sha256::digest(token.as_bytes()))
}

pub fn pairing_code(store:&Store,device_key:&str)->Result<Zeroizing<String>,String>{
    let pending=load_pending(store,device_key)?.ok_or("Chưa có bản ghép nối PDA")?;
    let mut code=Zeroizing::new(String::with_capacity(129));
    append_hex(&mut code,&pending[..32]);
    code.push(':');
    append_hex(&mut code,&pending[32..]);
    Ok(code)
}

pub fn finish_pairing(store:&Store,device_key:&str)->Result<(),String>{
    let pending=load_pending(store,device_key)?.ok_or("Chưa có bản ghép nối PDA")?;
    let secret=<&[u8;32]>::try_from(&pending[32..]).map_err(|_|"Khóa ghép nối không hợp lệ")?;
    // Retire the draft before enabling the key for issuing OTP. Both changes
    // commit together, so a storage failure leaves the draft retryable.
    let blob=protect_device_secret(secret)?;
    store.commit_pairing(&device_secret_key(device_key),&blob,&pending_key(device_key))
        .map_err(|_|"Không lưu được khóa Offline OTP của PDA".into())
}

/// The only long-lived plaintext is the pairing dialog's transfer code.
/// Dropping or clearing this slot zeroizes the code.
#[derive(Default)]
pub struct PairingDisplay(pub Mutex<(String,Option<Zeroizing<String>>)>);
impl PairingDisplay{
    pub fn clear(&self){
        *self.0.lock().unwrap_or_else(|e|e.into_inner())=Default::default();
    }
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
        revoke_device_secret(&store,&dev).unwrap();
        assert!(load_device_secret(&store, &dev).unwrap().is_none());
    }
    #[test] fn device_secret_load_rejects_corrupt_blob() {
        let store = Store::open(":memory:").unwrap();
        let dev = "b".repeat(64);
        store.save_setting(&device_secret_key(&dev), b"not-a-dpapi-blob").unwrap();
        assert!(load_device_secret(&store, &dev).is_err());
    }
    #[test] fn pack5_c_dpapi_v21_otp_key_isolated_scoped_and_erasable() {
        let store = Store::open(":memory:").unwrap();
        let dev = "c".repeat(64);
        let legacy_secret: [u8; 32] = [0x11; 32];
        let rec4p_secret: [u8; 32] = [0x42; 32];
        save_device_secret(&store, &dev, &legacy_secret).unwrap();
        save_v21_otp_key(&store, "https://inventory.supra.cc.cd", "tamnv2", &dev, "ID:DEADBEEF01", 3, &rec4p_secret, 1_700_000_000_000).unwrap();

        // Raw DB blob is DPAPI-encrypted (never plaintext hex or raw bytes)
        let storage_key = v21_otp_storage_key("https://inventory.supra.cc.cd", "tamnv2", &dev).unwrap();
        let raw = store.setting(&storage_key).unwrap().unwrap();
        assert!(!raw.windows(32).any(|w| w == rec4p_secret));
        assert!(!String::from_utf8_lossy(&raw).contains("42424242"));

        // Exact scope match succeeds (serial normalization handles case/hyphens/spaces)
        let loaded = load_v21_otp_key(&store, "https://inventory.supra.cc.cd", "tamnv2", &dev, Some("id:deadbeef01"), Some(3)).unwrap().unwrap();
        assert_eq!(loaded.secret.as_ref(), &rec4p_secret);
        assert_eq!(loaded.otp_key_version, 3);
        assert_eq!(loaded.serial, "ID:DEADBEEF01");

        // Wrong operator, wrong env/base_url, wrong serial, or wrong key_version -> None
        assert!(load_v21_otp_key(&store, "https://inventory.supra.cc.cd", "other_op", &dev, Some("ID:DEADBEEF01"), Some(3)).unwrap().is_none());
        assert!(load_v21_otp_key(&store, "https://staging.supra.cc.cd", "tamnv2", &dev, Some("ID:DEADBEEF01"), Some(3)).unwrap().is_none());
        assert!(load_v21_otp_key(&store, "https://inventory.supra.cc.cd", "tamnv2", &dev, Some("SN-OTHER"), Some(3)).unwrap().is_none());
        assert!(load_v21_otp_key(&store, "https://inventory.supra.cc.cd", "tamnv2", &dev, Some("ID:DEADBEEF01"), Some(4)).unwrap().is_none());

        // Erasing REC4P key does NOT touch legacy pairing secret
        erase_v21_otp_key(&store, "https://inventory.supra.cc.cd", "tamnv2", &dev).unwrap();
        assert!(load_v21_otp_key(&store, "https://inventory.supra.cc.cd", "tamnv2", &dev, None, None).unwrap().is_none());
        assert_eq!(load_device_secret(&store, &dev).unwrap().unwrap().as_ref(), &legacy_secret);
    }
}