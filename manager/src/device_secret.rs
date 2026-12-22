//! Manager-only DPAPI storage for the random per-device Offline OTP HMAC
//! secret provisioned during pairing. It is never derived from the fleet key.
use rand::{rngs::OsRng,RngCore};
use sha2::{Digest,Sha256};
use std::sync::Mutex;
use supra_pda_manager_core::store::Store;
use zeroize::Zeroizing;

const DEVICE_SECRET_PREFIX: &str = "manager_device_offline_secret_v1:";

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
}