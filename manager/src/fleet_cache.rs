//! PDA V2 section 01 - local `fleet_key` cache protected by Windows DPAPI (CurrentUser).
//!
//! * Never persisted in plaintext: only `MAGIC || DPAPI(key, entropy)` is written.
//! * Entropy binds the blob to this application and the operator account.
//! * Key material lives in `Zeroizing` memory, `Debug` is redacted and errors carry no secret.
//! * `clear()` (logout / session revoked / idle-lock hook) wipes memory and overwrites the stored blob.
use crate::store::Store;
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use zeroize::Zeroizing;

const SETTING: &str = "fleet_key_cache_v1";
const MAGIC: &[u8; 4] = b"SFK1";
const ENTROPY_DOMAIN: &[u8] = b"SUPRA-PDA-FLEET-KEY-CACHE-V1\0";

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum CacheError { Protect, Unprotect, Storage, Corrupt, InvalidKey }
impl std::fmt::Display for CacheError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self { Self::Protect => "fleet cache: protect failed", Self::Unprotect => "fleet cache: unprotect failed", Self::Storage => "fleet cache: storage failed", Self::Corrupt => "fleet cache: corrupt blob", Self::InvalidKey => "fleet cache: invalid key" })
    }
}
impl std::error::Error for CacheError {}

/// 32-byte fleet key; redacted `Debug`, zeroized on drop.
pub struct FleetKey(Zeroizing<[u8; 32]>);
impl FleetKey {
    pub fn new(bytes: [u8; 32]) -> Self { Self(Zeroizing::new(bytes)) }
    pub fn from_hex(s: &str) -> Result<Self, CacheError> {
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { return Err(CacheError::InvalidKey); }
        let mut a = [0u8; 32];
        for i in 0..32 { a[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| CacheError::InvalidKey)?; }
        Ok(Self::new(a))
    }
    pub fn expose(&self) -> &[u8; 32] { &self.0 }
}
impl Clone for FleetKey { fn clone(&self) -> Self { Self::new(*self.0) } }
impl std::fmt::Debug for FleetKey { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("FleetKey(<redacted>)") } }

pub trait Protector {
    fn protect(&self, plain: &[u8], entropy: &[u8]) -> Result<Vec<u8>, CacheError>;
    fn unprotect(&self, blob: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, CacheError>;
}
pub trait BlobStore {
    fn get(&self) -> Result<Option<Vec<u8>>, CacheError>;
    fn put(&self, blob: &[u8]) -> Result<(), CacheError>;
}
impl BlobStore for Store {
    fn get(&self) -> Result<Option<Vec<u8>>, CacheError> { self.setting(SETTING).map_err(|_| CacheError::Storage) }
    fn put(&self, blob: &[u8]) -> Result<(), CacheError> { self.save_setting(SETTING, blob).map_err(|_| CacheError::Storage) }
}

fn entropy(operator: &str) -> Vec<u8> {
    let mut e = ENTROPY_DOMAIN.to_vec();
    e.extend_from_slice(&Sha256::digest(operator.trim().to_ascii_lowercase().as_bytes()));
    e
}

pub struct FleetKeyCache<P: Protector> { protector: P, memory: Mutex<Option<(String, FleetKey)>> }
impl<P: Protector> FleetKeyCache<P> {
    pub fn new(protector: P) -> Self { Self { protector, memory: Mutex::new(None) } }
    fn mem(&self) -> std::sync::MutexGuard<'_, Option<(String, FleetKey)>> { self.memory.lock().unwrap_or_else(|e| e.into_inner()) }

    pub fn save(&self, store: &dyn BlobStore, operator: &str, key: &FleetKey) -> Result<(), CacheError> {
        let sealed = self.protector.protect(key.expose(), &entropy(operator))?;
        let mut blob = MAGIC.to_vec(); blob.extend_from_slice(&sealed);
        store.put(&blob)?;
        *self.mem() = Some((operator.trim().to_ascii_lowercase(), key.clone()));
        Ok(())
    }
    /// `Ok(None)` when nothing is cached. A blob that cannot be opened for this user/operator is an error, never a guess.
    pub fn load(&self, store: &dyn BlobStore, operator: &str) -> Result<Option<FleetKey>, CacheError> {
        let op = operator.trim().to_ascii_lowercase();
        if let Some((o, k)) = self.mem().as_ref() { if *o == op { return Ok(Some(k.clone())); } }
        let Some(blob) = store.get()? else { return Ok(None) };
        if blob.is_empty() { return Ok(None); }
        if blob.len() <= MAGIC.len() || &blob[..4] != MAGIC { return Err(CacheError::Corrupt); }
        let plain = self.protector.unprotect(&blob[4..], &entropy(operator))?;
        if plain.len() != 32 { return Err(CacheError::Corrupt); }
        let mut a = [0u8; 32]; a.copy_from_slice(&plain);
        let key = FleetKey::new(a);
        a.fill(0);
        *self.mem() = Some((op, key.clone()));
        Ok(Some(key))
    }
    /// Drop key material from memory only (idle lock hook). Disk blob stays for Hello unlock.
    pub fn wipe_memory(&self) { *self.mem() = None; }
    /// Logout / revoked session: wipe memory and overwrite the persisted blob.
    pub fn clear(&self, store: &dyn BlobStore) -> Result<(), CacheError> {
        self.wipe_memory();
        store.put(b"")
    }
}

#[cfg(windows)]
pub struct Dpapi;
#[cfg(windows)]
impl Protector for Dpapi {
    fn protect(&self, plain: &[u8], entropy: &[u8]) -> Result<Vec<u8>, CacheError> { dpapi(plain, entropy, true).map(|z| z.to_vec()).map_err(|_| CacheError::Protect) }
    fn unprotect(&self, blob: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, CacheError> { dpapi(blob, entropy, false).map_err(|_| CacheError::Unprotect) }
}
#[cfg(windows)]
fn dpapi(data: &[u8], entropy: &[u8], protect: bool) -> Result<Zeroizing<Vec<u8>>, ()> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN}};
    if data.is_empty() || data.len() > 1_048_576 { return Err(()); }
    // No CRYPTPROTECT_LOCAL_MACHINE flag => scope is CurrentUser.
    unsafe {
        let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
        let ent = CRYPT_INTEGER_BLOB { cbData: entropy.len() as u32, pbData: entropy.as_ptr() as *mut u8 };
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
        let ok = if protect { CryptProtectData(&input, null(), &ent, null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out) }
        else { CryptUnprotectData(&input, null_mut(), &ent, null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out) };
        if ok == 0 || out.pbData.is_null() { return Err(()); }
        let v = Zeroizing::new(std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec());
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        LocalFree(out.pbData as _);
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    struct Mem(RefCell<Option<Vec<u8>>>);
    impl BlobStore for Mem {
        fn get(&self) -> Result<Option<Vec<u8>>, CacheError> { Ok(self.0.borrow().clone()) }
        fn put(&self, b: &[u8]) -> Result<(), CacheError> { *self.0.borrow_mut() = Some(b.to_vec()); Ok(()) }
    }
    fn key() -> FleetKey { FleetKey::new(core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3))) }
    fn contains(h: &[u8], n: &[u8]) -> bool { h.windows(n.len()).any(|w| w == n) }

    #[cfg(windows)] #[test] fn dpapi_roundtrip_hides_plaintext_and_clear_removes_it() {
        let cache = FleetKeyCache::new(Dpapi); let store = Mem(RefCell::new(None)); let k = key();
        cache.save(&store, "Alice", &k).unwrap();
        let blob = store.get().unwrap().unwrap();
        assert!(!contains(&blob, k.expose()));
        let hex: String = k.expose().iter().map(|b| format!("{b:02x}")).collect();
        assert!(!contains(&blob, hex.as_bytes()));
        cache.wipe_memory(); // force a real DPAPI read
        assert_eq!(cache.load(&store, "alice").unwrap().unwrap().expose(), k.expose());
        cache.clear(&store).unwrap();
        assert!(store.get().unwrap().unwrap().is_empty());
        assert!(cache.load(&store, "alice").unwrap().is_none());
    }
    #[cfg(windows)] #[test] fn dpapi_entropy_binds_to_operator_and_tamper_fails() {
        let cache = FleetKeyCache::new(Dpapi); let store = Mem(RefCell::new(None));
        cache.save(&store, "alice", &key()).unwrap(); cache.wipe_memory();
        assert_eq!(cache.load(&store, "mallory").err(), Some(CacheError::Unprotect));
        let mut blob = store.get().unwrap().unwrap(); let n = blob.len(); blob[n - 1] ^= 1; store.put(&blob).unwrap();
        assert_eq!(cache.load(&store, "alice").err(), Some(CacheError::Unprotect));
        store.put(b"XXXXjunk").unwrap(); assert_eq!(cache.load(&store, "alice").err(), Some(CacheError::Corrupt));
    }
    #[cfg(windows)] #[test] fn works_with_sqlite_store_settings() {
        let cache = FleetKeyCache::new(Dpapi); let store = Store::open(":memory:").unwrap();
        cache.save(&store, "bob", &key()).unwrap(); cache.wipe_memory();
        assert!(cache.load(&store, "bob").unwrap().is_some());
        let raw = store.setting(SETTING).unwrap().unwrap(); assert!(!contains(&raw, key().expose()));
    }
    #[test] fn debug_and_error_never_print_key() {
        let k = key(); let s = format!("{k:?}"); assert_eq!(s, "FleetKey(<redacted>)");
        assert!(FleetKey::from_hex("zz").is_err());
        assert!(!format!("{:?}", FleetKey::from_hex(&"ab".repeat(32)).unwrap()).contains("ab"));
    }
    #[test] fn wipe_memory_drops_cached_key_and_clear_overwrites_blob() {
        struct Id; impl Protector for Id {
            fn protect(&self, p: &[u8], e: &[u8]) -> Result<Vec<u8>, CacheError> { let mut v = p.to_vec(); v.iter_mut().zip(e.iter().cycle()).for_each(|(a, b)| *a ^= b); Ok(v) }
            fn unprotect(&self, b: &[u8], e: &[u8]) -> Result<Zeroizing<Vec<u8>>, CacheError> { let mut v = b.to_vec(); v.iter_mut().zip(e.iter().cycle()).for_each(|(a, b)| *a ^= b); Ok(Zeroizing::new(v)) }
        }
        let c = FleetKeyCache::new(Id); let s = Mem(RefCell::new(None)); c.save(&s, "a", &key()).unwrap();
        assert!(c.mem().is_some()); c.wipe_memory(); assert!(c.mem().is_none());
        assert!(c.load(&s, "a").unwrap().is_some()); c.clear(&s).unwrap();
        assert!(c.mem().is_none()); assert_eq!(s.get().unwrap().unwrap().len(), 0);
    }
}
