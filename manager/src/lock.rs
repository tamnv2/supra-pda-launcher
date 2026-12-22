//! Offline screen-lock policy primitives: task-throttled recovery attempts,
//! a tamper-resistant local admin-password verifier and a secret-free audit
//! trail. This module deliberately knows nothing about the UI or the relay.
//! Raw passwords are never persisted: only an Argon2 verifier is stored inside
//! a DPAPI blob, and OTP values never reach this module.
use argon2::Argon2;
use rand::{rngs::OsRng,RngCore};
use serde::{Deserialize,Serialize};
use supra_pda_manager_core::{session_gate::IdlePolicy,store::Store};
use zeroize::Zeroizing;

/// Spec §01: Idle Lock options in minutes (0 = Off, 5, 10, 15, 30).
pub const IDLE_MINUTE_OPTIONS:[u32;5]=[0,5,10,15,30];
pub const DEFAULT_IDLE_MINUTES:u32=5;
pub const MAX_FAILURES:u32=5;
pub const LOCKOUT_MILLIS:i64=5*60*1000;
const THROTTLE_KEY:&str="manager_lock_throttle_v1";
const VERIFIER_KEY:&str="manager_admin_verifier_v1";

/// Recovery channels. `BackendLoginOtp` is a reserved wire-compatible slot for
/// the future server-side Login OTP; the UI keeps it disabled until a trusted
/// backend verification call exists.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum UnlockMethod{WindowsHello,OfflineAuthenticator,ManagerAdminPassword,LauncherPassword,BackendLoginOtp}
impl UnlockMethod{
    pub fn audit_name(self)->&'static str{match self{Self::WindowsHello=>"windows_hello",Self::OfflineAuthenticator=>"authenticator_totp",Self::ManagerAdminPassword=>"manager_admin_password",Self::LauncherPassword=>"launcher_password",Self::BackendLoginOtp=>"backend_login_otp"}}
    pub fn label(self)->&'static str{match self{Self::WindowsHello=>"Windows Hello",Self::OfflineAuthenticator=>"Authenticator TOTP (6 số)",Self::ManagerAdminPassword=>"Mật khẩu quản trị Manager",Self::LauncherPassword=>"Mã quản trị Launcher (4 số)",Self::BackendLoginOtp=>"OTP đăng nhập backend"}}
}
pub fn normalize_idle_minutes(minutes:u32)->u32{
    if IDLE_MINUTE_OPTIONS.contains(&minutes){minutes}else{DEFAULT_IDLE_MINUTES}
}
pub fn idle_policy_from_minutes(minutes:u32)->IdlePolicy{
    IdlePolicy::from_minutes(normalize_idle_minutes(minutes)).unwrap_or(IdlePolicy::Min5)
}
pub fn idle_minutes_label(minutes:u32)->&'static str{
    match normalize_idle_minutes(minutes){0=>"Tắt",5=>"5 phút",10=>"10 phút",15=>"15 phút",30=>"30 phút",_=>"5 phút"}
}
pub fn idle_expired(elapsed_millis:u128,minutes:u32)->bool{
    match idle_policy_from_minutes(minutes).threshold_ms(){
        Some(threshold)=>elapsed_millis>=u128::from(threshold),
        None=>false,
    }
}
pub fn backend_login_otp_supported()->bool{false}
/// Hook for the future backend Login OTP. Keeping verification behind this
/// function means wiring it later cannot bypass lockout counting or audit.
pub fn verify_backend_login_otp(_username:&str,_code:&str)->Result<bool,String>{Err("Chưa hỗ trợ OTP đăng nhập từ backend".into())}

#[derive(Clone,Debug,PartialEq,Eq)]
pub enum AttemptResult{
    Unlocked,
    Invalid{remaining:u32},
    LockedOut{retry_in_ms:i64},
    VerificationUnavailable(String),
    StorageError(String),
}

#[derive(Serialize,Deserialize,Default)]
struct Throttle{failures:u32,locked_until_ms:i64}
fn load_throttle(store:&Store)->Result<Throttle,String>{
    let Some(blob)=store.setting(THROTTLE_KEY).map_err(|_|"Không đọc được trạng thái khóa local".to_string())? else{return Ok(Throttle::default())};
    if blob.is_empty(){return Ok(Throttle::default())}
    let plain=Zeroizing::new(crate::vault::unprotect_local(&blob).map_err(|_|"Không mở được trạng thái khóa local".to_string())?);
    let throttle:Throttle=serde_json::from_slice(&plain).map_err(|_|"Trạng thái khóa local bị lỗi".to_string())?;
    if throttle.failures>MAX_FAILURES||throttle.locked_until_ms<0{return Err("Trạng thái khóa local bị lỗi".into())}
    Ok(throttle)
}
fn save_throttle(store:&Store,throttle:&Throttle)->Result<(),String>{
    let plain=Zeroizing::new(serde_json::to_vec(throttle).map_err(|_|"Không lưu được trạng thái khóa local".to_string())?);
    let blob=crate::vault::protect_local(&plain)?;
    store.save_setting(THROTTLE_KEY,&blob).map_err(|_|"Không lưu được trạng thái khóa local".into())
}
pub fn remaining_lockout_ms(store:&Store,now_ms:i64)->i64{
    load_throttle(store).map(|t|t.locked_until_ms.saturating_sub(now_ms).max(0)).unwrap_or(0)
}

/// Counts every wrong recovery credential in the same durable bucket. A
/// successful verification resets the counter; the fifth failure starts a
/// bounded lockout. Audit failures never make a wrong credential succeed.
pub fn attempt_unlock<F>(store:&Store,now_ms:i64,method:UnlockMethod,actor:&str,verify:F)->AttemptResult
where F:FnOnce()->Result<bool,String>{
    let mut throttle=match load_throttle(store){Ok(t)=>t,Err(e)=>return AttemptResult::StorageError(e)};
    if throttle.locked_until_ms>now_ms{
        let retry=throttle.locked_until_ms.saturating_sub(now_ms);
        let _=store.append_lock_audit(now_ms,"unlock_denied_locked_out",actor,method.audit_name(),"active_lockout");
        return AttemptResult::LockedOut{retry_in_ms:retry};
    }
    if throttle.locked_until_ms!=0{throttle.locked_until_ms=0;throttle.failures=0;}
    match verify(){
        Err(reason)=>{
            let _=store.append_lock_audit(now_ms,"unlock_unavailable",actor,method.audit_name(),"verification_unavailable");
            AttemptResult::VerificationUnavailable(reason)
        }
        Ok(true)=>{
            throttle.failures=0;throttle.locked_until_ms=0;
            if let Err(e)=save_throttle(store,&throttle){return AttemptResult::StorageError(e)}
            if let Err(e)=store.append_lock_audit(now_ms,"unlock_success",actor,method.audit_name(),"local_recovery"){return AttemptResult::StorageError(format!("Không ghi được audit mở khóa: {e}"))}
            AttemptResult::Unlocked
        }
        Ok(false)=>{
            throttle.failures=throttle.failures.saturating_add(1);
            if throttle.failures>=MAX_FAILURES{
                throttle.failures=0;throttle.locked_until_ms=now_ms.saturating_add(LOCKOUT_MILLIS);
                if let Err(e)=save_throttle(store,&throttle){return AttemptResult::StorageError(e)}
                let _=store.append_lock_audit(now_ms,"unlock_failed",actor,method.audit_name(),"invalid_credential");
                let _=store.append_lock_audit(now_ms,"unlock_lockout_started",actor,method.audit_name(),"temporary_lockout");
                AttemptResult::LockedOut{retry_in_ms:LOCKOUT_MILLIS}
            }else{
                if let Err(e)=save_throttle(store,&throttle){return AttemptResult::StorageError(e)}
                let remaining=MAX_FAILURES-throttle.failures;
                let _=store.append_lock_audit(now_ms,"unlock_failed",actor,method.audit_name(),&format!("remaining={remaining}"));
                AttemptResult::Invalid{remaining}
            }
        }
    }
}

pub fn record_lock_event(store:&Store,now_ms:i64,actor:&str,event:&str,detail:&str)->Result<(),String>{
    store.append_lock_audit(now_ms,event,actor,"",detail).map_err(|_|"Không ghi được audit khóa local".into())
}

fn split_key(blob:&[u8])->Result<([u8;16],[u8;32]),String>{
    let bytes=Zeroizing::new(crate::vault::unprotect_local(blob)?);
    if bytes.len()!=48{return Err("Bộ xác minh mật khẩu quản trị bị lỗi".into())}
    let mut salt=[0u8;16];let mut hash=[0u8;32];
    salt.copy_from_slice(&bytes[..16]);hash.copy_from_slice(&bytes[16..]);
    Ok((salt,hash))
}
fn derive(password:&str,salt:&[u8;16])->Result<Zeroizing<[u8;32]>,String>{
    if password.is_empty()||password.len()>1024{return Err("Mật khẩu quản trị không hợp lệ".into())}
    let mut hash=Zeroizing::new([0u8;32]);
    Argon2::default().hash_password_into(password.as_bytes(),salt,hash.as_mut()).map_err(|_|"Không tạo được xác minh mật khẩu".to_string())?;
    Ok(hash)
}
fn equal(a:&[u8],b:&[u8])->bool{
    if a.len()!=b.len(){return false}
    a.iter().zip(b).fold(0u8,|d,(x,y)|d|(x^y))==0
}
/// Cache an Argon2 verifier after a successful Manager password login. The
/// input is used only transiently; neither the password nor the verifier is
/// logged. Email/authenticator one-time codes must not be passed here.
pub fn cache_admin_password(store:&Store,password:&str)->Result<(),String>{
    let mut salt=[0u8;16];OsRng.fill_bytes(&mut salt);
    let hash=derive(password,&salt)?;
    let mut plain=Zeroizing::new([0u8;48]);plain[..16].copy_from_slice(&salt);plain[16..].copy_from_slice(hash.as_ref());
    let blob=crate::vault::protect_local(plain.as_ref())?;
    store.save_setting(VERIFIER_KEY,&blob).map_err(|_|"Không lưu được xác minh mật khẩu quản trị".into())
}
pub fn admin_verifier_available(store:&Store)->bool{
    store.setting(VERIFIER_KEY).ok().flatten().is_some_and(|blob|!blob.is_empty())
}
pub fn verify_admin_password(store:&Store,password:&str)->Result<bool,String>{
    let Some(blob)=store.setting(VERIFIER_KEY).map_err(|_|"Không đọc được xác minh mật khẩu quản trị".to_string())? else{return Err("Chưa có xác minh mật khẩu quản trị trên máy này; hãy đăng nhập bằng mật khẩu một lần".into())};
    if blob.is_empty(){return Err("Chưa có xác minh mật khẩu quản trị trên máy này; hãy đăng nhập bằng mật khẩu một lần".into())}
    let (salt,expected)=split_key(&blob)?;
    let derived=derive(password,&salt)?;
    Ok(equal(derived.as_ref(),&expected))
}
/// Stores a 6-digit/email one-time login proof, not a reusable admin password.
pub fn looks_like_login_otp(proof:&str)->bool{proof.len()==6&&proof.bytes().all(|b|b.is_ascii_digit())}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn idle_minutes_follow_spec_options(){
        for m in IDLE_MINUTE_OPTIONS{
            assert_eq!(normalize_idle_minutes(m),m);
        }
        assert_eq!(normalize_idle_minutes(7),DEFAULT_IDLE_MINUTES);
        assert_eq!(idle_policy_from_minutes(0),IdlePolicy::Off);
        assert_eq!(idle_policy_from_minutes(5),IdlePolicy::Min5);
        assert_eq!(idle_policy_from_minutes(10),IdlePolicy::Min10);
        assert_eq!(idle_policy_from_minutes(15),IdlePolicy::Min15);
        assert_eq!(idle_policy_from_minutes(30),IdlePolicy::Min30);
        assert_eq!(idle_minutes_label(0),"Tắt");
        assert_eq!(idle_minutes_label(15),"15 phút");
        assert!(!idle_expired(5*60_000-1,5));
        assert!(idle_expired(5*60_000,5));
        assert!(!idle_expired(99*60_000,0));
    }
    #[test]fn admin_verifier_stores_no_plaintext_and_checks_password(){
        let store=Store::open(":memory:").unwrap();
        let password="synthetic-admin-password-1291";
        assert!(!admin_verifier_available(&store));
        cache_admin_password(&store,password).unwrap();
        assert!(admin_verifier_available(&store));
        let blob=store.setting(VERIFIER_KEY).unwrap().unwrap();
        assert!(!blob.windows(password.len()).any(|w|w==password.as_bytes()));
        assert!(verify_admin_password(&store,password).unwrap());
        assert!(!verify_admin_password(&store,"wrong-admin-password").unwrap());
    }
    #[test]fn fifth_failure_locks_then_success_resets_and_audits(){
        let store=Store::open(":memory:").unwrap();let actor="tester";
        for _ in 0..4{
            assert!(matches!(attempt_unlock(&store,1_000,UnlockMethod::ManagerAdminPassword,actor,||Ok(false)),AttemptResult::Invalid{..}));
        }
        assert!(matches!(attempt_unlock(&store,2_000,UnlockMethod::ManagerAdminPassword,actor,||Ok(false)),AttemptResult::LockedOut{retry_in_ms} if retry_in_ms==LOCKOUT_MILLIS));
        assert!(matches!(attempt_unlock(&store,3_000,UnlockMethod::ManagerAdminPassword,actor,||Ok(true)),AttemptResult::LockedOut{..}));
        let after=2_000+LOCKOUT_MILLIS;
        assert_eq!(attempt_unlock(&store,after,UnlockMethod::ManagerAdminPassword,actor,||Ok(true)),AttemptResult::Unlocked);
        let entries=store.lock_audit_entries(50).unwrap();
        assert!(entries.iter().any(|e|e.1=="unlock_lockout_started"));
        assert!(entries.iter().any(|e|e.1=="unlock_success"));
        assert!(entries.iter().all(|e|!e.3.contains("synthetic")&&!e.4.contains("synthetic")));
        assert!(entries.iter().all(|e|!e.2.contains("OTP")&&!e.2.contains("password")));
    }
    #[test]fn verification_unavailable_does_not_count_as_wrong_password(){
        let store=Store::open(":memory:").unwrap();
        let result=attempt_unlock(&store,1,UnlockMethod::ManagerAdminPassword,"tester",||Err("no verifier".into()));
        assert!(matches!(result,AttemptResult::VerificationUnavailable(_)));
        assert!(!store.lock_audit_entries(10).unwrap().iter().any(|e|e.1=="unlock_failed"));
    }
    #[test]fn backend_login_otp_slot_is_explicitly_disabled(){
        assert!(!backend_login_otp_supported());
        assert!(verify_backend_login_otp("synthetic","123456").is_err());
    }
}
