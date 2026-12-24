//! Offline screen-lock policy primitives: task-throttled recovery attempts,
//! a tamper-resistant local admin-password verifier and a secret-free audit
//! trail. This module deliberately knows nothing about the UI or the relay.
//! Raw passwords are never persisted: only an Argon2 verifier is stored inside
//! a DPAPI blob, and OTP values never reach this module.
use argon2::Argon2;
use rand::{rngs::OsRng,RngCore};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use supra_pda_manager_core::{session_gate::IdlePolicy,store::Store};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Decision 2A: Idle Lock options in minutes (0 = Off, presets 5/10/15/30, custom 1..=1440).
pub const IDLE_MINUTE_OPTIONS:[u32;5]=[0,5,10,15,30];
pub const IDLE_CUSTOM_MIN:u32=supra_pda_manager_core::session_gate::IDLE_MIN_MINUTES;
pub const IDLE_CUSTOM_MAX:u32=supra_pda_manager_core::session_gate::IDLE_MAX_MINUTES;
pub const DEFAULT_IDLE_MINUTES:u32=5;
pub const MAX_FAILURES:u32=5;
pub const LOCKOUT_MILLIS:i64=5*60*1000;
const THROTTLE_KEY:&str="manager_lock_throttle_v1";
const VERIFIER_KEY:&str="manager_admin_verifier_v1";
const VERIFIER_MAGIC:&[u8;8]=b"SPADMV3\0";
const VERIFIER_VERSION:u8=3;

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
    if minutes==0||(IDLE_CUSTOM_MIN..=IDLE_CUSTOM_MAX).contains(&minutes){minutes}else{DEFAULT_IDLE_MINUTES}
}
pub fn parse_custom_idle_minutes(text:&str)->Result<u32,&'static str>{
    let trimmed=text.trim();
    if trimmed.is_empty()||!trimmed.bytes().all(|b|b.is_ascii_digit()){
        return Err("Nhập số nguyên từ 1 đến 1440 phút");
    }
    match trimmed.parse::<u32>(){
        Ok(n) if (IDLE_CUSTOM_MIN..=IDLE_CUSTOM_MAX).contains(&n)=>Ok(n),
        _=>Err("Nhập số nguyên từ 1 đến 1440 phút"),
    }
}
pub fn idle_policy_from_minutes(minutes:u32)->IdlePolicy{
    IdlePolicy::from_minutes(normalize_idle_minutes(minutes)).unwrap_or(IdlePolicy::MIN5)
}
pub fn idle_minutes_label(minutes:u32)->String{
    match normalize_idle_minutes(minutes){
        0=>"Tắt".into(),
        n=>format!("{n} phút"),
    }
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

fn normalize_account(account:&str)->Result<String,String>{
    let account=account.trim().to_ascii_lowercase();
    if account.is_empty()||account.len()>128||account.bytes().any(|b|b.is_ascii_control()){
        return Err("Tài khoản xác minh mật khẩu không hợp lệ".into());
    }
    Ok(account)
}
/// Bind the Argon2 salt to the normalized account, so a copied verifier blob
/// cannot authenticate the same password under another signed-in account.
fn bound_salt(account:&str,salt:&[u8;16])->[u8;16]{
    let mut h=Sha256::new();
    h.update(b"SUPRA-PDA-MANAGER-ADMIN-VERIFIER-V2\0");
    h.update(account.as_bytes());
    h.update(b"\0");
    h.update(salt);
    let digest=h.finalize();
    let mut out=[0u8;16];out.copy_from_slice(&digest[..16]);out
}
fn parse_verifier(blob:&[u8],session:Uuid)->Result<(String,[u8;16],Zeroizing<[u8;32]>),String>{
    let bytes=Zeroizing::new(crate::vault::unprotect_local(blob)?);
    if bytes.len()<27||&bytes[..8]!=VERIFIER_MAGIC{
        return Err("Bộ xác minh mật khẩu quản trị cũ hoặc không hợp lệ; hãy đăng nhập lại bằng mật khẩu".into());
    }
    if bytes[8]!=VERIFIER_VERSION{
        return Err("Phiên bản xác minh mật khẩu quản trị không được hỗ trợ; hãy đăng nhập lại bằng mật khẩu".into());
    }
    let account_len=usize::from(u16::from_be_bytes([bytes[9],bytes[10]]));
    if account_len==0||account_len>128||bytes.len()!=27+account_len+16+32{
        return Err("Bộ xác minh mật khẩu quản trị bị lỗi".into());
    }
    if &bytes[11..27]!=session.as_bytes(){
        return Err("Xác minh mật khẩu quản trị không thuộc phiên đăng nhập hiện tại".into());
    }
    let account=std::str::from_utf8(&bytes[27..27+account_len]).map_err(|_|"Bộ xác minh mật khẩu quản trị bị lỗi")?;
    let normalized=normalize_account(account)?;
    if normalized!=account{return Err("Bộ xác minh mật khẩu quản trị bị lỗi".into());}
    let mut salt=[0u8;16];let mut hash=Zeroizing::new([0u8;32]);
    salt.copy_from_slice(&bytes[27+account_len..27+account_len+16]);
    hash.copy_from_slice(&bytes[27+account_len+16..]);
    Ok((normalized,salt,hash))
}
fn derive(password:&str,account:&str,salt:&[u8;16])->Result<Zeroizing<[u8;32]>,String>{
    if password.is_empty()||password.len()>1024{return Err("Mật khẩu quản trị không hợp lệ".into())}
    let salt=bound_salt(account,salt);
    let mut hash=Zeroizing::new([0u8;32]);
    Argon2::default().hash_password_into(password.as_bytes(),&salt,hash.as_mut()).map_err(|_|"Không tạo được xác minh mật khẩu".to_string())?;
    Ok(hash)
}
fn equal(a:&[u8],b:&[u8])->bool{
    if a.len()!=b.len(){return false}
    a.iter().zip(b).fold(0u8,|d,(x,y)|d|(x^y))==0
}
/// Cache an Argon2 verifier after a successful Manager password login. The
/// input is used only transiently; neither the password nor the verifier is
/// logged. Email/authenticator one-time codes must not be passed here.
pub fn cache_admin_password(store:&Store,account:&str,session:Uuid,password:&str)->Result<(),String>{
    let account=normalize_account(account)?;
    let mut salt=[0u8;16];OsRng.fill_bytes(&mut salt);
    let hash=derive(password,&account,&salt)?;
    let mut plain=Zeroizing::new(Vec::with_capacity(27+account.len()+48));
    plain.extend_from_slice(VERIFIER_MAGIC);plain.push(VERIFIER_VERSION);
    plain.extend_from_slice(&(account.len() as u16).to_be_bytes());
    plain.extend_from_slice(session.as_bytes());
    plain.extend_from_slice(account.as_bytes());
    plain.extend_from_slice(&salt);plain.extend_from_slice(hash.as_ref());
    let blob=crate::vault::protect_local(plain.as_ref())?;
    store.save_setting(VERIFIER_KEY,&blob).map_err(|_|"Không lưu được xác minh mật khẩu quản trị".into())
}
pub fn clear_admin_verifier(store:&Store)->Result<(),String>{
    store.erase_setting(VERIFIER_KEY).map_err(|_|"Không vô hiệu hóa hoặc xóa được xác minh mật khẩu quản trị".into())
}
pub fn admin_verifier_available(store:&Store,account:&str,session:Option<Uuid>)->bool{
    let Some(session)=session else{return false;};
    let Ok(account)=normalize_account(account) else{return false;};
    let Ok(Some(blob))=store.setting(VERIFIER_KEY) else{return false;};
    if blob.is_empty(){return false;}
    matches!(parse_verifier(&blob,session),Ok((stored,_,_)) if stored==account)
}
pub fn verify_admin_password(store:&Store,account:&str,session:Option<Uuid>,password:&str)->Result<bool,String>{
    let session=session.ok_or("Phiên hiện tại chưa xác thực bằng mật khẩu quản trị")?;
    let account=normalize_account(account)?;
    let Some(blob)=store.setting(VERIFIER_KEY).map_err(|_|"Không đọc được xác minh mật khẩu quản trị".to_string())? else{return Err("Chưa có xác minh mật khẩu quản trị trên máy này; hãy đăng nhập bằng mật khẩu một lần".into())};
    if blob.is_empty(){return Err("Chưa có xác minh mật khẩu quản trị trên máy này; hãy đăng nhập bằng mật khẩu một lần".into())}
    let (stored,salt,expected)=parse_verifier(&blob,session)?;
    if stored!=account{return Err("Xác minh mật khẩu quản trị không thuộc tài khoản hiện tại; hãy đăng nhập lại bằng mật khẩu".into());}
    let derived=derive(password,&account,&salt)?;
    Ok(equal(derived.as_ref(),expected.as_ref()))
}
/// B2 accepts four-digit email codes, six-digit Authenticator codes, and
/// numeric emergency proofs of eight or more digits.
pub fn looks_like_login_otp(proof:&str)->bool{
    let proof=proof.trim();
    matches!(proof.len(),4|6|8..) && proof.bytes().all(|b|b.is_ascii_digit())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn idle_minutes_follow_spec_options(){
        for m in [0,1,5,7,10,15,30,1440]{
            assert_eq!(normalize_idle_minutes(m),m);
        }
        assert_eq!(normalize_idle_minutes(1441),DEFAULT_IDLE_MINUTES);
        assert_eq!(normalize_idle_minutes(u32::MAX),DEFAULT_IDLE_MINUTES);
        assert_eq!(idle_policy_from_minutes(0),IdlePolicy::Off);
        assert_eq!(idle_policy_from_minutes(1),IdlePolicy::Minutes(1));
        assert_eq!(idle_policy_from_minutes(7),IdlePolicy::Minutes(7));
        assert_eq!(idle_policy_from_minutes(5),IdlePolicy::MIN5);
        assert_eq!(idle_policy_from_minutes(10),IdlePolicy::MIN10);
        assert_eq!(idle_policy_from_minutes(15),IdlePolicy::MIN15);
        assert_eq!(idle_policy_from_minutes(30),IdlePolicy::MIN30);
        assert_eq!(idle_policy_from_minutes(1440),IdlePolicy::Minutes(1440));
        assert_eq!(idle_minutes_label(0),"Tắt");
        assert_eq!(idle_minutes_label(7),"7 phút");
        assert_eq!(idle_minutes_label(15),"15 phút");
        assert_eq!(idle_minutes_label(1440),"1440 phút");
        assert!(!idle_expired(7*60_000-1,7));
        assert!(idle_expired(7*60_000,7));
        assert!(!idle_expired(99*60_000,0));
        assert_eq!(parse_custom_idle_minutes(" 7 "),Ok(7));
        assert_eq!(parse_custom_idle_minutes("1"),Ok(1));
        assert_eq!(parse_custom_idle_minutes("1440"),Ok(1440));
        for bad in ["","-5","0","1.5","abc","99999999999","1441"]{
            assert!(parse_custom_idle_minutes(bad).is_err(),"should reject {bad:?}");
        }
    }
    #[test]fn admin_verifier_stores_no_plaintext_and_checks_password(){
        let store=Store::open(":memory:").unwrap();
        let session=Uuid::new_v4();
        let password="synthetic-admin-password-1291";
        assert!(!admin_verifier_available(&store,"tamnv2",Some(session)));
        cache_admin_password(&store," TamNv2 ",session,password).unwrap();
        assert!(admin_verifier_available(&store,"tamnv2",Some(session)));
        assert!(admin_verifier_available(&store,"TAMNV2",Some(session)));
        assert!(!admin_verifier_available(&store,"other",Some(session)));
        let blob=store.setting(VERIFIER_KEY).unwrap().unwrap();
        assert!(!blob.windows(password.len()).any(|w|w==password.as_bytes()));
        assert!(verify_admin_password(&store,"tamnv2",Some(session),password).unwrap());
        assert!(!verify_admin_password(&store,"tamnv2",Some(session),"wrong-admin-password").unwrap());
    }
    #[test]fn admin_verifier_is_bound_to_account_and_clears_fail_closed(){
        let store=Store::open(":memory:").unwrap();
        let session=Uuid::new_v4();
        let password="synthetic-shared-password-1291";
        cache_admin_password(&store,"olduser",session,password).unwrap();
        // The same password must never unlock another signed-in account.
        let wrong_account=verify_admin_password(&store,"newuser",Some(session),password);
        assert!(wrong_account.is_err());
        assert!(!admin_verifier_available(&store,"newuser",Some(session)));
        assert!(verify_admin_password(&store,"OLDUSER",Some(session),password).unwrap());
        // A legacy unbound 48-byte blob is rejected, not silently trusted.
        let mut legacy=Zeroizing::new([0u8;48]);
        legacy[..16].copy_from_slice(&[3u8;16]);
        legacy[16..].copy_from_slice(&derive(password,"olduser",&[3u8;16]).unwrap().as_ref());
        store.save_setting(VERIFIER_KEY,&crate::vault::protect_local(legacy.as_ref()).unwrap()).unwrap();
        assert!(!admin_verifier_available(&store,"olduser",Some(session)));
        assert!(verify_admin_password(&store,"olduser",Some(session),password).is_err());
        // Clearing removes the verifier for every account.
        cache_admin_password(&store,"olduser",session,password).unwrap();
        clear_admin_verifier(&store).unwrap();
        assert!(!admin_verifier_available(&store,"olduser",Some(session)));
        assert!(verify_admin_password(&store,"olduser",Some(session),password).is_err());
    }
    #[test]fn verifier_rejects_new_sessions_and_delete_errors_leave_it_disabled(){
        let path=std::env::current_dir().unwrap().join(".tmp").join(format!("verifier-delete-{}.db",Uuid::new_v4()));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let store=Store::open(&path).unwrap();
        let password="synthetic-admin-password";
        let old_session=Uuid::new_v4();
        cache_admin_password(&store,"tester",old_session,password).unwrap();
        let new_session=Uuid::new_v4();
        assert!(verify_admin_password(&store,"tester",Some(new_session),password).is_err());
        assert!(verify_admin_password(&store,"tester",None,password).is_err());
        assert!(!admin_verifier_available(&store,"tester",Some(new_session)));
        let connection=rusqlite::Connection::open(&path).unwrap();
        connection.execute_batch(
            "CREATE TRIGGER reject_setting_deletes BEFORE DELETE ON local_settings
             BEGIN SELECT RAISE(ABORT, 'test delete failure'); END;",
        ).unwrap();
        assert!(clear_admin_verifier(&store).is_err());
        assert_eq!(store.setting(VERIFIER_KEY).unwrap(),Some(Vec::new()));
        assert!(verify_admin_password(&store,"tester",Some(old_session),password).is_err());
        drop(connection);
        drop(store);
        std::fs::remove_file(path).unwrap();
    }
    #[test]fn one_time_proofs_cannot_enable_password_unlock(){
        for proof in [" 6543 ","321654","12345678","123456789"]{
            assert!(looks_like_login_otp(proof));
        }
        assert!(!looks_like_login_otp("synthetic-password"));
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
