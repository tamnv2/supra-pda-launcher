use crate::device_secret::{self,PairingDisplay};
use eframe::egui;
use std::collections::{BTreeMap,BTreeSet};
use supra_pda_manager_core::{
    admin_recovery,
    fleet_cache::{Dpapi,FleetKey,FleetKeyCache},
    fleet_totp,
    manual_assets::{self,Projection},
    offline_otp::{ExitCodeIssuer,IssueError},
    realtime::{Action as SyncAction,Presence,PresenceTracker,ScreenPresence,ScreenPresenceTracker,SyncPlanner},
    relay::{cached_policy,RelayClient,RelayError},
    session_gate::{OpClass,Permit,SessionGate},
    store::Store,
    v2_contract::{self,ApiError,Battery,BatteryTracker,CommandTracker,CommandView,Condition,ManagerEvent,V2Client},
};
use crate::vault::{Vault,unhex32};
use serde_json::Value;
use std::{path::PathBuf,sync::{atomic::AtomicBool,mpsc,Arc,Mutex},time::{Duration,Instant,SystemTime,UNIX_EPOCH},thread};
use zeroize::Zeroizing;

fn now()->i64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis().min(i64::MAX as u128) as i64}
fn now_u64()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64}
fn v2_err(e:ApiError)->String{match e{
    ApiError::Transport=>"Không kết nối được máy chủ".into(),
    ApiError::TransientServer(code)=>format!("Máy chủ tạm thời gặp sự cố (HTTP {code}); vui lòng thử lại sau"),
    ApiError::Auth=>"Phiên đăng nhập hết hạn hoặc không đủ quyền thực hiện thao tác này".into(),
    ApiError::NotSupported=>"Máy chủ hoặc thiết bị không hỗ trợ thao tác này".into(),
    ApiError::Malformed=>"Phản hồi máy chủ không hợp lệ".into(),
    ApiError::Locked=>"Phiên đang khóa — đã hủy thao tác".into(),
    ApiError::Invalid(_)=>"Thông tin thao tác chưa hợp lệ, vui lòng kiểm tra lại".into(),
    ApiError::Rejected(_)=>"Máy chủ từ chối thao tác; vui lòng đồng bộ lại rồi thử lại".into(),
    ApiError::RevisionConflict(msg)=>msg,
    ApiError::ProtectedPackageForbidden(pkg)=>format!("Không được phép chặn ứng dụng hệ thống được bảo vệ ({pkg})"),
    ApiError::PreviewExpired=>"Bản xem trước đã hết hạn — vui lòng bấm Xem trước lại trước khi áp dụng.".into(),
    ApiError::PreviewPayloadMismatch=>"Danh sách máy hoặc ứng dụng đã thay đổi so với bản xem trước — vui lòng bấm Xem trước lại.".into(),
}}
fn err(e:RelayError)->String{match e{
    RelayError::Auth=>"Cần xác thực lại tài khoản quản trị".into(),
    RelayError::HistoryBootstrap=>"Thiếu lịch sử đồng bộ; cần phục hồi dữ liệu quản lý".into(),
    RelayError::AuthDetail(code,retry,_)=>match code{
        "INVALID_CREDENTIALS"=>"Mã xác thực không hợp lệ, đã dùng hoặc tài khoản chưa đủ quyền".into(),
        "PRIVILEGED_CODE_EMAIL_FAILED"=>"Service không gửi được email OTP".into(),
        "PRIVILEGED_AUTH_RATE_LIMITED"|"PRIVILEGED_CODE_COOLDOWN"=>format!("Giới hạn xác thực / gửi mã; thử lại sau {retry} giây"),
        "MANAGER_ID_CONFLICT"=>"Manager ID đã thuộc tài khoản khác".into(),
        "PDA_MANAGER_PASSWORD_REQUIRED"=>"Tài khoản này dùng mật khẩu Inventory, không cần OTP Email".into(),
        "CODE_PENDING_UNTIL_CONSUMED"=>"Mã OTP đã gửi; hãy nhập mã hiện tại trước khi yêu cầu mã mới".into(),
        "PDA_ACTIVE_LOAN_CANNOT_DAMAGE"=>"PDA đang cho mượn; cần trả máy trước khi đánh dấu hư hỏng".into(),
        "PDA_DAMAGED"=>"PDA đã được đánh dấu hư hỏng và không thể cho mượn".into(),
        "IDEMPOTENCY_KEY_REQUIRED"=>"Yêu cầu thiếu mã chống trùng; thử lại".into(),
        "IDEMPOTENCY_CONFLICT"=>"Mã chống trùng đã dùng cho nội dung khác; đồng bộ lại rồi thử lại".into(),
        "REASON_REQUIRED"=>"Cần nhập lý do".into(),
        "INVALID_REASON"=>"Lý do không hợp lệ".into(),
        "PDA_STATE_CHANGED"=>"Trạng thái PDA đã thay đổi; đồng bộ lại rồi thử lại".into(),
        "PDA_NOT_REGISTERED"=>"PDA chưa được đăng ký hoặc đã bị xóa".into(),
        "PDA_REAPPROVAL_PENDING"=>"PDA đang chờ duyệt lại".into(),
        "PDA_DELETE_PENDING"=>"PDA đang chờ xóa".into(),
        "PDA_NOT_IDLE"=>"PDA chưa ở trạng thái rảnh".into(),
        "APK_DEVICE_BUSY"=>"PDA đang bận cài hoặc gỡ APP".into(),
        "ACTIVE_LOAN"=>"PDA đang có phiên mượn; cần trả máy trước".into(),
        "INVALID_SERIAL"=>"Serial không hợp lệ".into(),
        "INVALID_CONDITION"=>"Tình trạng máy không hợp lệ".into(),
        "SERIAL_ALREADY_ENROLLED"=>"Serial đã được đăng ký".into(),
        "INVALID_POLICY"=>"Chính sách không hợp lệ".into(),
        "INVALID_STATE_CURSOR"=>"Con trỏ trạng thái không hợp lệ; đồng bộ lại".into(),
        "PDA_MANAGER_UPGRADE_REQUIRED"=>"Manager cần nâng cấp để dùng thao tác này".into(),
        "PDA_MANAGER_AUTH_REQUIRED"=>"Cần xác thực tài khoản quản trị".into(),
        "PDA_MANAGER_OPERATOR_REQUIRED"=>"Thiếu tài khoản quản trị".into(),
        "OWNER_REQUIRED"=>"Chỉ OWNER (tamnv2) được thực hiện thao tác này".into(),
        "AUTH_DENIED"=>"Tài khoản không đủ quyền cho thao tác này".into(),
        "AUTH_REQUIRED"=>"Cần đăng nhập quản trị".into(),
        "DEVICE_MISMATCH"=>"Thông tin PDA không khớp; đồng bộ lại rồi thử lại".into(),
        "MAINTENANCE_ALREADY_PENDING"=>"PDA đã có yêu cầu bàn giao đang chờ".into(),
        "POLICY_REVISION_CONFLICT"=>"Chính sách đã thay đổi; đồng bộ lại rồi thử lại".into(),
        "PREVIEW_REQUIRED"|"PREVIEW_NOT_FOUND"|"PREVIEW_EXPIRED"=>"Bản xem trước đã hết hạn hoặc không tồn tại; vui lòng xem trước lại".into(),
        "PREVIEW_PAYLOAD_MISMATCH"|"PREVIEW_ACTOR_OR_SITE_MISMATCH"=>"Nội dung áp dụng không khớp bản xem trước; vui lòng xem trước lại".into(),
        "SKIPPED_SCOPE_CHANGED"=>"Thiết bị đã thay đổi phạm vi; bỏ qua an toàn".into(),
        "UNSUPPORTED"=>"PDA hoặc service không hỗ trợ thao tác này".into(),
        "OFFLINE"=>"PDA đang ngoại tuyến; thao tác này cần PDA trực tuyến".into(),
        "TIMED_LOCK_UNSUPPORTED_OR_STALE"=>"PDA chưa hỗ trợ khóa tạm thời, đang bảo trì hoặc quá hạn đồng bộ".into(),
        "TIMED_LOCK_UNSUPPORTED"=>"PDA đang chạy phiên bản Launcher cũ chưa hỗ trợ khóa tạm thời".into(),
        "TIMED_LOCK_OFFLINE_OR_STALE"=>"PDA đang ngoại tuyến hoặc đã quá thời gian đồng bộ trực tuyến".into(),
        "PDA_MAINTENANCE_ACTIVE"=>"PDA đang trong phiên bảo trì — không thể khóa tạm thời".into(),
        "ACTION_NOT_FOUND"=>"Không tìm thấy yêu cầu".into(),
        _=>format!("Xác thực chưa thành công ({code})"),
    },
    RelayError::Http(n)=>format!("Service từ chối (HTTP {n})"),
    RelayError::Transport=>"Không kết nối được service".into(),
    RelayError::Malformed=>"Phản hồi service không hợp lệ".into(),
    RelayError::LocalStorage=>"Lỗi dữ liệu local".into(),
}}
fn data_path()->Result<PathBuf,String>{
    let base=std::env::var_os("LOCALAPPDATA").ok_or("Thiếu thư mục LOCALAPPDATA")?;
    let dir=PathBuf::from(base).join("SUPRA PDA Manager");
    std::fs::create_dir_all(&dir).map_err(|_|"Không tạo được thư mục dữ liệu")?;
    Ok(dir.join("manager.sqlite"))
}
fn startup_log_path()->Option<PathBuf>{
    std::env::var_os("LOCALAPPDATA").map(PathBuf::from).map(|p|p.join("SUPRA-PDA-Manager").join("worker-startup.log"))
}
fn redact_startup_error(message:&str)->String{
    let lower=message.to_ascii_lowercase();
    if ["token", "secret", "password", "api_key", "authorization"].iter().any(|key|lower.contains(key)){
        "Lỗi khởi tạo worker (chi tiết nhạy cảm đã ẩn)".into()
    }else{message.chars().filter(|c|!c.is_control()||*c==' ' ).take(1000).collect()}
}
fn log_worker_startup_error(message:&str){
    if let Some(path)=startup_log_path(){if let Some(parent)=path.parent(){let _=std::fs::create_dir_all(parent);}let safe=redact_startup_error(message);let _=std::fs::OpenOptions::new().create(true).append(true).open(path).and_then(|mut f|{use std::io::Write;writeln!(f,"{} {safe}",now())});}
}
#[cfg(test)]
#[test]
fn startup_error_redaction_hides_secrets(){
    let safe=redact_startup_error("token=abc secret=xyz password=123");
    assert!(!safe.contains("abc")&&!safe.contains("xyz")&&!safe.contains("123"));
    assert!(safe.contains("ẩn"));
}
fn string<'a>(v:&'a Value,key:&str)->&'a str{v.get(key).and_then(Value::as_str).unwrap_or("")}
fn number(v:&Value,key:&str)->i64{v.get(key).and_then(Value::as_i64).unwrap_or(0)}
fn valid_device_key(key:&str)->bool{key.len()==64&&key.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn valid_reason(reason:&str)->Result<String,String>{
    let value=reason.trim();
    if value.is_empty(){return Err("Cần nhập lý do".into());}
    if value.encode_utf16().count()>500{return Err("Lý do tối đa 500 ký tự".into());}
    if value.chars().any(|c|matches!(c as u32,0..=8|11|12|14..=31|127)){return Err("Lý do chứa ký tự không hợp lệ".into());}
    Ok(value.to_owned())
}
fn split_extra(extra:&str)->Result<(String,String),String>{
    let values:Vec<String>=serde_json::from_str(extra).map_err(|_|"Thông tin PDA không hợp lệ".to_string())?;
    if values.len()!=2||values.iter().any(|v|v.is_empty()||v.encode_utf16().count()>256){return Err("Thông tin PDA không hợp lệ; đóng và chọn lại".into());}
    Ok((values[0].clone(),values[1].clone()))
}
fn split_handover(extra:&str)->Result<(String,String,String),String>{
    let values:Vec<String>=serde_json::from_str(extra).map_err(|_|"Thông tin PDA không hợp lệ".to_string())?;
    if values.len()!=3||values[0].is_empty()||values[1].is_empty()||values[0].encode_utf16().count()>256||values[1].encode_utf16().count()>256||values[2].encode_utf16().count()>120{return Err("Thông tin PDA không hợp lệ; đóng và chọn lại".into());}
    Ok((values[0].clone(),values[1].clone(),values[2].clone()))
}
fn delivery_view(body:&Value)->Value{
    let delivery=body.get("delivery");
    serde_json::json!({
        "status":body.get("status").cloned().unwrap_or(Value::Null),
        "delivery_status":body.get("delivery_status").cloned().unwrap_or(Value::Null),
        "channel":delivery.and_then(|d|d.get("channel")).cloned().unwrap_or(Value::Null),
        "channel_status":delivery.and_then(|d|d.get("status")).cloned().unwrap_or(Value::Null),
        "expires_at":body.get("expires_at").cloned().unwrap_or(Value::Null),
        "cooldown_seconds":body.get("cooldown_seconds").cloned().unwrap_or(Value::Null),
        "resend":body.get("resend").cloned().unwrap_or(Value::Null),
        "correlation_id":body.get("correlation_id").cloned().unwrap_or(Value::Null),
    })
}
// Site 1291 uses fixed UTC+07:00, independent of the Windows time zone.
fn night_hours(at:i64)->bool{at.saturating_add(7*60*60_000).rem_euclid(24*60*60_000)<5*60*60_000}
fn repair_blocks_availability(r:&Value)->bool{
    match r.get("repair_v2"){
        None=>false,
        Some(m)=>!matches!(m.get("status").and_then(Value::as_str),Some("CANCELLED"|"EXPIRED"|"REENROLLED")),
    }
}
fn night_fleet_idle(rows:&[Value],at:i64)->bool{
    // safeDevice() emits these typed fields. Missing, malformed or legacy
    // fields do not prove that a PDA is available. Keep normal sync in doubt.
    !rows.is_empty()&&rows.iter().all(|r|{
        let lock=r.get("lock_revision").and_then(Value::as_i64);
        let sent=r.get("policy_sent_rev").and_then(Value::as_i64);
        let lock_cmd_terminal=matches!(
            r.get("lock_command_status").and_then(Value::as_str).or_else(||r.get("lock_status").and_then(Value::as_str)),
            Some("REJECTED"|"EXPIRED"|"CANCELLED"|"UNLOCKED"|"IDLE")
        );
        let lock_acked=lock_cmd_terminal||matches!((lock,r.get("lock_received_revision").and_then(Value::as_i64),r.get("lock_applied_revision").and_then(Value::as_i64)),
            (Some(rev),Some(received),Some(applied)) if rev>=0&&received>=rev&&applied>=rev);
        let policy_acked=matches!((sent,r.get("policy_received_rev").and_then(Value::as_i64),r.get("policy_applied_rev").and_then(Value::as_i64)),
            (Some(rev),Some(received),Some(applied)) if rev>=-1&&received>=rev&&applied>=rev);
        matches!(r.get("pending"),None|Some(Value::Bool(false)))
        &&r.get("session").and_then(Value::as_str)==Some("")
        &&r.get("conflict_session").and_then(Value::as_str)==Some("")
        &&r.get("return_pending").and_then(Value::as_i64)==Some(0)
        &&r.get("reapproval_pending").and_then(Value::as_bool)==Some(false)
        &&r.get("delete_pending").and_then(Value::as_bool)==Some(false)
        &&!repair_blocks_availability(r)
        &&!model::row_timed_lock_active(r,at)
        &&r.get("lock_until_ms").and_then(Value::as_i64).is_some_and(|until|until>=0&&until<=at)
        &&lock_acked&&policy_acked
    })
}
fn valid_apk_job_id(id:&str)->bool{uuid::Uuid::parse_str(id).is_ok_and(|u|u.to_string()==id)}
struct V21OtpOutcome{
    device_key:String,
    serial:String,
    challenge_4:String,
    purpose:Option<supra_pda_manager_core::offline_otp::OtpPurpose>,
    code:Option<Zeroizing<String>>,
    mode_label:&'static str,
    state_label:&'static str,
    key_version:Option<u64>,
    used_legacy_fallback:bool,
    message:String,
}
impl std::fmt::Debug for V21OtpOutcome{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.debug_struct("V21OtpOutcome")
            .field("challenge_4",&if self.challenge_4.is_empty(){""}else{"[REDACTED]"})
            .field("code",&self.code.as_ref().map(|_|"[REDACTED]"))
            .field("mode_label",&self.mode_label)
            .field("state_label",&self.state_label)
            .field("key_version",&self.key_version)
            .field("used_legacy_fallback",&self.used_legacy_fallback)
            .finish()
    }
}
#[derive(Clone,Debug)]
struct AssetBatchTarget{
    device_key:Option<String>,
    serial:String,
    is_manual:bool,
    request:v2_contract::AssetUpdateRequest,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum AssetBatchItemOutcome{
    Succeeded,
    Conflict,
    Failed,
    UnknownTimeout,
}
#[derive(Clone,Debug)]
struct AssetBatchItemResult{
    target:AssetBatchTarget,
    outcome:AssetBatchItemOutcome,
    message:String,
    new_revision:Option<i64>,
}
#[derive(Clone,Debug,Default)]
struct AssetBatchReport{
    results:Vec<AssetBatchItemResult>,
    refresh_failed:bool,
}
impl AssetBatchReport{
    fn counts(&self)->(usize,usize,usize,usize){
        let (mut ok,mut conflict,mut failed,mut unknown)=(0,0,0,0);
        for r in &self.results{
            match r.outcome{
                AssetBatchItemOutcome::Succeeded=>ok+=1,
                AssetBatchItemOutcome::Conflict=>conflict+=1,
                AssetBatchItemOutcome::Failed=>failed+=1,
                AssetBatchItemOutcome::UnknownTimeout=>unknown+=1,
            }
        }
        (ok,conflict,failed,unknown)
    }
    fn retryable_targets(&self)->Vec<AssetBatchTarget>{
        self.results
            .iter()
            .filter(|r|matches!(r.outcome,AssetBatchItemOutcome::Failed|AssetBatchItemOutcome::UnknownTimeout))
            .map(|r|r.target.clone())
            .collect()
    }
}
#[derive(Clone)]
struct DeleteBatchItem{
    device:String,
    serial:String,
    revision:i64,
    mode:String,
    reason:String,
}
enum Cmd{
    Tracked{op_id:u64,session_gen:u64,cmd:Box<Cmd>},
    Guarded(Permit,Box<Cmd>),
    WsConnected,WsLost,WsEvent(ManagerEvent),PresenceSweep,
    V2SecurityLock(String,String),
    V2LockDevice(String,String,String,i64),
    V2RecallLoan(String,String,String,i64),
    V2Unlock(Vec<String>),
    V2ReassignRevokeLock{from:String,to:String,reason:String,from_rev:Option<i64>,to_rev:Option<i64>},
    V2Batch{op:String,keys:Vec<String>,extra:Value},
    V2UpdateCondition{key:String,serial:String,revision:i64,condition:Condition,code:Zeroizing<String>},
    V2AssetUpdate(v2_contract::AssetUpdateRequest),
    V2AssetUpdateBatch(Vec<AssetBatchTarget>),
    V21OtpIssue{device_key:String,serial:String,challenge_4:String,purpose:supra_pda_manager_core::offline_otp::OtpPurpose},
    V21OtpProvision{device_key:String,serial:String,action:v2_contract::OtpProvisionAction,reason:String},
    V21PolicyBatchPreview(v2_contract::PolicyBatchSession),
    V21PolicyBatchApply(v2_contract::PolicyBatchSession),
    V2PollCommands,
    BeginOtpPairing(String),ConfirmOtpPairing(String),RevokeOtpKey(String),
    OfflineExitOtp{device_key:String,challenge:String,employee:String},
    Login(String,Zeroizing<String>),Resume,ResumeOtp(String,Zeroizing<String>),BeginAuthenticator(bool,Zeroizing<String>),ConfirmAuthenticator(Zeroizing<String>),CancelAuthenticator,RequestCode(String),ResendCode(String),Logout,Sync,RefreshState,RealtimeWake,
    SendManagerLogsNow,
    Otp(String,String),TimedLock(Vec<String>,u32),TimedLockIndefinite(Vec<String>),LocateStart(Vec<String>),LocateStop(Vec<String>),Return(Vec<(String,String,i64)>),Save(Vec<Edit>,i64),History(u32),
    RescueEnable,RescueDisable,RescueEnter{hwnd:usize,idle_minutes:u32},RescueIssueOtp{device_key:String,challenge_4:String,purpose:supra_pda_manager_core::offline_otp::OtpPurpose},RescueClose,
    NoticeSend(String,Vec<String>,String,u32,u64),NoticeStatus(String),NoticeList(String,u32,u32,u64),NoticeRevoke(String,Option<Vec<String>>,String,String,String,u64),
    ShiftPreview{req_id:u64,device_keys:Vec<String>,resolve_business_date:Option<String>},
    ShiftChange{req_id:u64,shift_code:String,groups:Vec<Value>,reason:String,idempotency_key:String},
    ApkRemove(String,String,String,u64,String,u32,Zeroizing<String>),
    ApkInspect(PathBuf,PathBuf,PathBuf,PathBuf,Arc<AtomicBool>),ApkSend(String,Vec<String>,u32,supra_pda_manager_core::remote_apk::Manifest,PathBuf,Zeroizing<String>),ApkStatus(String,bool,Zeroizing<String>),
    Approve(String,String,bool,i64,bool,bool),Condition(String,String,i64,bool,bool,Zeroizing<String>),ResetDeviceApproval(String,i64),ResetDeviceApprovalBatch(Vec<(String,i64)>),DeleteDevice{device:String,serial:String,revision:i64,mode:String,reason:String,idempotency_key:String,proof:Zeroizing<String>},DeleteDeviceBatch{batch_id:String,targets:Vec<DeleteBatchItem>,proof:Zeroizing<String>},ClearPendingDeleteBatch,ResolveConflict(String,String,i64),MaintenanceRequest(String,String,String,Zeroizing<String>),MaintenanceCancel(String,String,Zeroizing<String>),MaintenanceStatus(String),Exit,
    ManualAssets,AddAsset(String,String,String,String,v2_contract::AssetState),PolicyPreview(String,String),ConditionReview(String,i64,String,bool,String),ForceReturn(String,i64,String),ForceReturnImmediateBatch{batch_id:String,reason:String,items:Vec<supra_pda_manager_core::store::DurableForceReturnItem>},ClearPendingForceReturnBatch,ForceRecall(String,i64,String),SoftDelete(String,i64,String),LauncherHandover(String,String,String,String,i64,String),LauncherRevoke(String,String,String,i64,String),AuditList,LauncherStatus(String),LauncherVerify(String,Zeroizing<String>),LauncherReset(String),
}
impl Cmd{
    fn is_mutation(&self)->bool{
        match self{
            Cmd::Tracked{cmd,..}=>cmd.is_mutation(),
            Cmd::Guarded(_,inner)=>inner.is_mutation(),
            Cmd::V2SecurityLock(..)|Cmd::V2LockDevice(..)|Cmd::V2RecallLoan(..)|Cmd::V2Unlock(..)|Cmd::V2ReassignRevokeLock{..}|Cmd::V2Batch{..}|Cmd::V2UpdateCondition{..}|Cmd::V2AssetUpdate(..)|Cmd::V2AssetUpdateBatch(..)|Cmd::V21OtpProvision{..}|Cmd::V21PolicyBatchApply(..)
            |Cmd::BeginOtpPairing(..)|Cmd::ConfirmOtpPairing(..)|Cmd::RevokeOtpKey(..)
            |Cmd::TimedLock(..)|Cmd::TimedLockIndefinite(..)|Cmd::LocateStart(..)|Cmd::LocateStop(..)|Cmd::Return(..)|Cmd::Save(..)|Cmd::NoticeSend(..)|Cmd::NoticeRevoke(..)|Cmd::ShiftChange{..}
            |Cmd::ApkRemove(..)|Cmd::ApkSend(..)|Cmd::Approve(..)|Cmd::Condition(..)
            |Cmd::ResetDeviceApproval(..)|Cmd::ResetDeviceApprovalBatch(..)|Cmd::DeleteDevice{..}|Cmd::DeleteDeviceBatch{..}
            |Cmd::ResolveConflict(..)|Cmd::MaintenanceRequest(..)|Cmd::MaintenanceCancel(..)
            |Cmd::AddAsset(..)|Cmd::ConditionReview(..)|Cmd::ForceReturn(..)|Cmd::ForceReturnImmediateBatch{..}|Cmd::ForceRecall(..)
            |Cmd::SoftDelete(..)|Cmd::LauncherHandover(..)|Cmd::LauncherRevoke(..)=>true,
            _=>false,
        }
    }
    fn is_session_transition(&self)->bool{
        match self{
            Cmd::Tracked{cmd,..}=>cmd.is_session_transition(),
            Cmd::Guarded(_,inner)=>inner.is_session_transition(),
            Cmd::Login(..)|Cmd::Resume|Cmd::ResumeOtp(..)|Cmd::Logout=>true,
            _=>false,
        }
    }
    /// Returns true when the command requires live connectivity to the admin relay service.
    /// Local ops, Offline OTP/Rescue, auth/recovery, sync/refresh, and independent launcher password
    /// endpoints return false so they remain usable when the admin service is unreachable.
    fn requires_service(&self)->bool{
        match self{
            Cmd::Tracked{cmd,..}=>cmd.requires_service(),
            Cmd::Guarded(_,inner)=>inner.requires_service(),
            Cmd::Login(..)|Cmd::Resume|Cmd::ResumeOtp(..)|Cmd::RequestCode(..)|Cmd::ResendCode(..)
            |Cmd::Logout|Cmd::Sync|Cmd::RefreshState|Cmd::RealtimeWake
            |Cmd::SendManagerLogsNow
            |Cmd::WsConnected|Cmd::WsLost|Cmd::WsEvent(..)|Cmd::PresenceSweep
            |Cmd::History(..)|Cmd::Otp(..)|Cmd::OfflineExitOtp{..}|Cmd::V21OtpIssue{..}
            |Cmd::RescueEnter{..}|Cmd::RescueIssueOtp{..}|Cmd::RescueClose|Cmd::RescueDisable
            |Cmd::RevokeOtpKey(..)|Cmd::CancelAuthenticator
            |Cmd::ClearPendingDeleteBatch|Cmd::ClearPendingForceReturnBatch
            |Cmd::ApkInspect(..)|Cmd::LauncherStatus(..)|Cmd::LauncherVerify(..)|Cmd::LauncherReset(..)
            |Cmd::Exit=>false,
            Cmd::V2SecurityLock(..)|Cmd::V2LockDevice(..)|Cmd::V2RecallLoan(..)|Cmd::V2Unlock(..)
            |Cmd::V2ReassignRevokeLock{..}|Cmd::V2Batch{..}|Cmd::V2UpdateCondition{..}
            |Cmd::V2AssetUpdate(..)|Cmd::V2AssetUpdateBatch(..)|Cmd::V21OtpProvision{..}
            |Cmd::V21PolicyBatchPreview(..)|Cmd::V21PolicyBatchApply(..)|Cmd::V2PollCommands
            |Cmd::BeginOtpPairing(..)|Cmd::ConfirmOtpPairing(..)
            |Cmd::BeginAuthenticator(..)|Cmd::ConfirmAuthenticator(..)
            |Cmd::TimedLock(..)|Cmd::TimedLockIndefinite(..)|Cmd::LocateStart(..)|Cmd::LocateStop(..)
            |Cmd::Return(..)|Cmd::Save(..)|Cmd::RescueEnable
            |Cmd::NoticeSend(..)|Cmd::NoticeStatus(..)|Cmd::NoticeList(..)|Cmd::NoticeRevoke(..)
            |Cmd::ShiftPreview{..}|Cmd::ShiftChange{..}
            |Cmd::ApkRemove(..)|Cmd::ApkSend(..)|Cmd::ApkStatus(..)
            |Cmd::Approve(..)|Cmd::Condition(..)|Cmd::ResetDeviceApproval(..)|Cmd::ResetDeviceApprovalBatch(..)
            |Cmd::DeleteDevice{..}|Cmd::DeleteDeviceBatch{..}|Cmd::ResolveConflict(..)
            |Cmd::MaintenanceRequest(..)|Cmd::MaintenanceCancel(..)|Cmd::MaintenanceStatus(..)
            |Cmd::ManualAssets|Cmd::AddAsset(..)|Cmd::PolicyPreview(..)|Cmd::ConditionReview(..)
            |Cmd::ForceReturn(..)|Cmd::ForceReturnImmediateBatch{..}|Cmd::ForceRecall(..)
            |Cmd::SoftDelete(..)|Cmd::LauncherHandover(..)|Cmd::LauncherRevoke(..)|Cmd::AuditList=>true,
        }
    }
    fn op_kind_and_label(&self)->(supra_pda_manager_core::command_queue::OpKind,String){
        use supra_pda_manager_core::command_queue::OpKind;
        let single=|k:&str|{let mut s=BTreeSet::new();if !k.is_empty(){s.insert(k.to_owned());}s};
        let multi=|keys:&[String]|keys.iter().filter(|k|!k.is_empty()).cloned().collect::<BTreeSet<_>>();
        match self{
            Cmd::Tracked{cmd,..}=>cmd.op_kind_and_label(),
            Cmd::Guarded(_,inner)=>inner.op_kind_and_label(),
            Cmd::Login(..)|Cmd::Resume|Cmd::ResumeOtp(..)=>(OpKind::AuthBarrier,"Đăng nhập".into()),
            Cmd::Logout=>(OpKind::AuthBarrier,"Đăng xuất".into()),
            Cmd::CancelAuthenticator=>(OpKind::GlobalBarrier,"Hủy liên kết".into()),
            Cmd::Save(..)=>(OpKind::GlobalBarrier,"Lưu chính sách ứng dụng".into()),
            Cmd::V21PolicyBatchApply(..)=>(OpKind::GlobalBarrier,"Áp dụng chính sách hàng loạt".into()),
            Cmd::ClearPendingDeleteBatch=>(OpKind::GlobalBarrier,"Hủy batch xóa tồn".into()),
            Cmd::ClearPendingForceReturnBatch=>(OpKind::GlobalBarrier,"Hủy batch thu hồi tồn".into()),
            Cmd::V2SecurityLock(k,..)=>(OpKind::TargetMutation(single(k)),"Khóa bảo mật".into()),
            Cmd::V2LockDevice(k,..)=>(OpKind::TargetMutation(single(k)),"Khóa PDA".into()),
            Cmd::V2RecallLoan(k,..)=>(OpKind::TargetMutation(single(k)),"Thu hồi phiên mượn".into()),
            Cmd::V2Unlock(keys)=>(OpKind::TargetMutation(multi(keys)),"Mở khóa PDA".into()),
            Cmd::V2ReassignRevokeLock{from,to,..}=>(OpKind::TargetMutation(multi(&[from.clone(),to.clone()])),"Chuyển máy cưỡng chế".into()),
            Cmd::V2Batch{keys,..}=>(OpKind::TargetMutation(multi(keys)),"Thao tác hàng loạt".into()),
            Cmd::V2UpdateCondition{key,..}=>(OpKind::TargetMutation(single(key)),"Cập nhật tình trạng".into()),
            Cmd::V2AssetUpdate(req)=>{
                let id=req.device_key.as_deref().filter(|s|!s.is_empty()).or(req.serial.as_deref()).unwrap_or("");
                (OpKind::TargetMutation(single(id)),"Cập nhật tài sản".into())
            }
            Cmd::V2AssetUpdateBatch(items)=>{
                let keys=items.iter().filter_map(|t|t.device_key.as_deref().filter(|s|!s.is_empty()).or(Some(t.serial.as_str())).map(str::to_owned)).collect::<BTreeSet<_>>();
                (OpKind::TargetMutation(keys),format!("Cập nhật {} tài sản",items.len()))
            }
            Cmd::V21OtpProvision{device_key,..}=>(OpKind::TargetMutation(single(device_key)),"Cấp phát khóa OTP".into()),
            Cmd::BeginOtpPairing(k)|Cmd::ConfirmOtpPairing(k)|Cmd::RevokeOtpKey(k)=>(OpKind::TargetMutation(single(k)),"Ghép nối Offline OTP".into()),
            Cmd::TimedLock(keys,_)=>(OpKind::TargetMutation(multi(keys)),"Khóa hẹn giờ".into()),
            Cmd::TimedLockIndefinite(keys)=>(OpKind::TargetMutation(multi(keys)),"Khóa vô thời hạn".into()),
            Cmd::LocateStart(keys)=>(OpKind::TargetMutation(multi(keys)),"Định vị PDA".into()),
            Cmd::LocateStop(keys)=>(OpKind::TargetMutation(multi(keys)),"Tắt cảnh báo Định vị".into()),
            Cmd::RescueEnable=>(OpKind::ReadOnly,"Bật Cứu hộ Offline OTP".into()),
            Cmd::RescueDisable=>(OpKind::ReadOnly,"Tắt Cứu hộ Offline OTP".into()),
            Cmd::RescueEnter{..}=>(OpKind::AuthBarrier,"Mở Cứu hộ Offline OTP".into()),
            Cmd::RescueIssueOtp{..}=>(OpKind::ReadOnly,"Cấp mã OTP cứu hộ".into()),
            Cmd::RescueClose=>(OpKind::ReadOnly,"Đóng Cứu hộ Offline OTP".into()),
            Cmd::Return(items)=>(OpKind::TargetMutation(items.iter().map(|(k,_,_)|k.clone()).collect()),"Trả máy".into()),
            Cmd::NoticeSend(_,keys,..)=>(OpKind::TargetMutation(multi(keys)),"Gửi thông báo".into()),
            Cmd::NoticeRevoke(_,keys,..)=>(OpKind::TargetMutation(keys.as_deref().map(multi).unwrap_or_default()),"Thu hồi thông báo".into()),
            Cmd::ShiftPreview{..}=>(OpKind::ReadOnly,"Xem trước đổi Ca".into()),
            Cmd::ShiftChange{groups,..}=>{
                let mut keys=BTreeSet::new();
                for g in groups{
                    if let Some(arr)=g.get("expected_device_keys").and_then(Value::as_array){
                        for k in arr{
                            if let Some(s)=k.as_str().filter(|s|!s.is_empty()){keys.insert(s.to_owned());}
                        }
                    }
                }
                (OpKind::TargetMutation(keys),"Đổi Ca làm việc".into())
            }
            Cmd::ApkRemove(k,..)=>(OpKind::TargetMutation(single(k)),"Gỡ ứng dụng".into()),
            Cmd::ApkSend(_,keys,..)=>(OpKind::TargetMutation(multi(keys)),"Cài đặt APK".into()),
            Cmd::Approve(k,..)=>(OpKind::TargetMutation(single(k)),"Duyệt PDA".into()),
            Cmd::Condition(k,..)=>(OpKind::TargetMutation(single(k)),"Cập nhật tình trạng".into()),
            Cmd::ResetDeviceApproval(k,_)=>(OpKind::TargetMutation(single(k)),"Đặt lại phê duyệt".into()),
            Cmd::ResetDeviceApprovalBatch(items)=>(OpKind::TargetMutation(items.iter().map(|(k,_)|k.clone()).collect()),"Đặt lại phê duyệt".into()),
            Cmd::DeleteDevice{device,serial,..}=>{
                let id=if !device.is_empty(){device.as_str()}else{serial.as_str()};
                (OpKind::TargetMutation(single(id)),"Xóa thiết bị".into())
            }
            Cmd::DeleteDeviceBatch{targets,..}=>(OpKind::TargetMutation(targets.iter().map(|t|if !t.device.is_empty(){t.device.clone()}else{t.serial.clone()}).collect()),"Xóa hàng loạt".into()),
            Cmd::ResolveConflict(k,..)=>(OpKind::TargetMutation(single(k)),"Xử lý xung đột".into()),
            Cmd::MaintenanceRequest(k,..)=>(OpKind::TargetMutation(single(k)),"Yêu cầu bàn giao".into()),
            Cmd::MaintenanceCancel(k,..)=>(OpKind::TargetMutation(single(k)),"Hủy bàn giao".into()),
            Cmd::AddAsset(serial,..)=>(OpKind::TargetMutation(single(serial)),"Thêm tài sản".into()),
            Cmd::ConditionReview(k,..)=>(OpKind::TargetMutation(single(k)),"Đánh giá tình trạng".into()),
            Cmd::ForceReturn(k,..)=>(OpKind::TargetMutation(single(k)),"Thu hồi cưỡng chế".into()),
            Cmd::ForceReturnImmediateBatch{items,..}=>(OpKind::TargetMutation(items.iter().map(|i|i.device_key.clone()).collect()),"Thu hồi khẩn cấp".into()),
            Cmd::ForceRecall(k,..)=>(OpKind::TargetMutation(single(k)),"Thu hồi PDA".into()),
            Cmd::SoftDelete(k,..)=>(OpKind::TargetMutation(single(k)),"Xóa mềm PDA".into()),
            Cmd::LauncherHandover(k,..)=>(OpKind::TargetMutation(single(k)),"Bàn giao Launcher".into()),
            Cmd::LauncherRevoke(k,..)=>(OpKind::TargetMutation(single(k)),"Thu hồi Launcher".into()),
            Cmd::RefreshState=>(OpKind::ReadOnly,"Làm mới dữ liệu".into()),
            Cmd::Sync=>(OpKind::ReadOnly,"Đồng bộ".into()),
            Cmd::History(_)=>(OpKind::ReadOnly,"Lịch sử".into()),
            Cmd::ManualAssets=>(OpKind::ReadOnly,"Tài sản nhập tay".into()),
            Cmd::AuditList=>(OpKind::ReadOnly,"Nhật ký quản trị".into()),
            _ => (OpKind::ReadOnly,String::new()),
        }
    }
}
#[derive(Clone,Debug)]
struct NoticeListUpdate{
    req_id:u64,
    min_req_id:u64,
    scope:String,
    offset:u32,
    result:Result<Value,String>,
}
#[derive(Clone,Debug)]
struct ShiftPreviewUpdate{
    req_id:u64,
    resolve_business_date:Option<String>,
    result:Result<Value,String>,
}
#[derive(Clone,Debug)]
struct ShiftChangeUpdate{
    req_id:u64,
    idempotency_key:String,
    result:Result<Value,String>,
    uncertain:bool,
}
struct Update{
    authenticator:Option<(bool,Zeroizing<[u8;32]>)>,
    operator:Option<String>,verifier_session:Option<Option<uuid::Uuid>>,status:String, rows:Option<Vec<Value>>,
    stats:Option<Value>,auth_delivery:Option<Value>,policy_preview:Option<Value>,manual_assets:Option<Value>,audit:Option<Value>,launcher_password:Option<Value>,
    output:Option<String>,offline_exit_code:Option<String>,online:bool,ws_live:bool,authenticated:bool,sync_changed:bool,policy_rev:i64,history:Option<Vec<Value>>,saved:Vec<RuleKey>,saved_rev:Option<i64>,latency:Option<u128>,command_done:bool,maintenance:Option<(String,Value)>,notice:Option<Value>,apk:Option<Value>,apk_manifest:Option<supra_pda_manager_core::remote_apk::Manifest>,apk_last_id:Option<String>,
    live_batteries:Option<BTreeMap<String,Battery>>,
    live_presence:Option<BTreeMap<String,Presence>>,
    live_screen:Option<BTreeMap<String,ScreenPresence>>,
    live_commands:Option<BTreeMap<String,CommandView>>,
    asset_update_result:Option<Result<v2_contract::AssetUpdateResponse,(bool,String)>>,
    asset_batch_report:Option<AssetBatchReport>,
    v21_otp_outcome:Option<V21OtpOutcome>,
    policy_batch_update:Option<Result<v2_contract::PolicyBatchSession,String>>,
    pending_delete_batch:Option<Option<supra_pda_manager_core::store::DurableDeleteBatch>>,
    pending_force_return_batch:Option<Option<supra_pda_manager_core::store::DurableForceReturnBatch>>,
    b2_closure_updates:Vec<model::B2TrackedClosure>,
    server_supports_immediate_force_return:Option<bool>,
    notice_list_update:Option<NoticeListUpdate>,
    notice_revoke_done:Option<(String,String)>,
    shift_preview_update:Option<ShiftPreviewUpdate>,
    shift_change_update:Option<ShiftChangeUpdate>,
    completed_op_id:Option<u64>,
    op_session_gen:Option<u64>,
    op_ok:bool,
    op_refresh_failed:bool,
    op_outcome:Option<supra_pda_manager_core::command_queue::OpOutcome>,
    sync_ok:Option<bool>,
    service_unreachable:Option<bool>,
    history_incomplete:Option<bool>,
    manager_log:Option<Value>,
    rescue_eligible:Option<bool>,
    rescue_active:Option<Option<(String,Vec<crate::offline_rescue::RescueDeviceSummary>)>>,
    snapshot_seq:u64,
}
impl Update{
    fn blank()->Self{
        Self{authenticator:None,operator:None,verifier_session:None,status:String::new(),rows:None,stats:None,auth_delivery:None,policy_preview:None,manual_assets:None,audit:None,launcher_password:None,output:None,offline_exit_code:None,online:false,ws_live:false,authenticated:false,sync_changed:false,policy_rev:0,history:None,saved:Vec::new(),saved_rev:None,latency:None,command_done:true,maintenance:None,notice:None,apk:None,apk_manifest:None,apk_last_id:None,live_batteries:None,live_presence:None,live_screen:None,live_commands:None,asset_update_result:None,asset_batch_report:None,v21_otp_outcome:None,policy_batch_update:None,pending_delete_batch:None,pending_force_return_batch:None,b2_closure_updates:Vec::new(),server_supports_immediate_force_return:None,notice_list_update:None,notice_revoke_done:None,shift_preview_update:None,shift_change_update:None,completed_op_id:None,op_session_gen:None,op_ok:true,op_refresh_failed:false,op_outcome:None,sync_ok:None,service_unreachable:None,history_incomplete:None,manager_log:None,rescue_eligible:None,rescue_active:None,snapshot_seq:0}
    }
}
type RuleKey=(String,String,String);
#[derive(Clone,Debug,PartialEq,Eq)]
struct Edit{key:RuleKey,allow:bool}
struct FleetClock{key:Zeroizing<[u8;32]>,epoch_ms:u64,anchor:Instant,deadline:Instant}
impl FleetClock{
    fn from_reply(v:&Value,deadline:Instant)->Result<Self,String>{
        let epoch_ms=v.get("server_now_ms").and_then(Value::as_u64).filter(|n|*n>=1704067200000&&*n<=4102444800000).ok_or("Relay chưa cung cấp giờ OTP tin cậy")?;
        Ok(Self{key:Zeroizing::new(unhex32(string(v,"secret"))?),epoch_ms,anchor:Instant::now(),deadline})
    }
    fn verify_business_code(&self,code:&str)->Option<u64>{
        if Instant::now()>=self.deadline||code.len()!=6||!code.bytes().all(|b|b.is_ascii_digit()){return None;}
        let t=(self.epoch_ms+self.anchor.elapsed().as_millis() as u64)/30_000;
        let seed=Zeroizing::new(supra_pda_manager_core::authenticator_fleet_seed(&self.key));
        [t.saturating_sub(1),t,t.saturating_add(1)].into_iter().find(|step|{
            let old=fleet_totp(&self.key,*step);let new=supra_pda_manager_core::authenticator_totp(seed.as_ref(),*step);
            [old,new].iter().any(|v|v.bytes().zip(code.bytes()).fold(0u8,|d,(a,b)|d|(a^b))==0)
        })
    }
    /// Offline recovery for the locked window. It intentionally ignores the
    /// business-session deadline while still using only the authenticator seed
    /// (`authenticator_fleet_seed`), never the business OTP seed.
    fn verify_authenticator_offline(&self,code:&str)->bool{
        if code.len()!=6||!code.bytes().all(|b|b.is_ascii_digit()){return false;}
        let t=(self.epoch_ms+self.anchor.elapsed().as_millis() as u64)/30_000;
        let seed=Zeroizing::new(supra_pda_manager_core::authenticator_fleet_seed(&self.key));
        [t.saturating_sub(1),t,t.saturating_add(1)].into_iter().any(|step|{
            supra_pda_manager_core::authenticator_totp(seed.as_ref(),step).bytes().zip(code.bytes()).fold(0u8,|d,(a,b)|d|(a^b))==0
        })
    }
    fn display(&self,authenticator:bool)->Option<(String,f32)>{
        if Instant::now()>=self.deadline{return None;}
        let t=self.epoch_ms+self.anchor.elapsed().as_millis() as u64;
        Some((if authenticator{supra_pda_manager_core::authenticator_totp(&supra_pda_manager_core::authenticator_fleet_seed(&self.key),t/30_000)}else{fleet_totp(&self.key,t/30_000)},(30_000-t%30_000) as f32/1000.0))
    }
}
type FleetState=Arc<Mutex<Option<FleetClock>>>;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum ServerCapability{
    Unverified,
    Unsupported,
    Supported,
}
struct Worker{
    auth_pending:Option<(String,bool,Zeroizing<[u8;32]>,Instant)>,
    store:Store,
    legacy_client_id:String,
    relay:Option<RelayClient>,
    state_ready:bool,
    policy_rev:i64,
    fleet:FleetState,
    fleet_cache:Arc<FleetKeyCache<Dpapi>>,
    gate:Arc<SessionGate>,
    operator:String,
    projection:Projection,
    battery_tracker:BatteryTracker,
    presence_tracker:PresenceTracker,
    screen_tracker:ScreenPresenceTracker,
    command_tracker:CommandTracker,
    exit_issuer:ExitCodeIssuer,
    pairing_display:Arc<PairingDisplay>,
    tracked_keys:BTreeSet<String>,
    tracked_command_ids:Vec<String>,
    pending:Vec<Value>,
    discovery_available:bool,
    maintenance_session:Option<(String,RelayClient)>,
    apk_session:Option<RelayClient>,
    stats:Option<Value>,
    server_supports_emergency_delete:bool,
    server_supports_immediate_force_return:bool,
    server_supports_safe_asset_update:ServerCapability,
    server_supports_department_loan:ServerCapability,
    server_supports_per_target_timed_lock:ServerCapability,
    server_supports_timed_lock_v2:ServerCapability,
    server_supports_locate_v1:ServerCapability,
    server_supports_shift_v1:ServerCapability,
    server_supports_permission_report_v1:ServerCapability,
    server_supports_notice_display_v1:ServerCapability,
    cached_device_otp_keys:std::collections::HashMap<String,(String,u64,Zeroizing<[u8;32]>)>,
    forced_pending:Option<(String,String)>,
    rescue_session:Option<crate::offline_rescue::ActiveRescue>,
    rescue_gen:u64,
    last_full_online_auth_server_ms:i64,
    service_unreachable:bool,
    last_action_fault:Option<supra_pda_manager_core::relay::ServiceFault>,
}
struct PerTargetTimedLockParsed{
    accepted:Vec<(String,u64)>,
    rejected:Vec<(String,String)>,
}

fn parse_per_target_timed_lock_reply(reply:&Value,sent_keys:&[String],minutes:u32)->Result<PerTargetTimedLockParsed,String>{
    let expected:BTreeSet<&str>=sent_keys.iter().map(String::as_str).collect();
    let results=reply.get("results").and_then(Value::as_array).ok_or_else(||"thiếu mảng results".to_owned())?;
    if results.len()!=sent_keys.len(){
        return Err(format!("số phần tử results ({}) khác số PDA gửi ({})",results.len(),sent_keys.len()));
    }
    let revisions_map=reply.get("revisions").and_then(Value::as_object);
    let expected_ok_status=if minutes==0{"UNLOCK_QUEUED"}else{"PENDING_DELIVERY"};
    let mut seen:BTreeSet<&str>=BTreeSet::new();
    let mut accepted=Vec::new();
    let mut rejected=Vec::new();
    for item in results{
        let dk=item.get("device_key").and_then(Value::as_str).ok_or_else(||"thiếu device_key".to_owned())?;
        if !expected.contains(dk){
            return Err("chứa device_key ngoài danh sách gửi".to_owned());
        }
        if !seen.insert(dk){
            return Err("trùng device_key trong results".to_owned());
        }
        let ok=item.get("ok").and_then(Value::as_bool).ok_or_else(||"thiếu cờ ok".to_owned())?;
        let status=item.get("status").and_then(Value::as_str).unwrap_or("");
        if ok{
            if status!=expected_ok_status{
                return Err(format!("status không hợp lệ cho mục chấp nhận ({status})"));
            }
            let rev=item.get("revision").and_then(Value::as_u64).filter(|r|*r>=1).ok_or_else(||"revision không hợp lệ".to_owned())?;
            if let Some(rmap)=revisions_map{
                if rmap.get(dk).and_then(Value::as_u64)!=Some(rev){
                    return Err("revisions map không khớp revision trong results".to_owned());
                }
            }
            let until_ms=item.get("until_ms").and_then(Value::as_u64).ok_or_else(||"thiếu until_ms".to_owned())?;
            let item_mode=item.get("mode").and_then(Value::as_str).unwrap_or("");
            let allow_zero_until=minutes==0||item_mode=="INDEFINITE"||(status=="PENDING_DELIVERY"&&item_mode=="TIMED");
            if (minutes==0&&until_ms!=0)||(!allow_zero_until&&until_ms==0){
                return Err("until_ms không khớp chiều khóa/mở".to_owned());
            }
            accepted.push((dk.to_owned(),rev));
        }else{
            if status!="REJECTED"{
                return Err(format!("status không hợp lệ cho mục từ chối ({status})"));
            }
            let ec=item.get("error_code").and_then(Value::as_str).filter(|s|!s.trim().is_empty()).ok_or_else(||"thiếu error_code".to_owned())?;
            rejected.push((dk.to_owned(),ec.to_owned()));
        }
    }
    if seen.len()!=expected.len(){
        return Err("thiếu device_key trong results".to_owned());
    }
    let reply_acc=reply.get("accepted").and_then(Value::as_u64).ok_or_else(||"thiếu trường accepted".to_owned())? as usize;
    let reply_rej=reply.get("rejected").and_then(Value::as_u64).ok_or_else(||"thiếu trường rejected".to_owned())? as usize;
    if reply_acc!=accepted.len()||reply_rej!=rejected.len()||reply_acc+reply_rej!=sent_keys.len(){
        return Err(format!("tổng accepted/rejected ({reply_acc}/{reply_rej}) không khớp results ({}/{})",accepted.len(),rejected.len()));
    }
    Ok(PerTargetTimedLockParsed{accepted,rejected})
}

impl Worker{
    fn open(path:PathBuf,fleet:FleetState,fleet_cache:Arc<FleetKeyCache<Dpapi>>,gate:Arc<SessionGate>,pairing_display:Arc<PairingDisplay>)->Result<Self,String>{
        let store=Store::open(path).map_err(|e|if e.to_string().to_ascii_lowercase().contains("busy"){"Kho dữ liệu local đang bị khóa bởi bản Manager khác"}else{"Không mở được kho dữ liệu local; kiểm tra quyền ghi thư mục dữ liệu"})?;
        let id=match store.setting("manager_id").map_err(|_|"Lỗi SQLite")?{
            Some(x)=>String::from_utf8(x).map_err(|_|"Manager ID lỗi")?,
            None=>{let id=uuid::Uuid::new_v4().to_string();store.save_setting("manager_id",id.as_bytes()).map_err(|_|"Lỗi SQLite")?;id}
        };
        Ok(Self{
            auth_pending:None,store,legacy_client_id:id,relay:None,state_ready:false,policy_rev:0,fleet,fleet_cache,gate,
            operator:String::new(),projection:Projection::default(),battery_tracker:BatteryTracker::default(),
            presence_tracker:PresenceTracker::default(),screen_tracker:ScreenPresenceTracker::default(),command_tracker:CommandTracker::default(),exit_issuer:ExitCodeIssuer::default(),pairing_display,
            tracked_keys:BTreeSet::new(),tracked_command_ids:Vec::new(),
            pending:Vec::new(),discovery_available:false,maintenance_session:None,apk_session:None,stats:None,
            server_supports_emergency_delete:false,
            server_supports_immediate_force_return:false,
            server_supports_safe_asset_update:ServerCapability::Unverified,
            server_supports_department_loan:ServerCapability::Unverified,
            server_supports_per_target_timed_lock:ServerCapability::Unverified,
            server_supports_timed_lock_v2:ServerCapability::Unverified,
            server_supports_locate_v1:ServerCapability::Unverified,
            server_supports_shift_v1:ServerCapability::Unverified,
            server_supports_permission_report_v1:ServerCapability::Unverified,
            server_supports_notice_display_v1:ServerCapability::Unverified,
            cached_device_otp_keys:std::collections::HashMap::new(),forced_pending:None,
            rescue_session:None,rescue_gen:0,last_full_online_auth_server_ms:0,
            service_unreachable:false,last_action_fault:None,
        })
    }
    fn note_service_fault(&mut self,fault:supra_pda_manager_core::relay::ServiceFault){
        if self.last_action_fault.is_none(){self.last_action_fault=Some(fault);}
    }
    fn clear_action_faults(&mut self){
        self.last_action_fault=None;
        if let Some(r)=&self.relay{r.clear_service_fault();}
        if let Some(r)=&self.apk_session{r.clear_service_fault();}
        if let Some((_,r))=&self.maintenance_session{r.clear_service_fault();}
    }
    fn take_action_fault(&mut self)->Option<supra_pda_manager_core::relay::ServiceFault>{
        let mut f=self.last_action_fault.take();
        if let Some(r)=&self.relay{if let Some(rf)=r.take_service_fault(){f=f.or(Some(rf));}}
        if let Some(r)=&self.apk_session{if let Some(rf)=r.take_service_fault(){f=f.or(Some(rf));}}
        if let Some((_,r))=&self.maintenance_session{if let Some(rf)=r.take_service_fault(){f=f.or(Some(rf));}}
        f
    }
    fn reset_server_capabilities(&mut self){
        self.server_supports_emergency_delete=false;
        self.server_supports_immediate_force_return=false;
        self.server_supports_safe_asset_update=ServerCapability::Unverified;
        self.server_supports_department_loan=ServerCapability::Unverified;
        self.server_supports_per_target_timed_lock=ServerCapability::Unverified;
        self.server_supports_timed_lock_v2=ServerCapability::Unverified;
        self.server_supports_locate_v1=ServerCapability::Unverified;
        self.server_supports_shift_v1=ServerCapability::Unverified;
        self.server_supports_permission_report_v1=ServerCapability::Unverified;
        self.server_supports_notice_display_v1=ServerCapability::Unverified;
    }
    fn clear_v21_otp_ram_cache(&mut self){
        self.cached_device_otp_keys.clear();
    }
    fn reconcile_v21_otp_cache_for_device(&mut self,d:&Value){
        let key=string(d,"device_key");
        if key.len()!=64{return;}
        let deleted=d.get("deleted").and_then(Value::as_bool)==Some(true);
        let reapproval=d.get("reapproval_pending").and_then(Value::as_bool)==Some(true);
        let otp_state=string(d,"otp_key_state").trim();
        let otp_ver=d.get("otp_key_version").and_then(Value::as_u64).unwrap_or(0);
        let synced_serial=string(d,"serial").trim();
        let invalidated=deleted
            ||reapproval
            ||otp_state.eq_ignore_ascii_case("REVOKED")
            ||otp_state.eq_ignore_ascii_case("PENDING")
            ||otp_state.eq_ignore_ascii_case("PROVISIONED")
            ||otp_state.eq_ignore_ascii_case("NONE");
        let ram_mismatch=self.cached_device_otp_keys.get(key).is_some_and(|(ser,v,_)|{
            (otp_ver>0&&*v!=otp_ver)
                ||(!synced_serial.is_empty()&&!ser.is_empty()&&!ser.eq_ignore_ascii_case(synced_serial))
        });
        let mut dpapi_mismatch=false;
        if !invalidated&&!ram_mismatch&&!self.operator.is_empty()&&(otp_ver>0||!synced_serial.is_empty()){
            let base=supra_pda_manager_core::relay::selected_base_url();
            let exp_ser=if synced_serial.is_empty(){None}else{Some(synced_serial)};
            let exp_ver=if otp_ver>0{Some(otp_ver)}else{None};
            match device_secret::load_v21_otp_key(&self.store,&base,&self.operator,key,None,None){
                Err(_)=>{dpapi_mismatch=true;}
                Ok(Some(_))=>{
                    if !matches!(device_secret::load_v21_otp_key(&self.store,&base,&self.operator,key,exp_ser,exp_ver),Ok(Some(_))){
                        dpapi_mismatch=true;
                    }
                }
                Ok(None)=>{}
            }
        }
        if invalidated||ram_mismatch||dpapi_mismatch{
            self.cached_device_otp_keys.remove(key);
            if !self.operator.is_empty(){
                let base=supra_pda_manager_core::relay::selected_base_url();
                let _=device_secret::erase_v21_otp_key(&self.store,&base,&self.operator,key);
            }
        }
    }
    fn apply_sync_capabilities(&mut self,saw_any_stats:bool,saw_asset_modes:bool,safe_no_recall:bool,dept_loan:bool,saw_timed_lock_modes:bool,per_target_lock:bool,saw_timed_lock_v2:bool,timed_lock_v2:bool,saw_locate_v1:bool,locate_v1:bool){
        if saw_asset_modes{
            self.server_supports_safe_asset_update=if safe_no_recall{ServerCapability::Supported}else{ServerCapability::Unsupported};
            self.server_supports_department_loan=if dept_loan{ServerCapability::Supported}else{ServerCapability::Unsupported};
        }else if saw_any_stats{
            self.server_supports_safe_asset_update=ServerCapability::Unsupported;
            self.server_supports_department_loan=ServerCapability::Unsupported;
        }
        if saw_timed_lock_modes{
            self.server_supports_per_target_timed_lock=if per_target_lock{ServerCapability::Supported}else{ServerCapability::Unsupported};
        }else if saw_any_stats{
            self.server_supports_per_target_timed_lock=ServerCapability::Unsupported;
        }
        if saw_timed_lock_v2{
            self.server_supports_timed_lock_v2=if timed_lock_v2{ServerCapability::Supported}else{ServerCapability::Unsupported};
        }else if saw_any_stats{
            self.server_supports_timed_lock_v2=ServerCapability::Unsupported;
        }
        if saw_locate_v1{
            self.server_supports_locate_v1=if locate_v1{ServerCapability::Supported}else{ServerCapability::Unsupported};
        }else if saw_any_stats{
            self.server_supports_locate_v1=ServerCapability::Unsupported;
        }
    }
    fn apply_pack6_g4_capabilities(&mut self,saw_any_stats:bool,st_opt:Option<&Value>){
        if let Some(st)=st_opt{
            self.server_supports_shift_v1=match st.get("shift_v1").and_then(Value::as_bool){
                Some(true)=>ServerCapability::Supported,
                Some(false)=>ServerCapability::Unsupported,
                None if saw_any_stats=>ServerCapability::Unsupported,
                None=>self.server_supports_shift_v1,
            };
            self.server_supports_permission_report_v1=match st.get("permission_report_v1").and_then(Value::as_bool){
                Some(true)=>ServerCapability::Supported,
                Some(false)=>ServerCapability::Unsupported,
                None if saw_any_stats=>ServerCapability::Unsupported,
                None=>self.server_supports_permission_report_v1,
            };
            self.server_supports_notice_display_v1=match st.get("notice_display_v1").and_then(Value::as_bool){
                Some(true)=>ServerCapability::Supported,
                Some(false)=>ServerCapability::Unsupported,
                None if saw_any_stats=>ServerCapability::Unsupported,
                None=>self.server_supports_notice_display_v1,
            };
        }else if saw_any_stats{
            self.server_supports_shift_v1=ServerCapability::Unsupported;
            self.server_supports_permission_report_v1=ServerCapability::Unsupported;
            self.server_supports_notice_display_v1=ServerCapability::Unsupported;
        }
    }
    #[cfg(test)]
    fn ingest_wire_sync_pages(&mut self,pages:Vec<Value>)->Result<bool,String>{
        self.stats=None;
        let mut changed=false;
        let mut saw_any_stats=false;
        let mut saw_asset_modes=false;
        let mut next_safe=false;
        let mut next_dept=false;
        let mut saw_timed_lock_modes=false;
        let mut next_per_target_lock=false;
        let mut saw_timed_lock_v2=false;
        let mut next_timed_lock_v2=false;
        let mut saw_locate_v1=false;
        let mut next_locate_v1=false;
        let at_u64=now_u64();
        for raw in pages{
            let (more,_next_state,rev,devices,stats,_ack)=RelayClient::ingest_sync_page_json(&mut self.store,raw).map_err(err)?;
            self.policy_rev=rev;
            if let Some(st)=stats{
                saw_any_stats=true;
                if let Some(modes)=st.get("delete_modes").and_then(Value::as_array){
                    self.server_supports_emergency_delete=modes.iter().any(|m|m.as_str()==Some("emergency"));
                }
                if let Some(modes)=st.get("force_return_modes").and_then(Value::as_array){
                    self.server_supports_immediate_force_return=modes.iter().any(|m|m.as_str()==Some("server_immediate"));
                }
                if let Some(modes)=st.get("asset_update_modes").and_then(Value::as_array){
                    saw_asset_modes=true;
                    next_safe=modes.iter().any(|m|m.as_str()==Some("safe_no_recall"));
                    next_dept=modes.iter().any(|m|m.as_str()==Some("department_loan_v1"));
                }
                if let Some(modes)=st.get("timed_lock_modes").and_then(Value::as_array){
                    saw_timed_lock_modes=true;
                    next_per_target_lock=modes.iter().any(|m|m.as_str()==Some("per_target_v1"));
                }
                if let Some(v2)=st.get("timed_lock_v2").and_then(Value::as_bool){
                    saw_timed_lock_v2=true;
                    next_timed_lock_v2=v2;
                }
                if let Some(loc)=st.get("locate_v1").and_then(Value::as_bool){
                    saw_locate_v1=true;
                    next_locate_v1=loc;
                }
                self.stats=Some(st);
            }
            for d in &devices{
                self.reconcile_v21_otp_cache_for_device(d);
                if let Ok(applied)=self.projection.apply(d){if applied{changed=true;}}
                let key=string(d,"device_key");
                if key.len()==64{
                    if d.get("deleted").and_then(Value::as_bool)==Some(true){
                        self.tracked_keys.remove(key);
                        self.presence_tracker.remove(key);
                        self.screen_tracker.remove(key);
                    }else{
                        self.tracked_keys.insert(key.to_owned());
                        if let Some(online)=d.get("online").and_then(Value::as_bool){
                            let gen=d.get("connection_generation").and_then(Value::as_u64);
                            self.presence_tracker.sync_online(key,online,gen,at_u64);
                        }
                    }
                }
            }
            if !more{
                self.apply_sync_capabilities(saw_any_stats,saw_asset_modes,next_safe,next_dept,saw_timed_lock_modes,next_per_target_lock,saw_timed_lock_v2,next_timed_lock_v2,saw_locate_v1,next_locate_v1);
                let stats_snap=self.stats.clone();
                self.apply_pack6_g4_capabilities(saw_any_stats,stats_snap.as_ref());
                self.state_ready=true;
                return Ok(changed);
            }
        }
        Err("Còn dữ liệu đang chờ; đồng bộ tiếp".into())
    }
    fn snapshot_batteries(&self)->BTreeMap<String,Battery>{
        let mut m=BTreeMap::new();
        for k in &self.tracked_keys{if let Some(b)=self.battery_tracker.get(k){m.insert(k.clone(),b.clone());}}
        m
    }
    fn snapshot_presence(&self)->BTreeMap<String,Presence>{
        let mut m=BTreeMap::new();
        for k in &self.tracked_keys{m.insert(k.clone(),self.presence_tracker.get(k));}
        m
    }
    fn snapshot_screen(&self)->BTreeMap<String,ScreenPresence>{
        self.screen_tracker.snapshot()
    }
    fn track_command(&mut self,view:CommandView){
        let id=view.command_id.clone();
        self.command_tracker.apply(view);
        if !self.tracked_command_ids.contains(&id){self.tracked_command_ids.push(id);}
        if self.tracked_command_ids.len()>2000{self.tracked_command_ids.drain(..500);}
    }
    fn clear_device_commands(&mut self,keys:&[String]){
        let targets:BTreeSet<&str>=keys.iter().map(String::as_str).collect();
        self.tracked_command_ids.retain(|id|{
            self.command_tracker.get(id).is_none_or(|v|!targets.contains(v.device_key.as_str()))
        });
    }
    fn snapshot_commands(&self)->BTreeMap<String,CommandView>{
        let mut m=BTreeMap::new();
        for id in &self.tracked_command_ids{
            if let Some(v)=self.command_tracker.get(id){
                m.insert(v.device_key.clone(),v.clone());
            }
        }
        m
    }
    fn enter_rescue_with_clock<F:FnMut()->i64>(&mut self,mut now_fn:F,idle_minutes:u32,verifier:&dyn supra_pda_manager_core::session_gate::HelloVerifier,out:&mut Update)->Result<String,String>{
        if self.relay.is_some(){return Err("Phiên đang trực tuyến; dùng cấp Offline OTP trong phiên bình thường".into());}
        let host=crate::offline_rescue::HostIdentity::current();
        let base=supra_pda_manager_core::relay::selected_base_url();
        let saved_op=crate::vault::remembered_session(&self.store).ok().flatten()
            .map(|s|string(&s,"username").to_owned()).unwrap_or_default();
        let expected_mid=if !saved_op.is_empty(){
            self.client_id_for(&saved_op).unwrap_or_default()
        }else{
            // Even when remembered session is absent, bind against stored profile's operator Manager ID.
            self.store.setting(crate::offline_rescue::RESCUE_PROFILE_KEY).ok().flatten()
                .and_then(|b|crate::vault::unprotect_local(&b).ok())
                .and_then(|p|serde_json::from_slice::<crate::offline_rescue::RescueProfile>(&p).ok())
                .and_then(|p|self.client_id_for(&p.operator).ok())
                .unwrap_or_default()
        };
        if expected_mid.is_empty(){
            return Err("Không xác minh được Manager ID cục bộ để ràng buộc Cứu hộ Offline OTP".into());
        }
        self.rescue_gen=self.rescue_gen.wrapping_add(1);
        let active=crate::offline_rescue::enter_rescue_with_clock(&self.store,&host,&base,&expected_mid,&mut now_fn,idle_minutes,self.rescue_gen,verifier)?;
        let op=active.operator.clone();
        let devs=active.devices.clone();
        self.rescue_session=Some(active);
        out.authenticated=false;
        out.online=false;
        out.rescue_active=Some(Some((op,devs)));
        Ok("Đã mở Cứu hộ Offline OTP (chế độ hạn chế, tối đa 5 phút không hoạt động)".into())
    }
    fn enter_rescue_with_verifier(&mut self,now_ms:i64,idle_minutes:u32,verifier:&dyn supra_pda_manager_core::session_gate::HelloVerifier,out:&mut Update)->Result<String,String>{
        self.enter_rescue_with_clock(||now_ms,idle_minutes,verifier,out)
    }
    fn close_rescue(&mut self,out:&mut Update){
        self.rescue_session=None;
        self.rescue_gen=self.rescue_gen.wrapping_add(1);
        out.rescue_active=Some(None);
    }
    fn execute_locate(&mut self,keys:Vec<String>,start:bool,out:&mut Update)->Result<String,String>{
        let verb=if start{"Định vị"}else{"tắt cảnh báo Định vị"};
        if keys.is_empty()||keys.len()>100||keys.iter().any(|k|!valid_device_key(k)){
            return Err(format!("Lệnh {verb} không hợp lệ"));
        }
        let distinct:BTreeSet<&str>=keys.iter().map(String::as_str).collect();
        if distinct.len()!=keys.len(){return Err(format!("Danh sách PDA {verb} có thiết bị bị trùng"));}
        if self.server_supports_locate_v1!=ServerCapability::Supported{
            return Err("Máy chủ chưa hỗ trợ Định vị (cần cập nhật backend)".into());
        }
        let started=Instant::now();
        let req_id=uuid::Uuid::new_v4().to_string();
        let action=if start{"START"}else{"STOP"};
        let reply=self.relay()?.locate(&keys,action,&req_id).map_err(err)?;
        let results=reply.get("results").and_then(Value::as_array).ok_or_else(||"Phản hồi Định vị thiếu danh sách kết quả".to_owned())?;
        if results.len()!=keys.len(){
            return Err("Phản hồi Định vị không khớp số PDA đã gửi — vui lòng đồng bộ lại để đối soát (không gửi lại lệnh).".into());
        }
        let known_rows=self.devices().unwrap_or_default();
        let serial_for=|k:&str|->String{
            known_rows.iter().find(|r|string(r,"device_key")==k).map(|r|string(r,"serial").to_owned()).filter(|s|!s.is_empty()).unwrap_or_else(||format!("PDA-{}…",&k[..6.min(k.len())]))
        };
        let reason_vi=|code:&str|->&'static str{match code{
            "LOCATE_UNSUPPORTED"=>"Launcher cũ chưa hỗ trợ Định vị (cần cập nhật)",
            "MANUAL_ASSET_NOT_ENROLLED"=>"tài sản nhập tay chưa đăng ký",
            "PDA_MAINTENANCE_ACTIVE"=>"đang bảo trì",
            "PDA_REAPPROVAL_PENDING"=>"đang chờ duyệt lại",
            "PDA_DELETE_PENDING"=>"đang chờ xóa",
            "PDA_NOT_REGISTERED"=>"chưa đăng ký",
            _=>"máy chủ từ chối",
        }};
        let mut accepted=0usize;
        let mut failed_msgs=Vec::new();
        let mut seen:BTreeSet<&str>=BTreeSet::new();
        for item in results{
            let dk=item.get("device_key").and_then(Value::as_str).ok_or("Phản hồi Định vị thiếu device_key")?;
            if !distinct.contains(dk)||!seen.insert(dk){
                return Err("Phản hồi Định vị chứa thiết bị không khớp hoặc trùng lặp — vui lòng đồng bộ để đối soát.".into());
            }
            if item.get("ok").and_then(Value::as_bool)==Some(true){
                if item.get("revision").and_then(Value::as_u64).unwrap_or(0)==0{
                    return Err("Phản hồi Định vị thiếu revision hợp lệ.".into());
                }
                accepted+=1;
            }else{
                let ec=item.get("error_code").and_then(Value::as_str).unwrap_or("REJECTED");
                failed_msgs.push(format!("{}: {}",serial_for(dk),reason_vi(ec)));
            }
        }
        let diag_res=if failed_msgs.is_empty(){"ok"}else if accepted>0{"partial"}else{"error"};
        supra_pda_manager_core::diagnostics::record("locate",diag_res,if failed_msgs.is_empty(){""}else{"PARTIAL_OR_REJECTED"},Some(200),started.elapsed().as_millis() as u64,&req_id);
        let sync_err=if accepted>0{
            match self.sync(){
                Ok(_)=>{if let Ok(rows)=self.devices(){out.rows=Some(rows);} None}
                Err(e)=>Some(e),
            }
        }else{None};
        if accepted==0{
            return Err(format!("Không thể gửi lệnh {verb} cho {}/{} PDA: {}",failed_msgs.len(),keys.len(),failed_msgs.join("; ")));
        }
        let mut summary=if failed_msgs.is_empty(){
            if start{format!("Đã gửi lệnh Định vị cho {accepted}/{} PDA (chờ PDA phát chuông)",keys.len())}
            else{format!("Đã gửi lệnh tắt cảnh báo Định vị cho {accepted}/{} PDA",keys.len())}
        }else{
            format!("Lệnh {verb}: đã gửi {accepted}/{} PDA • Từ chối {}: {}",keys.len(),failed_msgs.len(),failed_msgs.join("; "))
        };
        if let Some(se)=sync_err{
            summary.push_str(&format!(" • Đồng bộ đối soát sau ghi lỗi ({se}): chỉ làm mới để đối soát (không gửi lại lệnh)"));
        }
        Ok(summary)
    }
    fn execute_timed_lock(&mut self,keys:Vec<String>,minutes:u32,out:&mut Update)->Result<String,String>{
        self.execute_timed_lock_mode(keys,if minutes==0{"UNLOCK"}else{"TIMED"},minutes,out)
    }
    fn execute_timed_lock_mode(&mut self,keys:Vec<String>,lock_mode:&str,minutes:u32,out:&mut Update)->Result<String,String>{
        let indefinite=lock_mode=="INDEFINITE";
        let verb=if lock_mode=="UNLOCK"{"mở khóa"}else if indefinite{"khóa vô thời hạn"}else{"khóa"};
        if keys.is_empty()||keys.len()>1000||(!indefinite&&minutes>60)||(indefinite&&minutes!=0)||keys.iter().any(|k|!valid_device_key(k)){
            return Err(format!("Lệnh {verb} không hợp lệ"));
        }
        if indefinite&&self.server_supports_timed_lock_v2!=ServerCapability::Supported{
            return Err("Máy chủ chưa hỗ trợ khóa vô thời hạn (cần cập nhật backend)".into());
        }
        let distinct:BTreeSet<&str>=keys.iter().map(String::as_str).collect();
        if distinct.len()!=keys.len(){
            return Err(format!("Danh sách PDA {verb} có thiết bị bị trùng"));
        }
        let started=Instant::now();
        let mut known_rows=self.devices().unwrap_or_default();
        let now_ms=now();
        let needs_refresh=keys.iter().any(|k|{
            match known_rows.iter().find(|r|string(r,"device_key")==k){
                None=>true,
                Some(r)=>{
                    let supported=r.get("timed_lock_supported").and_then(Value::as_bool).unwrap_or(false);
                    let last_sync=number(r,"last_sync_at");
                    !supported||(minutes>0&&last_sync>0&&now_ms.saturating_sub(last_sync)>120_000)
                }
            }
        });
        if needs_refresh{
            if self.sync().is_ok(){
                if let Ok(refreshed)=self.devices(){known_rows=refreshed;}
            }
        }
        let serial_for=|k:&str|->String{
            known_rows.iter().find(|r|string(r,"device_key")==k)
                .map(|r|string(r,"serial").to_owned())
                .filter(|s|!s.is_empty())
                .unwrap_or_else(||format!("PDA-{}…",&k[..6.min(k.len())]))
        };
        let reason_vi=|code:&str|->&'static str{match code{
            "PDA_NOT_REGISTERED"=>"chưa đăng ký",
            "MANUAL_ASSET_NOT_ENROLLED"=>"tài sản nhập tay chưa đăng ký",
            "PDA_MAINTENANCE_ACTIVE"=>"đang bảo trì",
            "PDA_REAPPROVAL_PENDING"=>"đang chờ duyệt lại",
            "PDA_DELETE_PENDING"=>"đang chờ xóa",
            "TIMED_LOCK_UNSUPPORTED"=>"Launcher cũ chưa hỗ trợ",
            "TIMED_LOCK_V2_UPGRADE_REQUIRED"=>"Launcher cũ cần cập nhật để khóa vô thời hạn",
            "TIMED_LOCK_OFFLINE_OR_STALE"=>"ngoại tuyến/quá hạn đồng bộ",
            "TIMED_LOCK_UNSUPPORTED_OR_STALE"=>"không hỗ trợ hoặc quá hạn đồng bộ",
            _=>"máy chủ từ chối",
        }};
        if self.server_supports_per_target_timed_lock==ServerCapability::Supported||indefinite{
            let req_id=uuid::Uuid::new_v4().to_string();
            let reply=if self.server_supports_timed_lock_v2==ServerCapability::Supported{
                self.relay()?.timed_lock_v2(&keys,lock_mode,minutes,&req_id)
            }else{
                self.relay()?.timed_lock_per_target(&keys,minutes)
            }.map_err(err)?;
            let check_mins=if lock_mode=="UNLOCK"{0}else if indefinite{1}else{minutes};
            let parsed=match parse_per_target_timed_lock_reply(&reply,&keys,check_mins){
                Ok(p)=>p,
                Err(reason)=>{
                    supra_pda_manager_core::diagnostics::record("timed_lock","error",&reason,Some(200),started.elapsed().as_millis() as u64,"");
                    return Err(format!("Phản hồi {verb} từ máy chủ không khớp danh sách PDA đã gửi ({reason}) — chưa xác minh trạng thái, vui lòng đồng bộ lại để đối soát (không gửi lại lệnh)."));
                }
            };
            let accepted=parsed.accepted.len();
            let failed_msgs:Vec<String>=parsed.rejected.iter().map(|(dk,ec)|format!("{}: {}",serial_for(dk),reason_vi(ec))).collect();
            let diag_res=if failed_msgs.is_empty(){"ok"}else if accepted>0{"partial"}else{"error"};
            supra_pda_manager_core::diagnostics::record("timed_lock",diag_res,if failed_msgs.is_empty(){""}else{"PARTIAL_OR_REJECTED"},Some(200),started.elapsed().as_millis() as u64,"");
            let sync_err=if accepted>0{
                match self.sync(){
                    Ok(_)=>{
                        if let Ok(rows)=self.devices(){out.rows=Some(rows);}
                        None
                    }
                    Err(e)=>Some(e),
                }
            }else{
                None
            };
            if accepted==0{
                return Err(format!("Không thể gửi lệnh {verb} cho {}/{} PDA: {}",failed_msgs.len(),keys.len(),failed_msgs.join("; ")));
            }
            let mut summary=if failed_msgs.is_empty(){
                format!("Đã gửi lệnh {verb} cho {accepted}/{} PDA (chờ PDA xác nhận)",keys.len())
            }else{
                format!("Lệnh {verb}: đã gửi {accepted}/{} PDA (chờ PDA xác nhận) • Từ chối {}: {}",keys.len(),failed_msgs.len(),failed_msgs.join("; "))
            };
            if let Some(se)=sync_err{
                summary.push_str(&format!(" • Đồng bộ đối soát sau ghi lỗi ({se}): trạng thái chưa xác minh, chỉ làm mới để đối soát (không gửi lại lệnh)"));
            }
            Ok(summary)
        }else{
            let reply=self.relay()?.timed_lock(&keys,minutes).map_err(err)?;
            if reply.get("accepted").and_then(Value::as_u64)!=Some(keys.len() as u64){
                supra_pda_manager_core::diagnostics::record("timed_lock","error","MALFORMED_ATOMIC_COUNT",Some(200),started.elapsed().as_millis() as u64,"");
                return Err(format!("Service chưa xác nhận đủ thiết bị cho lệnh {verb} — chưa xác minh trạng thái, vui lòng đồng bộ để đối soát (không gửi lại lệnh)."));
            }
            if let Some(revs)=reply.get("revisions").and_then(Value::as_object){
                if !keys.iter().all(|k|revs.get(k).and_then(Value::as_u64).is_some_and(|r|r>=1)){
                    supra_pda_manager_core::diagnostics::record("timed_lock","error","MALFORMED_ATOMIC_REVISIONS",Some(200),started.elapsed().as_millis() as u64,"");
                    return Err(format!("Phản hồi {verb} thiếu revision hợp lệ cho đủ thiết bị — vui lòng đồng bộ để đối soát (không gửi lại lệnh)."));
                }
            }
            supra_pda_manager_core::diagnostics::record("timed_lock","ok","",Some(200),started.elapsed().as_millis() as u64,"");
            match self.sync(){
                Ok(_)=>{
                    if let Ok(rows)=self.devices(){out.rows=Some(rows);}
                    Ok(format!("Đã gửi lệnh {verb} cho {} PDA (chờ PDA xác nhận)",keys.len()))
                }
                Err(se)=>Ok(format!("Đã gửi lệnh {verb} cho {} PDA (chờ PDA xác nhận) • Đồng bộ đối soát sau ghi lỗi ({se}): trạng thái chưa xác minh, chỉ làm mới để đối soát (không gửi lại lệnh)",keys.len())),
            }
        }
    }
    fn compute_legacy_otp_fallback(&self,device_key:&str,challenge_4:&str)->Result<String,String>{
        let fleet=self.fleet.lock().map_err(|_|"Không đọc được khóa mở khóa hiện tại".to_owned())?;
        let clock=fleet.as_ref().ok_or("Chưa đồng bộ khóa mở khóa — vui lòng đồng bộ lại rồi thử lại".to_owned())?;
        if challenge_4.is_empty(){
            let t=(clock.epoch_ms+clock.anchor.elapsed().as_millis() as u64)/30_000;
            Ok(fleet_totp(&clock.key,t))
        }else{
            admin_recovery(&clock.key,device_key,challenge_4)
                .map_err(|_|"Không tạo được mã khôi phục tương thích; kiểm tra lại thiết bị và mã thử thách 4 số.".to_owned())
        }
    }
    #[cfg(test)]
    fn persist_fleet_key(&self,operator:&str,key:&[u8;32]){
        let _=self.fleet_cache.save(&self.store,operator,&FleetKey::new(*key));
    }
    fn clear_fleet_cache(&self){
        let _=self.fleet_cache.clear(&self.store);
    }
    fn install_fleet_clock(&self,operator:&str,clock:FleetClock)->Result<(),String>{
        self.gate.run_if_unlocked(||{
            if !operator.is_empty(){
                self.fleet_cache.save(&self.store,operator,&FleetKey::new(*clock.key))
                    .map_err(|_|"Không lưu được khóa OTP PDA cục bộ")?;
            }
            *self.fleet.lock().map_err(|_|"Lỗi OTP")?=Some(clock);
            Ok(())
        }).unwrap_or(Ok(()))
    }
    fn client_id_for(&self,username:&str)->Result<String,String>{
        let login=username.trim().to_ascii_lowercase();
        if login.is_empty()||login.len()>64||!login.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'_'|b'-')){return Err("Tên tài khoản không hợp lệ".into());}
        let key=format!("manager_id_v2:{login}");
        if let Some(raw)=self.store.setting(&key).map_err(|_|"Lỗi SQLite")?{
            return String::from_utf8(raw).map_err(|_|"Manager ID lỗi".into());
        }
        let id=if login=="tamnv2"{self.legacy_client_id.clone()}else{uuid::Uuid::new_v4().to_string()};
        self.store.save_setting(&key,id.as_bytes()).map_err(|_|"Lỗi SQLite")?;
        Ok(id)
    }
    fn relay(&self)->Result<&RelayClient,String>{self.relay.as_ref().ok_or("Cần đăng nhập quản trị online".into())}
    fn devices(&self)->Result<Vec<Value>,String>{
        let mut all=Vec::new();let mut offset=0;
        loop{
            let page=self.store.device_page(200,offset).map_err(|_|"Lỗi SQLite")?;
            let n=page.len();
            for item in page{all.push(serde_json::from_str(&item).map_err(|_|"Dữ liệu PDA lỗi")?);}
            if n<200||all.len()>=5000{break;}offset+=200;
        }
        let (rev,rules)=cached_policy(&self.store).map_err(err)?;
        let map:std::collections::HashMap<_,_>=rules.iter().map(|r|((string(r,"device_key"),string(r,"package_name"),string(r,"cert_hash")),number(r,"allowed")==1)).collect();
        for row in &mut all{
            let device=string(row,"device_key").to_owned();
            // Apply Manual Assets V2 guard: idle DAMAGED -> PENDING_REPAIR (never AVAILABLE).
            let has_session=!string(row,"session").is_empty();
            let cond=string(row,"condition_state");
            let is_damaged=row.get("damaged").and_then(Value::as_bool).unwrap_or(false)||cond=="DAMAGED";
            let eff=manual_assets::effective_lifecycle(string(row,"lifecycle"),cond,is_damaged,has_session);
            if !eff.is_empty(){row["lifecycle"]=Value::String(eff);}
            if let Some(apps)=row.get_mut("apps").and_then(Value::as_array_mut){
                for a in apps{
                    let p=string(a,"package_name");let c=string(a,"cert_hash");
                    let local=map.get(&(device.as_str(),p,c));let global=map.get(&("",p,c));
                    a["effective_allowed"]=if rev<0{Value::Null}else{Value::Bool(local.or(global).copied().unwrap_or_else(||supra_pda_manager_core::default_business_app(p,c)))};
                }
            }
        }
        // Deduplicate by serial: an enrolled device supersedes its manual_asset_only placeholder.
        let enrolled_serials:BTreeSet<String>=all.iter()
            .filter(|r|r.get("manual_asset_only").and_then(Value::as_bool)!=Some(true))
            .map(|r|string(r,"serial").trim().to_ascii_uppercase())
            .filter(|s|!s.is_empty())
            .collect();
        all.retain(|r|{
            let is_manual=r.get("manual_asset_only").and_then(Value::as_bool)==Some(true);
            let serial=string(r,"serial").trim().to_ascii_uppercase();
            if is_manual&&!serial.is_empty()&&enrolled_serials.contains(&serial){return false;}
            r.get("reapproval_pending").and_then(Value::as_bool)!=Some(true)&&!self.pending.iter().any(|p|number(p,"reapproval")==1&&string(p,"device_key")==string(r,"device_key"))
        });
        for item in &self.pending{let mut row=item.clone();row["pending"]=Value::Bool(true);all.push(row);}
        all.sort_by(|a,b|b.get("pending").is_some().cmp(&a.get("pending").is_some()).then_with(||string(a,"session").is_empty().cmp(&string(b,"session").is_empty())).then_with(||string(a,"serial").cmp(string(b,"serial"))));
        Ok(all)
    }
    fn sync(&mut self)->Result<bool,String>{
        if self.relay.is_none(){return Err("Chưa đăng nhập".into());}
        self.stats=None;
        let mut changed=false;
        let mut saw_any_stats=false;
        let mut saw_asset_modes=false;
        let mut next_safe=false;
        let mut next_dept=false;
        let mut saw_timed_lock_modes=false;
        let mut next_per_target_lock=false;
        let mut saw_timed_lock_v2=false;
        let mut next_timed_lock_v2=false;
        let mut saw_locate_v1=false;
        let mut next_locate_v1=false;
        let mut prev_state=self.store.state_cursor().unwrap_or(0);
        let mut prev_history=self.store.history_cursor().unwrap_or(0);
        let mut prev_archive=self.store.archive_cursor().unwrap_or_else(|_|(0,String::new()));
        let at_u64=now_u64();
        for _ in 0..manual_assets::MAX_PAGES{
            let pull_res=self.relay.as_ref().ok_or("Chưa đăng nhập")?.pull_v2(&mut self.store);
            let (more,next_state,rev,devices,stats)=match pull_res{
                Ok(v)=>v,
                Err(e)=>{
                    if matches!(e,RelayError::Auth){
                        self.clear_fleet_cache();
                        self.clear_v21_otp_ram_cache();
                        let _=crate::offline_rescue::disable_rescue(&self.store);
                    }
                    return Err(err(e));
                }
            };
            let next_history=self.store.history_cursor().unwrap_or(prev_history);
            let next_archive=self.store.archive_cursor().unwrap_or_else(|_|prev_archive.clone());
            self.policy_rev=rev;
            if let Some(st)=stats{
                saw_any_stats=true;
                if let Some(modes)=st.get("delete_modes").and_then(Value::as_array){
                    self.server_supports_emergency_delete=modes.iter().any(|m|m.as_str()==Some("emergency"));
                }
                if let Some(modes)=st.get("force_return_modes").and_then(Value::as_array){
                    self.server_supports_immediate_force_return=modes.iter().any(|m|m.as_str()==Some("server_immediate"));
                }
                if let Some(modes)=st.get("asset_update_modes").and_then(Value::as_array){
                    saw_asset_modes=true;
                    next_safe=modes.iter().any(|m|m.as_str()==Some("safe_no_recall"));
                    next_dept=modes.iter().any(|m|m.as_str()==Some("department_loan_v1"));
                }
                if let Some(modes)=st.get("timed_lock_modes").and_then(Value::as_array){
                    saw_timed_lock_modes=true;
                    next_per_target_lock=modes.iter().any(|m|m.as_str()==Some("per_target_v1"));
                }
                if let Some(v2)=st.get("timed_lock_v2").and_then(Value::as_bool){
                    saw_timed_lock_v2=true;
                    next_timed_lock_v2=v2;
                }
                if let Some(loc)=st.get("locate_v1").and_then(Value::as_bool){
                    saw_locate_v1=true;
                    next_locate_v1=loc;
                }
                if let Some(conn_devs)=st.get("connectivity").and_then(|c|c.get("devices")).and_then(Value::as_array){
                    let local_now=now();
                    for cd in conn_devs{
                        let key=string(cd,"device_key");
                        if key.len()==64{
                            self.tracked_keys.insert(key.to_owned());
                            if let Some(online)=cd.get("online").and_then(Value::as_bool){
                                self.presence_tracker.sync_online(key,online,None,at_u64);
                            }
                            if let Some(sp_val)=cd.get("screen_presence"){
                                if let Some(sp)=ScreenPresence::from_wire(sp_val,local_now){
                                    self.screen_tracker.apply(key,sp);
                                }
                            }
                        }
                    }
                }
                self.stats=Some(st);
            }
            for d in &devices{
                self.reconcile_v21_otp_cache_for_device(d);
                if let Ok(applied)=self.projection.apply(d){if applied{changed=true;}}
                let key=string(d,"device_key");
                if key.len()==64{
                    if d.get("deleted").and_then(Value::as_bool)==Some(true){
                        self.tracked_keys.remove(key);
                        self.presence_tracker.remove(key);
                        self.screen_tracker.remove(key);
                    }else{
                        self.tracked_keys.insert(key.to_owned());
                        if let Some(online)=d.get("online").and_then(Value::as_bool){
                            let gen=d.get("connection_generation").and_then(Value::as_u64);
                            self.presence_tracker.sync_online(key,online,gen,at_u64);
                        }
                        if let Some(sp_val)=d.get("screen_presence"){
                            if let Some(sp)=ScreenPresence::from_wire(sp_val,now()){
                                self.screen_tracker.apply(key,sp);
                            }
                        }
                        if let Some(pct)=v2_contract::measured_battery(d){
                            let t=d.get("telemetry_v1");
                            let charging=t.and_then(|v|v.get("charging")).and_then(Value::as_bool).unwrap_or(false);
                            let b_rev=t.and_then(|v|v.get("battery_revision")).and_then(Value::as_u64).unwrap_or(1);
                            let gen=d.get("connection_generation").and_then(Value::as_u64).unwrap_or(0);
                            self.battery_tracker.apply(key,Battery{pct,charging,revision:b_rev,generation:gen});
                        }
                    }
                }
            }
            let advanced=sync_cursors_advanced(prev_state,next_state,prev_history,next_history,&prev_archive,&next_archive);
            if advanced{changed=true;}
            if !more{
                match self.relay.as_ref().ok_or("Chưa đăng nhập")?.pending_devices(){
                    Ok(p)=>{self.pending=p;self.discovery_available=true;}
                    Err(RelayError::Http(404))=>{self.pending.clear();self.discovery_available=false;}
                    Err(e)=>return Err(err(e))
                }
                self.apply_sync_capabilities(saw_any_stats,saw_asset_modes,next_safe,next_dept,saw_timed_lock_modes,next_per_target_lock,saw_timed_lock_v2,next_timed_lock_v2,saw_locate_v1,next_locate_v1);
                let stats_snap=self.stats.clone();
                self.apply_pack6_g4_capabilities(saw_any_stats,stats_snap.as_ref());
                self.state_ready=true;
                return Ok(changed);
            }
            if !advanced{return Err("Con trỏ đồng bộ không tiến; dừng để tránh lặp vô hạn".into());}
            prev_state=next_state;
            prev_history=next_history;
            prev_archive=next_archive;
        }
        Err("Còn dữ liệu đang chờ; đồng bộ tiếp".into())
    }
    fn last_apk_job(&self,name:&str)->Option<String>{
        if !name.eq_ignore_ascii_case("tamnv2"){return None;}
        self.store.setting("owner_apk_last_job_v1").ok().flatten().and_then(|v|String::from_utf8(v).ok()).filter(|id|valid_apk_job_id(id))
    }
    fn owner_proof(&self,proof:&str)->Result<RelayClient,String>{
        // PACK3 R3 (B.1): OWNER business operations accept ONLY 6-digit SUPRA OTP PDA or OTP EXE;
        // NEVER fall back to Email OTP login_privileged.
        let p=proof.trim();
        if p.len()==6&&p.bytes().all(|b|b.is_ascii_digit()){
            self.relay()?.business_step_up(p).map_err(err)
        }else{
            Err("Chỉ chấp nhận mã SUPRA OTP PDA hoặc OTP EXE (6 chữ số) cho thao tác nghiệp vụ.".into())
        }
    }
    fn apk_client(&mut self,proof:&str)->Result<&RelayClient,String>{
        self.relay()?;
        let saved=crate::vault::remembered_session(&self.store)?.ok_or("Cần phiên OWNER")?;
        if !string(&saved,"username").eq_ignore_ascii_case("tamnv2"){return Err("Chỉ OWNER có quyền phân phối APK".into())}
        if !proof.is_empty(){
            let client=self.owner_proof(proof)?;
            if let Err(e)=client.register(&self.store){
                if let Some(f)=client.take_service_fault(){self.note_service_fault(f);}
                client.logout();
                return Err(err(e));
            }
            if let Some(old)=self.apk_session.replace(client){
                if let Some(f)=old.take_service_fault(){self.note_service_fault(f);}
                old.logout();
            }
        }
        self.apk_session.as_ref().filter(|c|c.session_valid()).ok_or("Nhập OTP OWNER mới".into())
    }
    fn owner_name(&self)->Result<String,String>{
        let saved=crate::vault::remembered_session(&self.store)?.ok_or("Cần phiên OWNER")?;
        let name=string(&saved,"username").to_owned();
        if !name.eq_ignore_ascii_case("tamnv2"){return Err("Chỉ OWNER (tamnv2) được thực hiện thao tác này".into());}
        Ok(name)
    }
    fn send_code(&mut self,name:&str,resend:bool,out:&mut Update)->Result<String,String>{
        let login=name.trim();
        if login.is_empty()||login.len()>64||!login.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'_'|b'-')){return Err("Tên tài khoản không hợp lệ".into());}
        let result=if resend{RelayClient::resend_code(login)}else{RelayClient::request_code(login)};
        match result{
            Ok(body)=>{
                if body.get("status").and_then(Value::as_str)!=Some("code_sent"){return Err("Service chưa xác nhận gửi mã".into());}
                let delivery=delivery_view(&body);out.auth_delivery=Some(delivery.clone());
                let cooldown=delivery.get("cooldown_seconds").and_then(Value::as_u64).unwrap_or(60);
                let channel=match delivery.get("channel").and_then(Value::as_str){Some("cloudflare_email")|Some("gmail")|Some("email")=>"email",Some("totp")=>"ứng dụng xác thực",_=>"kênh đã đăng ký"};
                Ok(format!("Đã gửi mã tới {channel}; có thể gửi lại sau {cooldown} giây"))
            }
            Err(RelayError::AuthDetail("PRIVILEGED_CODE_COOLDOWN",retry,correlation))=>{
                out.auth_delivery=Some(serde_json::json!({"error":"ISSUE_COOLDOWN","cooldown_seconds":retry,"retry_after_seconds":retry,"correlation_id":correlation}));
                Err(format!("Đã gửi mã gần đây; thử lại sau {retry} giây"))
            }
            Err(RelayError::AuthDetail("PRIVILEGED_CODE_EMAIL_FAILED",_,correlation))=>{
                out.auth_delivery=Some(serde_json::json!({"error":"PRIVILEGED_CODE_EMAIL_FAILED","delivery_status":"failed","correlation_id":correlation}));
                Err("Không gửi được email OTP; thử lại sau".into())
            }
            Err(e)=>Err(format!("Gửi mã: {}",err(e))),
        }
    }
    fn forced_operation(&mut self,operation:&str,device:&str,revision:i64,reason:&str,extra:&str)->Result<Value,String>{
        if !valid_device_key(device){return Err("Thiếu PDA hợp lệ".into());}
        if revision<0{return Err("Revision PDA không hợp lệ; đồng bộ lại".into());}
        let reason=valid_reason(reason)?;
        let fp=format!("{operation}|{device}|{revision}|{reason}|{extra}");
        let key=match self.forced_pending.as_ref(){Some((f,k)) if f==&fp=>k.clone(),_=>{let k=uuid::Uuid::new_v4().to_string();self.forced_pending=Some((fp.clone(),k.clone()));k}};
        let relay=self.relay.as_ref().ok_or("Cần đăng nhập quản trị online")?;
        let result=match operation{
            "force-return"=>relay.force_return(device,revision,&reason,&key),
            "force-recall"=>relay.force_recall(device,revision,&reason,&key),
            "soft-delete"=>relay.soft_delete(device,revision,&reason,&key),
            "launcher-revoke"=>{
                let (serial,model)=split_extra(extra)?;
                relay.launcher_revoke(device,&serial,&model,revision,&reason,&key)
            }
            "launcher-handover"=>{
                let (serial,model,to_actor)=split_handover(extra)?;
                relay.launcher_handover(device,&serial,&model,&to_actor,revision,&reason,&key)
            }
            _=>return Err("Thao tác không được hỗ trợ".into()),
        };
        if result.is_ok()||!matches!(&result,Err(RelayError::Transport)){self.forced_pending=None;}
        result.map_err(err)
    }
    fn with_offline_secret<T>(&self, run:impl FnOnce()->Result<T,String>)->Result<T,String>{
        self.gate.run_if_unlocked(||{
            if !self.relay.as_ref().is_some_and(RelayClient::session_valid){
                return Err("Cần phiên quản trị đã xác thực".into());
            }
            run()
        }).map_err(|_|"Phiên đang khóa — chưa thể thao tác khóa Offline OTP")?
    }
    fn begin_otp_pairing(&self,key:&str,enroll:impl FnOnce(&str)->Result<Value,String>)->Result<(),String>{
        let permit=self.gate.authorize(OpClass::NewCommand).map_err(|_|"Phiên đang khóa")?;
        let digest=self.with_offline_secret(||device_secret::prepare_pairing(&self.store,key))?;
        let reply=permit.commit(&self.gate,OpClass::NewCommand,||enroll(&digest))
            .map_err(|_|"Phiên vừa khóa, hãy mở lại mã ghép nối")??;
        if string(&reply,"device_key")!=key{return Err("Relay chưa xác nhận đúng PDA ghép nối".into());}
        self.with_offline_secret(||{
            let mut display=self.pairing_display.0.lock().unwrap_or_else(|e|e.into_inner());
            if display.0!=key{return Err("Hộp thoại đã đóng. Mở lại để tiếp tục ghép nối PDA.".into());}
            display.1=Some(device_secret::pairing_code(&self.store,key)?);
            Ok(())
        })
    }
    fn action(&mut self,cmd:Cmd,out:&mut Update)->Result<String,String>{
        let cmd=match cmd{
            Cmd::Tracked{op_id,session_gen,cmd}=>{
                out.completed_op_id=Some(op_id);
                out.op_session_gen=Some(session_gen);
                *cmd
            }
            other=>other,
        };
        let cmd=match cmd{
            Cmd::Guarded(permit,inner)=>{
                if permit.commit(&self.gate,OpClass::NewCommand,||()).is_err(){
                    return Err("Đã hủy lệnh vì phiên vừa bị khóa".into());
                }
                *inner
            }
            other=>{
                if other.is_mutation()&&self.gate.authorize(OpClass::NewCommand).is_err(){
                    return Err("Phiên đang khóa — từ chối lệnh mới".into());
                }
                other
            }
        };
        // S7: Strict Worker allowlist when in cold-start Offline OTP Rescue mode (no RelayClient, no authenticated/state_ready)
        if self.rescue_session.is_some()&&self.relay.is_none(){
            if !matches!(&cmd,Cmd::RescueIssueOtp{..}|Cmd::RescueClose|Cmd::Login(..)|Cmd::ResumeOtp(..)|Cmd::Resume|Cmd::Logout|Cmd::Exit){
                return Err("Chế độ Cứu hộ Offline OTP chỉ cho phép cấp mã EXIT_SESSION / ADMIN cho PDA đã lưu.".into());
            }
        }
        if self.service_unreachable&&cmd.requires_service(){
            return Err("Không kết nối được dịch vụ — thao tác đã bị chặn; vui lòng chờ hoặc bấm Làm mới dữ liệu để kết nối lại.".into());
        }
        if !self.state_ready&&!matches!(&cmd,Cmd::History(..)|Cmd::Login(..)|Cmd::Resume|Cmd::ResumeOtp(..)|Cmd::RequestCode(..)|Cmd::ResendCode(..)|Cmd::Logout|Cmd::Sync|Cmd::RefreshState|Cmd::RealtimeWake|Cmd::SendManagerLogsNow|Cmd::WsConnected|Cmd::WsLost|Cmd::WsEvent(..)|Cmd::PresenceSweep|Cmd::V2PollCommands|Cmd::OfflineExitOtp{..}|Cmd::V21OtpIssue{..}|Cmd::RescueEnter{..}|Cmd::RescueIssueOtp{..}|Cmd::RescueClose|Cmd::LauncherStatus(..)|Cmd::LauncherVerify(..)|Cmd::LauncherReset(..)|Cmd::Exit){return Err("Đã xác thực nhưng chưa xác minh trạng thái PDA; vui lòng đồng bộ".into());}
        let is_totp=matches!(&cmd,Cmd::ResumeOtp(..));
        match cmd{
            Cmd::Tracked{..}|Cmd::Guarded(..)=>unreachable!(),
            Cmd::WsConnected|Cmd::WsLost|Cmd::WsEvent(..)=>Ok(String::new()),
            Cmd::PresenceSweep=>{
                if !self.service_unreachable{
                    if let Some(relay)=self.relay.as_ref().filter(|r|r.session_valid()){
                        let _=relay.sweep();
                    }
                }
                let _=self.presence_tracker.sweep(now_u64());
                out.live_presence=Some(self.snapshot_presence());
                Ok(String::new())
            }
            Cmd::V2PollCommands=>{
                let open=self.command_tracker.open_ids();
                if open.is_empty(){return Ok(String::new());}
                let relay=self.relay.as_ref().ok_or("Cần đăng nhập quản trị online")?;
                let client=V2Client::new(relay);
                for id in open{let _=client.poll_command(&mut self.command_tracker,&id);}
                out.live_commands=Some(self.snapshot_commands());
                Ok(String::new())
            }
            Cmd::V2SecurityLock(device_key,reason)=>{
                let relay=self.relay()?;
                let idem=format!("seclock-{}",uuid::Uuid::new_v4());
                let view=V2Client::new(relay).security_lock(&device_key,&reason,&idem).map_err(v2_err)?;
                self.track_command(view);
                out.live_commands=Some(self.snapshot_commands());
                self.sync()?;out.rows=Some(self.devices()?);
                Ok("Đã gửi lệnh Khóa bảo mật (SECURITY_LOCK)".into())
            }
            Cmd::V2LockDevice(device_key,reason,session,revision)=>{
                let relay=self.relay()?;
                let idem=format!("lock-{}",uuid::Uuid::new_v4());
                let view=V2Client::new(relay).lock_device(&device_key,&reason,&session,revision,&idem).map_err(v2_err)?;
                self.track_command(view);
                out.live_commands=Some(self.snapshot_commands());
                self.sync()?;out.rows=Some(self.devices()?);
                Ok("Đã gửi lệnh Khóa thiết bị".into())
            }
            Cmd::V2RecallLoan(device_key,reason,session,revision)=>{
                let relay=self.relay()?;
                let idem=format!("recall-{}",uuid::Uuid::new_v4());
                let view=V2Client::new(relay).recall_loan(&device_key,&reason,&session,revision,&idem).map_err(v2_err)?;
                self.track_command(view);
                out.live_commands=Some(self.snapshot_commands());
                self.sync()?;out.rows=Some(self.devices()?);
                Ok("Đã gửi lệnh Thu hồi MNV (RECALL_LOAN)".into())
            }
            Cmd::V2Unlock(keys)=>{
                self.execute_timed_lock(keys,0,out)
            }
            Cmd::V2ReassignRevokeLock{from,to,reason,from_rev,to_rev}=>{
                let relay=self.relay()?;
                let idem=format!("reassign-{}",uuid::Uuid::new_v4());
                let reply=V2Client::new(relay).reassign_revoke_lock(&from,&to,&reason,&idem,from_rev,to_rev).map_err(v2_err)?;
                if let Some(view)=reply.get("command").and_then(CommandView::parse){
                    self.track_command(view);
                    out.live_commands=Some(self.snapshot_commands());
                }
                self.sync()?;out.rows=Some(self.devices()?);
                Ok("Đã chuyển máy cưỡng chế và gửi lệnh Thu hồi + Khóa (REASSIGN_REVOKE_LOCK)".into())
            }
            Cmd::V2Batch{op,keys,extra}=>{
                if op=="recall"&&extra.get("reason").and_then(Value::as_str).map(str::trim).unwrap_or("").is_empty(){
                    return Err("Cần nhập lý do khi thu hồi hàng loạt (RECALL_LOAN)".into());
                }
                let relay=self.relay()?;
                let reply=V2Client::new(relay).batch(&op,&keys,extra).map_err(v2_err)?;
                let (commands,success_count,failure_count)=parse_batch_reply(&reply,keys.len());
                if !commands.is_empty(){
                    for view in commands{self.track_command(view);}
                    out.live_commands=Some(self.snapshot_commands());
                }
                self.sync()?;out.rows=Some(self.devices()?);
                if failure_count>0{
                    return Err(format!("Thao tác hàng loạt ({op}): thành công {success_count}/{}, thất bại {failure_count} PDA",keys.len()));
                }
                Ok(format!("Đã gửi thao tác hàng loạt ({op}) cho {} PDA",keys.len()))
            }
            Cmd::V2UpdateCondition{key,serial,revision,condition,code}=>{
                let relay=self.relay()?;
                V2Client::new(relay).update_condition(&key,&serial,revision,condition,code.as_str()).map_err(v2_err)?;
                self.sync()?;out.rows=Some(self.devices()?);
                Ok(format!("Đã cập nhật tình trạng máy: {}",condition.label()))
            }
            Cmd::V2AssetUpdate(req)=>{
                let is_manual=req.device_key.as_deref().map_or(true,str::is_empty);
                let needs_safe_no_recall=req.allow_loan_recall==Some(false)
                    &&!is_manual
                    &&(req.asset_state==Some(v2_contract::AssetState::DamagedAtDc)
                        ||req.physical_state.as_deref()==Some("DAMAGED"));
                if needs_safe_no_recall{
                    match self.server_supports_safe_asset_update{
                        ServerCapability::Supported=>{}
                        ServerCapability::Unverified=>{
                            let msg="Chưa xác minh được khả năng máy chủ do đồng bộ chưa hoàn tất — vui lòng đồng bộ lại rồi thử lại.".to_owned();
                            out.op_outcome=Some(supra_pda_manager_core::command_queue::OpOutcome::Failed);
                            out.asset_update_result=Some(Err((false,msg.clone())));
                            return Err(msg);
                        }
                        ServerCapability::Unsupported=>{
                            let msg="Máy chủ chưa hỗ trợ chế độ bảo vệ phiên mượn khi cập nhật Hư hỏng tại DC.".to_owned();
                            out.op_outcome=Some(supra_pda_manager_core::command_queue::OpOutcome::Failed);
                            out.asset_update_result=Some(Err((false,msg.clone())));
                            return Err(msg);
                        }
                    }
                }
                if req.asset_state==Some(v2_contract::AssetState::LentOut){
                    match self.server_supports_department_loan{
                        ServerCapability::Supported=>{}
                        ServerCapability::Unverified=>{
                            let msg="Chưa xác minh được khả năng máy chủ cho Bộ phận khác mượn do đồng bộ chưa hoàn tất — vui lòng đồng bộ lại rồi thử lại.".to_owned();
                            out.op_outcome=Some(supra_pda_manager_core::command_queue::OpOutcome::Failed);
                            out.asset_update_result=Some(Err((false,msg.clone())));
                            return Err(msg);
                        }
                        ServerCapability::Unsupported=>{
                            let msg="Máy chủ chưa hỗ trợ chuyển sang Bộ phận khác mượn (department_loan_v1).".to_owned();
                            out.op_outcome=Some(supra_pda_manager_core::command_queue::OpOutcome::Failed);
                            out.asset_update_result=Some(Err((false,msg.clone())));
                            return Err(msg);
                        }
                    }
                }
                let relay=self.relay()?;
                match V2Client::new(relay).asset_update(&req){
                    Ok(resp)=>{
                        let mut refresh_failed=false;
                        if self.sync().is_err(){
                            refresh_failed=true;
                        }else{
                            out.rows=self.devices().ok();
                            if is_manual{
                                if let Ok(list)=self.relay()?.manual_assets(){out.manual_assets=Some(list);}
                            }
                        }
                        out.op_refresh_failed=refresh_failed;
                        out.op_outcome=Some(if refresh_failed{
                            supra_pda_manager_core::command_queue::OpOutcome::SavedRefreshFailed
                        }else{
                            supra_pda_manager_core::command_queue::OpOutcome::Succeeded
                        });
                        let msg=if refresh_failed{
                            format!("Máy chủ đã lưu ({} • {}), nhưng làm mới dữ liệu lỗi — bấm Làm mới.",resp.asset_state.label(),resp.exterior.label())
                        }else{
                            format!("Đã cập nhật tài sản: {} • {}",resp.asset_state.label(),resp.exterior.label())
                        };
                        out.asset_update_result=Some(Ok(resp));
                        Ok(msg)
                    }
                    Err(ApiError::RevisionConflict(msg))=>{
                        out.asset_update_result=Some(Err((true,msg.clone())));
                        Err(msg)
                    }
                    Err(e)=>{
                        let msg=v2_err(e);
                        out.asset_update_result=Some(Err((false,msg.clone())));
                        Err(msg)
                    }
                }
            }
            Cmd::V2AssetUpdateBatch(items)=>{
                let relay=self.relay()?;
                let client=V2Client::new(relay);
                let mut results=Vec::with_capacity(items.len());
                let mut any_manual=false;
                for item in items{
                    if item.is_manual{any_manual=true;}
                    let needs_safe_no_recall=item.request.allow_loan_recall==Some(false)
                        &&!item.is_manual
                        &&(item.request.asset_state==Some(v2_contract::AssetState::DamagedAtDc)
                            ||item.request.physical_state.as_deref()==Some("DAMAGED"));
                    if needs_safe_no_recall&&self.server_supports_safe_asset_update!=ServerCapability::Supported{
                        let msg=match self.server_supports_safe_asset_update{
                            ServerCapability::Unverified=>"Chưa xác minh được khả năng máy chủ do đồng bộ chưa hoàn tất — vui lòng đồng bộ lại rồi thử lại.",
                            _=>"Máy chủ chưa hỗ trợ chế độ bảo vệ phiên mượn khi cập nhật Hư hỏng tại DC.",
                        };
                        results.push(AssetBatchItemResult{
                            target:item,
                            outcome:AssetBatchItemOutcome::Failed,
                            message:msg.into(),
                            new_revision:None,
                        });
                        continue;
                    }
                    if item.request.asset_state==Some(v2_contract::AssetState::LentOut)&&self.server_supports_department_loan!=ServerCapability::Supported{
                        let msg=match self.server_supports_department_loan{
                            ServerCapability::Unverified=>"Chưa xác minh được khả năng máy chủ cho Bộ phận khác mượn do đồng bộ chưa hoàn tất — vui lòng đồng bộ lại rồi thử lại.",
                            _=>"Máy chủ chưa hỗ trợ chuyển sang Bộ phận khác mượn (department_loan_v1).",
                        };
                        results.push(AssetBatchItemResult{
                            target:item,
                            outcome:AssetBatchItemOutcome::Failed,
                            message:msg.into(),
                            new_revision:None,
                        });
                        continue;
                    }
                    let res=match client.asset_update(&item.request){
                        Ok(resp)=>AssetBatchItemResult{
                            target:item,
                            outcome:AssetBatchItemOutcome::Succeeded,
                            message:format!("Đã lưu (rev {})",resp.asset_revision),
                            new_revision:Some(resp.asset_revision),
                        },
                        Err(ApiError::RevisionConflict(msg))=>AssetBatchItemResult{
                            target:item,
                            outcome:AssetBatchItemOutcome::Conflict,
                            message:msg,
                            new_revision:None,
                        },
                        Err(ApiError::Transport)=>AssetBatchItemResult{
                            target:item,
                            outcome:AssetBatchItemOutcome::UnknownTimeout,
                            message:"Mất kết nối — thử lại an toàn bằng cùng mã yêu cầu".into(),
                            new_revision:None,
                        },
                        Err(e)=>AssetBatchItemResult{
                            target:item,
                            outcome:AssetBatchItemOutcome::Failed,
                            message:v2_err(e),
                            new_revision:None,
                        },
                    };
                    results.push(res);
                }
                let mut report=AssetBatchReport{results,refresh_failed:false};
                if self.sync().is_err(){
                    report.refresh_failed=true;
                }else{
                    out.rows=self.devices().ok();
                    if any_manual{
                        if let Ok(list)=self.relay()?.manual_assets(){out.manual_assets=Some(list);}
                    }
                }
                let (ok,conflict,failed,unknown)=report.counts();
                out.op_refresh_failed=report.refresh_failed;
                let outcome=if ok==0{
                    supra_pda_manager_core::command_queue::OpOutcome::Failed
                }else if conflict>0||failed>0||unknown>0{
                    supra_pda_manager_core::command_queue::OpOutcome::Partial
                }else if report.refresh_failed{
                    supra_pda_manager_core::command_queue::OpOutcome::SavedRefreshFailed
                }else{
                    supra_pda_manager_core::command_queue::OpOutcome::Succeeded
                };
                out.op_outcome=Some(outcome);
                let summary=if conflict==0&&failed==0&&unknown==0{
                    if report.refresh_failed{
                        format!("Đã lưu {ok}/{} tài sản, nhưng làm mới dữ liệu lỗi",report.results.len())
                    }else{
                        format!("Đã cập nhật {ok}/{} tài sản",report.results.len())
                    }
                }else{
                    format!("Cập nhật tài sản: {ok} xong, {conflict} xung đột, {failed} lỗi, {unknown} chưa rõ")
                };
                out.asset_batch_report=Some(report);
                if ok>0{Ok(summary)}else{Err(summary)}
            }
            Cmd::V21OtpIssue{device_key,serial,challenge_4,purpose}=>{
                let ch=challenge_4.trim().to_owned();
                if ch.len()!=4||!ch.bytes().all(|b|b.is_ascii_digit()){
                    return Err("Mã thử thách phải gồm đúng 4 chữ số (giữ nguyên số 0 ở đầu).".into());
                }
                if !valid_device_key(&device_key){
                    return Err("Thiếu thiết bị PDA hợp lệ.".into());
                }
                let mut fetched_to_cache:Option<(String,String,u64,Zeroizing<[u8;32]>)>=None;
                let mut erase_revoked_cache=false;
                let base_url=supra_pda_manager_core::relay::selected_base_url();
                let operator=self.operator.clone();
                let synced_row=self.devices().ok().and_then(|rows|{
                    rows.into_iter().find(|r|string(r,"device_key")==device_key&&r.get("pending").and_then(Value::as_bool)!=Some(true))
                });
                let synced_serial=synced_row.as_ref().map(|r|string(r,"serial").trim().to_owned()).filter(|s|!s.is_empty());
                let synced_otp_state=synced_row.as_ref().map(|r|string(r,"otp_key_state").trim().to_ascii_uppercase()).unwrap_or_default();
                let synced_otp_ver=synced_row.as_ref().and_then(|r|r.get("otp_key_version").and_then(Value::as_u64)).unwrap_or(0);
                let confirmed_legacy_no_rec4p=synced_row.is_some()
                    &&synced_otp_ver==0
                    &&synced_otp_state=="NONE"
                    &&self.state_ready;
                let effective_input_serial=if !serial.trim().is_empty(){serial.trim().to_owned()}else{synced_serial.clone().unwrap_or_default()};
                let outcome:Result<V21OtpOutcome,String>=self.gate.run_if_unlocked(||{
                    if !self.relay.as_ref().is_some_and(RelayClient::session_valid){
                        return Err("Cần phiên quản trị đã xác thực để cấp Offline OTP.".to_owned());
                    }
                    let online_attempt=if self.service_unreachable{None}else{self.relay().ok().map(|relay|{
                        let req=v2_contract::OtpProvisionRequest{
                            device_key:Some(device_key.clone()),
                            serial:if effective_input_serial.is_empty(){None}else{Some(effective_input_serial.clone())},
                            action:None,
                            otp_key_version:None,
                            reason:None,
                            request_id:None,
                        };
                        V2Client::new(relay).otp_provision(&req)
                    })};
                    let use_offline_rec4p=|transient_note:&'static str|->Result<V21OtpOutcome,String>{
                        if synced_row.as_ref().is_some_and(|r|r.get("reapproval_pending").and_then(Value::as_bool)==Some(true)){
                            return Err("Thiết bị đang chờ duyệt lại — không thể cấp mã ngoại tuyến.".to_owned());
                        }
                        if synced_otp_state=="REVOKED"{
                            return Err("Khóa OTP riêng của thiết bị đã bị thu hồi — không thể cấp mã ngoại tuyến.".to_owned());
                        }
                        if synced_otp_state=="PENDING"||synced_otp_state=="PROVISIONED"{
                            return Err("Khóa OTP riêng của thiết bị chưa được PDA xác nhận — không thể cấp mã ngoại tuyến.".to_owned());
                        }
                        if synced_otp_state=="ACTIVE"&&synced_otp_ver>0{
                            if let Some((cached_serial,ver,key_bytes))=self.cached_device_otp_keys.get(&device_key){
                                let eff_serial=if !cached_serial.is_empty(){cached_serial.as_str()}else{effective_input_serial.as_str()};
                                if *ver==synced_otp_ver&&!eff_serial.is_empty(){
                                    let code=supra_pda_manager_core::offline_otp::v22_recovery_4to6_purpose(
                                        key_bytes,
                                        purpose,
                                        &device_key,
                                        eff_serial,
                                        *ver,
                                        &ch,
                                    ).map_err(|_|"Không tạo được mã OTP ngoại tuyến cho thiết bị này.".to_owned())?;
                                    return Ok(V21OtpOutcome{
                                        device_key:device_key.clone(),
                                        serial:eff_serial.to_owned(),
                                        challenge_4:ch.clone(),
                                        purpose:Some(purpose),
                                        code:Some(Zeroizing::new(code)),
                                        mode_label:purpose.label(),
                                        state_label:transient_note,
                                        key_version:Some(*ver),
                                        used_legacy_fallback:false,
                                        message:format!("Đã tạo mã OTP ngoại tuyến 6 số ({}) từ khóa riêng đã đồng bộ (#{ver}).",purpose.label()),
                                    });
                                }
                            }
                            if !operator.is_empty(){
                                let exp_ser=if !effective_input_serial.is_empty(){Some(effective_input_serial.as_str())}else{None};
                                match device_secret::load_v21_otp_key(&self.store,&base_url,&operator,&device_key,exp_ser,Some(synced_otp_ver)){
                                    Ok(Some(rec))=>{
                                        let code=supra_pda_manager_core::offline_otp::v22_recovery_4to6_purpose(
                                            &rec.secret,
                                            purpose,
                                            &device_key,
                                            &rec.serial,
                                            rec.otp_key_version,
                                            &ch,
                                        ).map_err(|_|"Không tạo được mã OTP ngoại tuyến từ khóa đã lưu.".to_owned())?;
                                        return Ok(V21OtpOutcome{
                                            device_key:device_key.clone(),
                                            serial:rec.serial,
                                            challenge_4:ch.clone(),
                                            purpose:Some(purpose),
                                            code:Some(Zeroizing::new(code)),
                                            mode_label:purpose.label(),
                                            state_label:transient_note,
                                            key_version:Some(rec.otp_key_version),
                                            used_legacy_fallback:false,
                                            message:format!("Đã tạo mã OTP ngoại tuyến 6 số ({}) từ khóa riêng DPAPI (#{}).",purpose.label(),rec.otp_key_version),
                                        });
                                    }
                                    Err(e)=>{
                                        return Err(format!("Khóa REC4P cục bộ bị lỗi ({e}) — không tự hạ sang khóa chung."));
                                    }
                                    Ok(None)=>{}
                                }
                            }
                        }
                        if purpose==supra_pda_manager_core::offline_otp::OtpPurpose::Admin&&confirmed_legacy_no_rec4p{
                            let fallback_code=self.compute_legacy_otp_fallback(&device_key,&ch)?;
                            return Ok(V21OtpOutcome{
                                device_key:device_key.clone(),
                                serial:effective_input_serial.clone(),
                                challenge_4:ch.clone(),
                                purpose:Some(purpose),
                                code:Some(Zeroizing::new(fallback_code)),
                                mode_label:"Quản trị (tương thích thiết bị cũ)",
                                state_label:"Thiết bị đời cũ (chưa có REC4P)",
                                key_version:None,
                                used_legacy_fallback:true,
                                message:"Thiết bị đời cũ đã xác nhận chưa dùng khóa riêng REC4P — đã cấp mã khôi phục quản trị tương thích.".into(),
                            });
                        }
                        Err("Không lấy được khóa OTP từ máy chủ và chưa có khóa REC4P ACTIVE hợp lệ đã lưu cục bộ cho thiết bị này. Không tự hạ sang khóa chung để tránh cấp mã sai.".to_owned())
                    };
                    match online_attempt{
                        Some(Ok(v2_contract::OtpProvisionResult::ActiveKey(key)))=>{
                            let effective_serial=if !key.serial.trim().is_empty(){key.serial.clone()}else{effective_input_serial.clone()};
                            let ver=key.otp_key_version;
                            let st_label=crate::gui::model::otp_key_state_label(key.state);
                            let computed=supra_pda_manager_core::offline_otp::v22_recovery_4to6_purpose(
                                key.key_bytes(),
                                purpose,
                                &key.device_key,
                                &effective_serial,
                                ver,
                                &ch,
                            );
                            fetched_to_cache=Some((key.device_key.clone(),effective_serial.clone(),ver,Zeroizing::new(*key.key_bytes())));
                            drop(key);
                            let code=computed.map_err(|_|"Không tạo được mã OTP cho thiết bị này; vui lòng kiểm tra số serial và mã thử thách.".to_owned())?;
                            Ok(V21OtpOutcome{
                                device_key:device_key.clone(),
                                serial:effective_serial,
                                challenge_4:ch.clone(),
                                purpose:Some(purpose),
                                code:Some(Zeroizing::new(code)),
                                mode_label:purpose.label(),
                                state_label:st_label,
                                key_version:Some(ver),
                                used_legacy_fallback:false,
                                message:format!("Đã tạo mã OTP 6 số ({}) (khóa #{ver}).",purpose.label()),
                            })
                        }
                        Some(Ok(v2_contract::OtpProvisionResult::Pending{..}))=>{
                            Err("Khóa OTP riêng của thiết bị chưa được PDA xác nhận (PENDING) — không thể cấp mã và không hạ sang khóa chung.".into())
                        }
                        Some(Ok(v2_contract::OtpProvisionResult::Revoked{..}))=>{
                            erase_revoked_cache=true;
                            Err("Khóa OTP riêng của thiết bị đã bị thu hồi (REVOKED) — cần cấp lại khóa trước khi tạo mã.".into())
                        }
                        None | Some(Err(ApiError::Transport))=>{
                            use_offline_rec4p("Ngoại tuyến (khóa riêng đã lưu)")
                        }
                        Some(Err(ApiError::TransientServer(_)))=>{
                            use_offline_rec4p("Máy chủ tạm gián đoạn (khóa riêng đã lưu)")
                        }
                        Some(Err(ApiError::Auth))=>{
                            Err("Phiên đăng nhập hết hạn hoặc không đủ quyền cấp Offline OTP — vui lòng đăng nhập lại.".into())
                        }
                        Some(Err(ApiError::NotSupported))=>{
                            if purpose==supra_pda_manager_core::offline_otp::OtpPurpose::Admin&&confirmed_legacy_no_rec4p{
                                let fallback_code=self.compute_legacy_otp_fallback(&device_key,&ch)?;
                                Ok(V21OtpOutcome{
                                    device_key:device_key.clone(),
                                    serial:effective_input_serial.clone(),
                                    challenge_4:ch.clone(),
                                    purpose:Some(purpose),
                                    code:Some(Zeroizing::new(fallback_code)),
                                    mode_label:"Quản trị (tương thích thiết bị cũ)",
                                    state_label:"Thiết bị đời cũ (chưa có REC4P)",
                                    key_version:None,
                                    used_legacy_fallback:true,
                                    message:"Thiết bị đời cũ chưa hỗ trợ khóa riêng REC4P — đã cấp mã khôi phục quản trị tương thích.".into(),
                                })
                            }else{
                                Err("Thiết bị chưa kích hoạt khóa OTP riêng — không thể cấp mã bằng khóa chung.".into())
                            }
                        }
                        Some(Err(e))=>{
                            Err(format!("Không thể cấp Offline OTP: {} (không tự hạ sang khóa chung).",v2_err(e)))
                        }
                    }
                }).map_err(|_|{
                    self.clear_v21_otp_ram_cache();
                    "Phiên đang khóa — không thể cấp mã mở khóa".to_owned()
                })?;
                if erase_revoked_cache{
                    self.cached_device_otp_keys.remove(&device_key);
                    if !operator.is_empty(){
                        let _=device_secret::erase_v21_otp_key(&self.store,&base_url,&operator,&device_key);
                    }
                }
                let mut dpapi_save_failed=false;
                if let Some((dk,ser,ver,kb))=fetched_to_cache{
                    if !operator.is_empty(){
                        if device_secret::save_v21_otp_key(&self.store,&base_url,&operator,&dk,&ser,ver,&kb,now_u64()).is_err(){
                            dpapi_save_failed=true;
                        }
                    }else{
                        dpapi_save_failed=true;
                    }
                    self.cached_device_otp_keys.insert(dk,(ser,ver,kb));
                }
                let mut outcome=outcome?;
                if dpapi_save_failed{
                    outcome.message.push_str(" (Cảnh báo: không lưu được khóa DPAPI cục bộ — chưa sẵn sàng cấp ngoại tuyến sau khi khởi động lại)");
                }
                // Never include the OTP digits or challenge in toast/status/log!
                let msg=outcome.message.clone();
                out.v21_otp_outcome=Some(outcome);
                Ok(msg)
            }
            Cmd::V21OtpProvision{device_key,serial,action,reason}=>{
                if matches!(action,v2_contract::OtpProvisionAction::Revoke|v2_contract::OtpProvisionAction::Rotate){
                    self.cached_device_otp_keys.remove(&device_key);
                    if !self.operator.is_empty(){
                        let base_url=supra_pda_manager_core::relay::selected_base_url();
                        let _=device_secret::erase_v21_otp_key(&self.store,&base_url,&self.operator,&device_key);
                    }
                }
                let outcome:V21OtpOutcome=self.gate.run_if_unlocked(||->Result<V21OtpOutcome,String>{
                    let relay=self.relay()?;
                    let req=v2_contract::OtpProvisionRequest{
                        device_key:Some(device_key.clone()),
                        serial:if serial.trim().is_empty(){None}else{Some(serial.trim().to_owned())},
                        action:Some(action),
                        otp_key_version:None,
                        reason:if reason.trim().is_empty(){None}else{Some(reason.trim().to_owned())},
                        request_id:Some(uuid::Uuid::new_v4().to_string()),
                    };
                    match V2Client::new(relay).otp_provision(&req).map_err(v2_err)?{
                        v2_contract::OtpProvisionResult::ActiveKey(key)=>{
                            let ver=key.otp_key_version;
                            let st_label=crate::gui::model::otp_key_state_label(key.state);
                            drop(key);
                            Ok(V21OtpOutcome{
                                device_key:device_key.clone(),
                                serial:serial.clone(),
                                challenge_4:String::new(),
                                purpose:None,
                                code:None,
                                mode_label:"Khóa tự động riêng theo thiết bị",
                                state_label:st_label,
                                key_version:Some(ver),
                                used_legacy_fallback:false,
                                message:format!("Khóa riêng của thiết bị đang hoạt động (phiên bản #{ver})."),
                            })
                        }
                        v2_contract::OtpProvisionResult::Pending{otp_key_version,state,..}=>{
                            let st_label=crate::gui::model::otp_key_state_label(state);
                            let action_msg=match action{
                                v2_contract::OtpProvisionAction::Prepare=>format!("Đã chuẩn bị khóa mới (phiên bản #{otp_key_version}); thiết bị sẽ tự nhận ở lần đồng bộ tiếp theo."),
                                v2_contract::OtpProvisionAction::Rotate=>format!("Đã tạo lệnh xoay khóa mới (phiên bản #{otp_key_version}); chờ thiết bị xác nhận."),
                                v2_contract::OtpProvisionAction::Revoke=>"Đã gửi yêu cầu thu hồi khóa.".into(),
                            };
                            Ok(V21OtpOutcome{
                                device_key:device_key.clone(),
                                serial:serial.clone(),
                                challenge_4:String::new(),
                                purpose:None,
                                code:None,
                                mode_label:"Khóa tự động riêng theo thiết bị",
                                state_label:st_label,
                                key_version:Some(otp_key_version),
                                used_legacy_fallback:false,
                                message:action_msg,
                            })
                        }
                        v2_contract::OtpProvisionResult::Revoked{..}=>{
                            Ok(V21OtpOutcome{
                                device_key:device_key.clone(),
                                serial:serial.clone(),
                                challenge_4:String::new(),
                                purpose:None,
                                code:None,
                                mode_label:"Khóa tự động riêng theo thiết bị",
                                state_label:"Đã thu hồi",
                                key_version:None,
                                used_legacy_fallback:false,
                                message:"Đã thu hồi khóa ngoại tuyến riêng của thiết bị.".into(),
                            })
                        }
                    }
                }).map_err(|_|"Phiên đang khóa — không thể cập nhật khóa thiết bị")??;
                let msg=outcome.message.clone();
                out.v21_otp_outcome=Some(outcome);
                Ok(msg)
            }
            Cmd::V21PolicyBatchPreview(mut session)=>{
                let relay=self.relay()?;
                match session.run_preview(&V2Client::new(relay)){
                    Ok(resp)=>{
                        let s=resp.summary;
                        let msg=format!(
                            "Xem trước hoàn tất: {} sẵn sàng • {} bản cũ chưa hỗ trợ • {} bỏ qua đổi phạm vi • {} xung đột",
                            s.ready,s.unsupported,s.scope_changed,s.conflict
                        );
                        out.policy_batch_update=Some(Ok(session));
                        Ok(msg)
                    }
                    Err(e)=>{
                        let msg=v2_err(e);
                        out.policy_batch_update=Some(Err(msg.clone()));
                        Err(msg)
                    }
                }
            }
            Cmd::V21PolicyBatchApply(mut session)=>{
                let relay=self.relay()?;
                let started=Instant::now();
                let req_id=session.request_id().to_owned();
                match session.run_apply(&V2Client::new(relay)){
                    Ok(resp)=>{
                        let s=resp.summary;
                        let saved=resp.saved_count();
                        let on_device=resp.applied_on_device_count();
                        supra_pda_manager_core::diagnostics::record("policy_batch_apply","ok","",Some(200),started.elapsed().as_millis() as u64,&req_id);
                        let msg=if resp.is_partial_success(){
                            format!(
                                "Đã lưu trên hệ thống {saved}/{} • Đã áp dụng trên PDA {on_device} • Bỏ qua đổi phạm vi: {} • Chưa hỗ trợ: {} • Xung đột: {}",
                                s.total,s.scope_changed,s.unsupported,s.conflict
                            )
                        }else{
                            format!("Đã lưu trên hệ thống {saved}/{} PDA (đã áp dụng trên PDA: {on_device})",s.total)
                        };
                        let _=self.sync();
                        if let Ok(rows)=self.devices(){out.rows=Some(rows);}
                        out.policy_batch_update=Some(Ok(session));
                        Ok(msg)
                    }
                    Err(e)=>{
                        let msg=v2_err(e);
                        supra_pda_manager_core::diagnostics::record("policy_batch_apply","error",&msg,None,started.elapsed().as_millis() as u64,&req_id);
                        out.policy_batch_update=Some(Err(msg.clone()));
                        Err(msg)
                    }
                }
            }
            Cmd::BeginOtpPairing(key)=>{
                self.begin_otp_pairing(&key,|digest|self.relay()?.enroll(&key,digest).map_err(err))?;
                Ok("Đã đăng ký khóa kết nối. Nhập cặp mã trên đúng PDA rồi xác nhận.".into())
            }
            Cmd::ConfirmOtpPairing(key)=>{
                self.with_offline_secret(||{
                    let mut display=self.pairing_display.0.lock().unwrap_or_else(|e|e.into_inner());
                    if display.0!=key||display.1.is_none(){return Err("Mở mã ghép nối trước khi xác nhận trên PDA".into());}
                    device_secret::finish_pairing(&self.store,&key)?;
                    *display=Default::default();
                    Ok(())
                })?;
                Ok("Đã lưu khóa riêng Offline OTP của PDA".into())
            }
            Cmd::RevokeOtpKey(key)=>{
                self.with_offline_secret(||device_secret::revoke_device_secret(&self.store,&key))?;
                self.pairing_display.clear();
                Ok("Đã thu hồi khóa Offline OTP trên Manager".into())
            }
            Cmd::OfflineExitOtp{device_key,challenge,employee}=>{
                let code=self.gate.run_if_unlocked(||{
                    if !self.relay.as_ref().is_some_and(RelayClient::session_valid){
                        return Err("Cần phiên quản trị đã xác thực để cấp mã thoát Offline OTP".into());
                    }
                    let normalized_employee=match self.store.cached_employee(employee.trim()).ok().flatten(){
                        Some(emp) if !emp.code.is_empty()=>emp.code,
                        _=>employee.trim().to_owned(),
                    };
                    // The decrypted key is zeroized before releasing the gate mutex.
                    // There is no resident plaintext key for the lock hook to wipe.
                    let secret=crate::device_secret::load_device_secret(&self.store,&device_key)?
                        .ok_or("PDA chưa có khóa Offline OTP riêng hợp lệ. Cần ghép nối vật lý PDA này trước khi cấp mã thoát.")?;
                    self.exit_issuer.issue(&secret,&device_key,&challenge,&normalized_employee).map_err(|e|match e{
                        IssueError::Invalid=>"Tham số không hợp lệ (cần PDA hợp lệ, challenge 16 số và MNV)".to_string(),
                        IssueError::NonceBoundToOtherEmployee=>"Challenge này đã được cấp mã cho MNV khác — yêu cầu PDA tạo challenge mới".to_string(),
                    })
                }).map_err(|_|"Phiên đang khóa — không thể cấp mã thoát")??;
                out.offline_exit_code=Some(code);
                Ok("Đã cấp mã thoát Offline OTP 8 số (dùng 1 lần)".into())
            }
            Cmd::BeginAuthenticator(fleet,proof)=>{
                let saved=crate::vault::remembered_session(&self.store)?.ok_or("Cần phiên quản trị đã xác thực")?;
                let name=string(&saved,"username").to_owned();
                let result=if fleet{
                    let client=match RelayClient::login_privileged_with_fault(&name,&proof,self.client_id_for(&name)?){
                        Ok(c)=>c,
                        Err((e,fault))=>{
                            if let Some(f)=fault{self.note_service_fault(f);}
                            return Err(err(e));
                        }
                    };
                    let result=client.fleet_key().map_err(err).and_then(|v|{
                        let f=FleetClock::from_reply(&v,client.session_deadline())?;
                        Ok(supra_pda_manager_core::authenticator_fleet_seed(&f.key))
                    });
                    if let Some(f)=client.take_service_fault(){self.note_service_fault(f);}
                    client.logout();result
                }else{
                    let reply=self.relay()?.begin_authenticator(&name,&proof).map_err(err)?;
                    unhex32(string(&reply,"secret"))
                };
                let key=Zeroizing::new(result?);
                self.auth_pending=Some((name,fleet,key.clone(),Instant::now()+Duration::from_secs(180)));
                out.authenticator=Some((fleet,key));
                Ok("Quét QR và nhập mã 6 số để xác nhận".into())
            }
            Cmd::ConfirmAuthenticator(proof)=>{
                let (_name,fleet,key,deadline)=self.auth_pending.take().ok_or("Chưa bắt đầu liên kết")?;
                if Instant::now()>=deadline{return Err("QR đã hết hạn; thiết lập lại".into());}
                if fleet{
                    let step=now().max(0) as u64/30_000;
                    supra_pda_manager_core::authenticator_step(key.as_ref(),&proof,step).ok_or("Mã xác nhận sai; bắt đầu lại")?;
                }else{self.relay()?.confirm_authenticator(&proof).map_err(err)?;}
                Ok(if fleet{"Đã liên kết mã nghiệp vụ PDA".into()}else{"Đã liên kết OTP đăng nhập riêng trên mọi máy".into()})
            }
            Cmd::CancelAuthenticator=>{self.auth_pending=None;Ok("Đã hủy liên kết".into())}
            Cmd::Resume=>{
                if let Some(c)=self.apk_session.take(){c.logout();}
                let Some(saved)=crate::vault::remembered_session(&self.store)? else{return Ok("Chưa đăng nhập".into());};
                let name=string(&saved,"username").to_owned();
                self.relay=None;self.state_ready=false;self.reset_server_capabilities();self.clear_v21_otp_ram_cache();
                let client=match RelayClient::resume_session(&saved["session"],self.client_id_for(&name)?){
                    Ok(c)=>c,
                    Err(RelayError::Auth|RelayError::Malformed)=>{
                        out.verifier_session=Some(None);
                        let verifier_res=crate::lock::clear_admin_verifier(&self.store);
                        let forget_res=crate::vault::forget_session(&self.store);
                        let _=crate::offline_rescue::disable_rescue(&self.store);
                        self.close_rescue(out);
                        out.rescue_eligible=Some(false);
                        self.clear_fleet_cache();
                        verifier_res?;
                        forget_res?;
                        return Err("Phiên đã hết hạn; cần đăng nhập lại".into());
                    },
                    Err(e)=>{
                        let host=crate::offline_rescue::HostIdentity::current();
                        let base=supra_pda_manager_core::relay::selected_base_url();
                        let mid=self.client_id_for(&name).unwrap_or_default();
                        let elig=crate::offline_rescue::is_rescue_eligible(&self.store,&host,&base,&mid,now());
                        out.rescue_eligible=Some(elig);
                        return Err(format!(
                            "Không thể xác thực lại phiên quản trị vì không kết nối được máy chủ ({}). Theo chính sách xác thực hiện hành, cần kết nối mạng để xác minh danh tính trước khi cấp Offline OTP.",
                            err(e)
                        ));
                    },
                };
                // The restored session has no fresh password proof.
                out.verifier_session=Some(None);
                crate::lock::clear_admin_verifier(&self.store)?;
                // Persist rotated session and activate authenticated state immediately after auth/restore succeeds,
                // so a transient 500/transport error in fleet-key or sync never drops the valid session or cached device list.
                crate::vault::remember_session(&self.store,&name,&client.saved_session())?;
                self.operator=name.clone();
                self.relay=Some(client);
                out.apk_last_id=self.last_apk_job(&name);
                out.operator=Some(name.clone());
                out.rows=self.devices().ok();
                let fleet=match self.relay.as_ref().unwrap().fleet_key(){
                    Ok(v)=>v,
                    Err(RelayError::Auth)=>{
                        self.relay=None;self.operator.clear();
                        out.operator=None;out.rows=Some(Vec::new());
                        let _=crate::offline_rescue::disable_rescue(&self.store);
                        self.close_rescue(out);
                        out.rescue_eligible=Some(false);
                        crate::vault::forget_session(&self.store)?;
                        self.clear_fleet_cache();
                        return Err("Phiên đã bị thu hồi".into());
                    },
                    Err(e)=>return Err(format!("Đã khôi phục phiên nhưng tải khóa fleet thất bại ({}) — vẫn có thể cấp Offline OTP từ khóa riêng DPAPI đã đồng bộ.",err(e))),
                };
                let deadline=self.relay.as_ref().unwrap().session_deadline();
                let clock=FleetClock::from_reply(&fleet,deadline)?;
                self.install_fleet_clock(&name,clock)?;
                match self.sync(){
                    Ok(changed)=>{
                        out.sync_changed=changed;
                        out.rows=Some(self.devices()?);
                        Ok("Đã khôi phục phiên đăng nhập".into())
                    }
                    Err(e)=>Err(format!("Đã khôi phục phiên nhưng đồng bộ PDA thất bại ({e}) — vẫn có thể cấp Offline OTP từ khóa riêng DPAPI đã đồng bộ.")),
                }
            }
            Cmd::Login(name,proof)|Cmd::ResumeOtp(name,proof)=>{
                self.auth_pending=None;
                out.verifier_session=Some(None);
                self.relay=None;self.state_ready=false;self.reset_server_capabilities();self.clear_v21_otp_ram_cache();self.pending.clear();self.stats=None;self.forced_pending=None;
                let verifier_res=crate::lock::clear_admin_verifier(&self.store);
                self.pairing_display.clear();
                if let Some(c)=self.apk_session.take(){c.logout();}
                if let Some(saved)=crate::vault::remembered_session(&self.store).ok().flatten(){RelayClient::forget_remembered(&saved["session"]);}
                let forget_res=crate::vault::forget_session(&self.store);
                // Keep the previous in-memory rescue key until a new session replaces it. Failed
                // re-authentication (for example while offline) must not remove offline unlock.
                verifier_res?;
                forget_res?;
                let id=self.client_id_for(&name)?;
                let mut client=if is_totp{RelayClient::login_authenticator(&name,&proof,id)}else{RelayClient::login_privileged(&name,&proof,id)}.map_err(|e|format!("Xác thực: {}",err(e)))?;
                let registration=match client.register(&self.store){
                    Err(RelayError::AuthDetail("MANAGER_ID_CONFLICT",_,_))=>{
                        // Legacy installations may have been registered by a different operator.
                        // Reuse this verified session; do not consume a second email OTP.
                        let id=uuid::Uuid::new_v4().to_string();
                        let key=format!("manager_id_v2:{}",name.trim().to_ascii_lowercase());
                        if self.store.save_setting(&key,id.as_bytes()).is_err(){client.logout();return Err("Không lưu được Manager ID riêng".into());}
                        client.use_new_registration_id(id);client.register(&self.store)
                    },
                    other=>other,
                };
                if let Err(e)=registration{client.logout();return Err(format!("Đăng ký Manager: {}",err(e)));}
                let fleet=match client.fleet_key(){Ok(v)=>v,Err(e)=>{client.logout();return Err(format!("Khóa OTP PDA: {}",err(e)));}};
                let clock=FleetClock::from_reply(&fleet,client.session_deadline())?;
                let mut message="Đã đăng nhập và đồng bộ";
                let verifier_session=if !is_totp&&!crate::lock::looks_like_login_otp(&proof){
                    let session=uuid::Uuid::new_v4();
                    match crate::lock::cache_admin_password(&self.store,&name,session,&proof){
                        Ok(())=>Some(session),
                        Err(_)=>{
                            message="Đã đăng nhập và đồng bộ; chưa lưu được xác minh mật khẩu quản trị";
                            None
                        }
                    }
                }else{None};
                self.install_fleet_clock(&name,clock)?;
                // Never fall back to local PC clock when server_now_ms is missing/invalid.
                self.last_full_online_auth_server_ms=fleet.get("server_now_ms").and_then(Value::as_i64).filter(|&ts|ts>0).unwrap_or(0);
                // Switching operator on a shared Windows user must immediately purge any prior operator's rescue profile.
                let prev_rescue_op=self.store.setting(crate::offline_rescue::RESCUE_PROFILE_KEY).ok().flatten()
                    .and_then(|b|crate::vault::unprotect_local(&b).ok())
                    .and_then(|p|serde_json::from_slice::<crate::offline_rescue::RescueProfile>(&p).ok())
                    .map(|p|p.operator);
                if prev_rescue_op.as_deref().is_some_and(|op|op!=name.trim().to_ascii_lowercase()){
                    let _=crate::offline_rescue::disable_rescue(&self.store);
                    out.rescue_eligible=Some(false);
                }
                self.close_rescue(out);
                crate::vault::remember_session(&self.store,&name,&client.saved_session())?;
                self.operator=name.clone();
                out.apk_last_id=self.last_apk_job(&name);
                out.operator=Some(name);
                out.verifier_session=Some(verifier_session);
                self.relay=Some(client);
                out.sync_changed=self.sync()?;
                out.rows=Some(self.devices()?);
                Ok(message.into())
            }
            Cmd::RequestCode(name)=>self.send_code(&name,false,out),
            Cmd::ResendCode(name)=>self.send_code(&name,true,out),
            Cmd::Logout=>{
                out.verifier_session=Some(None);
                self.auth_pending=None;
                self.state_ready=false;
                self.reset_server_capabilities();
                self.clear_v21_otp_ram_cache();
                self.stats=None;
                self.forced_pending=None;
                self.operator.clear();
                self.exit_issuer=ExitCodeIssuer::default();
                let verifier_res=crate::lock::clear_admin_verifier(&self.store);
                let _=crate::offline_rescue::disable_rescue(&self.store);
                self.close_rescue(out);
                out.rescue_eligible=Some(false);
                self.last_full_online_auth_server_ms=0;
                self.pairing_display.clear();
                if let Some(c)=self.apk_session.take(){c.logout();}
                let saved=crate::vault::remembered_session(&self.store).ok().flatten();
                let forget_res=crate::vault::forget_session(&self.store);
                self.clear_fleet_cache();
                if let Some(saved)=saved{RelayClient::forget_remembered(&saved["session"]);}
                if let Some((_,relay))=self.maintenance_session.take(){relay.logout();}
                if let Ok(mut f)=self.fleet.lock(){*f=None;}
                self.pending.clear();
                self.tracked_keys.clear();
                self.screen_tracker.clear();
                self.tracked_command_ids.clear();
                if let Some(relay)=self.relay.take(){relay.logout();}
                out.rows=Some(Vec::new());
                verifier_res?;
                forget_res?;
                Ok("Đã đăng xuất".into())
            }
            Cmd::SendManagerLogsNow=>{
                use supra_pda_manager_core::manager_log_sender as sender;
                let at=now_u64();
                let log_dir=supra_pda_manager_core::diagnostics::log_dir();
                let Some(token)=self.relay.as_ref().and_then(|r|r.realtime_token()) else{
                    let schedule=sender::load_schedule(&self.store);
                    out.manager_log=Some(sender::status_json(&log_dir,&schedule,sender::SendState::Waiting));
                    return Ok("Đã lưu log, chờ gửi (chưa có phiên đăng nhập)".into());
                };
                let outcome=sender::send_due_logs_in(&log_dir,&token,at).unwrap_or_default();
                let mut schedule=sender::load_schedule(&self.store);
                if schedule.next_due_ms==0{schedule=sender::SendSchedule::anchor(at);let _=sender::save_schedule(&self.store,&schedule);}
                // A manual send records the success but never moves the 4-hour anchor.
                if outcome.summary.sent>0{schedule.last_success_ms=at;let _=sender::save_schedule(&self.store,&schedule);}
                out.manager_log=Some(sender::status_json(&log_dir,&schedule,manager_log_state(outcome)));
                Ok(if outcome.busy{"Đang gửi log, bỏ qua yêu cầu trùng".into()}
                    else if outcome.quiet{"Đã lưu log, chờ gửi (giờ yên tĩnh 00:00-05:00)".into()}
                    else if !outcome.had_data{"Không có log mới để gửi".into()}
                    else if outcome.summary.sent>0{format!("Đã gửi {} gói log",outcome.summary.sent)}
                    else{"Đã lưu log, chờ gửi".into()})
            }
            Cmd::Sync=>{let started=Instant::now();let res=(||{out.sync_changed=self.sync()?;out.rows=Some(self.devices()?);out.pending_delete_batch=Some(self.store.load_delete_batch().unwrap_or(None));out.pending_force_return_batch=Some(self.store.load_force_return_batch().unwrap_or(None));out.server_supports_immediate_force_return=Some(self.server_supports_immediate_force_return);let relay=self.relay()?;let fleet=relay.fleet_key().map_err(err)?;let next=FleetClock::from_reply(&fleet,relay.session_deadline())?;let operator=self.operator.clone();self.install_fleet_clock(&operator,next)?;Ok::<String,String>("Đã đồng bộ".into())})();if res.is_ok(){supra_pda_manager_core::diagnostics::record("sync","ok","",Some(200),started.elapsed().as_millis() as u64,"");if let Ok(relay)=self.relay(){if let Some(token)=relay.realtime_token(){let _=supra_pda_manager_core::manager_log_sender::drain_spool_with_manager_bearer(&token);}}}res}
            Cmd::RefreshState|Cmd::RealtimeWake=>{out.sync_changed=self.sync()?;out.rows=Some(self.devices()?);Ok("Đã làm mới trạng thái PDA".into())}
            Cmd::ResetDeviceApproval(device,rev)=>{
                let result=self.relay()?.reset_device_approval(&device,rev).map_err(err)?;
                if result.get("pending").and_then(Value::as_bool)!=Some(true){return Err("Chưa xác nhận yêu cầu chuyển chờ duyệt".into())}
                self.sync()?;out.rows=Some(self.devices()?);Ok("Đã chuyển PDA sang chờ duyệt; chờ PDA xác nhận".into())
            }
            Cmd::DeleteDevice{device,serial,revision,mode,reason,idempotency_key,proof}=>{
                self.relay()?;
                let saved=crate::vault::remembered_session(&self.store)?.ok_or("Cần phiên OWNER")?;
                if !string(&saved,"username").eq_ignore_ascii_case("tamnv2"){return Err("Chỉ OWNER có quyền xóa PDA".into())}
                let mode_norm=if mode.trim().eq_ignore_ascii_case("emergency"){"emergency"}else{"normal"};
                let reason_trim=reason.trim();
                if mode_norm=="emergency"{
                    if !self.server_supports_emergency_delete{
                        return Err("Máy chủ chưa xác nhận hỗ trợ thu hồi khẩn cấp (emergency); không gửi lệnh để tránh xử lý sai trên server cũ.".into());
                    }
                    if reason_trim.is_empty(){return Err("Thu hồi khẩn cấp bắt buộc nhập lý do".into())}
                }
                let idem=if idempotency_key.trim().is_empty(){format!("del-{}-{}",uuid::Uuid::new_v4(),revision)}else{idempotency_key.trim().to_owned()};
                let client=self.owner_proof(&proof)?;
                if let Err(e)=client.register(&self.store){if let Some(f)=client.take_service_fault(){self.note_service_fault(f);}client.logout();return Err(err(e));}
                let result=client.delete_device_with_mode(&device,&serial,revision,mode_norm,reason_trim,&idem);if let Some(f)=client.take_service_fault(){self.note_service_fault(f);}client.logout();
                let response=result.map_err(err)?;
                let deleted=response.get("deleted").and_then(Value::as_bool)==Some(true)&&number(&response,"delete_revision")>0;
                let legacy_pending=response.get("pending").and_then(Value::as_bool)==Some(true)&&number(&response,"revision")>0;
                if !deleted&&!legacy_pending{return Err("Chưa xác nhận yêu cầu xóa".into())}
                self.sync()?;out.rows=Some(self.devices()?);
                if legacy_pending&&!deleted{
                    Ok("Đã gửi yêu cầu xóa; chưa xóa cho đến khi PDA xác nhận an toàn".into())
                }else if response.get("manual_asset").and_then(Value::as_bool)==Some(true){
                    Ok(format!("Đã xóa tài sản nhập tay {serial} khỏi danh sách hoạt động."))
                }else if mode_norm=="emergency"{
                    Ok(format!("Đã thu hồi khẩn cấp {serial} trên máy chủ (credential cũ bị vô hiệu; PDA sẽ nhận khi trực tuyến)."))
                }else{
                    Ok(format!("Đã xóa đăng ký PDA {serial} và giữ tài sản vật lý cùng lịch sử."))
                }
            }
            Cmd::ClearPendingDeleteBatch=>{
                let _=self.store.clear_delete_batch();
                out.pending_delete_batch=Some(None);
                Ok("Đã hủy danh sách xóa hàng loạt còn tồn".into())
            }
            Cmd::DeleteDeviceBatch{batch_id,targets,proof}=>{
                let batch_id=batch_id.trim();
                if batch_id.len()<8||batch_id.len()>64{return Err("Thiếu mã định danh batch hợp lệ".into());}
                let resuming=self.store.load_delete_batch().ok().flatten().is_some_and(|b|b.batch_id==batch_id);
                if !resuming&&(targets.is_empty()||targets.len()>100||targets.iter().map(|t|t.device.as_str()).collect::<BTreeSet<_>>().len()!=targets.len()){
                    return Err("Danh sách xóa hàng loạt không hợp lệ (1–100 thiết bị duy nhất)".into());
                }
                self.relay()?;
                let saved=crate::vault::remembered_session(&self.store)?.ok_or("Cần phiên OWNER")?;
                let actor_name=string(&saved,"username").to_owned();
                if !actor_name.eq_ignore_ascii_case("tamnv2"){return Err("Chỉ OWNER có quyền xóa PDA".into());}
                for item in &targets{
                    if item.mode.eq_ignore_ascii_case("emergency"){
                        if !self.server_supports_emergency_delete{
                            return Err("Máy chủ chưa xác nhận hỗ trợ thu hồi khẩn cấp (emergency); không gửi batch để đảm bảo an toàn.".into());
                        }
                        if item.reason.trim().is_empty(){
                            return Err(format!("PDA {} cần thu hồi khẩn cấp bắt buộc có lý do",item.serial));
                        }
                    }
                }
                let planned:Vec<supra_pda_manager_core::store::DurableDeleteItem>=targets.iter().map(|item|{
                    let mode_norm=if item.mode.eq_ignore_ascii_case("emergency"){"emergency"}else{"normal"};
                    supra_pda_manager_core::store::DurableDeleteItem{
                        device:item.device.clone(),
                        serial:item.serial.clone(),
                        revision:item.revision,
                        mode:mode_norm.into(),
                        reason:item.reason.trim().to_owned(),
                        idempotency_key:crate::gui::model::delete_batch_item_idempotency_key(batch_id,&item.device),
                        state:"pending".into(),
                        detail:String::new(),
                    }
                }).collect();
                let client=self.owner_proof(&proof)?;
                if let Err(e)=client.register(&self.store){if let Some(f)=client.take_service_fault(){self.note_service_fault(f);}client.logout();return Err(err(e));}
                let batch_res=self.store.execute_durable_delete_batch(batch_id,&actor_name,planned,|item|{
                    if item.mode=="emergency"&&!self.server_supports_emergency_delete{
                        return Err("Máy chủ chưa hỗ trợ thu hồi khẩn cấp".into());
                    }
                    client.delete_device_with_mode(&item.device,&item.serial,item.revision,&item.mode,&item.reason,&item.idempotency_key).map_err(err)
                });
                if let Some(f)=client.take_service_fault(){self.note_service_fault(f);}
                client.logout();
                out.pending_delete_batch=Some(self.store.load_delete_batch().unwrap_or(None));
                let final_batch=batch_res?;
                let deleted_count=final_batch.items.iter().filter(|i|i.state=="deleted").count();
                let pending_count=final_batch.items.iter().filter(|i|i.state=="pending_ack").count();
                let failed:Vec<String>=final_batch.items.iter().filter(|i|i.state=="failed").map(|i|format!("{}: {}",i.serial,i.detail)).collect();
                let refresh=self.sync();
                if refresh.is_ok(){out.rows=Some(self.devices()?);}
                Ok(format!(
                    "Xóa hàng loạt: {deleted_count} đã xóa, {pending_count} chờ PDA xác nhận, {} lỗi / {} mục{}{}",
                    failed.len(),
                    final_batch.items.len(),
                    if failed.is_empty(){String::new()}else{format!(" | {}",failed.join("; "))},
                    if refresh.is_err(){" | Chưa đồng bộ lại danh sách"}else{""}
                ))
            }
            Cmd::ResetDeviceApprovalBatch(targets)=>{
                if targets.is_empty()||targets.len()>500||targets.iter().map(|(k,_)|k).collect::<BTreeSet<_>>().len()!=targets.len(){return Err("Danh sách PDA không hợp lệ".into())}
                let mut accepted=0usize;let mut failed=Vec::new();
                for (device,rev) in &targets{
                    match self.relay()?.reset_device_approval(device,*rev){
                        Ok(result) if result.get("pending").and_then(Value::as_bool)==Some(true)=>accepted+=1,
                        Ok(_)=>failed.push(format!("{device}: chưa xác nhận")),
                        Err(e)=>failed.push(format!("{device}: {}",err(e))),
                    }
                }
                let refresh=self.sync();
                if refresh.is_ok(){out.rows=Some(self.devices()?);}
                Ok(format!("Chờ duyệt: {accepted}/{}; chưa xác nhận: {}{}{}",targets.len(),failed.len(),if failed.is_empty(){String::new()}else{format!(" | {}",failed.join("; "))},if refresh.is_err(){" | Chưa đồng bộ lại danh sách"}else{""}))
            }
            Cmd::Approve(device,credential,recover,revision,broken,damaged)=>{
                self.relay()?.approve_condition(&device,&credential,recover,revision,broken,damaged).map_err(err)?;
                self.sync()?;out.rows=Some(self.devices()?);Ok("Đã duyệt thiết bị; PDA tự đồng bộ OTP".into())
            }
            Cmd::Condition(key,serial,revision,broken,damaged,proof)=>{
                if proof.len()!=6||!proof.bytes().all(|b|b.is_ascii_digit()){return Err("Cần OTP đăng nhập hiện hành".into())}
                self.relay()?.set_condition(&key,&serial,revision,broken,damaged,&proof).map_err(err)?;
                self.sync()?;out.rows=Some(self.devices()?);Ok("Đã lưu tình trạng máy".into())
            }
            Cmd::ManualAssets=>{
                let reply=self.relay()?.manual_assets().map_err(err)?;
                if reply.get("assets").and_then(Value::as_array).is_none(){return Err("Phản hồi danh sách tài sản không hợp lệ".into());}
                out.manual_assets=Some(reply);Ok("Đã tải danh sách tài sản nhập tay".into())
            }
            Cmd::AddAsset(serial,condition,note,model,state)=>{
                let serial=serial.trim();
                if serial.is_empty()||serial.encode_utf16().count()>128{return Err("Serial không hợp lệ".into());}
                if !matches!(condition.as_str(),"INTACT"|"SCREEN_BROKEN"|"DAMAGED"){return Err("Tình trạng máy không hợp lệ".into());}
                let model=model.trim();
                if model.encode_utf16().count()>64{return Err("Model tối đa 64 ký tự".into());}
                let note=note.trim();
                if note.encode_utf16().count()>500{return Err("Ghi chú tối đa 500 ký tự".into());}
                if note.chars().any(|c|matches!(c as u32,0..=8|11|12|14..=31|127)){return Err("Ghi chú chứa ký tự không hợp lệ".into());}
                let effective_state=if condition=="DAMAGED"&&state==v2_contract::AssetState::Available{
                    v2_contract::AssetState::DamagedAtDc
                }else{state};
                let exterior=if condition=="SCREEN_BROKEN"{v2_contract::Exterior::ScreenBroken}else{v2_contract::Exterior::Good};
                let reply=self.relay()?.add_asset(serial,&condition,note,Some(effective_state.wire()),Some(exterior.wire())).map_err(err)?;
                let created=reply.get("created").and_then(Value::as_bool).ok_or("Service chưa xác nhận đã thêm tài sản")?;
                let asset=reply.get("asset").filter(|a|a.is_object()).ok_or("Phản hồi tài sản nhập tay không hợp lệ")?;
                if !string(asset,"device_key").is_empty(){return Err("Service đã gán device_key cho tài sản chưa ghép".into());}
                let relay=self.relay()?;
                reconcile_add_asset_fallback(&V2Client::new(relay),serial,created,&reply,asset,effective_state,exterior)?;
                self.sync()?;out.rows=Some(self.devices()?);
                let list=self.relay()?.manual_assets().map_err(err)?;
                if list.get("assets").and_then(Value::as_array).is_none(){return Err("Đã lưu nhưng chưa tải lại được danh sách".into());}
                out.manual_assets=Some(list);Ok(format!("Đã {} serial {serial} trong tài sản nhập tay; chưa có device_key",if created{"thêm"}else{"cập nhật"}))
            }
            Cmd::PolicyPreview(package_name,cert_hash)=>{
                if package_name.is_empty()||package_name.encode_utf16().count()>256||cert_hash.len()!=64||!cert_hash.bytes().all(|b|b.is_ascii_hexdigit()){return Err("Thiếu hoặc sai package/cert để xem trước chính sách".into());}
                let reply=self.relay()?.policy_preview(&package_name,&cert_hash).map_err(err)?;
                if reply.get("total_devices").and_then(Value::as_u64).is_none()||reply.get("affected_count").and_then(Value::as_u64).is_none()||reply.get("exceptions").and_then(Value::as_array).is_none()||string(&reply,"package_name")!=package_name||string(&reply,"cert_hash")!=cert_hash{return Err("Phản hồi xem trước chính sách không hợp lệ".into());}
                out.policy_preview=Some(reply);Ok("Đã xem trước ảnh hưởng chính sách".into())
            }
            Cmd::ConditionReview(device,revision,condition,review_required,reason)=>{
                if !valid_device_key(&device)||revision<0{return Err("Thiếu PDA hợp lệ".into());}
                if !matches!(condition.as_str(),"INTACT"|"SCREEN_BROKEN"|"DAMAGED"){return Err("Tình trạng máy không hợp lệ".into());}
                let reason=reason.trim();
                if reason.encode_utf16().count()>500||reason.chars().any(|c|matches!(c as u32,0..=8|11|12|14..=31|127)){return Err("Lý do không hợp lệ".into());}
                let reply=self.relay()?.condition_review(&device,revision,&condition,review_required,reason).map_err(err)?;
                if reply.get("updated").and_then(Value::as_bool)!=Some(true)||reply.get("state_rev").and_then(Value::as_i64).is_none(){return Err("Service chưa xác nhận cập nhật tình trạng".into());}
                self.sync()?;out.rows=Some(self.devices()?);Ok("Đã cập nhật tình trạng máy không cần OTP".into())
            }
            Cmd::ClearPendingForceReturnBatch=>{
                let _=self.store.clear_force_return_batch();
                out.pending_force_return_batch=Some(None);
                Ok("Đã hủy danh sách thoát MNV trên server còn tồn".into())
            }
            Cmd::ForceReturnImmediateBatch{batch_id,reason,items}=>{
                if !self.server_supports_immediate_force_return{
                    return Err("Backend hiện tại chưa hỗ trợ Thoát ngay trên server; không fallback âm thầm.".into());
                }
                let batch_id=batch_id.trim();
                if batch_id.len()<8||batch_id.len()>64{return Err("Thiếu mã định danh batch hợp lệ".into());}
                let reason=reason.trim();
                if reason.is_empty()||reason.encode_utf16().count()>500||reason.chars().any(|c|matches!(c as u32,0..=8|11|12|14..=31|127)){
                    return Err("Cần nhập lý do hợp lệ (1–500 ký tự)".into());
                }
                let resuming=self.store.load_force_return_batch().ok().flatten().is_some_and(|b|b.batch_id==batch_id);
                if !resuming&&(items.is_empty()||items.len()>100||items.iter().map(|i|i.device_key.as_str()).collect::<BTreeSet<_>>().len()!=items.len()){
                    return Err("Danh sách thoát MNV ngay trên server không hợp lệ (1–100 PDA duy nhất)".into());
                }
                let relay=self.relay()?;
                let actor_name=self.operator.clone();
                let mut b2_receipts:Vec<model::B2TrackedClosure>=Vec::new();
                let batch_res=self.store.execute_durable_force_return_batch(batch_id,&actor_name,reason,items,|item|{
                    let resp=relay.force_return_immediate(
                        &item.device_key,
                        item.expected_revision,
                        &item.expected_loan_session_id,
                        item.expected_loan_rev,
                        reason,
                        &item.idempotency_key,
                    ).map_err(err)?;
                    if resp.get("returned").and_then(Value::as_bool)==Some(true)
                        &&resp.get("server_closed").and_then(Value::as_bool)==Some(true)
                    {
                        let closed_sess=string(&resp,"closed_session");
                        let closed_emp=string(&resp,"closed_employee");
                        let picker_st=string(&resp,"picker_revoke_status");
                        let picker_err=resp.pointer("/picker_revoke/last_error").and_then(Value::as_str).unwrap_or("");
                        b2_receipts.push(model::B2TrackedClosure{
                            device_key:item.device_key.clone(),
                            serial:item.serial.clone(),
                            closed_session:if closed_sess.is_empty(){item.expected_loan_session_id.clone()}else{closed_sess.to_owned()},
                            closed_employee:if closed_emp.is_empty(){item.employee.clone()}else{closed_emp.to_owned()},
                            session_revision:resp.get("session_revision").and_then(Value::as_i64).unwrap_or(0),
                            server_closed:true,
                            initial_device_synced:resp.get("device_synced").and_then(Value::as_bool).unwrap_or(false),
                            initial_picker_status:picker_st.to_owned(),
                            initial_picker_error:picker_err.to_owned(),
                        });
                    }
                    Ok(resp)
                })?;
                out.b2_closure_updates=b2_receipts;
                let returned_keys:Vec<String>=batch_res.items.iter().filter(|i|i.state=="returned").map(|i|i.device_key.clone()).collect();
                if !returned_keys.is_empty(){
                    self.clear_device_commands(&returned_keys);
                    out.live_commands=Some(self.snapshot_commands());
                }
                let _=self.sync();
                if let Ok(rows)=self.devices(){out.rows=Some(rows);}
                out.pending_force_return_batch=Some(self.store.load_force_return_batch().unwrap_or(None));
                let ok_count=returned_keys.len();
                let stale_count=batch_res.items.iter().filter(|i|i.state=="stale").count();
                let fail_count=batch_res.items.iter().filter(|i|i.state=="failed").count();
                let total=batch_res.items.len();
                if stale_count>0||fail_count>0{
                    return Err(format!("Thoát ngay trên server: đã đóng {ok_count}/{total} PDA, thay đổi trạng thái {stale_count}, lỗi mạng/khác {fail_count}. Kiểm tra danh sách tồn để đối soát hoặc thử lại."));
                }
                Ok(if total==1{
                    format!("Service đã đóng phiên của {} • Launcher & Báo hàng 1291 đang đồng bộ.",batch_res.items[0].serial)
                }else{
                    format!("Service đã đóng phiên của {ok_count}/{total} PDA • Launcher & Báo hàng 1291 đang đồng bộ.")
                })
            }
            Cmd::ForceReturn(device,revision,reason)=>{
                let reply=self.forced_operation("force-return",&device,revision,&reason,"")?;
                if reply.get("returned").and_then(Value::as_bool)!=Some(true)&&reply.get("already_idle").and_then(Value::as_bool)!=Some(true){return Err("Service chưa xác nhận buộc trả".into());}
                let idle=reply.get("already_idle").and_then(Value::as_bool)==Some(true);
                self.sync()?;out.rows=Some(self.devices()?);
                Ok(if idle{"PDA đã ở trạng thái rảnh; không cần buộc trả".into()}else{"Đã buộc trả PDA và ghi nhận lý do".into()})
            }
            Cmd::ForceRecall(device,revision,reason)=>{
                let reply=self.forced_operation("force-recall",&device,revision,&reason,"")?;
                if reply.get("recalled").and_then(Value::as_bool)!=Some(true){return Err("Service chưa xác nhận gọi PDA về chờ duyệt".into());}
                self.sync()?;out.rows=Some(self.devices()?);Ok("Đã gọi PDA về chờ duyệt lại".into())
            }
            Cmd::SoftDelete(device,revision,reason)=>{
                self.owner_name()?;
                let reply=self.forced_operation("soft-delete",&device,revision,&reason,"")?;
                if reply.get("deleted").and_then(Value::as_bool)!=Some(true){return Err("Service chưa xác nhận xóa PDA".into());}
                self.sync()?;out.rows=Some(self.devices()?);Ok("Đã xóa PDA thành tombstone và thu hồi credential cũ".into())
            }
            Cmd::LauncherHandover(device,serial,model,to_actor,revision,reason)=>{
                self.owner_name()?;
                let row=self.devices()?.into_iter().find(|r|string(r,"device_key")==device&&r.get("pending").and_then(Value::as_bool)!=Some(true)).ok_or("PDA không còn trong danh sách")?;
                if string(&row,"serial")!=serial||string(&row,"model")!=model{return Err("Thông tin PDA đã thay đổi; đóng và chọn lại.".into());}
                let extra=serde_json::json!([serial,model,to_actor.trim()]).to_string();
                let reply=self.forced_operation("launcher-handover",&device,revision,&reason,&extra)?;
                if string(&reply,"device_key")!=device||reply.get("session_revision").and_then(Value::as_i64).is_none(){return Err("Service chưa xác nhận bàn giao Launcher".into());}
                self.sync()?;out.rows=Some(self.devices()?);Ok("Đã bàn giao Launcher; PDA sẽ nhận yêu cầu thu hồi".into())
            }
            Cmd::LauncherRevoke(device,serial,model,revision,reason)=>{
                self.owner_name()?;
                let row=self.devices()?.into_iter().find(|r|string(r,"device_key")==device&&r.get("pending").and_then(Value::as_bool)!=Some(true)).ok_or("PDA không còn trong danh sách")?;
                if string(&row,"serial")!=serial||string(&row,"model")!=model{return Err("Thông tin PDA đã thay đổi; đóng và chọn lại.".into());}
                let extra=serde_json::json!([serial,model]).to_string();
                let reply=self.forced_operation("launcher-revoke",&device,revision,&reason,&extra)?;
                if reply.get("revoked").and_then(Value::as_bool)!=Some(true){return Err("Service chưa xác nhận thu hồi Launcher".into());}
                self.sync()?;out.rows=Some(self.devices()?);Ok("Đã thu hồi Launcher; PDA sẽ nhận yêu cầu".into())
            }
            Cmd::AuditList=>{
                let reply=self.relay()?.audit_list().map_err(err)?;
                if reply.get("audit").and_then(Value::as_array).is_none(){return Err("Phản hồi nhật ký quản trị không hợp lệ".into());}
                out.audit=Some(reply);Ok("Đã tải nhật ký thao tác quản trị".into())
            }
            Cmd::LauncherStatus(device)=>{
                if !valid_device_key(&device){return Err("Cần chọn PDA đã đăng ký".into());}
                let (http,body)=RelayClient::launcher_password_status(&device).map_err(err)?;
                out.launcher_password=Some(serde_json::json!({"action":"status","device_key":device,"http":http,"body":body}));
                Ok(if http==200{"Đã tải trạng thái mã quản trị Launcher".into()}else{"Không lấy được trạng thái mã quản trị Launcher".into()})
            }
            Cmd::LauncherVerify(device,code)=>{
                if !valid_device_key(&device){return Err("Cần chọn PDA đã đăng ký".into());}
                if code.len()!=4||!code.bytes().all(|b|b.is_ascii_digit()){return Err("Nhập đủ 4 số của mã quản trị Launcher".into());}
                let (http,body)=RelayClient::launcher_password_verify(&device,&code).map_err(err)?;
                out.launcher_password=Some(serde_json::json!({"action":"verify","device_key":device,"http":http,"body":body}));
                Ok(match http{200 if body.get("valid").and_then(Value::as_bool)==Some(true)=>"Mã quản trị Launcher hợp lệ".into(),200=>"Mã quản trị Launcher không đúng".into(),_=>format!("Xác minh mã quản trị Launcher chưa thành công (HTTP {http})")})
            }
            Cmd::LauncherReset(device)=>{
                if !valid_device_key(&device){return Err("Cần chọn PDA đã đăng ký".into());}
                let (http,body)=RelayClient::launcher_password_reset(&device).map_err(err)?;
                out.launcher_password=Some(serde_json::json!({"action":"reset","device_key":device,"http":http,"body":body}));
                Ok(match http{200=>"Đã gửi mã quản trị Launcher mới".into(),_=>format!("Gửi mã quản trị Launcher chưa thành công (HTTP {http})")})
            }
            Cmd::Otp(device,challenge)=>{
                if !self.relay.as_ref().is_some_and(|r|r.session_valid()){return Err("Cần đăng nhập quản trị".into());}
                let fleet=self.fleet.lock().map_err(|_|"Lỗi OTP")?;
                let key=fleet.as_ref().ok_or("Chưa đồng bộ khóa OTP")?;
                let response=admin_recovery(&key.key,&device,&challenge).map_err(|_|"Mã yêu cầu không hợp lệ")?;
                out.output=Some(response);
                Ok("Mã khôi phục riêng cho PDA, không phụ thuộc giờ máy".into())
            }
            Cmd::ApkInspect(aapt,java,jar,path,cancel)=>{
                out.apk_manifest=Some(supra_pda_manager_core::remote_apk::inspect_with_cancel(&aapt,&java,&jar,&path,Some(cancel.as_ref()))?);
                Ok("APK đã kiểm tra chữ ký và SHA-256".into())
            }
            Cmd::ApkSend(id,keys,ttl,manifest,path,proof)=>{
                if keys.is_empty()||keys.len()>1000||keys.iter().collect::<BTreeSet<_>>().len()!=keys.len()||!(1..=1440).contains(&ttl){return Err("Danh sách PDA hoặc thời hạn không hợp lệ".into())}
                if !valid_apk_job_id(&id){return Err("Mã job APK không hợp lệ".into())}
                self.apk_client(&proof)?;
                // Keep only the last job ID, not credentials, APK bytes or paths.
                self.store.save_setting("owner_apk_last_job_v1",id.as_bytes()).map_err(|_|"Không lưu được mã job APK; chưa gửi")?;
                out.apk_last_id=Some(id.clone());
                let client=self.apk_session.as_ref().ok_or("Cần phiên OWNER")?;
                out.apk=Some(supra_pda_manager_core::remote_apk::upload(client,&id,&keys,ttl,&manifest,&path)?);
                Ok("Đã chuyển APK tới relay; chờ PDA xác nhận cài".into())
            }
            Cmd::ApkRemove(id,key,pkg,version,cert,ttl,proof)=>{
                if !valid_apk_job_id(&id)||proof.is_empty()||key.len()!=64||cert.len()!=64||version==0||!(1..=1440).contains(&ttl){return Err("Cần đúng thiết bị, danh tính APK và OTP OWNER mới".into())}
                let rows=self.devices()?;
                let exact=rows.iter().find(|r|string(r,"device_key")==key&&r.get("pending").and_then(Value::as_bool)!=Some(true)).and_then(|r|r.get("apps")).and_then(Value::as_array).is_some_and(|apps|apps.iter().any(|a|string(a,"package_name")==pkg&&string(a,"cert_hash")==cert&&a["version_code"].as_u64()==Some(version)));
                if !exact{return Err("Danh tính APP đã đổi hoặc không còn trong snapshot PDA".into())}
                self.apk_client(&proof)?;
                self.store.save_setting("owner_apk_last_job_v1",id.as_bytes()).map_err(|_|"Không lưu được mã job; chưa gửi")?;
                out.apk_last_id=Some(id.clone());
                let client=self.apk_session.as_ref().ok_or("Cần phiên OWNER")?;
                let body=serde_json::json!({"action":"REMOVE","job_id":id,"device_keys":[key],"ttl_minutes":ttl,"package_name":pkg,"version_code":version,"cert_hash":cert,"byte_size":0,"sha256":"0".repeat(64)});
                let created=client.apk_create(body).map_err(err)?;
                let identity_ok=|v:&Value|v["job_id"]==id&&v["action"]=="REMOVE"&&v["package_name"]==pkg&&v["version_code"].as_u64()==Some(version)&&v["cert_hash"]==cert&&v["byte_size"]==0;
                if !identity_ok(&created){return Err("Relay chưa xác nhận đúng manifest gỡ APP".into())}
                let status=client.apk_status(&id).map_err(err)?;
                if !identity_ok(&status)||!status["targets"].as_array().is_some_and(|a|a.len()==1&&a[0]["device_key"]==key){return Err("Relay chưa xác nhận đúng PDA đích".into())}
                let ack=client.apk_dispatch(&id).map_err(err)?;
                if ack["job_id"]!=id||ack["dispatched"]!=true{return Err("Chưa xác nhận gửi lệnh".into())}
                let current=client.apk_status(&id).map_err(err)?;
                if !identity_ok(&current)||current["dispatched"]!=true||!current["targets"].as_array().is_some_and(|a|a.len()==1&&a[0]["device_key"]==key){return Err("Chưa xác nhận trạng thái gỡ APP".into())}
                out.apk=Some(current);
                Ok("Đã gửi yêu cầu gỡ APP; chờ PDA xác minh kết quả".into())
            }
            Cmd::ApkStatus(id,cancel,proof)=>{
                if !valid_apk_job_id(&id){return Err("Mã job APK không hợp lệ".into())}
                let client=self.apk_client(&proof)?;
                if cancel{let ack=client.apk_cancel(&id).map_err(err)?;if ack["cancelled"]!=true{return Err("Chưa xác nhận hủy APK".into())}}
                let value=client.apk_status(&id).map_err(err)?;
                if value["job_id"]!=id||!value["targets"].is_array()||!value["dispatched"].is_boolean(){return Err("Phản hồi trạng thái APK không hợp lệ".into())}
                out.apk=Some(value);
                Ok("Đã kiểm tra trạng thái APK".into())
            }
            Cmd::NoticeSend(id,keys,message,ttl,base_req_id)=>{
                if keys.is_empty()||keys.len()>1000||keys.iter().collect::<BTreeSet<_>>().len()!=keys.len()||message.trim().is_empty()||message.encode_utf16().count()>500||!(1..=1440).contains(&ttl){return Err("Thông báo không hợp lệ".into());}
                let started=Instant::now();
                let reply=self.relay()?.notice_send(&id,&keys,&message,ttl).map_err(err)?;
                if reply.get("message_id").and_then(Value::as_str)!=Some(id.as_str())||reply.get("accepted").and_then(Value::as_u64)!=Some(keys.len() as u64){supra_pda_manager_core::diagnostics::record("notice_send","error","NOTICE_ACCEPT_MISMATCH",Some(200),started.elapsed().as_millis() as u64,&id);return Err("Chưa xác nhận đủ PDA; giữ nguyên mã để thử lại".into());}
                supra_pda_manager_core::diagnostics::record("notice_send","ok","",Some(200),started.elapsed().as_millis() as u64,&id);
                out.notice=Some(serde_json::json!({"message_id":id,"accepted":keys.len()}));
                let list_res=self.relay()?.notice_list_scoped("active",50,0).map_err(err);
                if list_res.is_err(){out.op_refresh_failed=true;}
                out.notice_list_update=Some(NoticeListUpdate{req_id:0,min_req_id:base_req_id,scope:"active".into(),offset:0,result:list_res});
                Ok(format!("Service đã nhận thông báo cho {} PDA; chưa xác nhận hiển thị",keys.len()))
            }
            Cmd::NoticeStatus(id)=>{
                let reply=self.relay()?.notice_status(&id).map_err(err)?;
                if reply.get("message_id").and_then(Value::as_str)!=Some(id.as_str())||reply.get("targets").and_then(Value::as_array).is_none(){return Err("Phản hồi thông báo không hợp lệ".into());}
                out.notice=Some(reply);Ok("Đã kiểm tra trạng thái thông báo".into())
            }
            Cmd::NoticeList(scope,limit,offset,req_id)=>{
                let res=self.relay()?.notice_list_scoped(&scope,limit,offset).map_err(err);
                match res{
                    Ok(reply)=>{
                        out.notice_list_update=Some(NoticeListUpdate{req_id,min_req_id:req_id,scope,offset,result:Ok(reply)});
                        Ok("Đã tải danh sách thông báo".into())
                    }
                    Err(m)=>{
                        out.notice_list_update=Some(NoticeListUpdate{req_id,min_req_id:req_id,scope,offset,result:Err(m.clone())});
                        Err(m)
                    }
                }
            }
            Cmd::NoticeRevoke(id,keys,reason,idem,scope,base_req_id)=>{
                let started=Instant::now();
                let reply=self.relay()?.notice_revoke(&id,keys.as_deref(),&reason,&idem).map_err(err)?;
                supra_pda_manager_core::diagnostics::record("notice_revoke","ok","",Some(200),started.elapsed().as_millis() as u64,&id);
                let rev_n=reply.get("revoked_count").and_then(Value::as_u64).unwrap_or(0);
                let pending_n=reply.get("pending_ack_count").and_then(Value::as_u64).unwrap_or(0);
                out.notice=Some(reply);
                out.notice_revoke_done=Some((id,idem));
                let list_res=self.relay()?.notice_list_scoped(&scope,50,0).map_err(err);
                let refresh_err=list_res.as_ref().err().cloned();
                if refresh_err.is_some(){out.op_refresh_failed=true;}
                out.notice_list_update=Some(NoticeListUpdate{req_id:0,min_req_id:base_req_id,scope,offset:0,result:list_res});
                if let Some(re)=refresh_err{
                    Ok(format!("Đã thu hồi trên server ({rev_n} mới, {pending_n} chờ PDA xác nhận đóng) — làm mới danh sách lỗi: {re}"))
                }else{
                    Ok(format!("Đã thu hồi trên server ({rev_n} mới, {pending_n} chờ PDA xác nhận đóng)"))
                }
            }
            Cmd::ShiftPreview{req_id,device_keys,resolve_business_date}=>{
                if self.server_supports_shift_v1!=ServerCapability::Supported{
                    let msg="Máy chủ chưa hỗ trợ Ca làm việc (shift_v1).".to_owned();
                    out.shift_preview_update=Some(ShiftPreviewUpdate{req_id,resolve_business_date,result:Err(msg.clone())});
                    return Err(msg);
                }
                match self.relay()?.shift_preview(&device_keys,resolve_business_date.as_deref()){
                    Ok(reply)=>{
                        out.shift_preview_update=Some(ShiftPreviewUpdate{req_id,resolve_business_date,result:Ok(reply)});
                        Ok("Đã tải xem trước đổi Ca".into())
                    }
                    Err(e)=>{
                        let msg=err(e);
                        out.shift_preview_update=Some(ShiftPreviewUpdate{req_id,resolve_business_date,result:Err(msg.clone())});
                        Err(msg)
                    }
                }
            }
            Cmd::ShiftChange{req_id,shift_code,groups,reason,idempotency_key}=>{
                if self.server_supports_shift_v1!=ServerCapability::Supported{
                    let msg="Máy chủ chưa hỗ trợ đổi Ca làm việc (shift_v1).".to_owned();
                    out.shift_change_update=Some(ShiftChangeUpdate{req_id,idempotency_key,result:Err(msg.clone()),uncertain:false});
                    return Err(msg);
                }
                match self.relay()?.shift_change(&shift_code,&groups,&reason,&idempotency_key){
                    Ok(reply)=>{
                        let upd_n=reply.get("updated_groups").and_then(Value::as_array).map_or(0,Vec::len);
                        let noop_n=reply.get("noop_groups").and_then(Value::as_array).map_or(0,Vec::len);
                        let skip_n=reply.get("skipped_groups").and_then(Value::as_array).map_or(0,Vec::len);
                        let replay=reply.get("idempotent_replay").and_then(Value::as_bool).unwrap_or(false);
                        // Reconcile rows via sync immediately even if shift_revision was unchanged or loan_rev did not move.
                        if let Err(_sync_err)=self.sync(){
                            out.op_refresh_failed=true;
                        }
                        out.shift_change_update=Some(ShiftChangeUpdate{req_id,idempotency_key,result:Ok(reply),uncertain:false});
                        if replay{
                            Ok(format!("Đã đối soát lại kết quả đổi Ca cũ ({upd_n} cập nhật, {noop_n} không đổi, {skip_n} bỏ qua)"))
                        }else{
                            Ok(format!("Đã xử lý đổi Ca: {upd_n} cập nhật, {noop_n} không đổi, {skip_n} bỏ qua"))
                        }
                    }
                    Err(e)=>{
                        let uncertain=matches!(e,RelayError::Transport);
                        let msg=err(e);
                        out.shift_change_update=Some(ShiftChangeUpdate{req_id,idempotency_key,result:Err(msg.clone()),uncertain});
                        Err(msg)
                    }
                }
            }
            Cmd::TimedLock(keys,minutes)=>{
                self.execute_timed_lock(keys,minutes,out)
            }
            Cmd::TimedLockIndefinite(keys)=>{
                self.execute_timed_lock_mode(keys,"INDEFINITE",0,out)
            }
            Cmd::LocateStart(keys)=>{
                self.execute_locate(keys,true,out)
            }
            Cmd::LocateStop(keys)=>{
                self.execute_locate(keys,false,out)
            }
            Cmd::RescueEnable=>{
                if self.relay.is_none()||!self.state_ready||self.operator.is_empty()||self.last_full_online_auth_server_ms<=0{
                    return Err("Cần đăng nhập quản trị online đầy đủ và đồng bộ trước khi bật Cứu hộ Offline OTP".into());
                }
                let host=crate::offline_rescue::HostIdentity::current();
                let base=supra_pda_manager_core::relay::selected_base_url();
                let mid=self.client_id_for(&self.operator)?;
                crate::offline_rescue::enable_rescue(&self.store,&host,&base,&mid,&self.operator,self.last_full_online_auth_server_ms,now())?;
                Ok("Đã bật Cứu hộ Offline OTP (hiệu lực tối đa 24 giờ từ lần đăng nhập online gần nhất)".into())
            }
            Cmd::RescueDisable=>{
                crate::offline_rescue::disable_rescue(&self.store)?;
                self.close_rescue(out);
                out.rescue_eligible=Some(false);
                Ok("Đã tắt Cứu hộ Offline OTP".into())
            }
            Cmd::RescueEnter{hwnd,idle_minutes}=>{
                let verifier=supra_pda_manager_core::hello::WindowsHello::for_window(hwnd);
                self.enter_rescue_with_clock(now,idle_minutes,&verifier,out)
            }
            Cmd::RescueIssueOtp{device_key,challenge_4,purpose}=>{
                let Some(ref mut active)=self.rescue_session else{
                    return Err("Chưa mở chế độ Cứu hộ Offline OTP".into());
                };
                let host=crate::offline_rescue::HostIdentity::current();
                match crate::offline_rescue::issue_rescue_otp(&self.store,&host,active,&device_key,&challenge_4,purpose,now()){
                    Ok((code,serial,ver))=>{
                        out.v21_otp_outcome=Some(V21OtpOutcome{
                            device_key,serial,challenge_4,purpose:Some(purpose),code:Some(code),
                            mode_label:"Cứu hộ Offline OTP (chế độ hạn chế)",
                            state_label:"ACTIVE (DPAPI cục bộ)",
                            key_version:Some(ver),used_legacy_fallback:false,
                            message:"Đã cấp mã OTP cứu hộ cục bộ".into(),
                        });
                        Ok("Đã cấp mã OTP cứu hộ cục bộ".into())
                    }
                    Err(e)=>{
                        if e.contains("hết hạn")||e.contains("5 phút")||e.contains("lùi thời gian"){
                            self.close_rescue(out);
                        }
                        Err(e)
                    }
                }
            }
            Cmd::RescueClose=>{
                self.close_rescue(out);
                Ok("Đã đóng chế độ Cứu hộ Offline OTP".into())
            }
            Cmd::Return(targets)=>{
                if targets.is_empty()||targets.len()>1000||targets.iter().any(|(key,session,rev)|key.len()!=64||session.is_empty()||*rev<0){
                    return Err("Danh sách trả PDA không hợp lệ".into());
                }
                let distinct:BTreeSet<_>=targets.iter().map(|(key,_,_)|key).collect();
                if distinct.len()!=targets.len(){return Err("Trùng PDA trong yêu cầu trả".into());}
                let started=Instant::now();
                let total=targets.len();let mut accepted=0;let mut failed=Vec::new();
                for (key,session,rev) in targets{
                    match self.relay()?.return_pda(&key,&session,rev){
                        Ok(reply) if reply.get("session").and_then(Value::as_str)==Some(session.as_str())
                            && (reply.get("return_pending").and_then(Value::as_bool)==Some(true)||reply.get("returned").and_then(Value::as_bool)==Some(true))=>accepted+=1,
                        Ok(_)=>failed.push("Phản hồi không khớp phiên".to_owned()),
                        Err(e)=>failed.push(err(e)),
                    }
                }
                supra_pda_manager_core::diagnostics::record("return_pda",if failed.is_empty(){"ok"}else{"partial_or_error"},if failed.is_empty(){""}else{"RETURN_FAILED"},None,started.elapsed().as_millis() as u64,"");
                match self.sync(){Ok(_)=>out.rows=Some(self.devices()?),Err(e)=>return Err(format!("Service nhận {accepted}/{total}; chưa xác minh trạng thái: {e}"))}
                if failed.is_empty(){Ok(format!("Đã yêu cầu trả {accepted}/{total} PDA; chờ PDA xác nhận"))}
                else{Err(format!("Đã yêu cầu trả {accepted}/{total}; {} lỗi: {}",failed.len(),failed[0]))}
            }
            Cmd::Save(edits,rev)=>{
                if edits.is_empty()||edits.len()>1000||rev<0{return Err("Danh sách thay đổi không hợp lệ".into());}
                let total=edits.len();let mut expected=rev;let mut failure=None;
                for e in edits{
                    match self.relay()?.set_policy(&e.key.0,&e.key.1,&e.key.2,e.allow,expected){
                        Ok(r)=>{let next=r.get("policy_rev").and_then(Value::as_i64).filter(|n|*n>=expected).ok_or("Revision phản hồi không hợp lệ")?;expected=next;self.policy_rev=next;out.saved.push(e.key);out.saved_rev=Some(next);}
                        Err(e)=>{failure=Some(err(e));break;}
                    }
                }
                let accepted=out.saved.len();
                match self.sync(){Ok(_)=>out.rows=Some(self.devices()?),Err(e)=>{return Err(format!("Đã gửi {accepted}/{total}; chưa xác minh đồng bộ: {e}"));}}
                if let Some(reason)=failure{Err(format!("Đã gửi {accepted}/{total}; còn lại chưa lưu: {reason}"))}
                else{Ok(format!("Đã gửi {accepted}/{total} thay đổi • chờ PDA áp dụng"))}
            }
            Cmd::History(_offset)=>{if !self.relay.as_ref().is_some_and(|r|r.session_valid()){return Err("Cần đăng nhập quản trị".into());}out.history=Some(self.store.journal_rows().map_err(|_|"Không đọc được lịch sử local")?);Ok(if self.store.history_incomplete().map_err(|_|"Lỗi lịch sử")?{"Lịch sử local chưa đầy đủ".into()}else{"Lịch sử local".into()})}
            Cmd::ResolveConflict(device,session,rev)=>{self.relay()?.resolve_conflict(&device,&session,rev).map_err(err)?;self.sync()?;out.rows=Some(self.devices()?);Ok("Đã yêu cầu hủy phiên xung đột; chờ PDA xác nhận".into())}
            Cmd::MaintenanceRequest(device,serial,model,proof)=>{
                self.relay()?;
                // Repair intent is durable and does not require a live privileged session.
                if let Some((_,session))=self.maintenance_session.take(){session.logout();}
                let client=self.owner_proof(&proof)?;
                if let Err(e)=client.register(&self.store){if let Some(f)=client.take_service_fault(){self.note_service_fault(f);}client.logout();return Err(err(e));}
                let response=match client.request_repair(&device,&serial,&model){
                    Ok(v)=>v,
                    Err(e)=>{if let Some(f)=client.take_service_fault(){self.note_service_fault(f);}client.logout();return Err(e);}
                };
                if let Some(f)=client.take_service_fault(){self.note_service_fault(f);}
                let id=string(&response,"requestId");
                client.logout();
                self.store.save_setting(&format!("owner_maintenance:{device}"),id.as_bytes()).map_err(|_|"Không lưu được mã yêu cầu; tra cứu bằng Manager trước khi tiếp tục")?;
                out.maintenance=Some((device,response));
                self.sync()?;out.rows=Some(self.devices()?);
                Ok("Đã lưu lệnh bàn giao vô thời hạn; chờ PDA xác nhận".into())
            }
            Cmd::MaintenanceCancel(device,id,proof)=>{
                self.relay()?;
                let client=self.owner_proof(&proof)?;
                if let Err(e)=client.register(&self.store){if let Some(f)=client.take_service_fault(){self.note_service_fault(f);}client.logout();return Err(err(e));}
                let result=client.cancel_repair(&device,&id);if let Some(f)=client.take_service_fault(){self.note_service_fault(f);}client.logout();let response=result?;
                out.maintenance=Some((device,response));self.sync()?;out.rows=Some(self.devices()?);
                Ok("Đã hủy lệnh bàn giao chưa thực thi".into())
            }
            Cmd::MaintenanceStatus(device)=>{
                let id=match self.store.setting(&format!("owner_maintenance:{device}")).map_err(|_|"Lỗi SQLite")?{
                    Some(v)=>String::from_utf8(v).map_err(|_|"Mã yêu cầu lỗi")?,
                    None=>String::new()
                };
                let client=self.maintenance_session.as_ref().filter(|(key,_)|key==&device).map(|(_,c)|c).or(self.relay.as_ref()).ok_or("AUTH_REQUIRED")?;
                let response=client.owner_maintenance_status(&device,&id)?;
                let status=string(&response,"status").to_owned();
                if status!="IN_PROGRESS"&&self.maintenance_session.as_ref().is_some_and(|(key,_)|key==&device){if let Some((_,session))=self.maintenance_session.take(){session.logout();}}
                out.maintenance=Some((device,response));
                Ok(status)
            }
            Cmd::Exit=>Ok(String::new()),
        }
    }
}
fn sync_cursors_advanced(
    prev_state:i64,next_state:i64,
    prev_history:i64,next_history:i64,
    prev_archive:&(i64,String),next_archive:&(i64,String),
)->bool{
    next_state>prev_state||next_history>prev_history||next_archive>prev_archive
}
fn parse_batch_reply(reply:&Value,total:usize)->(Vec<CommandView>,usize,usize){
    let mut commands=Vec::new();
    let mut counted_failures=0usize;
    if let Some(arr)=reply.get("results").and_then(Value::as_array){
        for item in arr{
            if let Some(view)=item.get("command").and_then(CommandView::parse){
                commands.push(view);
            }
            if item.get("ok").and_then(Value::as_bool)==Some(false)||item.get("error").is_some(){
                counted_failures+=1;
            }
        }
    }
    let failure_count=reply.get("failure_count").and_then(Value::as_u64).map(|n|n as usize).unwrap_or(counted_failures);
    let success_count=reply.get("success_count").and_then(Value::as_u64).map(|n|n as usize).unwrap_or_else(||total.saturating_sub(failure_count));
    (commands,success_count,failure_count)
}
fn ws_heartbeat_frame()->tokio_tungstenite::tungstenite::Message{
    tokio_tungstenite::tungstenite::Message::Text("ping".into())
}
// Real WebSocket-first watcher forwarding parsed V2 ManagerEvents (`changed`,
// `device_battery`, `device_disconnecting`) and connection lifecycle to `worker()`.
struct EventWatch{
    stop:Arc<std::sync::atomic::AtomicBool>,
    connected:Arc<std::sync::atomic::AtomicBool>,
}
impl EventWatch{
    fn start(token:String,wake:mpsc::Sender<Cmd>)->Self{
        use std::sync::atomic::{AtomicBool,Ordering};
        use futures_util::{SinkExt,StreamExt};
        use tokio_tungstenite::tungstenite::{client::IntoClientRequest,Message,http::HeaderValue};
        let stop=Arc::new(AtomicBool::new(false));let connected=Arc::new(AtomicBool::new(false));
        let (end,live)=(stop.clone(),connected.clone());
        thread::spawn(move||{
            let token=Zeroizing::new(token);
            let Ok(rt)=tokio::runtime::Builder::new_current_thread().enable_all().build()else{return;};
            rt.block_on(async move{
                let mut retry=2u64;
                while !end.load(Ordering::Acquire){
                    let ws_url=supra_pda_manager_core::relay::selected_base_url().replacen("https://","wss://",1).replacen("http://","ws://",1)+"/api/pda-manager/events";
                    let Ok(mut request)=ws_url.into_client_request()else{break;};
                    let Ok(mut auth)=HeaderValue::from_str(&format!("Bearer {}",token.as_str()))else{break;};auth.set_sensitive(true);
                    request.headers_mut().insert("authorization",auth);
                    if let Ok(Ok((mut ws,_)))=tokio::time::timeout(Duration::from_secs(8),tokio_tungstenite::connect_async(request)).await{
                        if end.load(Ordering::Acquire){break;}
                        live.store(true,Ordering::Release);
                        let _=wake.send(Cmd::WsConnected);
                        retry=2;
                        let began=Instant::now();let mut ping=tokio::time::interval(Duration::from_secs(25));
                        ping.tick().await;
                        loop{
                            if end.load(Ordering::Acquire)||began.elapsed()>Duration::from_secs(480){break;}
                            tokio::select!{
                                msg=ws.next()=>match msg{
                                    Some(Ok(Message::Text(t)))=>{
                                        let ev=v2_contract::parse_event(t.as_str());
                                        if ev!=ManagerEvent::Unknown{let _=wake.send(Cmd::WsEvent(ev));}
                                    }
                                    Some(Ok(Message::Close(_)))|Some(Err(_))|None=>break,
                                    _=>{}
                                },
                                _=ping.tick()=>{if !matches!(tokio::time::timeout(Duration::from_secs(4),ws.send(ws_heartbeat_frame())).await,Ok(Ok(()))){break;}},
                                _=tokio::time::sleep(Duration::from_secs(1))=>{}
                            }
                        }
                        let _=tokio::time::timeout(Duration::from_secs(1),ws.close(None)).await;
                    }
                    if live.swap(false,Ordering::AcqRel){let _=wake.send(Cmd::WsLost);}
                    for _ in 0..retry{if end.load(Ordering::Acquire){break;}tokio::time::sleep(Duration::from_secs(1)).await;}
                    retry=(retry*2).min(60);
                }
            });
        });
        Self{stop,connected}
    }
}
impl Drop for EventWatch{fn drop(&mut self){self.stop.store(true,std::sync::atomic::Ordering::Release);}}
/// One 4-hour log-send turn. The durable anchor, quiet hours and the single-flight guard
/// all live in the sender, so this never depends on a business sync or a new line.
fn manager_log_turn(store:&Store,now:u64,bearer:&str)->Option<Value>{
    use supra_pda_manager_core::manager_log_sender as sender;
    let log_dir=supra_pda_manager_core::diagnostics::log_dir();
    let mut schedule=sender::load_schedule(store);
    if schedule.next_due_ms==0{schedule=sender::SendSchedule::anchor(now);let _=sender::save_schedule(store,&schedule);}
    // A durable packet whose own retry time came due goes before the next anchor.
    let retry_at=sender::pending_state_in(&log_dir).1;
    if !schedule.due(now)&&now<retry_at{return None;}
    let outcome=match sender::send_due_logs_in(&log_dir,bearer,now){
        Ok(outcome)=>outcome,
        Err(_)=>return Some(sender::status_json(&log_dir,&schedule,sender::SendState::Error)),
    };
    if !outcome.busy{
        schedule.advance_past(now);
        if outcome.summary.sent>0{schedule.last_success_ms=now;}
        let _=sender::save_schedule(store,&schedule);
    }
    Some(sender::status_json(&log_dir,&schedule,manager_log_state(outcome)))
}
fn manager_log_state(outcome:supra_pda_manager_core::manager_log_sender::SendOutcome)->supra_pda_manager_core::manager_log_sender::SendState{
    use supra_pda_manager_core::manager_log_sender::SendState;
    if outcome.quiet{SendState::Waiting}
    else if outcome.summary.retained>0{SendState::Error}
    else if outcome.summary.sent>0{SendState::Acknowledged}
    else{SendState::Waiting}
}
fn worker(path:PathBuf,rx:mpsc::Receiver<Cmd>,tx:mpsc::Sender<Update>,ctx:egui::Context,fleet:FleetState,fleet_cache:Arc<FleetKeyCache<Dpapi>>,gate:Arc<SessionGate>,pairing_display:Arc<PairingDisplay>,wake:mpsc::Sender<Cmd>){
    let mut worker=match Worker::open(path,fleet.clone(),fleet_cache,gate,pairing_display){
        Ok(w)=>w,Err(e)=>{log_worker_startup_error(&e);let mut u=Update::blank();u.status=format!("{e}. Xem worker-startup.log trong %LOCALAPPDATA%\\SUPRA-PDA-Manager để biết thêm.");let _=tx.send(u);ctx.request_repaint();return;}
    };
    {let mut u=Update::blank();u.status="Chưa đăng nhập".into();u.rows=Some(Vec::new());let _=tx.send(u);ctx.request_repaint();}
    let mut planner=SyncPlanner::new(now_u64());
    let mut last_key=Instant::now();
    let mut last_cmd_poll=Instant::now();
    let mut last_log=Instant::now();
    let mut events:Option<EventWatch>=None;
    let mut snapshot_seq:u64=0;
    let mut active_session_gen:u64=1;
    let _=wake.send(Cmd::Resume);
    let mut known_idle=false;
    loop{
        let (cmd,manual)=match rx.recv_timeout(Duration::from_secs(1)){
            Ok(Cmd::Exit)|Err(mpsc::RecvTimeoutError::Disconnected)=>break,
            Ok(Cmd::WsConnected)=>{
                planner.ws_connected(now_u64());
                let mut u=Update::blank();
                u.command_done=false;u.ws_live=true;
                u.op_session_gen=Some(active_session_gen);
                u.authenticated=worker.relay.as_ref().is_some_and(|r|r.session_valid());
                u.online=u.authenticated&&worker.state_ready;u.policy_rev=worker.policy_rev;
                u.status="WebSocket realtime đã kết nối".into();
                if tx.send(u).is_err(){break;}
                ctx.request_repaint();
                continue;
            }
            Ok(Cmd::WsLost)=>{
                planner.ws_lost(now_u64());
                let mut u=Update::blank();
                u.command_done=false;u.ws_live=false;
                u.op_session_gen=Some(active_session_gen);
                u.authenticated=worker.relay.as_ref().is_some_and(|r|r.session_valid());
                u.online=u.authenticated&&worker.state_ready;u.policy_rev=worker.policy_rev;
                u.status="Mất WebSocket — chuyển HTTP fallback".into();
                if tx.send(u).is_err(){break;}
                ctx.request_repaint();
                continue;
            }
            Ok(Cmd::WsEvent(ev))=>{
                let at=now_u64();
                match ev{
                    ManagerEvent::Changed=>{planner.on_hint(at);}
                    ManagerEvent::DeviceBattery{device_key,battery}=>{
                        worker.tracked_keys.insert(device_key.clone());
                        worker.presence_tracker.contact(&device_key,battery.generation,at);
                        if worker.battery_tracker.apply(&device_key,battery){
                            let mut u=Update::blank();
                            u.command_done=false;u.ws_live=planner.ws_live();
                            u.op_session_gen=Some(active_session_gen);
                            u.authenticated=worker.relay.as_ref().is_some_and(|r|r.session_valid());
                            u.online=u.authenticated&&worker.state_ready;u.policy_rev=worker.policy_rev;
                            u.live_batteries=Some(worker.snapshot_batteries());
                            u.live_presence=Some(worker.snapshot_presence());
                            if tx.send(u).is_err(){break;}
                            ctx.request_repaint();
                        }
                    }
                    ManagerEvent::DeviceDisconnecting{device_key,generation,at_ms}=>{
                        worker.tracked_keys.insert(device_key.clone());
                        let ts=if at_ms>0{at_ms as u64}else{at};
                        worker.presence_tracker.disconnecting(&device_key,generation,ts);
                        let mut u=Update::blank();
                        u.command_done=false;u.ws_live=planner.ws_live();
                        u.op_session_gen=Some(active_session_gen);
                        u.authenticated=worker.relay.as_ref().is_some_and(|r|r.session_valid());
                        u.online=u.authenticated&&worker.state_ready;u.policy_rev=worker.policy_rev;
                        u.live_presence=Some(worker.snapshot_presence());
                        if tx.send(u).is_err(){break;}
                        ctx.request_repaint();
                    }
                    ManagerEvent::DeviceScreen{device_key,screen}=>{
                        worker.tracked_keys.insert(device_key.clone());
                        if let Some(sp)=ScreenPresence::from_wire(&screen,now()){
                            if worker.screen_tracker.apply(&device_key,sp){
                                let mut u=Update::blank();
                                u.command_done=false;u.ws_live=planner.ws_live();
                                u.op_session_gen=Some(active_session_gen);
                                u.authenticated=worker.relay.as_ref().is_some_and(|r|r.session_valid());
                                u.online=u.authenticated&&worker.state_ready;u.policy_rev=worker.policy_rev;
                                u.live_screen=Some(worker.snapshot_screen());
                                if tx.send(u).is_err(){break;}
                                ctx.request_repaint();
                            }
                        }
                    }
                    ManagerEvent::Unknown=>{}
                }
                continue;
            }
            Ok(Cmd::RealtimeWake)=>{
                if !worker.relay.as_ref().is_some_and(|r|r.session_valid()){continue;}
                planner.on_hint(now_u64());
                continue;
            }
            Ok(c)=>(c,true),
            Err(mpsc::RecvTimeoutError::Timeout)=>{
                // Independent 4-hour log send, on its own 60s tick: never waits on a business sync.
                if last_log.elapsed()>=Duration::from_secs(60){
                    last_log=Instant::now();
                    if let Some(token)=worker.relay.as_ref().and_then(|r|r.realtime_token()){
                        if let Some(status)=manager_log_turn(&worker.store,now_u64(),&token){
                            let mut u=Update::blank();
                            u.command_done=false;
                            u.op_session_gen=Some(active_session_gen);
                            u.ws_live=planner.ws_live();
                            u.authenticated=worker.relay.as_ref().is_some_and(|r|r.session_valid());
                            u.online=u.authenticated&&worker.state_ready;
                            u.policy_rev=worker.policy_rev;
                            u.manager_log=Some(status);
                            if tx.send(u).is_err(){break;}
                            ctx.request_repaint();
                        }
                    }
                }
                if !worker.relay.as_ref().is_some_and(|r|r.session_valid()){
                    if worker.store.setting("remembered_session_v1").ok().flatten().is_some_and(|v|!v.is_empty()){(Cmd::Resume,false)}
                    else if worker.relay.is_some(){(Cmd::Logout,false)}
                    else{continue;}
                }else{
                    let at=now_u64();
                    match planner.next_action(at){
                        SyncAction::Sweep=>(Cmd::PresenceSweep,false),
                        SyncAction::HttpSync=>{
                            if night_hours(now())&&known_idle&&worker.state_ready&&planner.ws_live(){
                                planner.http_result(at,true,false);
                                continue;
                            }
                            if last_key.elapsed()>=Duration::from_secs(600){last_key=Instant::now();(Cmd::Sync,false)}
                            else{(Cmd::RefreshState,false)}
                        }
                        SyncAction::Idle=>{
                            if !worker.command_tracker.open_ids().is_empty()&&last_cmd_poll.elapsed()>=Duration::from_secs(5){
                                last_cmd_poll=Instant::now();
                                (Cmd::V2PollCommands,false)
                            }else{continue;}
                        }
                    }
                }
            }
        };
        let mut u=Update::blank();
        u.command_done=manual;
        let started=Instant::now();
        let (inner_cmd,tracked_meta)=match &cmd{
            Cmd::Tracked{op_id,session_gen,cmd}=>(cmd.as_ref(),Some((*op_id,*session_gen))),
            other=>(other,None),
        };
        let login=matches!(inner_cmd,Cmd::Login(..)|Cmd::Resume|Cmd::ResumeOtp(..));
        let logout=matches!(inner_cmd,Cmd::Logout);
        if login||logout{events.take();planner=SyncPlanner::new(now_u64());}
        let net=matches!(inner_cmd,Cmd::Sync|Cmd::RefreshState|Cmd::RealtimeWake|Cmd::Login(..)|Cmd::Resume|Cmd::ResumeOtp(..));
        if login||logout{known_idle=false;}
        if let Some((op_id,session_gen))=tracked_meta{
            if login||logout||session_gen>active_session_gen{
                active_session_gen=session_gen;
            }
            u.completed_op_id=Some(op_id);
            u.op_session_gen=Some(session_gen);
        }else{
            u.op_session_gen=Some(active_session_gen);
        }
        worker.clear_action_faults();
        let res=worker.action(cmd,&mut u);
        let action_fault=worker.take_action_fault();
        u.op_ok=res.is_ok();
        if action_fault.is_some(){
            worker.service_unreachable=true;
            u.service_unreachable=Some(true);
            known_idle=false;
            planner.http_result(now_u64(),false,false);
        }else if net&&res.is_ok(){
            worker.service_unreachable=false;
            u.service_unreachable=Some(false);
        }
        if net{
            u.sync_ok=Some(res.is_ok());
            u.history_incomplete=Some(worker.store.history_incomplete().unwrap_or(true));
        }
        u.status=match res{
            Ok(s)=>{
                if net&&action_fault.is_none(){
                    u.latency=Some(started.elapsed().as_millis());
                    planner.http_result(now_u64(),true,u.sync_changed);
                }
                s
            }
            Err(e)=>{
                if net&&action_fault.is_none(){
                    known_idle=false;
                    planner.http_result(now_u64(),false,false);
                }
                e
            }
        };
        u.stats=worker.stats.clone();
        if login{if let Some(token)=worker.relay.as_ref().and_then(|r|r.realtime_token()){events=Some(EventWatch::start(token,wake.clone()));}}
        u.ws_live=planner.ws_live();
        u.authenticated=worker.relay.as_ref().is_some_and(|r|r.session_valid());
        if !u.authenticated{worker.service_unreachable=false;u.service_unreachable=Some(false);}
        u.online=u.authenticated&&worker.state_ready;
        u.policy_rev=worker.policy_rev;
        if u.live_batteries.is_none()&&net{u.live_batteries=Some(worker.snapshot_batteries());}
        if u.live_presence.is_none()&&net{u.live_presence=Some(worker.snapshot_presence());}
        if u.live_screen.is_none()&&net{u.live_screen=Some(worker.snapshot_screen());}
        if u.live_commands.is_none()&&!worker.tracked_command_ids.is_empty(){u.live_commands=Some(worker.snapshot_commands());}
        if u.authenticated&&!u.online{u.status=format!("Đã xác thực; đang chờ đồng bộ PDA | {}",u.status);}
        if u.authenticated&&net{u.history=worker.store.journal_rows().ok();}
        if u.online&&!worker.discovery_available{u.status.push_str(" | Relay chưa hỗ trợ tự đăng ký.");}
        if let Some(rows)=u.rows.as_ref(){known_idle=u.online&&worker.discovery_available&&night_fleet_idle(rows,now());}
        if !u.online{known_idle=false;u.rows=Some(Vec::new());}if !u.authenticated{worker.stats=None;u.stats=None;}
        if u.rows.is_some(){snapshot_seq=snapshot_seq.saturating_add(1);u.snapshot_seq=snapshot_seq;}
        if tx.send(u).is_err(){break;}ctx.request_repaint();
    }
    if let Ok(mut f)=fleet.lock(){*f=None;}
}

fn reconcile_add_asset_fallback<A:v2_contract::Api>(
    client:&V2Client<'_,A>,
    serial:&str,
    created:bool,
    reply:&Value,
    asset:&Value,
    desired_state:v2_contract::AssetState,
    exterior:v2_contract::Exterior,
)->Result<(),String>{
    let reply_asset_state=asset
        .get("asset_state")
        .and_then(Value::as_str)
        .or_else(||reply.get("asset_state").and_then(Value::as_str))
        .and_then(v2_contract::AssetState::parse);
    if reply_asset_state==Some(desired_state){return Ok(());}
    if desired_state==v2_contract::AssetState::Available&&reply_asset_state.is_none(){return Ok(());}
    let reply_rev=asset
        .get("asset_revision")
        .and_then(Value::as_i64)
        .or_else(||reply.get("asset_revision").and_then(Value::as_i64))
        .filter(|r|*r>=1);
    let expected_rev=reply_rev.unwrap_or(1);
    let req=v2_contract::AssetUpdateRequest{
        device_key:None,
        serial:Some(serial.to_owned()),
        request_id:uuid::Uuid::new_v4().to_string(),
        expected_asset_revision:expected_rev,
        asset_state:Some(desired_state),
        exterior:Some(exterior),
        physical_state:None,
        employee_code:None,
        expected_loan_session_id:None,
        expected_revision:None,
        review_required:None,
        expected_manual_only:None,
        allow_loan_recall:None,
    };
    match client.asset_update(&req){
        Ok(_)=>Ok(()),
        // Backend ed1581b8f applies asset_state atomically inside add-asset (bumping rev 1 -> 2)
        // while manualAssetView omits asset_state/asset_revision. For a newly created asset,
        // CAS_CONFLICT against expected_rev=1 indicates add-asset already applied the V2.1 state.
        Err(v2_contract::ApiError::RevisionConflict(_))
            if created&&reply_asset_state.is_none()&&reply_rev.is_none()=>Ok(()),
        Err(_)=>Err(format!(
            "Đã tạo PDA {serial}, nhưng chưa đổi được sang trạng thái {}. Máy chủ cũ có thể chưa hỗ trợ; hãy cập nhật tài sản thủ công.",
            desired_state.label()
        )),
    }
}

#[cfg(test)]
mod account_id_tests{
    use super::*;
    use sha2::{Digest,Sha256};
    fn test_worker()->Worker{
        let store=Store::open(":memory:").unwrap();
        let gate=Arc::new(SessionGate::new(supra_pda_manager_core::session_gate::IdlePolicy::MIN5,0));
        let fleet_cache=Arc::new(FleetKeyCache::new(Dpapi));
        Worker{auth_pending:None,store,legacy_client_id:uuid::Uuid::new_v4().to_string(),relay:None,state_ready:false,policy_rev:0,fleet:Arc::new(Mutex::new(None)),fleet_cache,gate,operator:String::new(),projection:Projection::default(),battery_tracker:BatteryTracker::default(),presence_tracker:PresenceTracker::default(),screen_tracker:ScreenPresenceTracker::default(),command_tracker:CommandTracker::default(),exit_issuer:ExitCodeIssuer::default(),pairing_display:Arc::new(PairingDisplay::default()),tracked_keys:BTreeSet::new(),tracked_command_ids:Vec::new(),pending:Vec::new(),discovery_available:false,maintenance_session:None,apk_session:None,stats:None,server_supports_emergency_delete:true,server_supports_immediate_force_return:true,server_supports_safe_asset_update:ServerCapability::Supported,server_supports_department_loan:ServerCapability::Supported,server_supports_per_target_timed_lock:ServerCapability::Supported,server_supports_timed_lock_v2:ServerCapability::Supported,server_supports_locate_v1:ServerCapability::Supported,server_supports_shift_v1:ServerCapability::Supported,server_supports_permission_report_v1:ServerCapability::Supported,server_supports_notice_display_v1:ServerCapability::Supported,cached_device_otp_keys:std::collections::HashMap::new(),forced_pending:None,rescue_session:None,rescue_gen:0,last_full_online_auth_server_ms:0,service_unreachable:false,last_action_fault:None}
    }
    fn authenticate_offline_otp_test_worker(worker:&mut Worker){
        // No remember token, so the synthetic session is constructed locally.
        let reply=serde_json::json!({"token":"a".repeat(64),"expires_at":now_u64()+60_000});
        worker.relay=Some(RelayClient::resume_session(&reply,worker.legacy_client_id.clone()).unwrap());
    }
    #[test]fn separate_stable_operator_ids(){
        let worker=test_worker();
        let owner=worker.client_id_for("tamnv2").unwrap();let admin=worker.client_id_for("admin").unwrap();
        assert_eq!(owner,worker.legacy_client_id);assert_ne!(owner,admin);assert_eq!(admin,worker.client_id_for(" ADMIN ").unwrap());assert_ne!(admin,worker.client_id_for("vps").unwrap());assert_ne!(admin,worker.client_id_for("dienhx").unwrap());assert_eq!(worker.client_id_for("dienhx").unwrap(),worker.client_id_for("DIENHX").unwrap());assert!(worker.client_id_for("invalid user").is_err());
    }
    #[test]fn force_return_immediate_rejects_old_backend_without_fallback(){
        let mut worker=test_worker();
        worker.state_ready=true;
        worker.server_supports_immediate_force_return=false;
        let mut out=Update::blank();
        let err=worker.action(Cmd::ForceReturnImmediateBatch{
            batch_id:"frb-12345678".into(),
            reason:"Máy mất mạng".into(),
            items:vec![supra_pda_manager_core::store::DurableForceReturnItem{
                device_key:"a".repeat(64),
                serial:"PDA-1".into(),
                employee:"NV001".into(),
                expected_loan_session_id:"sess-1".into(),
                expected_loan_rev:1,
                expected_revision:2,
                idempotency_key:"fr:frb-12345678:aaaa".into(),
                state:"pending".into(),
                detail:String::new(),
            }],
        },&mut out).unwrap_err();
        assert!(err.contains("chưa hỗ trợ Thoát ngay trên server"));
    }
    #[test]fn guarded_command_cancelled_when_gate_locks_before_dispatch(){
        let mut w=test_worker();
        w.state_ready=true;
        let permit=w.gate.authorize(OpClass::NewCommand).unwrap();
        w.gate.lock(supra_pda_manager_core::session_gate::LockReason::Manual);
        let mut out=Update::blank();
        let res=w.action(Cmd::Guarded(permit,Box::new(Cmd::V2SecurityLock("a".repeat(64),"lost".into()))),&mut out);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("khóa"));
    }
    #[test]fn offline_exit_otp_uses_per_device_secret_and_binds_nonce(){
        let mut w=test_worker();
        w.operator="tamnv2".into();
        let fleet:[u8;32]=[9u8;32];
        w.persist_fleet_key("tamnv2",&fleet);
        let device="a".repeat(64);
        let secret:[u8;32]=core::array::from_fn(|i|i as u8);
        crate::device_secret::save_device_secret(&w.store,&device,&secret).unwrap();
        let mut out=Update::blank();
        let cmd=||Cmd::OfflineExitOtp{device_key:device.clone(),challenge:"0123456789012345".into(),employee:"NV001".into()};
        let err=w.action(cmd(),&mut out).unwrap_err();
        assert!(err.contains("đã xác thực"));
        assert!(out.offline_exit_code.is_none());

        authenticate_offline_otp_test_worker(&mut w);
        let res=w.action(Cmd::OfflineExitOtp{device_key:device.clone(),challenge:"0123456789012345".into(),employee:"NV001".into()},&mut out);
        assert!(res.is_ok());
        assert_eq!(out.offline_exit_code.as_deref(),Some("00370867"));
        // Same challenge for another employee must fail
        let mut out2=Update::blank();
        assert!(w.action(Cmd::OfflineExitOtp{device_key:device.clone(),challenge:"0123456789012345".into(),employee:"NV002".into()},&mut out2).is_err());
        // A fleet key is never a substitute for another PDA's per-device secret.
        let mut out3=Update::blank();
        let err=w.action(Cmd::OfflineExitOtp{device_key:"b".repeat(64),challenge:"0123456789012345".into(),employee:"NV001".into()},&mut out3).unwrap_err();
        assert!(err.contains("khóa Offline OTP riêng"));
        w.gate.lock(supra_pda_manager_core::session_gate::LockReason::Manual);
        let mut out4=Update::blank();
        assert!(w.action(Cmd::OfflineExitOtp{device_key:device.clone(),challenge:"0123456789012345".into(),employee:"NV001".into()},&mut out4).is_err());
        assert!(out4.offline_exit_code.is_none());
        // Remove the synthetic client before logout so the test never calls the service.
        w.relay=None;
        w.action(Cmd::Logout,&mut Update::blank()).unwrap();
        assert!(crate::device_secret::load_device_secret(&w.store,&device).unwrap().is_some());
        assert!(w.fleet_cache.load(&w.store,"tamnv2").unwrap().is_none());
    }
    #[test]fn physical_pairing_runtime_enrolls_digest_and_requires_confirmation(){
        let key="a".repeat(64);
        let mut w=test_worker();
        w.state_ready=true;
        let display=w.pairing_display.clone();
        let wipe=display.clone();
        w.gate.set_on_lock(Box::new(move||wipe.clear()));
        display.0.lock().unwrap().0=key.clone();
        assert!(w.begin_otp_pairing(&key,|_|panic!("unauthenticated enrollment")).is_err());
        authenticate_offline_otp_test_worker(&mut w);
        let enroll=|digest:&str|{
            assert_eq!(digest.len(),64);
            Ok(serde_json::json!({"device_key":key}))
        };
        w.begin_otp_pairing(&key,enroll).unwrap();
        assert!(device_secret::load_device_secret(&w.store,&key).unwrap().is_none());
        let mut initial_digest=String::new();
        {
            let guard=display.0.lock().unwrap();
            let code=guard.1.as_ref().unwrap();
            let (token,secret)=code.split_once(':').unwrap();
            assert_eq!((token.len(),secret.len()),(64,64));
            assert_ne!(token,secret);
            initial_digest.push_str(&crate::vault::hex(&Sha256::digest(token.as_bytes())));
        }
        let issue=||Cmd::OfflineExitOtp{device_key:key.clone(),challenge:"0123456789012345".into(),employee:"NV001".into()};
        assert!(w.action(issue(),&mut Update::blank()).is_err());
        w.gate.lock(LockReason::Manual);
        assert!(display.0.lock().unwrap().1.is_none());
        assert!(w.action(issue(),&mut Update::blank()).is_err());
        assert!(w.action(Cmd::RevokeOtpKey(key.clone()),&mut Update::blank()).is_err());
        assert!(unlock_with_fallback(&w.gate,1,||Ok(true)));
        display.0.lock().unwrap().0=key.clone();
        w.begin_otp_pairing(&key,|digest|{
            assert_eq!(digest,initial_digest);
            enroll(digest)
        }).unwrap();
        w.action(Cmd::ConfirmOtpPairing(key.clone()),&mut Update::blank()).unwrap();
        assert!(display.0.lock().unwrap().1.is_none());

        let mut out=Update::blank();
        w.action(issue(),&mut out).unwrap();
        let secret=device_secret::load_device_secret(&w.store,&key).unwrap().unwrap();
        let expected=supra_pda_manager_core::offline_response(&secret,&key,"0123456789012345","NV001").unwrap();
        assert_eq!(out.offline_exit_code.as_deref(),Some(expected.as_str()));
        let another="b".repeat(64);
        display.0.lock().unwrap().0=another.clone();
        w.begin_otp_pairing(&another,|_|Ok(serde_json::json!({"device_key":another}))).unwrap();
        assert!(display.0.lock().unwrap().1.is_some());
        w.relay=None;
        w.action(Cmd::Logout,&mut Update::blank()).unwrap();
        assert!(display.0.lock().unwrap().1.is_none());
        assert!(w.action(issue(),&mut Update::blank()).is_err());
        authenticate_offline_otp_test_worker(&mut w);
        w.state_ready=true;
        w.action(issue(),&mut Update::blank()).unwrap();
        w.action(Cmd::RevokeOtpKey(key.clone()),&mut Update::blank()).unwrap();
        assert!(w.action(issue(),&mut Update::blank()).is_err());
    }
    #[test]fn locked_gate_never_loads_or_persists_fleet_key(){
        let w=test_worker();
        let clock=FleetClock{key:Zeroizing::new([7u8;32]),epoch_ms:1_700_000_000_000,anchor:Instant::now(),deadline:Instant::now()+Duration::from_secs(60)};
        w.gate.lock(supra_pda_manager_core::session_gate::LockReason::Manual);
        w.install_fleet_clock("tamnv2",clock).unwrap();
        assert!(w.fleet.lock().unwrap().is_none(),"no fleet clock may be loaded while locked");
        assert!(w.fleet_cache.load(&w.store,"tamnv2").unwrap().is_none(),"locked helper must not persist a DPAPI cache");
    }
    #[test]fn unlocked_gate_still_loads_and_persists_fleet_key(){
        let w=test_worker();
        let clock=FleetClock{key:Zeroizing::new([8u8;32]),epoch_ms:1_700_000_000_000,anchor:Instant::now(),deadline:Instant::now()+Duration::from_secs(60)};
        w.install_fleet_clock("tamnv2",clock).unwrap();
        assert!(w.fleet.lock().unwrap().is_some());
        assert!(w.fleet_cache.load(&w.store,"tamnv2").unwrap().is_some(),"unlocked helper must preserve normal persistence");
    }
    #[test]fn logout_clears_account_bound_admin_verifier(){
        let mut w=test_worker();
        let session=uuid::Uuid::new_v4();
        crate::lock::cache_admin_password(&w.store,"tamnv2",session,"synthetic-admin-password-1291").unwrap();
        assert!(crate::lock::admin_verifier_available(&w.store,"tamnv2",Some(session)));
        let mut out=Update::blank();
        w.action(Cmd::Logout,&mut out).unwrap();
        assert!(!crate::lock::admin_verifier_available(&w.store,"tamnv2",Some(session)),"logout must remove the cached admin verifier");
        assert!(crate::lock::verify_admin_password(&w.store,"tamnv2",Some(session),"synthetic-admin-password-1291").is_err());
    }
    #[test]fn ws_planner_and_presence_sweep_wiring(){
        let mut planner=SyncPlanner::new(0);
        let mut presence=PresenceTracker::default();
        let mut battery=BatteryTracker::default();
        let key="b".repeat(64);
        planner.ws_connected(1_000);
        assert!(planner.ws_live());
        assert_eq!(planner.next_action(1_000),SyncAction::HttpSync);
        planner.http_result(1_000,true,true);
        // Live battery event updates presence & battery without HTTP
        let ev=v2_contract::parse_event(&serde_json::json!({"type":"device_battery","device_key":key,"battery_pct":45,"charging":true,"battery_revision":3,"connection_generation":2}).to_string());
        if let ManagerEvent::DeviceBattery{device_key,battery:b}=ev{
            presence.contact(&device_key,b.generation,5_000);
            assert!(battery.apply(&device_key,b));
        }else{panic!("expected DeviceBattery");}
        assert_eq!(presence.get(&key),Presence::Online);
        assert_eq!(battery.get(&key).unwrap().pct,45);
        // Disconnect event enters Grace, sweep after 20s marks Offline
        presence.disconnecting(&key,2,10_000);
        assert_eq!(presence.get(&key),Presence::Grace);
        assert!(presence.sweep(29_999).is_empty());
        assert_eq!(presence.sweep(30_000),vec![key.clone()]);
        assert_eq!(presence.get(&key),Presence::Offline);
        // WS lost transitions to HTTP fallback backoff
        planner.ws_lost(35_000);
        assert!(!planner.ws_live());
        assert_eq!(planner.next_action(50_000),SyncAction::HttpSync);
    }
    #[test]fn ws_heartbeat_uses_text_ping_frame(){
        assert_eq!(ws_heartbeat_frame(),tokio_tungstenite::tungstenite::Message::Text("ping".into()));
    }
    #[test]fn three_cursor_sync_progress_allows_history_or_archive_only_pages(){
        let a0=(0,"".to_owned());
        let a1=(1,"s1".to_owned());
        assert!(!sync_cursors_advanced(10,10,5,5,&a0,&a0));
        assert!(sync_cursors_advanced(10,11,5,5,&a0,&a0),"state cursor advanced");
        assert!(sync_cursors_advanced(10,10,5,6,&a0,&a0),"history cursor advanced");
        assert!(sync_cursors_advanced(10,10,5,5,&a0,&a1),"archive cursor advanced");
    }
    #[test]fn parse_batch_reply_reads_results_commands_and_failure_count(){
        let k1="a".repeat(64);let k2="b".repeat(64);
        let reply=serde_json::json!({
            "success_count":1,"failure_count":1,
            "results":[
                {"device_key":k1,"ok":true,"command":{"command_id":"c1","device_key":k1,"command_type":"SECURITY_LOCK","state":"QUEUED"}},
                {"device_key":k2,"ok":false,"error":"PDA_NOT_REGISTERED"}
            ]
        });
        let (cmds,ok_n,fail_n)=parse_batch_reply(&reply,2);
        assert_eq!(cmds.len(),1);
        assert_eq!(cmds[0].command_id,"c1");
        assert_eq!((ok_n,fail_n),(1,1));
    }
    #[test]fn command_order_is_chronological_and_cleared_on_unlock(){
        let mut w=test_worker();
        let dev="a".repeat(64);
        // Deliberately use IDs where lexicographical order disagrees with chronological order ("z1" before "a2")
        let first=CommandView{command_id:"z1".into(),device_key:dev.clone(),command_type:v2_contract::CommandType::SecurityLock,state:v2_contract::CommandState::Executed,lock_level:Some(v2_contract::LockLevel::FullDo),error_code:String::new()};
        let second=CommandView{command_id:"a2".into(),device_key:dev.clone(),command_type:v2_contract::CommandType::RecallLoan,state:v2_contract::CommandState::Sent,lock_level:None,error_code:String::new()};
        w.track_command(first);
        w.track_command(second);
        assert_eq!(w.snapshot_commands().get(&dev).unwrap().command_id,"a2","chronological order must keep newest command");
        w.clear_device_commands(&[dev.clone()]);
        assert!(w.snapshot_commands().get(&dev).is_none(),"unlock must clear old commands for device");
    }
    #[test]fn offline_exit_otp_normalizes_employee_from_cache_and_allows_dots(){
        let mut w=test_worker();
        w.operator="tamnv2".into();
        authenticate_offline_otp_test_worker(&mut w);
        let key:[u8;32]=core::array::from_fn(|i|i as u8);
        w.persist_fleet_key("tamnv2",&[9u8;32]);
        crate::device_secret::save_device_secret(&w.store,&"a".repeat(64),&key).unwrap();
        w.store.cache_employee(&supra_pda_manager_core::directory::Employee{code:"nv.001".into(),name:"Test".into(),contractor:"NCC".into()},1_000).unwrap();
        let mut out=Update::blank();
        w.action(Cmd::OfflineExitOtp{device_key:"a".repeat(64),challenge:"0123456789012345".into(),employee:"NV.001".into()},&mut out).unwrap();
        let expected=supra_pda_manager_core::offline_response(&key,&"a".repeat(64),"0123456789012345","nv.001").unwrap();
        assert_eq!(out.offline_exit_code.as_deref(),Some(expected.as_str()));
    }

    struct StubV2Api{
        calls:std::cell::RefCell<Vec<(String,Value)>>,
        replies:std::cell::RefCell<Vec<Result<Value,v2_contract::ApiError>>>,
    }
    impl StubV2Api{
        fn new(replies:Vec<Result<Value,v2_contract::ApiError>>)->Self{
            Self{calls:std::cell::RefCell::new(Vec::new()),replies:std::cell::RefCell::new(replies)}
        }
    }
    impl v2_contract::Api for StubV2Api{
        fn call(&self,op:&str,body:Value)->Result<Value,v2_contract::ApiError>{
            self.calls.borrow_mut().push((op.to_owned(),body));
            self.replies.borrow_mut().remove(0)
        }
    }

    #[test]fn add_asset_v21_matching_state_skips_step2_no_cas_conflict(){
        for state in [
            v2_contract::AssetState::Available,
            v2_contract::AssetState::LentOut,
            v2_contract::AssetState::DamagedAtDc,
            v2_contract::AssetState::SentForRepair,
        ]{
            let api=StubV2Api::new(vec![]);
            let client=V2Client::new(&api);
            let reply=serde_json::json!({
                "created":true,
                "device_key":"",
                "asset":{"serial":"SN-V21","device_key":"","asset_state":state.wire(),"asset_revision":2}
            });
            reconcile_add_asset_fallback(&client,"SN-V21",true,&reply,&reply["asset"],state,v2_contract::Exterior::Good).unwrap();
            assert!(api.calls.borrow().is_empty(),"must not call asset/update when add-asset already returned matching asset_state");
        }
    }

    #[test]fn add_asset_legacy_fallback_uses_revision_at_least_one(){
        let ok_reply=serde_json::json!({
            "ok":true,"request_id":"r1","asset_state":"DAMAGED_AT_DC","exterior":"SCREEN_BROKEN",
            "recall_state":"IDLE","review_required":false,"asset_revision":2,"loan_session_revoked":false
        });
        // 1) Missing asset_state and missing asset_revision -> defaults to expected_asset_revision = 1 (never 0)
        let api1=StubV2Api::new(vec![Ok(ok_reply.clone())]);
        let reply1=serde_json::json!({"created":true,"device_key":"","asset":{"serial":"SN-OLD1","device_key":""}});
        reconcile_add_asset_fallback(&V2Client::new(&api1),"SN-OLD1",true,&reply1,&reply1["asset"],v2_contract::AssetState::DamagedAtDc,v2_contract::Exterior::ScreenBroken).unwrap();
        assert_eq!(api1.calls.borrow().len(),1);
        assert_eq!(api1.calls.borrow()[0].0,"asset/update");
        assert_eq!(api1.calls.borrow()[0].1["expected_asset_revision"],1);
        assert_eq!(api1.calls.borrow()[0].1["asset_state"],"DAMAGED_AT_DC");
        assert_eq!(api1.calls.borrow()[0].1["exterior"],"SCREEN_BROKEN");

        // 2) Zero asset_revision in reply -> clamped to >= 1
        let api2=StubV2Api::new(vec![Ok(ok_reply.clone())]);
        let reply2=serde_json::json!({"created":true,"device_key":"","asset":{"serial":"SN-OLD2","device_key":"","asset_revision":0}});
        reconcile_add_asset_fallback(&V2Client::new(&api2),"SN-OLD2",true,&reply2,&reply2["asset"],v2_contract::AssetState::SentForRepair,v2_contract::Exterior::Good).unwrap();
        assert_eq!(api2.calls.borrow()[0].1["expected_asset_revision"],1);

        // 3) Explicit revision >= 1 with mismatched asset_state -> preserves exact revision
        let api3=StubV2Api::new(vec![Ok(ok_reply)]);
        let reply3=serde_json::json!({"created":false,"device_key":"","asset":{"serial":"SN-OLD3","device_key":"","asset_state":"AVAILABLE","asset_revision":4}});
        reconcile_add_asset_fallback(&V2Client::new(&api3),"SN-OLD3",false,&reply3,&reply3["asset"],v2_contract::AssetState::LentOut,v2_contract::Exterior::Good).unwrap();
        assert_eq!(api3.calls.borrow()[0].1["expected_asset_revision"],4);
    }

    #[test]fn add_asset_ed1581b8f_atomic_cas_conflict_and_legacy_unsupported_error(){
        // Backend ed1581b8f returns manualAssetView (no asset_state/asset_revision) after atomically bumping rev 1 -> 2.
        let api_ed=StubV2Api::new(vec![Err(v2_contract::ApiError::RevisionConflict("CAS_CONFLICT".into()))]);
        let reply_ed=serde_json::json!({"created":true,"device_key":"","asset":{"serial":"SN-ED15","device_key":"","condition_state":"INTACT"}});
        reconcile_add_asset_fallback(&V2Client::new(&api_ed),"SN-ED15",true,&reply_ed,&reply_ed["asset"],v2_contract::AssetState::DamagedAtDc,v2_contract::Exterior::Good).unwrap();
        assert_eq!(api_ed.calls.borrow().len(),1);
        assert_eq!(api_ed.calls.borrow()[0].1["expected_asset_revision"],1);

        // Very old backend without asset/update -> clean Vietnamese error message.
        let api_old=StubV2Api::new(vec![Err(v2_contract::ApiError::Rejected("NOT_FOUND".into()))]);
        let err=reconcile_add_asset_fallback(&V2Client::new(&api_old),"SN-V20",true,&reply_ed,&reply_ed["asset"],v2_contract::AssetState::SentForRepair,v2_contract::Exterior::Good).unwrap_err();
        assert!(err.contains("SN-V20"),"unexpected error: {err}");
        assert!(err.contains("Gửi sửa chữa"),"unexpected error: {err}");
        assert!(err.contains("thủ công"),"unexpected error: {err}");
    }

    #[test]fn legacy_backend_blocks_dangerous_r2_damaged_asset_update_without_safe_mode(){
        let mut w=test_worker();
        w.state_ready=true;
        w.server_supports_safe_asset_update=ServerCapability::Unsupported;
        let req=v2_contract::AssetUpdateRequest{
            device_key:Some("a".repeat(64)),
            serial:Some("PDA-OLD".into()),
            request_id:"legacy-block-1".into(),
            expected_asset_revision:2,
            asset_state:Some(v2_contract::AssetState::DamagedAtDc),
            exterior:None,
            physical_state:None,
            employee_code:None,
            expected_loan_session_id:None,
            expected_revision:None,
            review_required:None,
            expected_manual_only:None,
            allow_loan_recall:Some(false),
        };
        let mut out=Update::blank();
        let err=w.action(Cmd::V2AssetUpdate(req),&mut out).unwrap_err();
        assert!(err.contains("bảo vệ phiên mượn"),"unexpected err: {err}");
        assert_eq!(out.op_outcome,Some(supra_pda_manager_core::command_queue::OpOutcome::Failed));
        assert!(matches!(out.asset_update_result,Some(Err((false,_)))));
    }

    #[test]fn pack3_r3_owner_proof_rejects_email_and_legacy_server_blocks_lent_out(){
        let mut w=test_worker();
        w.state_ready=true;
        // B.1: Non-6-digit / password / email-code string must be rejected by owner_proof (no login_privileged fallback)
        assert!(w.owner_proof("email-otp-12345678").is_err());
        assert!(w.owner_proof("MyPassword123").is_err());
        assert!(w.owner_proof("12345").is_err());
        // A.3: Legacy server without department_loan_v1 capability must block sending LENT_OUT
        w.server_supports_department_loan=ServerCapability::Unsupported;
        let req=v2_contract::AssetUpdateRequest{
            device_key:Some("a".repeat(64)),
            serial:Some("PDA-01".into()),
            request_id:"r3-legacy-lent".into(),
            expected_asset_revision:1,
            asset_state:Some(v2_contract::AssetState::LentOut),
            exterior:None,physical_state:None,employee_code:None,
            expected_loan_session_id:None,expected_revision:None,
            review_required:None,expected_manual_only:None,allow_loan_recall:Some(false),
        };
        let mut out=Update::blank();
        let res=w.action(Cmd::V2AssetUpdate(req),&mut out);
        assert!(res.is_err(),"legacy backend without department_loan_v1 must block LENT_OUT");
    }

    #[test]fn pack5_b_asset_update_modes_full_wire_matrix_single_and_batch(){
        let mut w=test_worker();
        w.reset_server_capabilities();
        let dk="a".repeat(64);
        let mk_lent_req=|rid:&str|v2_contract::AssetUpdateRequest{
            device_key:Some(dk.clone()),
            serial:Some("PDA-B1".into()),
            request_id:rid.into(),
            expected_asset_revision:1,
            asset_state:Some(v2_contract::AssetState::LentOut),
            exterior:None,physical_state:None,employee_code:None,
            expected_loan_session_id:None,expected_revision:None,
            review_required:None,expected_manual_only:None,allow_loan_recall:Some(false),
        };
        // 1) Before any sync succeeds -> Unverified (NOT falsely claiming server unsupported!)
        assert_eq!(w.server_supports_department_loan,ServerCapability::Unverified);
        assert_eq!(w.server_supports_safe_asset_update,ServerCapability::Unverified);
        w.state_ready=true;
        let mut out=Update::blank();
        let err_unverified=w.action(Cmd::V2AssetUpdate(mk_lent_req("b-unv-1")),&mut out).unwrap_err();
        assert!(err_unverified.contains("Chưa xác minh"),"expected unverified msg, got: {err_unverified}");
        assert!(!err_unverified.contains("Máy chủ chưa hỗ trợ"),"must not falsely claim unsupported when sync unverified");

        // 2) Legacy server sync omitting asset_update_modes -> Unsupported
        w.ingest_wire_sync_pages(vec![serde_json::json!({
            "events":[],"devices":[],"state_cursor":1,"policy_rev":0,"policy":[],
            "history_floor":0,"history_gap":false,"more":false,"stats":{"total":0}
        })]).unwrap();
        assert_eq!(w.server_supports_department_loan,ServerCapability::Unsupported);
        assert_eq!(w.server_supports_safe_asset_update,ServerCapability::Unsupported);
        assert_eq!(w.server_supports_per_target_timed_lock,ServerCapability::Unsupported);
        let mut out2=Update::blank();
        let err_legacy=w.action(Cmd::V2AssetUpdate(mk_lent_req("b-leg-1")),&mut out2).unwrap_err();
        assert!(err_legacy.contains("department_loan_v1"),"expected unsupported msg, got: {err_legacy}");

        // 3) Empty asset_update_modes -> Unsupported
        w.ingest_wire_sync_pages(vec![serde_json::json!({
            "events":[],"devices":[],"state_cursor":2,"policy_rev":0,
            "history_floor":0,"history_gap":false,"more":false,
            "asset_update_modes":[]
        })]).unwrap();
        assert_eq!(w.server_supports_department_loan,ServerCapability::Unsupported);
        assert_eq!(w.server_supports_safe_asset_update,ServerCapability::Unsupported);

        // 4) Only safe_no_recall -> safe Supported, dept Unsupported
        w.ingest_wire_sync_pages(vec![serde_json::json!({
            "events":[],"devices":[],"state_cursor":3,"policy_rev":0,
            "history_floor":0,"history_gap":false,"more":false,
            "asset_update_modes":["safe_no_recall"]
        })]).unwrap();
        assert_eq!(w.server_supports_safe_asset_update,ServerCapability::Supported);
        assert_eq!(w.server_supports_department_loan,ServerCapability::Unsupported);

        // 5) Only department_loan_v1 -> dept Supported, safe Unsupported
        w.ingest_wire_sync_pages(vec![serde_json::json!({
            "events":[],"devices":[],"state_cursor":4,"policy_rev":0,
            "history_floor":0,"history_gap":false,"more":false,
            "asset_update_modes":["department_loan_v1"]
        })]).unwrap();
        assert_eq!(w.server_supports_safe_asset_update,ServerCapability::Unsupported);
        assert_eq!(w.server_supports_department_loan,ServerCapability::Supported);

        // 6) Multi-page sync: page 1 advertises both asset_update_modes & timed_lock_modes, page 2 omits them -> preserved!
        w.ingest_wire_sync_pages(vec![
            serde_json::json!({
                "events":[],"devices":[],"state_cursor":5,"policy_rev":0,
                "history_floor":0,"history_gap":false,"more":true,
                "asset_update_modes":["safe_no_recall","department_loan_v1"],
                "timed_lock_modes":["atomic_v1","per_target_v1"]
            }),
            serde_json::json!({
                "events":[],"devices":[],"state_cursor":6,"policy_rev":0,
                "history_floor":0,"history_gap":false,"more":false,
                "stats":{"total":1}
            }),
        ]).unwrap();
        assert_eq!(w.server_supports_safe_asset_update,ServerCapability::Supported);
        assert_eq!(w.server_supports_department_loan,ServerCapability::Supported);
        assert_eq!(w.server_supports_per_target_timed_lock,ServerCapability::Supported);

        // Single V2AssetUpdate now passes capability guard (reaches relay login check, NOT unsupported!)
        let mut out3=Update::blank();
        let err_auth=w.action(Cmd::V2AssetUpdate(mk_lent_req("b-ok-1")),&mut out3).unwrap_err();
        assert_eq!(err_auth,"Cần đăng nhập quản trị online","capability guard must allow LENT_OUT when Supported");

        // Reset session -> back to Unverified
        w.reset_server_capabilities();
        assert_eq!(w.server_supports_department_loan,ServerCapability::Unverified);
        assert_eq!(w.server_supports_safe_asset_update,ServerCapability::Unverified);
        assert_eq!(w.server_supports_per_target_timed_lock,ServerCapability::Unverified);
    }

    #[test]fn pack5_c_v21_otp_dpapi_offline_reconcile_and_rust_java_vectors(){
        use supra_pda_manager_core::offline_otp::{decode_hex_32,v22_recovery_4to6_purpose,OtpPurpose};
        // 1) Cross-language contract vector verification (exact same vectors as Android OtpVectorsV21Test)
        let k1=decode_hex_32("488dbee59a593d2a3074e3a7b00b223dca221aa1052fa2bec5c801230e0a8800").unwrap();
        let dk1="000000000000000000000000000000000000000000000000000000000000000b";
        assert_eq!(v22_recovery_4to6_purpose(&k1,OtpPurpose::ExitSession,dk1,"SN-V21-001",1,"0001").unwrap(),"856565");
        assert_eq!(v22_recovery_4to6_purpose(&k1,OtpPurpose::Admin,dk1,"SN-V21-001",1,"0001").unwrap(),"512536");
        // Canonical ID:... serial vector (cross-verified in Android OtpVectorsV21Test)
        let id_exit=v22_recovery_4to6_purpose(&k1,OtpPurpose::ExitSession,dk1,"ID:DEADBEEF01",1,"0420").unwrap();
        let id_admin=v22_recovery_4to6_purpose(&k1,OtpPurpose::Admin,dk1,"ID:DEADBEEF01",1,"0420").unwrap();
        assert_eq!(id_exit.len(),6);
        assert_eq!(id_admin.len(),6);
        assert_ne!(id_exit,id_admin);

        // 2) Unauthenticated worker (even if operator string is set) MUST refuse Offline OTP
        let mut w=test_worker();
        w.operator="tamnv2".into();
        w.state_ready=true;
        let base_url=supra_pda_manager_core::relay::selected_base_url();
        device_secret::save_v21_otp_key(&w.store,&base_url,"tamnv2",dk1,"SN-V21-001",1,&k1,now_u64()).unwrap();
        w.ingest_wire_sync_pages(vec![serde_json::json!({
            "events":[],
            "devices":[{"device_key":dk1,"serial":"SN-V21-001","state_rev":1,"otp_key_version":1,"otp_key_state":"ACTIVE"}],
            "state_cursor":1,"policy_rev":0,"policy":[],"history_floor":0,"history_gap":false,"more":false
        })]).unwrap();
        let mut out_unauth=Update::blank();
        assert!(w.action(Cmd::V21OtpIssue{
            device_key:dk1.into(),serial:"SN-V21-001".into(),challenge_4:"0001".into(),purpose:OtpPurpose::ExitSession
        },&mut out_unauth).is_err(),"unauthenticated worker must never issue Offline OTP");

        // 3) RAM-empty reconciliation: version rotation (v1 -> v2), PROVISIONED, and REVOKED MUST erase stale DPAPI!
        assert!(w.cached_device_otp_keys.is_empty(),"RAM cache empty simulates restart");
        w.ingest_wire_sync_pages(vec![serde_json::json!({
            "events":[],
            "devices":[{"device_key":dk1,"serial":"SN-V21-001","state_rev":2,"otp_key_version":2,"otp_key_state":"ACTIVE"}],
            "state_cursor":2,"policy_rev":0,"policy":[],"history_floor":0,"history_gap":false,"more":false
        })]).unwrap();
        assert!(device_secret::load_v21_otp_key(&w.store,&base_url,"tamnv2",dk1,None,None).unwrap().is_none(),"version rotation with empty RAM must erase stale v1 DPAPI key");

        device_secret::save_v21_otp_key(&w.store,&base_url,"tamnv2",dk1,"SN-V21-001",2,&k1,now_u64()).unwrap();
        w.ingest_wire_sync_pages(vec![serde_json::json!({
            "events":[],
            "devices":[{"device_key":dk1,"serial":"SN-V21-001","state_rev":3,"otp_key_version":2,"otp_key_state":"PROVISIONED"}],
            "state_cursor":3,"policy_rev":0,"policy":[],"history_floor":0,"history_gap":false,"more":false
        })]).unwrap();
        assert!(device_secret::load_v21_otp_key(&w.store,&base_url,"tamnv2",dk1,None,None).unwrap().is_none(),"PROVISIONED un-ACKed state must erase DPAPI key");

        device_secret::save_v21_otp_key(&w.store,&base_url,"tamnv2",dk1,"SN-V21-001",2,&k1,now_u64()).unwrap();
        w.ingest_wire_sync_pages(vec![serde_json::json!({
            "events":[],
            "devices":[{"device_key":dk1,"serial":"SN-V21-001","state_rev":4,"otp_key_version":2,"otp_key_state":"REVOKED"}],
            "state_cursor":4,"policy_rev":0,"policy":[],"history_floor":0,"history_gap":false,"more":false
        })]).unwrap();
        assert!(device_secret::load_v21_otp_key(&w.store,&base_url,"tamnv2",dk1,None,None).unwrap().is_none());
    }

    #[test]fn pack5_5a_per_target_reply_validation_rejects_malformed_payloads(){
        let a="a".repeat(64);
        let b="b".repeat(64);
        let c="c".repeat(64);
        let sent=vec![a.clone(),b.clone()];
        let ok_unlock=serde_json::json!({
            "accepted":1,"rejected":1,"until_ms":0,"revisions":{&a:5},
            "results":[
                {"device_key":&a,"ok":true,"revision":5,"until_ms":0,"status":"UNLOCK_QUEUED"},
                {"device_key":&b,"ok":false,"status":"REJECTED","error_code":"PDA_MAINTENANCE_ACTIVE"}
            ]
        });
        let parsed=parse_per_target_timed_lock_reply(&ok_unlock,&sent,0).unwrap();
        assert_eq!(parsed.accepted,vec![(a.clone(),5)]);
        assert_eq!(parsed.rejected,vec![(b.clone(),"PDA_MAINTENANCE_ACTIVE".to_owned())]);

        let all_rej=serde_json::json!({
            "accepted":0,"rejected":2,"until_ms":0,"revisions":{},
            "results":[
                {"device_key":&a,"ok":false,"status":"REJECTED","error_code":"PDA_DELETE_PENDING"},
                {"device_key":&b,"ok":false,"status":"REJECTED","error_code":"MANUAL_ASSET_NOT_ENROLLED"}
            ]
        });
        let p_rej=parse_per_target_timed_lock_reply(&all_rej,&sent,0).unwrap();
        assert!(p_rej.accepted.is_empty());
        assert_eq!(p_rej.rejected.len(),2);

        let missing=serde_json::json!({"accepted":1,"rejected":0,"results":[{"device_key":&a,"ok":true,"revision":5,"until_ms":0,"status":"UNLOCK_QUEUED"}]});
        assert!(parse_per_target_timed_lock_reply(&missing,&sent,0).is_err());

        let dup=serde_json::json!({"accepted":2,"rejected":0,"results":[
            {"device_key":&a,"ok":true,"revision":5,"until_ms":0,"status":"UNLOCK_QUEUED"},
            {"device_key":&a,"ok":true,"revision":5,"until_ms":0,"status":"UNLOCK_QUEUED"}
        ]});
        assert!(parse_per_target_timed_lock_reply(&dup,&sent,0).is_err());

        let foreign=serde_json::json!({"accepted":2,"rejected":0,"results":[
            {"device_key":&a,"ok":true,"revision":5,"until_ms":0,"status":"UNLOCK_QUEUED"},
            {"device_key":&c,"ok":true,"revision":6,"until_ms":0,"status":"UNLOCK_QUEUED"}
        ]});
        assert!(parse_per_target_timed_lock_reply(&foreign,&sent,0).is_err());

        let bad_cnt=serde_json::json!({"accepted":2,"rejected":0,"results":[
            {"device_key":&a,"ok":true,"revision":5,"until_ms":0,"status":"UNLOCK_QUEUED"},
            {"device_key":&b,"ok":false,"status":"REJECTED","error_code":"PDA_MAINTENANCE_ACTIVE"}
        ]});
        assert!(parse_per_target_timed_lock_reply(&bad_cnt,&sent,0).is_err());

        let bad_rev=serde_json::json!({"accepted":1,"rejected":1,"results":[
            {"device_key":&a,"ok":true,"revision":0,"until_ms":0,"status":"UNLOCK_QUEUED"},
            {"device_key":&b,"ok":false,"status":"REJECTED","error_code":"PDA_MAINTENANCE_ACTIVE"}
        ]});
        assert!(parse_per_target_timed_lock_reply(&bad_rev,&sent,0).is_err());

        let bad_status=serde_json::json!({"accepted":1,"rejected":1,"results":[
            {"device_key":&a,"ok":true,"revision":5,"until_ms":0,"status":"PENDING_DELIVERY"},
            {"device_key":&b,"ok":false,"status":"REJECTED","error_code":"PDA_MAINTENANCE_ACTIVE"}
        ]});
        assert!(parse_per_target_timed_lock_reply(&bad_status,&sent,0).is_err());
    }

    #[cfg(feature="test-endpoint")]
    mod pack5_real_http_tests{
        use super::*;
        use std::io::{Read,Write};
        use std::net::TcpListener;
        use std::sync::{Arc,Mutex};
        use std::sync::atomic::{AtomicBool,Ordering};

        #[derive(Clone,Default)]
        struct MockRelayState{
            fail_restore_500:bool,
            fail_fleet_500:bool,
            fail_sync_500:bool,
            fail_login_status:Option<(u16,String)>,
            fail_register_status:Option<(u16,String)>,
            fail_otp_status:Option<(u16,String)>,
            otp_response_override:Option<Value>,
            timed_lock_writes:usize,
            last_timed_lock_body:Option<Value>,
            timed_lock_reply:Option<Value>,
            advertise_per_target:bool,
            advertise_timed_lock_v2:bool,
            advertise_locate_v1:bool,
        }

        struct LocalMockRelay{
            url:String,
            stop:Arc<AtomicBool>,
            state:Arc<Mutex<MockRelayState>>,
            handle:Option<std::thread::JoinHandle<()>>,
        }
        impl LocalMockRelay{
            fn start(initial:MockRelayState,dk:&str,serial:&str,otp_key_hex:&str)->Self{
                let listener=TcpListener::bind("127.0.0.1:0").expect("bind mock relay");
                let port=listener.local_addr().unwrap().port();
                listener.set_nonblocking(true).unwrap();
                let stop=Arc::new(AtomicBool::new(false));
                let state=Arc::new(Mutex::new(initial));
                let stop_c=stop.clone();
                let state_c=state.clone();
                let dk=dk.to_owned();
                let serial=serial.to_owned();
                let otp_key_hex=otp_key_hex.to_owned();
                let handle=std::thread::spawn(move||{
                    while !stop_c.load(Ordering::Acquire){
                        match listener.accept(){
                            Ok((mut stream,_))=>{
                                let _=stream.set_nonblocking(false);
                                let _=stream.set_read_timeout(Some(Duration::from_secs(2)));
                                let mut raw=Vec::new();
                                let mut tmp=[0u8;4096];
                                let mut header_end=None;
                                let mut content_len=0usize;
                                loop{
                                    let n=stream.read(&mut tmp).unwrap_or(0);
                                    if n==0{break;}
                                    raw.extend_from_slice(&tmp[..n]);
                                    if header_end.is_none(){
                                        if let Some(pos)=raw.windows(4).position(|w|w==b"\r\n\r\n"){
                                            header_end=Some(pos+4);
                                            let hdr=String::from_utf8_lossy(&raw[..pos]);
                                            for line in hdr.lines(){
                                                if let Some((k,v))=line.split_once(':'){
                                                    if k.trim().eq_ignore_ascii_case("content-length"){
                                                        content_len=v.trim().parse().unwrap_or(0);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if let Some(he)=header_end{
                                        if raw.len()>=he+content_len{break;}
                                    }
                                }
                                if raw.is_empty(){continue;}
                                let req=String::from_utf8_lossy(&raw);
                                let first_line=req.lines().next().unwrap_or("");
                                let path=first_line.split_whitespace().nth(1).unwrap_or("");
                                let body_str=header_end.map(|he|String::from_utf8_lossy(&raw[he..raw.len().min(he+content_len)]).into_owned()).unwrap_or_else(||"{}".into());
                                let body_val:Value=serde_json::from_str(&body_str).unwrap_or_else(|_|serde_json::json!({}));
                                let mut st=state_c.lock().unwrap();
                                let now_ms=now();
                                let exp_ms=now_ms+3_600_000;
                                let (code,resp_body):(u16,Value)=match path{
                                    "/api/pda-manager/auth/login"=>{
                                        if let Some((sc,ref ec))=st.fail_login_status{
                                            (sc,serde_json::json!({"error":ec}))
                                        }else{
                                            (200,serde_json::json!({
                                                "token":"a".repeat(64),
                                                "expires_at":exp_ms,
                                                "remember_token":"b".repeat(64),
                                                "remember_expires_at":exp_ms+86_400_000
                                            }))
                                        }
                                    }
                                    "/api/pda-manager/auth/business-proof"=>{
                                        (200,serde_json::json!({
                                            "token":"e".repeat(64),
                                            "expires_at":exp_ms
                                        }))
                                    }
                                    "/api/pda-manager/auth/logout"=>{
                                        (200,serde_json::json!({"ok":true}))
                                    }
                                    "/api/pda-manager/auth/restore"=>{
                                        if st.fail_restore_500{
                                            (500,serde_json::json!({"error":"INTERNAL_ERROR"}))
                                        }else{
                                            (200,serde_json::json!({
                                                "token":"c".repeat(64),
                                                "expires_at":exp_ms,
                                                "remember_token":"d".repeat(64),
                                                "remember_expires_at":exp_ms+86_400_000
                                            }))
                                        }
                                    }
                                    "/api/agent/pda-manager/v1/fleet-key"=>{
                                        if st.fail_fleet_500{
                                            (500,serde_json::json!({"error":"FLEET_500"}))
                                        }else{
                                            (200,serde_json::json!({
                                                "secret":"1".repeat(64),
                                                "server_now_ms":now_ms
                                            }))
                                        }
                                    }
                                    "/api/agent/pda-manager/v1/register"=>{
                                        if let Some((sc,ref ec))=st.fail_register_status{
                                            (sc,serde_json::json!({"error":ec}))
                                        }else{
                                            (200,serde_json::json!({"ack_seq":0,"history_floor":0}))
                                        }
                                    }
                                    "/api/agent/pda-manager/v1/sync"=>{
                                        if st.fail_sync_500{
                                            (500,serde_json::json!({"error":"SYNC_500"}))
                                        }else{
                                            let modes=if st.advertise_per_target{serde_json::json!(["atomic_v1","per_target_v1"])}else{serde_json::json!(["atomic_v1"])};
                                            let cur=body_val.get("state_cursor").and_then(Value::as_i64).unwrap_or(0);
                                            let devs=if cur>=1{
                                                serde_json::json!([])
                                            }else{
                                                serde_json::json!([{
                                                    "device_key":dk,"serial":serial,"state_rev":1,
                                                    "otp_key_version":1,"otp_key_state":"ACTIVE",
                                                    "timed_lock_supported":true,"last_sync_at":now_ms,"online":true
                                                }])
                                            };
                                            (200,serde_json::json!({
                                                "events":[],
                                                "devices":devs,
                                                "timed_lock_modes":modes,
                                                "timed_lock_v2":st.advertise_timed_lock_v2,
                                                "locate_v1":st.advertise_locate_v1,
                                                "state_cursor":1,"policy_rev":0,"policy":[],"history_floor":0,"history_gap":false,"more":false
                                            }))
                                        }
                                    }
                                    "/api/agent/pda-manager/v1/pending-devices"=>{
                                        (200,serde_json::json!({"pending":[]}))
                                    }
                                    "/api/agent/pda-manager/v1/otp/provision"=>{
                                        if let Some((sc,ref ec))=st.fail_otp_status{
                                            (sc,serde_json::json!({"error":ec,"error_code":ec}))
                                        }else if let Some(ref ov)=st.otp_response_override{
                                            (200,ov.clone())
                                        }else{
                                            (200,serde_json::json!({
                                                "device_key":dk,"serial":serial,"otp_key_version":1,
                                                "state":"ACTIVE","acked_at":now_ms-1000,"server_now_ms":now_ms,
                                                "device_otp_key_hex":otp_key_hex
                                            }))
                                        }
                                    }
                                    "/api/agent/pda-manager/v1/timed-lock"=>{
                                        st.timed_lock_writes+=1;
                                        st.last_timed_lock_body=Some(body_val.clone());
                                        if let Some(ref custom)=st.timed_lock_reply{
                                            (200,custom.clone())
                                        }else{
                                            let keys=body_val.get("device_keys").and_then(Value::as_array).cloned().unwrap_or_default();
                                            (200,serde_json::json!({"accepted":keys.len(),"until_ms":0,"server_now_ms":now_ms}))
                                        }
                                    }
                                    "/api/agent/pda-manager/v1/locate"=>{
                                        let keys=body_val.get("device_keys").and_then(Value::as_array).cloned().unwrap_or_default();
                                        let act=body_val.get("action").and_then(Value::as_str).unwrap_or("START");
                                        let mut res=Vec::new();
                                        for k in &keys{
                                            let ks=k.as_str().unwrap_or("");
                                            if ks==dk{
                                                res.push(serde_json::json!({"device_key":ks,"ok":true,"revision":3,"desired_state":if act=="START"{"RINGING"}else{"IDLE"},"status":if act=="START"{"PENDING_DELIVERY"}else{"CANCELLED"}}));
                                            }else{
                                                res.push(serde_json::json!({"device_key":ks,"ok":false,"status":"REJECTED","error_code":"LOCATE_UNSUPPORTED"}));
                                            }
                                        }
                                        let acc=res.iter().filter(|r|r["ok"]==serde_json::json!(true)).count();
                                        (200,serde_json::json!({"accepted":acc,"rejected":res.len()-acc,"action":act,"results":res}))
                                    }
                                    _=>{(404,serde_json::json!({"error":"NOT_FOUND"}))}
                                };
                                drop(st);
                                let payload=resp_body.to_string();
                                let http=format!("HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",payload.len());
                                let _=stream.write_all(http.as_bytes());
                                let _=stream.flush();
                                let _=stream.shutdown(std::net::Shutdown::Write);
                                let mut drain=[0u8;64];
                                let _=stream.read(&mut drain);
                            }
                            Err(ref e) if e.kind()==std::io::ErrorKind::WouldBlock=>{
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            Err(_)=>break,
                        }
                    }
                });
                Self{url:format!("http://127.0.0.1:{port}"),stop,state,handle:Some(handle)}
            }
            fn stop_now(&mut self){
                self.stop.store(true,Ordering::Release);
                if let Some(h)=self.handle.take(){let _=h.join();}
            }
        }
        impl Drop for LocalMockRelay{fn drop(&mut self){self.stop_now();}}

        struct IsolatedTestProfile{
            root:PathBuf,
            localappdata:PathBuf,
            db_path:PathBuf,
            logs_dir:PathBuf,
            cache_dir:PathBuf,
            _log_guard:supra_pda_manager_core::diagnostics::ScopedLogDirOverride,
        }
        impl IsolatedTestProfile{
            fn new(tag:&str)->Self{
                let root=PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("test-profiles").join(format!("supra-pda-test-{tag}-{}-{}",std::process::id(),uuid::Uuid::new_v4()));
                let localappdata=root.join("localappdata");
                let app_dir=localappdata.join("SUPRA-PDA-Manager");
                let logs_dir=app_dir.join("logs");
                let cache_dir=app_dir.join("cache");
                std::fs::create_dir_all(&logs_dir).expect("create isolated logs dir");
                std::fs::create_dir_all(&cache_dir).expect("create isolated cache dir");
                let db_path=app_dir.join("manager.db");
                let log_guard=supra_pda_manager_core::diagnostics::override_thread_log_dir(logs_dir.clone());
                Self{root,localappdata,db_path,logs_dir,cache_dir,_log_guard:log_guard}
            }
            fn apply_child_env<'a>(&self,cmd:&'a mut std::process::Command)->&'a mut std::process::Command{
                cmd.env("LOCALAPPDATA",&self.localappdata)
                   .env("APPDATA",&self.localappdata)
                   .env("SUPRA_PDA_TEST_CACHE_DIR",&self.cache_dir)
            }
        }
        impl Drop for IsolatedTestProfile{
            fn drop(&mut self){let _=std::fs::remove_dir_all(&self.root);}
        }

        fn open_worker_at(db_path:&std::path::Path)->Worker{
            let fleet=Arc::new(std::sync::Mutex::new(None));
            let cache=Arc::new(FleetKeyCache::new(Dpapi));
            let gate=Arc::new(SessionGate::new(supra_pda_manager_core::session_gate::IdlePolicy::MIN5,1_000));
            let pair=Arc::new(PairingDisplay::default());
            Worker::open(db_path.to_path_buf(),fleet,cache,gate,pair).expect("open worker")
        }

        #[test]fn pack5_3a_process_b_child_helper(){
            let Ok(scenario)=std::env::var("SUPRA_3A_CHILD_SCENARIO") else{return;};
            let db_path=PathBuf::from(std::env::var("SUPRA_3A_CHILD_DB").unwrap());
            let dk="000000000000000000000000000000000000000000000000000000000000000b";
            let mut w=open_worker_at(&db_path);
            assert!(w.cached_device_otp_keys.is_empty(),"Process B must start with empty RAM");
            assert!(w.relay.is_none(),"Process B must start unauthenticated");
            assert!(w.operator.is_empty(),"Process B must start with empty operator");

            let mut out_resume=Update::blank();
            let res_resume=w.action(Cmd::Resume,&mut out_resume);
            match scenario.as_str(){
                "online_then_drop"=>{
                    res_resume.expect("Resume online must succeed");
                    assert!(w.relay.as_ref().is_some_and(RelayClient::session_valid));
                    assert!(w.state_ready);
                    let mut out_otp=Update::blank();
                    w.action(Cmd::V21OtpIssue{
                        device_key:dk.into(),serial:"SN-V21-001".into(),challenge_4:"0001".into(),
                        purpose:supra_pda_manager_core::offline_otp::OtpPurpose::ExitSession,
                    },&mut out_otp).expect("Process B must issue ExitSession OTP via DPAPI when otp/provision returns 500");
                    assert_eq!(out_otp.v21_otp_outcome.unwrap().code.as_ref().map(|z|z.as_str()),Some("856565"));
                }
                "fleet_500"|"sync_500"=>{
                    let err_msg=res_resume.expect_err("fleet/sync 500 should report degraded resume");
                    assert!(err_msg.contains("DPAPI"),"expected clear DPAPI guidance, got: {err_msg}");
                    assert!(w.relay.as_ref().is_some_and(RelayClient::session_valid),"auth/restore succeeded so session must stay authenticated");
                    assert!(out_resume.rows.as_ref().is_some_and(|r|!r.is_empty()),"cached SQLite devices must be loaded");
                    let mut out_otp=Update::blank();
                    w.action(Cmd::V21OtpIssue{
                        device_key:dk.into(),serial:"SN-V21-001".into(),challenge_4:"0001".into(),
                        purpose:supra_pda_manager_core::offline_otp::OtpPurpose::Admin,
                    },&mut out_otp).expect("Process B must issue Admin OTP via DPAPI even when fleet-key or sync returned 500");
                    assert_eq!(out_otp.v21_otp_outcome.unwrap().code.as_ref().map(|z|z.as_str()),Some("512536"));
                }
                "offline_from_start"|"restore_500"=>{
                    let err_msg=res_resume.expect_err("offline/restore-500 must fail closed");
                    assert!(err_msg.contains("chính sách xác thực"),"must explain auth policy block, got: {err_msg}");
                    assert!(w.relay.is_none(),"must remain unauthenticated (BLOCKED_AUTH_POLICY)");
                    let mut out_otp=Update::blank();
                    let otp_err=w.action(Cmd::V21OtpIssue{
                        device_key:dk.into(),serial:"SN-V21-001".into(),challenge_4:"0001".into(),
                        purpose:supra_pda_manager_core::offline_otp::OtpPurpose::ExitSession,
                    },&mut out_otp).expect_err("cold offline Process B must refuse OTP issuance");
                    assert!(otp_err.contains("xác thực")||otp_err.contains("đồng bộ"),"unexpected err: {otp_err}");
                }
                other=>panic!("unknown scenario {other}"),
            }
        }

        #[test]fn pack5_3a_real_http_two_process_and_500_scenarios(){
            let profile=IsolatedTestProfile::new("3a");
            let dk="000000000000000000000000000000000000000000000000000000000000000b";
            let k_hex="488dbee59a593d2a3074e3a7b00b223dca221aa1052fa2bec5c801230e0a8800";
            let mut relay=LocalMockRelay::start(MockRelayState{advertise_per_target:true,..Default::default()},dk,"SN-V21-001",k_hex);
            let _url_guard=supra_pda_manager_core::relay::override_thread_test_base_url(&relay.url);
            let db_path=profile.db_path.clone();

            // === PROCESS A: real Login -> Sync -> online V21OtpIssue (caches RAM + real Windows DPAPI) ===
            {
                let mut w=open_worker_at(&db_path);
                let mut out_login=Update::blank();
                w.action(Cmd::Login("tamnv2".into(),Zeroizing::new("synthetic-proof".into())),&mut out_login).expect("Process A login");
                assert!(w.relay.as_ref().is_some_and(RelayClient::session_valid));
                assert!(w.state_ready);

                let mut out_online=Update::blank();
                w.action(Cmd::V21OtpIssue{
                    device_key:dk.into(),serial:"SN-V21-001".into(),challenge_4:"0001".into(),
                    purpose:supra_pda_manager_core::offline_otp::OtpPurpose::ExitSession,
                },&mut out_online).expect("Process A online OTP issue");
                assert_eq!(out_online.v21_otp_outcome.unwrap().code.as_ref().map(|z|z.as_str()),Some("856565"));

                // Scenario 1a: Active session + HTTP 500 on otp/provision -> succeeds offline
                relay.state.lock().unwrap().fail_otp_status=Some((500,"OTP_500".into()));
                let mut out_500=Update::blank();
                w.action(Cmd::V21OtpIssue{
                    device_key:dk.into(),serial:"SN-V21-001".into(),challenge_4:"0001".into(),
                    purpose:supra_pda_manager_core::offline_otp::OtpPurpose::Admin,
                },&mut out_500).expect("Scenario 1: HTTP 500 fallback to cache");
                assert_eq!(out_500.v21_otp_outcome.unwrap().code.as_ref().map(|z|z.as_str()),Some("512536"));

                // Scenario 1b: 409 OTP_KEY_NOT_ACKED -> MUST reject without fallback
                relay.state.lock().unwrap().fail_otp_status=Some((409,"OTP_KEY_NOT_ACKED".into()));
                let mut out_409=Update::blank();
                assert!(w.action(Cmd::V21OtpIssue{
                    device_key:dk.into(),serial:"SN-V21-001".into(),challenge_4:"0001".into(),
                    purpose:supra_pda_manager_core::offline_otp::OtpPurpose::Admin,
                },&mut out_409).is_err(),"409 OTP_KEY_NOT_ACKED must reject");

                // Scenario 1c: 401/403 Auth error -> MUST reject without fallback
                relay.state.lock().unwrap().fail_otp_status=Some((401,"AUTH_DENIED".into()));
                let mut out_401=Update::blank();
                let r401=w.action(Cmd::V21OtpIssue{
                    device_key:dk.into(),serial:"SN-V21-001".into(),challenge_4:"0001".into(),
                    purpose:supra_pda_manager_core::offline_otp::OtpPurpose::Admin,
                },&mut out_401);
                assert!(r401.is_err(),"401 must reject, got: {r401:?}");

                // Scenario 1d: PROVISIONED (un-ACKed) reply -> MUST reject without caching/issuing
                relay.state.lock().unwrap().fail_otp_status=None;
                relay.state.lock().unwrap().otp_response_override=Some(serde_json::json!({
                    "device_key":dk,"serial":"SN-V21-001","otp_key_version":2,
                    "state":"PROVISIONED","acked_at":0,"server_now_ms":now(),
                    "device_otp_key_hex":k_hex
                }));
                let mut out_prov=Update::blank();
                assert!(w.action(Cmd::V21OtpIssue{
                    device_key:dk.into(),serial:"SN-V21-001".into(),challenge_4:"0001".into(),
                    purpose:supra_pda_manager_core::offline_otp::OtpPurpose::Admin,
                },&mut out_prov).is_err(),"PROVISIONED un-ACKed key must reject");
                relay.state.lock().unwrap().otp_response_override=None;
            }

            let exe=std::env::current_exe().unwrap();
            let run_child=|scenario:&str,url:&str|{
                let mut cmd=std::process::Command::new(&exe);
                cmd.args(["pack5_3a_process_b_child_helper","--nocapture"])
                    .env("SUPRA_PDA_TEST_BASE_URL",url)
                    .env("SUPRA_3A_CHILD_DB",&db_path)
                    .env("SUPRA_3A_CHILD_SCENARIO",scenario);
                profile.apply_child_env(&mut cmd);
                let st=cmd.status().expect("spawn Process B");
                assert!(st.success(),"Process B scenario {scenario} failed with {st}");
            };

            relay.state.lock().unwrap().fail_otp_status=Some((500,"OTP_500".into()));
            run_child("online_then_drop",&relay.url);

            {
                let mut st=relay.state.lock().unwrap();
                st.fail_fleet_500=true;st.fail_sync_500=false;st.fail_otp_status=Some((500,"OTP_500".into()));
            }
            run_child("fleet_500",&relay.url);

            {
                let mut st=relay.state.lock().unwrap();
                st.fail_fleet_500=false;st.fail_sync_500=true;st.fail_otp_status=Some((500,"OTP_500".into()));
            }
            run_child("sync_500",&relay.url);

            {
                let mut st=relay.state.lock().unwrap();
                st.fail_restore_500=true;st.fail_fleet_500=false;st.fail_sync_500=false;
            }
            run_child("restore_500",&relay.url);

            relay.stop_now();
            run_child("offline_from_start",&relay.url);
            // Verify diagnostics were written ONLY to the isolated profile, never real %LOCALAPPDATA%
            let iso_lines=supra_pda_manager_core::diagnostics::recent_lines_in(&profile.logs_dir,200);
            assert!(iso_lines.iter().any(|l|l.contains("SYNC_500")||l.contains("FLEET_500")),"expected isolated diagnostics to capture 500s");
        }

        #[test]fn pack5_5a_unified_lock_unlock_per_target_and_legacy(){
            let profile=IsolatedTestProfile::new("5a");
            let a="a".repeat(64);
            let b="b".repeat(64);
            let k_hex="488dbee59a593d2a3074e3a7b00b223dca221aa1052fa2bec5c801230e0a8800";
            let relay=LocalMockRelay::start(MockRelayState{advertise_per_target:true,..Default::default()},&a,"SN-LOCK-A",k_hex);
            let _url_guard=supra_pda_manager_core::relay::override_thread_test_base_url(&relay.url);

            let mut w=open_worker_at(&profile.db_path);
            let mut out=Update::blank();
            w.action(Cmd::Login("tamnv2".into(),Zeroizing::new("synthetic-proof".into())),&mut out).unwrap();
            assert_eq!(w.server_supports_per_target_timed_lock,ServerCapability::Supported);

            w.track_command(CommandView{
                command_id:"sec-1".into(),device_key:a.clone(),command_type:v2_contract::CommandType::SecurityLock,
                state:v2_contract::CommandState::Sent,lock_level:None,error_code:String::new(),
            });

            // 1) Mixed per_target_v1 UNLOCK via Cmd::V2Unlock
            relay.state.lock().unwrap().timed_lock_reply=Some(serde_json::json!({
                "accepted":1,"rejected":1,"until_ms":0,"revisions":{&a:7},
                "results":[
                    {"device_key":&a,"ok":true,"revision":7,"until_ms":0,"status":"UNLOCK_QUEUED"},
                    {"device_key":&b,"ok":false,"status":"REJECTED","error_code":"PDA_MAINTENANCE_ACTIVE"}
                ]
            }));
            let mut out_u=Update::blank();
            let msg=w.action(Cmd::V2Unlock(vec![a.clone(),b.clone()]),&mut out_u).expect("partial unlock returns summary");
            assert!(msg.contains("1/2")&&msg.contains("chờ PDA xác nhận")&&msg.contains("đang bảo trì"),"got: {msg}");
            assert_eq!(relay.state.lock().unwrap().timed_lock_writes,1,"exactly 1 write request");
            let sent_body=relay.state.lock().unwrap().last_timed_lock_body.clone().unwrap();
            assert_eq!(sent_body["per_target_v1"],serde_json::json!(true));
            assert_eq!(sent_body["minutes"],serde_json::json!(0));
            assert!(w.snapshot_commands().contains_key(&a),"V2Unlock must NEVER wipe SECURITY_LOCK");

            // 2) HTTP 200 all-rejected -> MUST return Err
            relay.state.lock().unwrap().timed_lock_reply=Some(serde_json::json!({
                "accepted":0,"rejected":2,"until_ms":0,"revisions":{},
                "results":[
                    {"device_key":&a,"ok":false,"status":"REJECTED","error_code":"PDA_DELETE_PENDING"},
                    {"device_key":&b,"ok":false,"status":"REJECTED","error_code":"MANUAL_ASSET_NOT_ENROLLED"}
                ]
            }));
            let mut out_rej=Update::blank();
            let err_rej=w.action(Cmd::V2Unlock(vec![a.clone(),b.clone()]),&mut out_rej).expect_err("all-rejected HTTP 200 must error");
            assert!(err_rej.contains("Không thể gửi lệnh mở khóa"),"got: {err_rej}");
            assert_eq!(relay.state.lock().unwrap().timed_lock_writes,2);

            // 3) Malformed response (missing target) -> MUST return Err, NEVER resend
            relay.state.lock().unwrap().timed_lock_reply=Some(serde_json::json!({
                "accepted":1,"rejected":0,"until_ms":0,"revisions":{&a:8},
                "results":[{"device_key":&a,"ok":true,"revision":8,"until_ms":0,"status":"UNLOCK_QUEUED"}]
            }));
            let mut out_mal=Update::blank();
            let err_mal=w.action(Cmd::V2Unlock(vec![a.clone(),b.clone()]),&mut out_mal).expect_err("malformed reply must error");
            assert!(err_mal.contains("không khớp")&&err_mal.contains("không gửi lại"),"got: {err_mal}");
            assert_eq!(relay.state.lock().unwrap().timed_lock_writes,3);

            // 4) Post-write sync fails with 500 -> honest unverified-state warning, NO second write
            {
                let mut st=relay.state.lock().unwrap();
                st.fail_sync_500=true;
                st.timed_lock_reply=Some(serde_json::json!({
                    "accepted":1,"rejected":0,"until_ms":900_000,"revisions":{&a:9},
                    "results":[{"device_key":&a,"ok":true,"revision":9,"until_ms":900_000,"status":"PENDING_DELIVERY"}]
                }));
            }
            let mut out_ps=Update::blank();
            let msg_ps=w.action(Cmd::TimedLock(vec![a.clone()],15),&mut out_ps).expect("accepted write with failed sync warns honestly");
            assert!(msg_ps.contains("chưa xác minh")&&msg_ps.contains("không gửi lại"),"got: {msg_ps}");
            assert_eq!(relay.state.lock().unwrap().timed_lock_writes,4);

            // 5) Legacy server (Unsupported) -> uses atomic timed-lock without per_target_v1
            w.server_supports_per_target_timed_lock=ServerCapability::Unsupported;
            {
                let mut st=relay.state.lock().unwrap();
                st.fail_sync_500=false;
                st.timed_lock_reply=Some(serde_json::json!({"accepted":1,"until_ms":0,"revisions":{&a:10}}));
            }
            let mut out_leg=Update::blank();
            w.action(Cmd::V2Unlock(vec![a.clone()]),&mut out_leg).expect("legacy atomic unlock");
            let leg_body=relay.state.lock().unwrap().last_timed_lock_body.clone().unwrap();
            assert!(leg_body.get("per_target_v1").is_none(),"legacy server must not receive per_target_v1");
            assert_eq!(relay.state.lock().unwrap().timed_lock_writes,5);
        }

        #[test]fn pack5_s1_parallel_isolated_profiles_do_not_mix_or_touch_real_appdata(){
            let real_log_path=std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .map(|p|p.join("SUPRA-PDA-Manager").join("logs").join("manager-current.jsonl"));
            let real_before=real_log_path.as_ref().and_then(|p|std::fs::metadata(p).ok().map(|m|(m.len(),m.modified().ok())));

            let run_profile=|tag:&'static str,fail_sync:bool,fail_fleet:bool,dk:&'static str,serial:&'static str|{
                std::thread::spawn(move||{
                    let profile=IsolatedTestProfile::new(tag);
                    let k_hex="488dbee59a593d2a3074e3a7b00b223dca221aa1052fa2bec5c801230e0a8800";
                    let relay=LocalMockRelay::start(MockRelayState{fail_sync_500:fail_sync,fail_fleet_500:fail_fleet,..Default::default()},dk,serial,k_hex);
                    let _url_guard=supra_pda_manager_core::relay::override_thread_test_base_url(&relay.url);
                    let mut w=open_worker_at(&profile.db_path);
                    let mut out=Update::blank();
                    let _=w.action(Cmd::Login("tamnv2".into(),Zeroizing::new("synthetic-proof".into())),&mut out);
                    let lines=supra_pda_manager_core::diagnostics::recent_lines_in(&profile.logs_dir,100);
                    (lines,profile.logs_dir.clone())
                })
            };
            let h1=run_profile("par-sync",true,false,"1111111111111111111111111111111111111111111111111111111111111111","SN-PAR-1");
            let h2=run_profile("par-fleet",false,true,"2222222222222222222222222222222222222222222222222222222222222222","SN-PAR-2");
            let (lines1,_)=h1.join().unwrap();
            let (lines2,_)=h2.join().unwrap();

            assert!(lines1.iter().any(|l|l.contains("SYNC_500")),"profile 1 must contain SYNC_500");
            assert!(!lines1.iter().any(|l|l.contains("FLEET_500")),"profile 1 must NOT mix FLEET_500 from profile 2");
            assert!(lines2.iter().any(|l|l.contains("FLEET_500")),"profile 2 must contain FLEET_500");
            assert!(!lines2.iter().any(|l|l.contains("SYNC_500")),"profile 2 must NOT mix SYNC_500 from profile 1");

            let real_after=real_log_path.as_ref().and_then(|p|std::fs::metadata(p).ok().map(|m|(m.len(),m.modified().ok())));
            assert_eq!(real_before,real_after,"real %LOCALAPPDATA% manager-current.jsonl must remain untouched");
        }

        #[test]fn pack5_s3_indefinite_lock_capability_gate_and_v2_pending_reply(){
            let profile=IsolatedTestProfile::new("s3");
            let a="a".repeat(64);
            let b="b".repeat(64);
            let k_hex="488dbee59a593d2a3074e3a7b00b223dca221aa1052fa2bec5c801230e0a8800";
            let relay=LocalMockRelay::start(MockRelayState{advertise_per_target:true,..Default::default()},&a,"SN-S3-A",k_hex);
            let _url_guard=supra_pda_manager_core::relay::override_thread_test_base_url(&relay.url);

            let mut w=open_worker_at(&profile.db_path);
            let mut out=Update::blank();
            w.action(Cmd::Login("tamnv2".into(),Zeroizing::new("synthetic-proof".into())),&mut out).unwrap();

            // 1) Legacy backend (timed_lock_v2 Unsupported): indefinite lock MUST be blocked locally with 0 HTTP writes
            assert_eq!(w.server_supports_timed_lock_v2,ServerCapability::Unsupported);
            let mut out_old=Update::blank();
            let err_old=w.action(Cmd::TimedLockIndefinite(vec![a.clone()]),&mut out_old).expect_err("legacy backend must block indefinite lock");
            assert!(err_old.contains("chưa hỗ trợ")||err_old.contains("cập nhật"),"got: {err_old}");
            assert_eq!(relay.state.lock().unwrap().timed_lock_writes,0);

            // 2) V2 backend (timed_lock_v2 Supported): mixed INDEFINITE (new APK ok, old APK TIMED_LOCK_V2_UPGRADE_REQUIRED)
            relay.state.lock().unwrap().advertise_timed_lock_v2=true;
            w.server_supports_timed_lock_v2=ServerCapability::Supported;
            relay.state.lock().unwrap().timed_lock_reply=Some(serde_json::json!({
                "accepted":1,"rejected":1,"until_ms":0,"lock_mode":"INDEFINITE","revisions":{&a:11},
                "results":[
                    {"device_key":&a,"ok":true,"revision":11,"until_ms":0,"mode":"INDEFINITE","status":"PENDING_DELIVERY"},
                    {"device_key":&b,"ok":false,"status":"REJECTED","error_code":"TIMED_LOCK_V2_UPGRADE_REQUIRED"}
                ]
            }));
            let mut out_v2=Update::blank();
            let msg_v2=w.action(Cmd::TimedLockIndefinite(vec![a.clone(),b.clone()]),&mut out_v2).expect("mixed v2 indefinite should succeed partially");
            assert!(msg_v2.contains("1/2")&&msg_v2.contains("cập nhật"),"got: {msg_v2}");
            let body=relay.state.lock().unwrap().last_timed_lock_body.clone().unwrap();
            assert_eq!(body["lock_mode"],serde_json::json!("INDEFINITE"));
            assert_eq!(body["per_target_v1"],serde_json::json!(true));
            assert!(body.get("minutes").is_none(),"INDEFINITE must not send minutes");

            // 3) Model invariants: indefinite active is locked; pending delivery is NOT locked
            let indef_row=serde_json::json!({"device_key":&a,"lock_indefinite_active":true,"lock_until_ms":0,"lock_status":"LOCKED"});
            assert!(model::row_timed_lock_active(&indef_row,1_700_000_000_000));
            assert!(model::row_locked_from_snapshot(&indef_row,1_700_000_000_000));
            let pending_row=serde_json::json!({"device_key":&a,"lock_indefinite_active":false,"lock_until_ms":0,"lock_status":"PENDING_DELIVERY"});
            assert!(!model::row_timed_lock_active(&pending_row,1_700_000_000_000));
            assert!(!model::row_locked_from_snapshot(&pending_row,1_700_000_000_000));
        }

        #[test]fn pack5_s4_locate_start_stop_capability_and_validation(){
            let profile=IsolatedTestProfile::new("s4");
            let a="a".repeat(64);
            let b="b".repeat(64);
            let k_hex="488dbee59a593d2a3074e3a7b00b223dca221aa1052fa2bec5c801230e0a8800";
            let relay=LocalMockRelay::start(MockRelayState{advertise_per_target:true,advertise_locate_v1:false,..Default::default()},&a,"SN-S4-A",k_hex);
            let _url_guard=supra_pda_manager_core::relay::override_thread_test_base_url(&relay.url);

            let mut w=open_worker_at(&profile.db_path);
            let mut out=Update::blank();
            w.action(Cmd::Login("tamnv2".into(),Zeroizing::new("synthetic-proof".into())),&mut out).unwrap();

            // 1) Server without locate_v1 -> blocked locally with clear upgrade error
            assert_eq!(w.server_supports_locate_v1,ServerCapability::Unsupported);
            let mut out_no=Update::blank();
            let err_no=w.action(Cmd::LocateStart(vec![a.clone()]),&mut out_no).expect_err("locate must block when backend unsupported");
            assert!(err_no.contains("Định vị")&&err_no.contains("cập nhật"),"got: {err_no}");

            // 2) Server with locate_v1 -> mixed START (a ok, b LOCATE_UNSUPPORTED) and STOP
            relay.state.lock().unwrap().advertise_locate_v1=true;
            w.server_supports_locate_v1=ServerCapability::Supported;
            let mut out_start=Update::blank();
            let msg_start=w.action(Cmd::LocateStart(vec![a.clone(),b.clone()]),&mut out_start).expect("mixed locate start");
            assert!(msg_start.contains("1/2")&&msg_start.contains("Launcher cũ"),"got: {msg_start}");
            let mut out_stop=Update::blank();
            let msg_stop=w.action(Cmd::LocateStop(vec![a.clone()]),&mut out_stop).expect("locate stop");
            assert!(msg_stop.contains("tắt cảnh báo Định vị"),"got: {msg_stop}");
        }

        #[test]
        fn pack6_g1b_02_temp_client_fault_apk_register_and_begin_authenticator(){
            use supra_pda_manager_core::relay::ServiceFault;
            let diag_dir=std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("test-profiles").join(format!("g1b-diag-{}",uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&diag_dir).unwrap();
            let _diag_guard=supra_pda_manager_core::diagnostics::override_thread_log_dir(diag_dir.clone());
            let dk="00000000000000000000000000000000000000000000000000000000000000aa";
            let mock=LocalMockRelay::start(MockRelayState::default(),dk,"PDA-G1B",&"2".repeat(64));
            let _url_guard=supra_pda_manager_core::relay::override_thread_test_base_url(&mock.url);

            let store=Store::open(":memory:").unwrap();
            let gate=Arc::new(SessionGate::new(supra_pda_manager_core::session_gate::IdlePolicy::MIN5,0));
            let fleet_cache=Arc::new(FleetKeyCache::new(Dpapi));
            let mut w=Worker{
                auth_pending:None,store,legacy_client_id:uuid::Uuid::new_v4().to_string(),relay:None,
                state_ready:true,policy_rev:0,fleet:Arc::new(Mutex::new(None)),fleet_cache,gate,
                operator:"tamnv2".into(),projection:Projection::default(),
                battery_tracker:BatteryTracker::default(),presence_tracker:PresenceTracker::default(),
                screen_tracker:ScreenPresenceTracker::default(),command_tracker:CommandTracker::default(),
                exit_issuer:ExitCodeIssuer::default(),pairing_display:Arc::new(PairingDisplay::default()),
                tracked_keys:BTreeSet::new(),tracked_command_ids:Vec::new(),pending:Vec::new(),
                discovery_available:true,maintenance_session:None,apk_session:None,stats:None,
                server_supports_emergency_delete:true,server_supports_immediate_force_return:true,
                server_supports_safe_asset_update:ServerCapability::Supported,
                server_supports_department_loan:ServerCapability::Supported,
                server_supports_per_target_timed_lock:ServerCapability::Supported,
                server_supports_timed_lock_v2:ServerCapability::Supported,
                server_supports_locate_v1:ServerCapability::Supported,
                server_supports_shift_v1:ServerCapability::Supported,
                server_supports_permission_report_v1:ServerCapability::Supported,
                server_supports_notice_display_v1:ServerCapability::Supported,
                cached_device_otp_keys:std::collections::HashMap::new(),forced_pending:None,
                rescue_session:None,rescue_gen:0,last_full_online_auth_server_ms:0,
                service_unreachable:false,last_action_fault:None,
            };
            let sess=serde_json::json!({"token":"a".repeat(64),"expires_at":now_u64()+3_600_000});
            w.relay=Some(RelayClient::resume_session(&sess,w.legacy_client_id.clone()).unwrap());
            crate::vault::remember_session(&w.store,"tamnv2",&sess).unwrap();

            // A: apk_client register 503 with known JSON error code -> fault MUST survive drop/logout
            mock.state.lock().unwrap().fail_register_status=Some((503,"PRIVILEGED_AUTH_UNAVAILABLE".into()));
            w.clear_action_faults();
            assert!(w.apk_client("123456").is_err());
            assert!(w.apk_session.is_none(),"failed register must NOT install apk_session");
            assert_eq!(w.take_action_fault(),Some(ServiceFault::Http5xx(503)),"apk_client register 503 fault must survive logout/drop");

            // B: apk_client register 409 -> MUST NOT set service fault
            mock.state.lock().unwrap().fail_register_status=Some((409,"CAS_CONFLICT".into()));
            w.clear_action_faults();
            assert!(w.apk_client("123456").is_err());
            assert_eq!(w.take_action_fault(),None,"409 must NOT mark service unreachable");

            // C: apk_client register 200 -> installs apk_session cleanly, no fault
            mock.state.lock().unwrap().fail_register_status=None;
            w.clear_action_faults();
            assert!(w.apk_client("123456").is_ok());
            assert!(w.apk_session.is_some());
            assert_eq!(w.take_action_fault(),None);

            // D: BeginAuthenticator(fleet=true) login 502 JSON -> fault MUST survive
            mock.state.lock().unwrap().fail_login_status=Some((502,"INTERNAL_ERROR".into()));
            w.clear_action_faults();
            let mut u=Update::blank();
            assert!(w.action(Cmd::BeginAuthenticator(true,Zeroizing::new("pw".into())),&mut u).is_err());
            assert_eq!(w.take_action_fault(),Some(ServiceFault::Http5xx(502)),"BeginAuthenticator login 502 fault must survive");

            // E: BeginAuthenticator(fleet=true) login 409 -> MUST NOT set service fault
            mock.state.lock().unwrap().fail_login_status=Some((409,"CAS_CONFLICT".into()));
            w.clear_action_faults();
            let mut u=Update::blank();
            assert!(w.action(Cmd::BeginAuthenticator(true,Zeroizing::new("pw".into())),&mut u).is_err());
            assert_eq!(w.take_action_fault(),None,"login 409 must NOT mark service unreachable");

            // F: BeginAuthenticator(fleet=true) login 200 + fleet-key 500 JSON -> fault MUST survive logout/drop
            mock.state.lock().unwrap().fail_login_status=None;
            mock.state.lock().unwrap().fail_fleet_500=true;
            w.clear_action_faults();
            let mut u=Update::blank();
            assert!(w.action(Cmd::BeginAuthenticator(true,Zeroizing::new("pw".into())),&mut u).is_err());
            assert_eq!(w.take_action_fault(),Some(ServiceFault::Http5xx(500)),"BeginAuthenticator fleet_key 500 fault must survive logout/drop");

            // G: BeginAuthenticator(fleet=true) success -> Ok, no fault, and does not leak prior fault
            mock.state.lock().unwrap().fail_fleet_500=false;
            w.clear_action_faults();
            let mut u=Update::blank();
            assert!(w.action(Cmd::BeginAuthenticator(true,Zeroizing::new("pw".into())),&mut u).is_ok());
            assert_eq!(w.take_action_fault(),None);

            // H: Real transport error on stopped loopback port -> ServiceFault::Transport
            let dead_listener=TcpListener::bind("127.0.0.1:0").unwrap();
            let dead_port=dead_listener.local_addr().unwrap().port();
            drop(dead_listener);
            let _dead_guard=supra_pda_manager_core::relay::override_thread_test_base_url(&format!("http://127.0.0.1:{dead_port}"));
            w.clear_action_faults();
            let mut u=Update::blank();
            assert!(w.action(Cmd::BeginAuthenticator(true,Zeroizing::new("pw".into())),&mut u).is_err());
            assert_eq!(w.take_action_fault(),Some(ServiceFault::Transport),"stopped loopback must surface Transport fault");
            drop(_dead_guard);
            drop(_url_guard);
            let _=std::fs::remove_dir_all(&diag_dir);
        }

        struct FakeHello{
            st:supra_pda_manager_core::session_gate::HelloStatus,
            out:Result<supra_pda_manager_core::session_gate::HelloOutcome,()>,
        }
        impl supra_pda_manager_core::session_gate::HelloVerifier for FakeHello{
            fn status(&self)->supra_pda_manager_core::session_gate::HelloStatus{self.st}
            fn verify(&self,_prompt:&str)->Result<supra_pda_manager_core::session_gate::HelloOutcome,()>{self.out}
        }

        #[test]fn pack5_s7_process_b_cold_offline_rescue_helper(){
            let Ok(scenario)=std::env::var("SUPRA_S7_CHILD_SCENARIO") else{return;};
            let db_path=PathBuf::from(std::env::var("SUPRA_S7_CHILD_DB").unwrap());
            let dk="000000000000000000000000000000000000000000000000000000000000000b";
            let mut w=open_worker_at(&db_path);
            assert!(w.relay.is_none()&&!w.state_ready&&w.rescue_session.is_none());

            // 1) Cold offline Resume fails transport -> offers rescue_eligible = true, does NOT auto-open
            let mut out_res=Update::blank();
            let err_res=w.action(Cmd::Resume,&mut out_res).expect_err("cold offline resume must fail");
            assert!(err_res.contains("chính sách xác thực"));
            assert_eq!(out_res.rescue_eligible,Some(true),"cold offline with enabled profile must offer rescue button");
            assert!(w.relay.is_none()&&!w.state_ready&&w.rescue_session.is_none(),"must never auto-open rescue or fake auth");

            // 2) Canceled or Unavailable Windows Hello MUST reject without weaker fallback
            let cancel_h=FakeHello{st:supra_pda_manager_core::session_gate::HelloStatus::Available,out:Ok(supra_pda_manager_core::session_gate::HelloOutcome::Canceled)};
            let mut out_c=Update::blank();
            assert!(w.enter_rescue_with_verifier(now(),5,&cancel_h,&mut out_c).is_err());
            assert!(w.rescue_session.is_none());
            let unavail_h=FakeHello{st:supra_pda_manager_core::session_gate::HelloStatus::NotConfigured,out:Ok(supra_pda_manager_core::session_gate::HelloOutcome::Verified)};
            assert!(w.enter_rescue_with_verifier(now(),5,&unavail_h,&mut out_c).is_err());

            // 3) Verified Windows Hello enters restricted rescue (relay stays None, authenticated/online/state_ready stay false!)
            let ok_h=FakeHello{st:supra_pda_manager_core::session_gate::HelloStatus::Available,out:Ok(supra_pda_manager_core::session_gate::HelloOutcome::Verified)};
            let mut out_enter=Update::blank();
            w.enter_rescue_with_verifier(now(),5,&ok_h,&mut out_enter).expect("verified hello enters rescue");
            assert!(w.relay.is_none()&&!w.state_ready&&!out_enter.authenticated&&!out_enter.online);
            assert!(w.rescue_session.is_some());

            // 4) Strict allowlist: unauthorized commands rejected by Worker
            let mut out_bad=Update::blank();
            assert!(w.action(Cmd::TimedLock(vec![dk.into()],10),&mut out_bad).is_err());
            assert!(w.action(Cmd::LocateStart(vec![dk.into()]),&mut out_bad).is_err());
            assert!(w.action(Cmd::V2Unlock(vec![dk.into()]),&mut out_bad).is_err());
            assert!(w.action(Cmd::Sync,&mut out_bad).is_err());

            // 5) Issue BOTH EXIT_SESSION and ADMIN OTPs offline matching Android vectors!
            let mut out_exit=Update::blank();
            w.action(Cmd::RescueIssueOtp{device_key:dk.into(),challenge_4:"0001".into(),purpose:supra_pda_manager_core::offline_otp::OtpPurpose::ExitSession},&mut out_exit).expect("rescue EXIT_SESSION");
            assert_eq!(out_exit.v21_otp_outcome.unwrap().code.as_ref().map(|z|z.as_str()),Some("856565"));

            let mut out_adm=Update::blank();
            w.action(Cmd::RescueIssueOtp{device_key:dk.into(),challenge_4:"0001".into(),purpose:supra_pda_manager_core::offline_otp::OtpPurpose::Admin},&mut out_adm).expect("rescue ADMIN");
            assert_eq!(out_adm.v21_otp_outcome.unwrap().code.as_ref().map(|z|z.as_str()),Some("512536"));

            // 6) Close rescue -> subsequent RescueIssueOtp rejected
            let mut out_close=Update::blank();
            w.action(Cmd::RescueClose,&mut out_close).unwrap();
            assert!(w.rescue_session.is_none());
            assert!(w.action(Cmd::RescueIssueOtp{device_key:dk.into(),challenge_4:"0001".into(),purpose:supra_pda_manager_core::offline_otp::OtpPurpose::Admin},&mut out_bad).is_err());
            assert_eq!(scenario,"cold_offline_rescue");
        }

        #[test]fn pack5_s7_cold_offline_rescue_two_process_and_security_matrix(){
            let profile=IsolatedTestProfile::new("s7");
            let dk="000000000000000000000000000000000000000000000000000000000000000b";
            let k_hex="488dbee59a593d2a3074e3a7b00b223dca221aa1052fa2bec5c801230e0a8800";
            let mut relay=LocalMockRelay::start(MockRelayState{advertise_per_target:true,..Default::default()},dk,"SN-V21-001",k_hex);
            let _url_guard=supra_pda_manager_core::relay::override_thread_test_base_url(&relay.url);

            // Process A: full online login -> online OTP issue (caches DPAPI REC4P) -> explicit RescueEnable -> close
            {
                let mut w=open_worker_at(&profile.db_path);
                let mut out=Update::blank();
                w.action(Cmd::Login("tamnv2".into(),Zeroizing::new("synthetic-proof".into())),&mut out).unwrap();
                let mut out_otp=Update::blank();
                w.action(Cmd::V21OtpIssue{device_key:dk.into(),serial:"SN-V21-001".into(),challenge_4:"0001".into(),purpose:supra_pda_manager_core::offline_otp::OtpPurpose::ExitSession},&mut out_otp).unwrap();
                let mut out_en=Update::blank();
                w.action(Cmd::RescueEnable,&mut out_en).expect("enable rescue while online");
            }

            // Stop relay completely (100% offline from cold start) -> spawn real Process B!
            relay.stop_now();
            let exe=std::env::current_exe().unwrap();
            let mut cmd=std::process::Command::new(&exe);
            cmd.args(["pack5_s7_process_b_cold_offline_rescue_helper","--nocapture"])
                .env("SUPRA_PDA_TEST_BASE_URL",&relay.url)
                .env("SUPRA_S7_CHILD_DB",&profile.db_path)
                .env("SUPRA_S7_CHILD_SCENARIO","cold_offline_rescue");
            profile.apply_child_env(&mut cmd);
            let st=cmd.status().expect("spawn Process B S7");
            assert!(st.success(),"Process B S7 cold offline rescue failed: {st}");

            // Security matrix on direct store/module boundaries (24h-1s vs 24h, 5m idle, clock rollback, wrong user/machine, tamper, logout)
            let store=Store::open(&profile.db_path).unwrap();
            let host=crate::offline_rescue::HostIdentity::current();
            let base=&relay.url;
            let t0=1_750_000_000_000i64;
            crate::offline_rescue::enable_rescue(&store,&host,base,"mgr-1","tamnv2",t0,t0).unwrap();
            let ok_h=FakeHello{st:supra_pda_manager_core::session_gate::HelloStatus::Available,out:Ok(supra_pda_manager_core::session_gate::HelloOutcome::Verified)};

            // Wrong Windows user or machine -> REJECTED
            let wrong_user=crate::offline_rescue::HostIdentity{windows_user:"other\\user".into(),machine_name:host.machine_name.clone()};
            assert!(crate::offline_rescue::enter_rescue(&store,&wrong_user,base,"mgr-1",t0+1000,5,1,&ok_h).is_err());

            // 24h - 1s -> ALLOWED; 24h exact -> REJECTED
            let mut active=crate::offline_rescue::enter_rescue(&store,&host,base,"mgr-1",t0+crate::offline_rescue::MAX_RESCUE_WINDOW_MS-1000,5,1,&ok_h).expect("24h-1s allowed");
            assert!(crate::offline_rescue::issue_rescue_otp(&store,&host,&mut active,dk,"0001",supra_pda_manager_core::offline_otp::OtpPurpose::Admin,t0+crate::offline_rescue::MAX_RESCUE_WINDOW_MS-500).is_ok());
            assert!(crate::offline_rescue::issue_rescue_otp(&store,&host,&mut active,dk,"0001",supra_pda_manager_core::offline_otp::OtpPurpose::Admin,t0+crate::offline_rescue::MAX_RESCUE_WINDOW_MS).is_err(),"24h expired must reject");

            // 5m idle -> REJECTED
            crate::offline_rescue::enable_rescue(&store,&host,base,"mgr-1","tamnv2",t0,t0).unwrap();
            let mut active2=crate::offline_rescue::enter_rescue(&store,&host,base,"mgr-1",t0+10_000,5,2,&ok_h).unwrap();
            assert!(crate::offline_rescue::issue_rescue_otp(&store,&host,&mut active2,dk,"0001",supra_pda_manager_core::offline_otp::OtpPurpose::ExitSession,t0+10_000+crate::offline_rescue::MAX_RESCUE_IDLE_MS).is_err(),"5m idle must reject");

            // Clock rollback -> REJECTED
            assert!(crate::offline_rescue::load_verified_profile(&store,&host,base,"mgr-1",t0-120_000).is_err(),"clock rollback must reject");

            // Corrupted DPAPI blob -> REJECTED
            store.save_setting(crate::offline_rescue::RESCUE_PROFILE_KEY,b"corrupted-not-dpapi").unwrap();
            assert!(crate::offline_rescue::load_verified_profile(&store,&host,base,"mgr-1",t0+1000).is_err(),"corrupt blob must reject");

            // Explicit disable / Logout -> REJECTED
            crate::offline_rescue::disable_rescue(&store).unwrap();
            assert!(!crate::offline_rescue::is_rescue_eligible(&store,&host,base,"mgr-1",t0+1000));
        }

        #[test]fn pack5_4a_rescue_mid_hello_expiry_swap_restore_token_switch_and_strict_binding(){
            use std::cell::Cell;
            let profile=IsolatedTestProfile::new("4a_rescue");
            let dk="000000000000000000000000000000000000000000000000000000000000000b";
            let dk_pend="000000000000000000000000000000000000000000000000000000000000000c";
            let k_hex="488dbee59a593d2a3074e3a7b00b223dca221aa1052fa2bec5c801230e0a8800";
            let relay=LocalMockRelay::start(MockRelayState{advertise_per_target:true,..Default::default()},dk,"SN-V21-001",k_hex);
            let _url_guard=supra_pda_manager_core::relay::override_thread_test_base_url(&relay.url);

            // 1) Full online login -> provision DPAPI key -> enable rescue
            let mut w=open_worker_at(&profile.db_path);
            let mut out=Update::blank();
            w.action(Cmd::Login("tamnv2".into(),Zeroizing::new("synthetic-proof".into())),&mut out).unwrap();
            let mut out_otp=Update::blank();
            w.action(Cmd::V21OtpIssue{device_key:dk.into(),serial:"SN-V21-001".into(),challenge_4:"0001".into(),purpose:supra_pda_manager_core::offline_otp::OtpPurpose::ExitSession},&mut out_otp).unwrap();
            let mut out_en=Update::blank();
            w.action(Cmd::RescueEnable,&mut out_en).unwrap();

            // 2) Restore-token Cmd::Resume MUST NOT allow RescueEnable (last_full_online_auth_server_ms stays 0)
            drop(w);
            let mut w2=open_worker_at(&profile.db_path);
            let mut out_res=Update::blank();
            w2.action(Cmd::Resume,&mut out_res).unwrap();
            assert_eq!(w2.last_full_online_auth_server_ms,0,"restore token must not set full online auth timestamp");
            let mut out_en2=Update::blank();
            assert!(w2.action(Cmd::RescueEnable,&mut out_en2).is_err(),"RescueEnable via restore token must fail");

            // 3) Switching operator on the same Windows user purges prior operator's rescue profile
            let mut out_sw=Update::blank();
            w2.action(Cmd::Login("operator_b".into(),Zeroizing::new("synthetic-proof".into())),&mut out_sw).unwrap();
            let host=crate::offline_rescue::HostIdentity::current();
            assert!(!crate::offline_rescue::is_rescue_eligible(&w2.store,&host,&relay.url,"",now()),"switching operator must purge old rescue profile");

            // 4) Direct store tests: missing server_now_ms rejected, expiry DURING Windows Hello rejected, profile swap DURING Hello rejected, tighter idle limit, PENDING device excluded
            let mut store=Store::open(&profile.db_path).unwrap();
            let t0=1_760_000_000_000i64;
            assert!(crate::offline_rescue::enable_rescue(&store,&host,&relay.url,"mgr-1","tamnv2",0,t0).is_err(),"missing server_now_ms must be rejected");
            assert!(crate::offline_rescue::enable_rescue(&store,&host,&relay.url,"mgr-1","tamnv2",-10,t0).is_err(),"negative server_now_ms must be rejected");

            // Insert a PENDING (not ACTIVE) device row -> must NOT be discoverable for rescue
            let cur_cursor=store.state_cursor().unwrap_or(0);
            let pend_row=serde_json::json!({"device_key":dk_pend,"serial":"SN-PEND","model":"MT90","state_rev":cur_cursor+1,"otp_key_state":"PENDING","otp_key_version":1});
            store.save_device_page(cur_cursor,cur_cursor+1,&[pend_row]).unwrap();

            crate::offline_rescue::enable_rescue(&store,&host,&relay.url,"mgr-1","tamnv2",t0,t0).unwrap();
            let devs=crate::offline_rescue::discover_rescue_devices(&store,&relay.url,"tamnv2").unwrap();
            assert!(devs.iter().any(|d|d.device_key==dk));
            assert!(!devs.iter().any(|d|d.device_key==dk_pend),"PENDING device must never be eligible for rescue");

            // Expiry DURING Windows Hello dialog: opened at 24h - 5s, returns at 24h + 1s -> MUST REJECT!
            struct AdvancingHello<'a>{clock:&'a Cell<i64>,advance_ms:i64,disable_store:Option<&'a Store>}
            impl<'a> supra_pda_manager_core::session_gate::HelloVerifier for AdvancingHello<'a>{
                fn status(&self)->supra_pda_manager_core::session_gate::HelloStatus{supra_pda_manager_core::session_gate::HelloStatus::Available}
                fn verify(&self,_:&str)->Result<supra_pda_manager_core::session_gate::HelloOutcome,()>{
                    self.clock.set(self.clock.get()+self.advance_ms);
                    if let Some(st)=self.disable_store{let _=crate::offline_rescue::disable_rescue(st);}
                    Ok(supra_pda_manager_core::session_gate::HelloOutcome::Verified)
                }
            }
            let clock=Cell::new(t0+crate::offline_rescue::MAX_RESCUE_WINDOW_MS-5_000);
            let h_expire=AdvancingHello{clock:&clock,advance_ms:6_000,disable_store:None};
            let err_mid=crate::offline_rescue::enter_rescue_with_clock(&store,&host,&relay.url,"mgr-1",||clock.get(),5,1,&h_expire).expect_err("expiry during Hello dialog MUST be rejected");
            assert!(err_mid.contains("hết hạn 24 giờ"),"got: {err_mid}");

            // Profile disabled/revoked DURING Windows Hello dialog -> MUST REJECT!
            crate::offline_rescue::enable_rescue(&store,&host,&relay.url,"mgr-1","tamnv2",t0,t0).unwrap();
            let clock2=Cell::new(t0+10_000);
            let h_revoke=AdvancingHello{clock:&clock2,advance_ms:1_000,disable_store:Some(&store)};
            assert!(crate::offline_rescue::enter_rescue_with_clock(&store,&host,&relay.url,"mgr-1",||clock2.get(),5,2,&h_revoke).is_err(),"disable during Hello dialog MUST be rejected");

            // Tighter idle limit (2m < 5m) and wrong device key rejected
            crate::offline_rescue::enable_rescue(&store,&host,&relay.url,"mgr-1","tamnv2",t0,t0).unwrap();
            let ok_h=FakeHello{st:supra_pda_manager_core::session_gate::HelloStatus::Available,out:Ok(supra_pda_manager_core::session_gate::HelloOutcome::Verified)};
            let mut act=crate::offline_rescue::enter_rescue(&store,&host,&relay.url,"mgr-1",t0+10_000,2,3,&ok_h).unwrap();
            assert_eq!(act.idle_limit_ms,2*60_000);
            assert!(crate::offline_rescue::issue_rescue_otp(&store,&host,&mut act,dk_pend,"0001",supra_pda_manager_core::offline_otp::OtpPurpose::Admin,t0+20_000).is_err());
            assert!(crate::offline_rescue::issue_rescue_otp(&store,&host,&mut act,dk,"0001",supra_pda_manager_core::offline_otp::OtpPurpose::Admin,t0+10_000+2*60_000).is_err(),"2m tighter idle must reject");

            // 5) GUI clears sensitive Rescue OTP outcome when Manager locks
            let mut d=Dashboard::fixture();
            d.authenticated=false;d.rescue_active=true;d.rescue_selected_dk=dk.into();
            d.rescue_purpose=supra_pda_manager_core::offline_otp::OtpPurpose::Admin;
            d.rescue_challenge_4="0001".into();
            d.v21_otp_outcome=Some(V21OtpOutcome{
                device_key:dk.into(),serial:"SN-V21-001".into(),challenge_4:"0001".into(),
                purpose:Some(supra_pda_manager_core::offline_otp::OtpPurpose::Admin),
                code:Some(Zeroizing::new("512536".into())),
                mode_label:"Cứu hộ",state_label:"ACTIVE",key_version:Some(1),used_legacy_fallback:false,message:"ok".into()
            });
            d.request_lock("manual");
            assert!(d.locked);
            assert!(!d.rescue_active,"locking Manager must close rescue UI");
            assert!(d.v21_otp_outcome.is_none(),"locking Manager must wipe sensitive OTP outcome");
            assert!(d.rescue_challenge_4.is_empty());
        }
    }
}

#[cfg(test)]
mod night_sync_tests{
    use super::*;
    #[test]fn vietnam_window_and_active_loan(){
        let day=24*60*60_000i64;
        let midnight=day-7*60*60_000;
        assert!(!night_hours(midnight-1));
        assert!(night_hours(midnight));
        assert!(night_hours(midnight+5*60*60_000-1));
        assert!(!night_hours(midnight+5*60*60_000));
        let available=serde_json::json!({"session":"","return_pending":0,"conflict_session":"",
            "reapproval_pending":false,"delete_pending":false,"lock_revision":0,"lock_until_ms":0,
            "lock_received_revision":0,"lock_applied_revision":0,
            "policy_sent_rev":4,"policy_received_rev":4,"policy_applied_rev":4});
        assert!(night_fleet_idle(&[available.clone()],midnight));
        assert!(!night_fleet_idle(&[],midnight));
        for (key,value) in [
            ("session",serde_json::json!("loan")),
            ("return_pending",serde_json::json!(1)),
            ("return_pending",serde_json::json!(true)),
            ("pending",serde_json::json!(true)),
            ("pending",serde_json::json!("unknown")),
            ("conflict_session",serde_json::json!("loan")),
            ("reapproval_pending",serde_json::json!(true)),
            ("delete_pending",serde_json::json!(true)),
            ("lock_until_ms",serde_json::json!(midnight+1)),
            ("lock_revision",serde_json::json!(1)),
            ("policy_received_rev",serde_json::json!(3)),
            ("policy_applied_rev",serde_json::json!(3)),
            ("repair_v2",serde_json::json!({"status":"IN_PROGRESS"})),
            ("repair_v2",serde_json::json!({"status":"REVOKE_PARTIAL"})),
            ("repair_v2",serde_json::json!({"status":"REVOKE_PASS"})),
            ("repair_v2",serde_json::json!({"status":"UNKNOWN"})),
        ]{
            let mut blocked=available.clone();blocked[key]=value;
            assert!(!night_fleet_idle(&[available.clone(),blocked],midnight),"{key}");
        }
        for key in ["session","conflict_session","return_pending","reapproval_pending","delete_pending",
            "lock_revision","lock_until_ms","lock_received_revision","lock_applied_revision",
            "policy_sent_rev","policy_received_rev","policy_applied_rev"]{
            let mut unknown=available.clone();unknown.as_object_mut().unwrap().remove(key);
            assert!(!night_fleet_idle(&[unknown],midnight),"{key}");
        }
        let mut cancelled=available.clone();cancelled["repair_v2"]=serde_json::json!({"status":"CANCELLED"});
        assert!(night_fleet_idle(&[cancelled],midnight));
    }
}

#[cfg(test)]
mod pack6_g1_offline_worker_tests{
    use super::*;
    fn make_worker()->Worker{
        let store=Store::open(":memory:").unwrap();
        let gate=Arc::new(SessionGate::new(supra_pda_manager_core::session_gate::IdlePolicy::MIN5,0));
        let fleet_cache=Arc::new(FleetKeyCache::new(Dpapi));
        Worker{
            auth_pending:None,store,legacy_client_id:uuid::Uuid::new_v4().to_string(),relay:None,
            state_ready:true,policy_rev:1,fleet:Arc::new(Mutex::new(None)),fleet_cache,gate,
            operator:"tamnv2".into(),projection:Projection::default(),
            battery_tracker:BatteryTracker::default(),presence_tracker:PresenceTracker::default(),
            screen_tracker:ScreenPresenceTracker::default(),command_tracker:CommandTracker::default(),
            exit_issuer:ExitCodeIssuer::default(),pairing_display:Arc::new(PairingDisplay::default()),
            tracked_keys:BTreeSet::new(),tracked_command_ids:Vec::new(),pending:Vec::new(),
            discovery_available:true,maintenance_session:None,apk_session:None,stats:None,
            server_supports_emergency_delete:true,server_supports_immediate_force_return:true,
            server_supports_safe_asset_update:ServerCapability::Supported,
            server_supports_department_loan:ServerCapability::Supported,
            server_supports_per_target_timed_lock:ServerCapability::Supported,
            server_supports_timed_lock_v2:ServerCapability::Supported,
            server_supports_locate_v1:ServerCapability::Supported,
            server_supports_shift_v1:ServerCapability::Supported,
            server_supports_permission_report_v1:ServerCapability::Supported,
            server_supports_notice_display_v1:ServerCapability::Supported,
            cached_device_otp_keys:std::collections::HashMap::new(),forced_pending:None,
            rescue_session:None,rescue_gen:0,last_full_online_auth_server_ms:0,
            service_unreachable:false,last_action_fault:None,
        }
    }
    #[test]
    fn pack6_g1_cmd_requires_service_classification(){
        assert!(!Cmd::RefreshState.requires_service());
        assert!(!Cmd::Sync.requires_service());
        assert!(!Cmd::Logout.requires_service());
        assert!(!Cmd::History(0).requires_service());
        assert!(!Cmd::OfflineExitOtp{device_key:"a".repeat(64),challenge:"1234567890123456".into(),employee:"NV1".into()}.requires_service());
        assert!(!Cmd::V21OtpIssue{device_key:"a".repeat(64),serial:"S1".into(),challenge_4:"0123".into(),purpose:supra_pda_manager_core::offline_otp::OtpPurpose::ExitSession}.requires_service());
        assert!(!Cmd::RescueIssueOtp{device_key:"a".repeat(64),challenge_4:"0123".into(),purpose:supra_pda_manager_core::offline_otp::OtpPurpose::Admin}.requires_service());
        assert!(!Cmd::RescueClose.requires_service());
        assert!(!Cmd::RescueDisable.requires_service());
        assert!(!Cmd::ClearPendingDeleteBatch.requires_service());
        assert!(!Cmd::ClearPendingForceReturnBatch.requires_service());
        assert!(!Cmd::Otp("a".repeat(64),"0123".into()).requires_service());
        assert!(Cmd::RescueEnable.requires_service());
        assert!(Cmd::LocateStart(vec!["a".repeat(64)]).requires_service());
        assert!(Cmd::LocateStop(vec!["a".repeat(64)]).requires_service());
        assert!(Cmd::NoticeSend("id".into(),vec!["a".repeat(64)],"hi".into(),60,1).requires_service());
        assert!(Cmd::TimedLock(vec!["a".repeat(64)],5).requires_service());
        assert!(Cmd::V2Unlock(vec!["a".repeat(64)]).requires_service());
        assert!(Cmd::ManualAssets.requires_service());
        assert!(Cmd::AuditList.requires_service());
        assert!(Cmd::Save(vec![],1).requires_service());
    }
    #[test]
    fn pack6_g1_worker_blocks_remote_cmds_when_unreachable_and_releases_tracking(){
        let mut w=make_worker();
        w.service_unreachable=true;
        let reply=serde_json::json!({"token":"a".repeat(64),"expires_at":now_u64()+60_000});
        w.relay=Some(RelayClient::resume_session(&reply,w.legacy_client_id.clone()).unwrap());
        let mut u=Update::blank();
        let res=w.action(Cmd::Tracked{op_id:77,session_gen:3,cmd:Box::new(Cmd::LocateStart(vec!["a".repeat(64)]))},&mut u);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Không kết nối được dịch vụ"));
        assert_eq!(u.completed_op_id,Some(77));
        assert_eq!(u.op_session_gen,Some(3));
        // Local History still works when service_unreachable is true and does not clear it
        let mut u2=Update::blank();
        let hist=w.action(Cmd::History(0),&mut u2);
        assert!(hist.is_ok());
        assert!(w.service_unreachable);
        // RescueEnable requires server so it is blocked
        let mut u3=Update::blank();
        assert!(w.action(Cmd::RescueEnable,&mut u3).is_err());
        assert!(w.service_unreachable);
    }
}
#[cfg(test)]
mod manager_log_state_tests{
    use super::*;
    use supra_pda_manager_core::manager_log_sender::{DrainSummary,SendOutcome,SendState};
    fn outcome(sent:usize,retained:usize,deferred:usize)->SendOutcome{
        SendOutcome{had_data:true,summary:DrainSummary{sent,retained,deferred},..Default::default()}
    }
    #[test]fn queued_packets_are_never_reported_as_confirmed(){
        // Only a terminal archive receipt confirms; anything still queued waits.
        assert_eq!(manager_log_state(outcome(0,0,3)),SendState::Waiting,"a queued packet is not a confirmation");
        assert_eq!(manager_log_state(SendOutcome{busy:true,..Default::default()}),SendState::Waiting,"a dropped duplicate request is not a confirmation");
        assert_eq!(manager_log_state(SendOutcome{quiet:true,had_data:true,..Default::default()}),SendState::Waiting,"a quiet-hour deferral is not a confirmation");
        assert_eq!(manager_log_state(SendOutcome::default()),SendState::Waiting,"an empty turn is not a confirmation");
        assert_eq!(manager_log_state(outcome(1,0,0)),SendState::Acknowledged,"a terminal receipt is a confirmation");
        assert_eq!(manager_log_state(outcome(0,1,0)),SendState::Error,"a retained packet is an error");
        assert_eq!(manager_log_state(outcome(1,1,0)),SendState::Error,"a partial send never reports clean success");
    }
}
