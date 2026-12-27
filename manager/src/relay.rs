//! Authenticated transport for the existing Inventory PDA Manager relay.
//! Calls belong on a worker thread; bearer persistence only through the Windows DPAPI vault.
use crate::{directory::Employee,store::{Apply,LoanEvent,Store}};
use reqwest::blocking::Client;
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use std::{cell::RefCell,io::Read,time::{Duration,Instant}};

const BASE:&str="https://inventory.supra.cc.cd";
#[cfg(feature="test-endpoint")]
thread_local! {
    static THREAD_TEST_BASE_URL_OVERRIDE: RefCell<Option<String>> = const { RefCell::new(None) };
}
#[cfg(feature="test-endpoint")]
pub struct ScopedTestBaseUrlOverride {
    prev: Option<String>,
}
#[cfg(feature="test-endpoint")]
impl Drop for ScopedTestBaseUrlOverride {
    fn drop(&mut self) {
        let prev = self.prev.take();
        THREAD_TEST_BASE_URL_OVERRIDE.with(|cell| { *cell.borrow_mut() = prev; });
    }
}
#[cfg(feature="test-endpoint")]
pub fn override_thread_test_base_url(url: &str) -> ScopedTestBaseUrlOverride {
    assert!(valid_test_base_url(url), "invalid test base url: {url}");
    let norm = url.trim_end_matches('/').to_owned();
    let prev = THREAD_TEST_BASE_URL_OVERRIDE.with(|cell| cell.borrow_mut().replace(norm));
    ScopedTestBaseUrlOverride { prev }
}
/// Base used by the event stream; production builds are pinned to HTTPS inventory.
pub fn selected_base_url()->String{
    #[cfg(feature="test-endpoint")]
    if let Some(overridden)=THREAD_TEST_BASE_URL_OVERRIDE.with(|cell|cell.borrow().clone()){
        if valid_test_base_url(&overridden){return overridden.trim_end_matches('/').to_owned();}
    }
    #[cfg(feature="test-endpoint")]
    if let Ok(raw)=std::env::var("SUPRA_PDA_TEST_BASE_URL"){
        if valid_test_base_url(&raw){return raw.trim_end_matches('/').to_owned();}
    }
    BASE.to_owned()
}
#[cfg(feature="test-endpoint")]
fn valid_test_base_url(raw:&str)->bool{
    let Ok(url)=reqwest::Url::parse(raw) else{return false;};
    let host=url.host_str().unwrap_or_default();
    url.username().is_empty()&&url.password().is_none()&&url.path()=="/"&&url.query().is_none()&&url.fragment().is_none()
        &&(url.scheme()=="https"||(url.scheme()=="http"&&matches!(host,"127.0.0.1"|"localhost"|"::1")))
}
const MAX_BODY:u64=16*1024*1024;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ServiceFault {Transport,Http5xx(u16)}
#[derive(Debug,PartialEq,Eq)]
pub enum RelayError {Auth,AuthDetail(&'static str,u64,Option<String>),Transport,Http(u16),Malformed,LocalStorage,HistoryBootstrap}
fn transport_error_kind(err:&reqwest::Error)->&'static str{
    if err.is_timeout(){"TIMEOUT"}
    else if err.is_connect(){"CONNECT_ERROR"}
    else if err.is_body()||err.is_decode(){"BODY_ERROR"}
    else{"TRANSPORT_ERROR"}
}
fn io_error_kind(err:&std::io::Error)->&'static str{
    use std::io::ErrorKind;
    match err.kind(){
        ErrorKind::TimedOut=>"TIMEOUT",
        ErrorKind::ConnectionReset|ErrorKind::ConnectionAborted|ErrorKind::BrokenPipe|ErrorKind::UnexpectedEof=>"CONNECT_ERROR",
        _=>"BODY_READ_ERROR",
    }
}
fn record_transport_error(route:&str,duration_ms:u64,err:&reqwest::Error)->RelayError{
    let action=sanitize_route_action(route);
    crate::diagnostics::record(&action,"error",transport_error_kind(err),None,duration_ms,"");
    RelayError::Transport
}
fn service_fault_from_status(status:u16)->Option<ServiceFault>{
    if (500..=599).contains(&status){Some(ServiceFault::Http5xx(status))}else{None}
}
fn client()->Result<Client,RelayError>{
    let builder=Client::builder().redirect(reqwest::redirect::Policy::none());
    #[cfg(not(feature="test-endpoint"))]
    let builder=builder.https_only(true);
    #[cfg(feature="test-endpoint")]
    let builder=builder.https_only(!selected_base_url().starts_with("http://"));
    builder
        .connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(15))
        .build().map_err(|_|RelayError::Transport)
}
fn sanitize_route_action(route:&str)->String{
    let clean:String=route.chars().filter(|c|c.is_ascii_alphanumeric()||matches!(c,'-'|'_'|'/'|':')).take(48).collect();
    if clean.is_empty(){"relay_http".into()}else{format!("relay_http:{clean}")}
}
fn decode(r:reqwest::blocking::Response)->Result<Value,RelayError>{
    decode_with_meta("",0,r)
}
fn decode_with_meta(route:&str,duration_ms:u64,r:reqwest::blocking::Response)->Result<Value,RelayError>{
    decode_with_meta_fault(route,duration_ms,r).map_err(|(e,_)|e)
}
fn decode_with_meta_fault(route:&str,duration_ms:u64,r:reqwest::blocking::Response)->Result<Value,(RelayError,Option<ServiceFault>)>{
    let status=r.status().as_u16();
    let action=sanitize_route_action(route);
    let header_corr=r.headers().get("x-correlation-id")
        .or_else(||r.headers().get("cf-ray"))
        .and_then(|v|v.to_str().ok())
        .map(|s|s.chars().take(96).collect::<String>())
        .unwrap_or_default();
    if !(200..300).contains(&status){
        let mut bytes=Vec::new();let _=r.take(8192).read_to_end(&mut bytes);
        let mut logged=false;
        if let Ok(v)=serde_json::from_slice::<Value>(&bytes){
            let retry=v.get("retry_after_seconds").and_then(Value::as_u64).unwrap_or(0).min(86400);
            let correlation=v.get("correlation_id").and_then(Value::as_str)
                .map(|value|value.chars().take(128).collect::<String>())
                .filter(|value|!value.is_empty())
                .or_else(||if header_corr.is_empty(){None}else{Some(header_corr.clone())});
            if let Some(code)=v.get("error").or_else(||v.get("error_code")).and_then(Value::as_str){
                let known=match code{
                    "INVALID_CREDENTIALS"=>Some("INVALID_CREDENTIALS"),
                    "PRIVILEGED_CODE_EMAIL_FAILED"=>Some("PRIVILEGED_CODE_EMAIL_FAILED"),
                    "PRIVILEGED_AUTH_RATE_LIMITED"=>Some("PRIVILEGED_AUTH_RATE_LIMITED"),
                    "ISSUE_COOLDOWN"|"PRIVILEGED_CODE_COOLDOWN"=>Some("PRIVILEGED_CODE_COOLDOWN"),
                    "MANAGER_ID_CONFLICT"=>Some("MANAGER_ID_CONFLICT"),
                    "PDA_MANAGER_PASSWORD_REQUIRED"=>Some("PDA_MANAGER_PASSWORD_REQUIRED"),
                    "CODE_PENDING_UNTIL_CONSUMED"=>Some("CODE_PENDING_UNTIL_CONSUMED"),
                    "PDA_ACTIVE_LOAN_CANNOT_DAMAGE"=>Some("PDA_ACTIVE_LOAN_CANNOT_DAMAGE"),
                    "PDA_DAMAGED"=>Some("PDA_DAMAGED"),
                    "PRIVILEGED_AUTH_UNAVAILABLE"=>Some("PRIVILEGED_AUTH_UNAVAILABLE"),
                    "IDEMPOTENCY_KEY_REQUIRED"=>Some("IDEMPOTENCY_KEY_REQUIRED"),
                    "IDEMPOTENCY_CONFLICT"=>Some("IDEMPOTENCY_CONFLICT"),
                    "REASON_REQUIRED"=>Some("REASON_REQUIRED"),
                    "INVALID_REASON"=>Some("INVALID_REASON"),
                    "PDA_STATE_CHANGED"=>Some("PDA_STATE_CHANGED"),
                    "PDA_NOT_REGISTERED"=>Some("PDA_NOT_REGISTERED"),
                    "PDA_REAPPROVAL_PENDING"=>Some("PDA_REAPPROVAL_PENDING"),
                    "PDA_DELETE_PENDING"=>Some("PDA_DELETE_PENDING"),
                    "PDA_NOT_IDLE"=>Some("PDA_NOT_IDLE"),
                    "APK_DEVICE_BUSY"=>Some("APK_DEVICE_BUSY"),
                    "ACTIVE_LOAN"=>Some("ACTIVE_LOAN"),
                    "INVALID_SERIAL"=>Some("INVALID_SERIAL"),
                    "INVALID_CONDITION"=>Some("INVALID_CONDITION"),
                    "SERIAL_ALREADY_ENROLLED"=>Some("SERIAL_ALREADY_ENROLLED"),
                    "INVALID_POLICY"=>Some("INVALID_POLICY"),
                    "INVALID_STATE_CURSOR"=>Some("INVALID_STATE_CURSOR"),
                    "LOCK_LEVEL_REQUIRES_FAILED_OUTCOME"=>Some("LOCK_LEVEL_REQUIRES_FAILED_OUTCOME"),
                    "INVALID_COMMAND_TYPE"=>Some("INVALID_COMMAND_TYPE"),
                    "COMMAND_NOT_FOUND"=>Some("COMMAND_NOT_FOUND"),
                    "REASSIGN_TARGET_NOT_AVAILABLE"=>Some("REASSIGN_TARGET_NOT_AVAILABLE"),
                    "PDA_MANAGER_UPGRADE_REQUIRED"=>Some("PDA_MANAGER_UPGRADE_REQUIRED"),
                    "PDA_MANAGER_AUTH_REQUIRED"=>Some("PDA_MANAGER_AUTH_REQUIRED"),
                    "PDA_MANAGER_OPERATOR_REQUIRED"=>Some("PDA_MANAGER_OPERATOR_REQUIRED"),
                    "OWNER_REQUIRED"=>Some("OWNER_REQUIRED"),
                    "AUTH_DENIED"=>Some("AUTH_DENIED"),
                    "AUTH_REQUIRED"=>Some("AUTH_REQUIRED"),
                    "CAS_CONFLICT"=>Some("CAS_CONFLICT"),
                    "INVALID_ASSET_STATE"=>Some("INVALID_ASSET_STATE"),
                    "NOT_FOUND"=>Some("NOT_FOUND"),
                    "INVALID_REQUEST_ID"=>Some("INVALID_REQUEST_ID"),
                    "INVALID_EXPECTED_ASSET_REVISION"=>Some("INVALID_EXPECTED_ASSET_REVISION"),
                    "OTP_KEY_NOT_ACKED"=>Some("OTP_KEY_NOT_ACKED"),
                    "KEY_VERSION_MISMATCH"=>Some("KEY_VERSION_MISMATCH"),
                    "INVALID_POLICY_BATCH"=>Some("INVALID_POLICY_BATCH"),
                    "INVALID_POLICY_BATCH_SCOPE"=>Some("INVALID_POLICY_BATCH_SCOPE"),
                    "PREVIEW_REQUIRED"=>Some("PREVIEW_REQUIRED"),
                    "PREVIEW_NOT_FOUND"=>Some("PREVIEW_NOT_FOUND"),
                    "PREVIEW_ACTOR_OR_SITE_MISMATCH"=>Some("PREVIEW_ACTOR_OR_SITE_MISMATCH"),
                    "PREVIEW_EXPIRED"=>Some("PREVIEW_EXPIRED"),
                    "PREVIEW_PAYLOAD_MISMATCH"=>Some("PREVIEW_PAYLOAD_MISMATCH"),
                    "SKIPPED_SCOPE_CHANGED"=>Some("SKIPPED_SCOPE_CHANGED"),
                    "PROTECTED_PACKAGE_DENY_FORBIDDEN"=>Some("PROTECTED_PACKAGE_DENY_FORBIDDEN"),
                    "POLICY_REVISION_CONFLICT"=>Some("POLICY_REVISION_CONFLICT"),
                    "POLICY_BATCH_APPLY_FAILED"=>Some("POLICY_BATCH_APPLY_FAILED"),
                    "UNSUPPORTED"=>Some("UNSUPPORTED"),
                    "MANAGER_NOT_REGISTERED"=>Some("MANAGER_NOT_REGISTERED"),
                    "TIMED_LOCK_UNSUPPORTED_OR_STALE"=>Some("TIMED_LOCK_UNSUPPORTED_OR_STALE"),
                    "TIMED_LOCK_UNSUPPORTED"=>Some("TIMED_LOCK_UNSUPPORTED"),
                    "TIMED_LOCK_OFFLINE_OR_STALE"=>Some("TIMED_LOCK_OFFLINE_OR_STALE"),
                    "PDA_MAINTENANCE_ACTIVE"=>Some("PDA_MAINTENANCE_ACTIVE"),
                    _=>None,
                };
                if let Some(code)=known{
                    crate::diagnostics::record(&action, "error", code, Some(status), duration_ms, correlation.as_deref().unwrap_or(""));
                    return Err((RelayError::AuthDetail(code,retry,correlation),service_fault_from_status(status)));
                }
                let sanitized_code=sanitize_relay_error_code(code);
                if !sanitized_code.is_empty(){
                    crate::diagnostics::record(&action, "error", &sanitized_code, Some(status), duration_ms, correlation.as_deref().unwrap_or(""));
                    logged=true;
                }
            }
        }
        if !logged{
            crate::diagnostics::record(&action, "error", &format!("HTTP_{status}"), Some(status), duration_ms, &header_corr);
        }
        if status==401||status==403{return Err((RelayError::Auth,None));}
        return Err((RelayError::Http(status),service_fault_from_status(status)));
    }
    let mut bytes=Vec::new();
    r.take(MAX_BODY+1).read_to_end(&mut bytes).map_err(|e|{
        crate::diagnostics::record(&action,"error",io_error_kind(&e),Some(status),duration_ms,&header_corr);
        (RelayError::Transport,Some(ServiceFault::Transport))
    })?;
    if bytes.len() as u64>MAX_BODY{return Err((RelayError::Malformed,None));}
    serde_json::from_slice(&bytes).map_err(|_|(RelayError::Malformed,None))
}
pub fn sanitize_relay_error_code(raw:&str)->String{
    raw.to_ascii_uppercase().chars().filter(|c|c.is_ascii_uppercase()||c.is_ascii_digit()||*c=='_').take(64).collect()
}
struct Session{bearer:String,expires:Instant,expires_at:u64,remember:Option<String>,remember_expires:u64}
impl Session{
    fn from_reply(reply:&Value)->Result<Self,RelayError>{
        let bearer=reply.get("token").and_then(Value::as_str).filter(|v|v.len()==64&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))).ok_or(RelayError::Malformed)?.to_owned();
        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|RelayError::Malformed)?.as_millis() as u64;
        let expires=reply.get("expires_at").and_then(Value::as_u64).ok_or(RelayError::Malformed)?;
        let remaining=expires.checked_sub(now).filter(|v|*v>0&&*v<=13*60*60_000).ok_or(RelayError::Malformed)?;
        let remember=reply.get("remember_token").and_then(Value::as_str).filter(|v|v.len()==64&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))).map(str::to_owned);
        let remember_expires=reply.get("remember_expires_at").and_then(Value::as_u64).unwrap_or(0);
        Ok(Self{bearer,expires:Instant::now()+Duration::from_millis(remaining),expires_at:expires,remember,remember_expires})
    }
}
pub struct RelayClient{http:Client,session:RefCell<Session>,client_id:String,last_fault:RefCell<Option<ServiceFault>>}
#[derive(Deserialize,Serialize)]
struct WireEvent {seq:i64,event:WireLoan}
#[derive(Deserialize,Serialize)]
struct WireLoan {
    id:String,device:String,revision:i64,session:String,employee:String,
    name:String,contractor:String,at:i64,returned:bool,
    #[serde(default)]
    returned_by:String,
}
#[derive(Deserialize)]
struct SyncPage {#[serde(default)] archive:Option<Vec<Value>>,events:Vec<WireEvent>,devices:Vec<Value>,state_cursor:i64,policy_rev:i64,policy:Option<Vec<Value>>,history_floor:i64,history_gap:bool,more:bool,stats:Option<Value>,pending_repair:Option<Value>,
    #[serde(default)] kpi_snapshot:Option<Value>,#[serde(default)] kpi_v2:Option<Value>,#[serde(default)] kpi_v21:Option<Value>,#[serde(default)] connectivity:Option<Value>,
    #[serde(default)] policy_exceptions:Option<Value>,#[serde(default)] manual_assets:Option<Value>,
    #[serde(default)] global_policy_revision:Option<i64>,#[serde(default)] global_package_deny:Option<Vec<String>>,
    #[serde(default)] delete_modes:Option<Vec<String>>,
    #[serde(default)] force_return_modes:Option<Vec<String>>,
    #[serde(default)] asset_update_modes:Option<Vec<String>>,
    #[serde(default)] timed_lock_modes:Option<Vec<String>>,
    #[serde(default)] timed_lock_v2:Option<bool>,
    #[serde(default)] locate_v1:Option<bool>,
    #[serde(default)] locate_modes:Option<Vec<String>>,
    #[serde(default)] notice_revoke_v1:Option<bool>,
    #[serde(default)] shift_v1:Option<bool>,
    #[serde(default)] shift_codes:Option<Vec<String>>,
    #[serde(default)] permission_report_v1:Option<bool>,
    #[serde(default)] notice_display_v1:Option<bool>,
    #[serde(default)] ota_target:Option<Value>}
const KPI_KEYS:[&str;8]=["available","borrowed","broken","damaged","locked","pending_approval","pending_repair","total"];
/// The KPI snapshot is a readback assertion: only trust it when it describes
/// exactly the cursor this sync page returned. Anything else is a legacy or
/// partial page and the UI falls back to the original stats fields.
fn valid_kpi_snapshot(v:&Value,state_cursor:i64)->bool{
    v.get("revision").and_then(Value::as_i64)==Some(state_cursor)
        &&v.get("as_of").and_then(Value::as_i64).is_some()
        &&KPI_KEYS.iter().all(|k|v.pointer(&format!("/values/{k}")).and_then(Value::as_i64).is_some_and(|n|n>=0))
}
pub fn cached_policy(store:&Store)->Result<(i64,Vec<Value>),RelayError>{
    match store.setting("relay_policy_v1").map_err(|_|RelayError::LocalStorage)?{
        None=>Ok((-1,Vec::new())),
        Some(raw)=>{
            let v:Value=serde_json::from_slice(&raw).map_err(|_|RelayError::LocalStorage)?;
            let rev=v.get("revision").and_then(Value::as_i64).filter(|n|*n>=0).ok_or(RelayError::LocalStorage)?;
            let rules=v.get("rules").and_then(Value::as_array).ok_or(RelayError::LocalStorage)?.clone();
            Ok((rev,rules))
        }
    }
}
fn validate_rules(rules:&[Value])->bool{
    if rules.len()>10000{return false;}
    let mut keys=std::collections::HashSet::new();
    for r in rules{
        let d=r.get("device_key").and_then(Value::as_str).unwrap_or("!");
        let p=r.get("package_name").and_then(Value::as_str).unwrap_or("");
        let c=r.get("cert_hash").and_then(Value::as_str).unwrap_or("");
        let hex=|v:&str|v.len()==64&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b));
        if (!d.is_empty()&&!hex(d))||p.is_empty()||p.len()>200||!hex(c)||!matches!(r.get("allowed").and_then(Value::as_i64),Some(0|1))||!keys.insert((d,p,c)){return false;}
    }
    true
}
impl RelayClient{
    pub fn take_service_fault(&self)->Option<ServiceFault>{self.last_fault.borrow_mut().take()}
    pub fn clear_service_fault(&self){*self.last_fault.borrow_mut()=None;}
    fn note_fault(&self,fault:ServiceFault){
        let mut cur=self.last_fault.borrow_mut();
        if cur.is_none(){*cur=Some(fault);}
    }
    /// Dedicated opaque PDA Manager session; no Inventory interactive/Agent session.
    pub fn login_privileged_with_fault(username:&str,proof:&str,client_id:String)->Result<Self,(RelayError,Option<ServiceFault>)>{
        let http=client().map_err(|e|(e,Some(ServiceFault::Transport)))?;
        let body=serde_json::to_vec(&json!({"username":username,"password":proof,"remember":true})).map_err(|_|(RelayError::Malformed,None))?;
        let started=Instant::now();
        let resp=http.post(format!("{}/api/pda-manager/auth/login",selected_base_url()))
            .header("Content-Type","application/json").body(body).send().map_err(|e|{
                (record_transport_error("auth/login",started.elapsed().as_millis() as u64,&e),Some(ServiceFault::Transport))
            })?;
        let reply=decode_with_meta_fault("auth/login",started.elapsed().as_millis() as u64,resp)?;
        let session=Session::from_reply(&reply).map_err(|e|(e,None))?;
        Ok(Self{http,session:RefCell::new(session),client_id,last_fault:RefCell::new(None)})
    }
    pub fn login_privileged(username:&str,proof:&str,client_id:String)->Result<Self,RelayError>{
        Self::login_privileged_with_fault(username,proof,client_id).map_err(|(e,_)|e)
    }
    pub fn login_authenticator(username:&str,proof:&str,client_id:String)->Result<Self,RelayError>{
        let http=client()?;
        let started=Instant::now();
        let resp=http.post(format!("{}/api/pda-manager/auth/totp-login",selected_base_url())).header("Content-Type","application/json").body(json!({"username":username,"password":proof,"remember":true}).to_string()).send().map_err(|e|record_transport_error("auth/totp-login",started.elapsed().as_millis() as u64,&e))?;
        let reply=decode_with_meta("auth/totp-login",started.elapsed().as_millis() as u64,resp)?;
        Ok(Self{http,session:RefCell::new(Session::from_reply(&reply)?),client_id,last_fault:RefCell::new(None)})
    }
    pub(crate) fn auth_action(&self,operation:&str,body:Value)->Result<Value,RelayError>{
        if !self.session_valid(){return Err(RelayError::Auth);}
        let route=format!("auth/{operation}");
        let started=Instant::now();
        let resp=self.http.post(format!("{}/api/pda-manager/auth/{operation}",selected_base_url())).bearer_auth(&self.session.borrow().bearer).header("Content-Type","application/json").body(body.to_string()).send().map_err(|e|{
            self.note_fault(ServiceFault::Transport);
            record_transport_error(&route,started.elapsed().as_millis() as u64,&e)
        })?;
        match decode_with_meta_fault(&route,started.elapsed().as_millis() as u64,resp){
            Ok(v)=>Ok(v),
            Err((e,fault))=>{if let Some(f)=fault{self.note_fault(f);} Err(e)}
        }
    }
    pub fn begin_authenticator(&self,username:&str,proof:&str)->Result<Value,RelayError>{
        self.auth_action("totp-begin",json!({"username":username,"password":proof}))
    }
    pub fn confirm_authenticator(&self,code:&str)->Result<(),RelayError>{
        let v=self.auth_action("totp-confirm",json!({"code":code}))?;
        if v.get("enrolled").and_then(Value::as_bool)==Some(true){Ok(())}else{Err(RelayError::Malformed)}
    }
    pub fn business_step_up(&self,code:&str)->Result<Self,RelayError>{
        let reply=self.auth_action("business-proof",json!({"code":code}))?;
        Ok(Self{http:self.http.clone(),session:RefCell::new(Session::from_reply(&reply)?),client_id:self.client_id.clone(),last_fault:RefCell::new(None)})
    }
    pub fn saved_session(&self)->Value{let s=self.session.borrow();json!({"token":s.bearer,"expires_at":s.expires_at,"remember_token":s.remember,"remember_expires_at":s.remember_expires})}
    pub fn resume_session(reply:&Value,client_id:String)->Result<Self,RelayError>{
        let http=client()?;
        let session=if let Some(token)=reply.get("remember_token").and_then(Value::as_str).filter(|v|v.len()==64){
            let started=Instant::now();
            let resp=http.post(format!("{}/api/pda-manager/auth/restore",selected_base_url())).bearer_auth(token).header("Content-Type","application/json").body("{}").send().map_err(|e|record_transport_error("auth/restore",started.elapsed().as_millis() as u64,&e))?;
            let response=decode_with_meta("auth/restore",started.elapsed().as_millis() as u64,resp)?;
            Session::from_reply(&response)?
        }else{Session::from_reply(reply)?};
        Ok(Self{http,session:RefCell::new(session),client_id,last_fault:RefCell::new(None)})
    }
    pub fn forget_remembered(reply:&Value){
        if let Some(token)=reply.get("remember_token").and_then(Value::as_str).filter(|v|v.len()==64){
            if let Ok(http)=client(){let _=http.post(format!("{}/api/pda-manager/auth/forget",selected_base_url())).bearer_auth(token).header("Content-Type","application/json").body("{}").send();}
        }
    }
    pub fn realtime_token(&self)->Option<String>{if self.session_valid(){Some(self.session.borrow().bearer.clone())}else{None}}
    pub fn session_valid(&self)->bool{Instant::now()<self.session.borrow().expires}
    pub fn session_deadline(&self)->Instant{self.session.borrow().expires}
    pub fn request_code(username:&str)->Result<Value,RelayError>{
        decode(client()?.post(format!("{}/api/pda-manager/auth/code",selected_base_url())).header("Content-Type","application/json").body(json!({"username":username}).to_string()).send().map_err(|_|RelayError::Transport)?)
    }
    pub fn resend_code(username:&str)->Result<Value,RelayError>{
        decode(client()?.post(format!("{}/api/pda-manager/auth/resend",selected_base_url())).header("Content-Type","application/json").body(json!({"username":username}).to_string()).send().map_err(|_|RelayError::Transport)?)
    }
    pub fn logout(&self){
        let _=self.http.post(format!("{}/api/pda-manager/auth/logout",selected_base_url())).bearer_auth(&self.session.borrow().bearer).body("{}").send();
    }
    pub fn fleet_key(&self)->Result<Value,RelayError>{self.call("fleet-key",json!({}))}
    pub fn sweep(&self)->Result<Value,RelayError>{self.call("sweep",json!({}))}
    pub(crate) fn call(&self,operation:&str,mut body:Value)->Result<Value,RelayError>{
        if !self.session_valid(){return Err(RelayError::Auth);}
        body["client_id"]=json!(self.client_id);
        let raw=serde_json::to_vec(&body).map_err(|_|RelayError::Malformed)?;
        let started=Instant::now();
        let resp=self.http.post(format!("{}/api/agent/pda-manager/v1/{operation}",selected_base_url()))
            .bearer_auth(&self.session.borrow().bearer).header("Content-Type","application/json")
            .body(raw).send().map_err(|e|{
                self.note_fault(ServiceFault::Transport);
                record_transport_error(operation,started.elapsed().as_millis() as u64,&e)
            })?;
        match decode_with_meta_fault(operation,started.elapsed().as_millis() as u64,resp){
            Ok(v)=>Ok(v),
            Err((e,fault))=>{if let Some(f)=fault{self.note_fault(f);} Err(e)}
        }
    }
    pub fn use_new_registration_id(&mut self,id:String){self.client_id=id;}
    pub fn register(&self,store:&Store)->Result<(),RelayError>{
        let cursor=store.history_cursor().map_err(|_|RelayError::LocalStorage)?;
        let reply=match self.call("register",json!({"history_cursor":cursor})){
            Err(RelayError::Http(409))=>return Err(RelayError::HistoryBootstrap),other=>other?,
        };
        let ack=reply.get("ack_seq").and_then(Value::as_i64).ok_or(RelayError::Malformed)?;
        let floor=reply.get("history_floor").and_then(Value::as_i64).filter(|v|*v>=0).ok_or(RelayError::Malformed)?;
        if ack<0||ack>cursor.max(floor){return Err(RelayError::HistoryBootstrap);}
        store.save_setting("relay_registered",b"1").map_err(|_|RelayError::LocalStorage)
    }
    pub fn pending_devices(&self)->Result<Vec<Value>,RelayError>{
        let v=self.call("pending-devices",json!({}))?;
        let rows=v.get("pending").and_then(Value::as_array).filter(|a|a.len()<=500).ok_or(RelayError::Malformed)?;
        let hex=|v:&str|v.len()==64&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b));
        if rows.iter().any(|r|!hex(r.get("device_key").and_then(Value::as_str).unwrap_or(""))||!hex(r.get("credential_hash").and_then(Value::as_str).unwrap_or(""))){return Err(RelayError::Malformed);}
        Ok(rows.clone())
    }
    pub fn approve_device(&self,key:&str,credential:&str,recover:bool)->Result<Value,RelayError>{
        self.approve_device_revision(key,credential,recover,0)
    }
    pub fn approve_device_revision(&self,key:&str,credential:&str,recover:bool,revision:i64)->Result<Value,RelayError>{
        self.call("approve-device",json!({"device_key":key,"credential_hash":credential,"recover":recover,"reapproval_revision":revision}))
    }
    pub fn approve_condition(&self,key:&str,credential:&str,recover:bool,revision:i64,broken:bool,damaged:bool)->Result<Value,RelayError>{
        self.call("approve-device",json!({"device_key":key,"credential_hash":credential,"recover":recover,"reapproval_revision":revision,"broken":broken,"damaged":damaged}))
    }
    pub fn set_condition(&self,key:&str,serial:&str,revision:i64,broken:bool,damaged:bool,code:&str)->Result<Value,RelayError>{
        self.auth_action("condition-update",json!({"device_key":key,"serial":serial,"expected_revision":revision,"broken":broken,"damaged":damaged,"code":code}))
    }
    pub fn delete_device(&self,key:&str,serial:&str,revision:i64)->Result<Value,RelayError>{
        self.delete_device_with_mode(key,serial,revision,"normal","","")
    }
    pub fn delete_device_with_mode(&self,key:&str,serial:&str,revision:i64,mode:&str,reason:&str,idempotency_key:&str)->Result<Value,RelayError>{
        let mut body=json!({"device_key":key,"serial":serial,"expected_revision":revision,"mode":mode});
        if let Some(obj)=body.as_object_mut(){
            let r=reason.trim();
            if !r.is_empty(){obj.insert("reason".into(),Value::String(r.to_owned()));}
            let ik=idempotency_key.trim();
            if !ik.is_empty(){obj.insert("idempotency_key".into(),Value::String(ik.to_owned()));}
        }
        self.call("delete-device",body)
    }
    pub fn reset_device_approval(&self,key:&str,revision:i64)->Result<Value,RelayError>{
        self.call("reset-device-approval",json!({"device_key":key,"expected_revision":revision}))
    }
    pub fn employee(&self,code:&str)->Result<Option<Employee>,RelayError>{
        let value=match self.call("employee",json!({"employee_code":code})){
            Err(RelayError::Http(404))=>return Ok(None),other=>other?,
        };
        let user=value.get("employee").ok_or(RelayError::Malformed)?;
        let read=|name:&str|user.get(name).and_then(Value::as_str).map(str::to_owned).ok_or(RelayError::Malformed);
        let result=Employee{code:read("employee_code")?,name:read("display_name")?,contractor:read("contractor_name")?};
        if !result.code.eq_ignore_ascii_case(code.trim())||result.name.trim().is_empty(){return Err(RelayError::Malformed);}
        Ok(Some(result))
    }
    pub fn enroll(&self,device_key:&str,credential_hash:&str)->Result<Value,RelayError>{
        self.call("enroll",json!({"device_key":device_key,"credential_hash":credential_hash}))
    }
    pub fn set_limit(&self,employee_code:&str,max_devices:u32)->Result<Value,RelayError>{
        self.call("limit",json!({"employee_code":employee_code,"max_devices":max_devices}))
    }
    pub fn timed_lock(&self,keys:&[String],minutes:u32)->Result<Value,RelayError>{self.call("timed-lock",json!({"device_keys":keys,"minutes":minutes}))}
    pub fn timed_lock_per_target(&self,keys:&[String],minutes:u32)->Result<Value,RelayError>{self.call("timed-lock",json!({"device_keys":keys,"minutes":minutes,"per_target_v1":true}))}
    pub fn timed_lock_v2(&self,keys:&[String],lock_mode:&str,minutes:u32,request_id:&str)->Result<Value,RelayError>{
        let mut body=json!({"device_keys":keys,"lock_mode":lock_mode,"per_target_v1":true,"request_id":request_id});
        if lock_mode=="TIMED"{body["minutes"]=json!(minutes);}
        else if lock_mode=="UNLOCK"{body["minutes"]=json!(0);}
        self.call("timed-lock",body)
    }
    pub fn locate(&self,keys:&[String],action:&str,request_id:&str)->Result<Value,RelayError>{
        self.call("locate",json!({"device_keys":keys,"action":action,"per_target_v1":true,"request_id":request_id}))
    }
    pub fn notice_send(&self,id:&str,keys:&[String],text:&str,ttl:u32)->Result<Value,RelayError>{self.call("notice-send",json!({"message_id":id,"device_keys":keys,"text":text,"ttl_minutes":ttl}))}
    pub fn notice_status(&self,id:&str)->Result<Value,RelayError>{self.call("notice-status",json!({"message_id":id}))}
    pub fn notice_list(&self)->Result<Value,RelayError>{self.notice_list_scoped("active",50,0)}
    pub fn notice_list_scoped(&self,scope:&str,limit:u32,offset:u32)->Result<Value,RelayError>{
        self.call("notice-list",json!({"scope":scope,"limit":limit,"offset":offset}))
    }
    pub fn notice_revoke(&self,id:&str,keys:Option<&[String]>,reason:&str,idempotency_key:&str)->Result<Value,RelayError>{
        let mut body=json!({"message_id":id,"reason":reason,"idempotency_key":idempotency_key});
        if let Some(k)=keys{body["device_keys"]=json!(k);}
        self.call("notice-revoke",body)
    }
    pub fn shift_preview(&self,device_keys:&[String],resolve_business_date:Option<&str>)->Result<Value,RelayError>{
        let mut body=json!({"client_id":self.client_id,"device_keys":device_keys});
        if let Some(bd)=resolve_business_date.map(str::trim).filter(|s|!s.is_empty()){
            body["resolve_business_date"]=Value::String(bd.to_owned());
        }
        self.call("shift-preview",body)
    }
    pub fn shift_change(&self,shift_code:&str,groups:&[Value],reason:&str,idempotency_key:&str)->Result<Value,RelayError>{
        let mut body=json!({
            "client_id":self.client_id,
            "shift_code":shift_code,
            "groups":groups,
            "idempotency_key":idempotency_key,
        });
        let r=reason.trim();
        if !r.is_empty(){body["reason"]=Value::String(r.to_owned());}
        self.call("shift-change",body)
    }
    pub fn apk_create(&self,manifest:Value)->Result<Value,RelayError>{self.call("apk-create",manifest)}
    pub fn apk_upload(&self,id:&str,index:usize,data:&str)->Result<Value,RelayError>{self.call("apk-upload",json!({"job_id":id,"chunk_index":index,"data":data}))}
    pub fn apk_dispatch(&self,id:&str)->Result<Value,RelayError>{self.call("apk-dispatch",json!({"job_id":id}))}
    pub fn apk_status(&self,id:&str)->Result<Value,RelayError>{self.call("apk-status",json!({"job_id":id}))}
    pub fn apk_cancel(&self,id:&str)->Result<Value,RelayError>{self.call("apk-cancel",json!({"job_id":id}))}
    pub fn set_policy(&self,device_key:&str,package_name:&str,cert_hash:&str,allowed:bool,expected_revision:i64)->Result<Value,RelayError>{
        self.call("policy",json!({"device_key":device_key,"package_name":package_name,"cert_hash":cert_hash,"allowed":allowed,"expected_revision":expected_revision}))
    }
    pub fn resolve_conflict(&self,device_key:&str,session:&str,expected_revision:i64)->Result<Value,RelayError>{
        self.call("resolve-conflict",json!({"device_key":device_key,"session":session,"expected_revision":expected_revision}))
    }
    pub fn manual_assets(&self)->Result<Value,RelayError>{self.call("manual-assets",json!({}))}
    pub fn add_asset(
        &self,
        serial: &str,
        condition_state: &str,
        note: &str,
        asset_state: Option<&str>,
        exterior: Option<&str>,
    ) -> Result<Value, RelayError> {
        self.call(
            "add-asset",
            add_asset_payload(serial, condition_state, note, asset_state, exterior),
        )
    }
    pub fn asset_update(&self,body:Value)->Result<Value,RelayError>{
        self.call("asset/update",body)
    }
    pub fn otp_provision(&self,body:Value)->Result<Value,RelayError>{
        self.call("otp/provision",body)
    }
    pub fn policy_batch(&self,body:Value)->Result<Value,RelayError>{
        self.call("policy/batch",body)
    }
    pub fn policy_preview(&self,package_name:&str,cert_hash:&str)->Result<Value,RelayError>{
        self.call("policy-preview",json!({"package_name":package_name,"cert_hash":cert_hash}))
    }
    pub fn condition_review(&self,device_key:&str,expected_revision:i64,condition_state:&str,review_required:bool,reason:&str)->Result<Value,RelayError>{
        self.call("condition-review",json!({"device_key":device_key,"expected_revision":expected_revision,"condition_state":condition_state,"review_required":review_required,"reason":reason}))
    }
    fn forced(&self,operation:&str,device_key:&str,expected_revision:i64,reason:&str,idempotency_key:&str,extra:Value)->Result<Value,RelayError>{
        let mut body=json!({"device_key":device_key,"expected_revision":expected_revision,"reason":reason,"idempotency_key":idempotency_key});
        if let (Some(target),Some(extra))= (body.as_object_mut(),extra.as_object()){
            for (k,v) in extra{target.insert(k.clone(),v.clone());}
        }
        self.call(operation,body)
    }
    pub fn force_return(&self,device_key:&str,expected_revision:i64,reason:&str,idempotency_key:&str)->Result<Value,RelayError>{
        self.forced("force-return",device_key,expected_revision,reason,idempotency_key,json!({}))
    }
    pub fn force_return_immediate(
        &self,
        device_key:&str,
        expected_revision:i64,
        expected_loan_session_id:&str,
        expected_loan_rev:i64,
        reason:&str,
        idempotency_key:&str,
    )->Result<Value,RelayError>{
        self.forced("force-return",device_key,expected_revision,reason,idempotency_key,json!({
            "mode":"server_immediate",
            "expected_loan_session_id":expected_loan_session_id,
            "expected_loan_rev":expected_loan_rev
        }))
    }
    pub fn force_recall(&self,device_key:&str,expected_revision:i64,reason:&str,idempotency_key:&str)->Result<Value,RelayError>{
        self.forced("force-recall",device_key,expected_revision,reason,idempotency_key,json!({}))
    }
    pub fn soft_delete(&self,device_key:&str,expected_revision:i64,reason:&str,idempotency_key:&str)->Result<Value,RelayError>{
        self.forced("soft-delete",device_key,expected_revision,reason,idempotency_key,json!({}))
    }
    pub fn launcher_handover(&self,device_key:&str,serial:&str,model:&str,to_actor:&str,expected_revision:i64,reason:&str,idempotency_key:&str)->Result<Value,RelayError>{
        self.forced("launcher-handover",device_key,expected_revision,reason,idempotency_key,json!({"serial":serial,"model":model,"to_actor":to_actor}))
    }
    pub fn launcher_revoke(&self,device_key:&str,serial:&str,model:&str,expected_revision:i64,reason:&str,idempotency_key:&str)->Result<Value,RelayError>{
        self.forced("launcher-revoke",device_key,expected_revision,reason,idempotency_key,json!({"serial":serial,"model":model}))
    }
    pub fn audit_list(&self)->Result<Value,RelayError>{self.call("audit-list",json!({}))}
    /// Launcher password recovery is an unauthenticated, device-scoped surface
    /// (contract section 13). It returns the raw bounded body and HTTP status so
    /// the lock screen can distinguish valid:false from cooldown/lockout replies
    /// without ever receiving the four-digit code.
    fn launcher_password(method:&str,path:&str,body:Option<Value>)->Result<(u16,Value),RelayError>{
        let http=client()?;
        let base=selected_base_url();let mut request=match method{"GET"=>http.get(format!("{base}{path}")),"POST"=>http.post(format!("{base}{path}")),_=>return Err(RelayError::Malformed)};
        if let Some(b)=body{request=request.header("Content-Type","application/json").body(b.to_string());}
        let response=request.send().map_err(|_|RelayError::Transport)?;
        let status=response.status().as_u16();
        let mut bytes=Vec::new();response.take(8193).read_to_end(&mut bytes).map_err(|_|RelayError::Transport)?;
        if bytes.len()>8192{return Err(RelayError::Malformed);}
        let value=if bytes.is_empty(){Value::Null}else{serde_json::from_slice(&bytes).map_err(|_|RelayError::Malformed)?};
        Ok((status,value))
    }
    pub fn launcher_password_status(device_key:&str)->Result<(u16,Value),RelayError>{
        Self::launcher_password("GET",&format!("/api/launcher/password/status?device_key={device_key}"),None)
    }
    pub fn launcher_password_verify(device_key:&str,code:&str)->Result<(u16,Value),RelayError>{
        Self::launcher_password("POST","/api/launcher/password/verify",Some(json!({"device_key":device_key,"code":code})))
    }
    pub fn launcher_password_reset(device_key:&str)->Result<(u16,Value),RelayError>{
        Self::launcher_password("POST","/api/launcher/password/reset",Some(json!({"device_key":device_key})))
    }
    /// Maintenance replies expose only a bounded protocol status; no secret or
    /// arbitrary server response is copied into the Manager status bar.
    fn maintenance_call(&self,operation:&str,mut body:Value)->Result<Value,String>{
        if !self.session_valid(){return Err("AUTH_REQUIRED".into());}
        body["client_id"]=json!(self.client_id);
        let started=Instant::now();
        let mut response=self.http.post(format!("{}/api/agent/pda-manager/v1/{operation}",selected_base_url()))
            .bearer_auth(&self.session.borrow().bearer).header("Content-Type","application/json")
            .body(body.to_string()).send().map_err(|e|{
                self.note_fault(ServiceFault::Transport);
                let _=record_transport_error(operation,started.elapsed().as_millis() as u64,&e);
                "OFFLINE".to_string()
            })?;
        let status=response.status().as_u16();
        let dur_ms=started.elapsed().as_millis() as u64;
        let mut bytes=Vec::new();response.by_ref().take(8193).read_to_end(&mut bytes).map_err(|e|{
            self.note_fault(ServiceFault::Transport);
            crate::diagnostics::record(&sanitize_route_action(operation),"error",io_error_kind(&e),Some(status),dur_ms,"");
            "OFFLINE".to_string()
        })?;
        if bytes.len()>8192{return Err("INVALID_RESPONSE".into());}
        let reply:Value=serde_json::from_slice(&bytes).map_err(|_|{
            if let Some(f)=service_fault_from_status(status){
                self.note_fault(f);
                crate::diagnostics::record(&sanitize_route_action(operation),"error",&format!("HTTP_{status}"),Some(status),dur_ms,"");
            }
            if status==404{"UNSUPPORTED".to_string()}else{"INVALID_RESPONSE".to_string()}
        })?;
        if status!=200{
            if let Some(f)=service_fault_from_status(status){self.note_fault(f);}
            let code=reply.get("error").and_then(Value::as_str).unwrap_or("");
            crate::diagnostics::record(&sanitize_route_action(operation),"error",&if code.is_empty(){format!("HTTP_{status}")}else{sanitize_relay_error_code(code)},Some(status),dur_ms,"");
            return Err(match code{
                "AUTH_REQUIRED"|"AUTH_DENIED"|"DEVICE_MISMATCH"|"ACTIVE_LOAN"|"OFFLINE"|"EXPIRED"|"UNSUPPORTED"|"MAINTENANCE_ALREADY_PENDING"=>code,
                "OWNER_REQUIRED"|"PDA_MANAGER_OPERATOR_REQUIRED"=>"AUTH_DENIED",
                _=>match status{401=>"AUTH_REQUIRED",403=>"AUTH_DENIED",404=>"UNSUPPORTED",_=>"SERVICE_REJECTED"},
            }.into());
        }
        let id=reply.get("requestId").and_then(Value::as_str).unwrap_or("");
        let result=reply.get("status").and_then(Value::as_str).unwrap_or("");
        if id.len()!=36||!id.bytes().all(|b|b.is_ascii_hexdigit()||b==b'-')||
            !matches!(result,"IN_PROGRESS"|"REVOKE_PASS"|"REVOKE_PARTIAL"|"EXPIRED"|"ACTIVE_LOAN"|"CANCELLED"){
            return Err("INVALID_RESPONSE".into());
        }
        let target=reply.get("target").ok_or("DEVICE_MISMATCH")?;
        if target.get("requestId").and_then(Value::as_str)!=Some(id)||
            target.get("device_key")!=body.get("device_key")||
            !["serial","model","fingerprint"].iter().all(|k|target.get(k).and_then(Value::as_str).is_some_and(|v|!v.is_empty()&&v.len()<=512)){
            return Err("DEVICE_MISMATCH".into());
        }
        Ok(json!({"requestId":id,"status":result,"errorCode":reply.get("errorCode").and_then(Value::as_str).filter(|s|s.len()<=64&&s.bytes().all(|b|b.is_ascii_uppercase()||b==b'_')).unwrap_or(""),"target":target}))
    }
    pub fn request_owner_maintenance(&self,key:&str,serial:&str,model:&str)->Result<Value,String>{
        self.maintenance_call("maintenance-request",json!({"device_key":key,"serial":serial,"model":model}))
    }
    pub fn request_repair(&self,key:&str,serial:&str,model:&str)->Result<Value,String>{
        self.maintenance_call("maintenance-request",json!({"device_key":key,"serial":serial,"model":model,"repair_v2":true}))
    }
    pub fn cancel_repair(&self,key:&str,id:&str)->Result<Value,String>{
        self.maintenance_call("maintenance-request",json!({"device_key":key,"request_id":id,"cancel_repair":true}))
    }
    pub fn owner_maintenance_status(&self,key:&str,request_id:&str)->Result<Value,String>{
        self.maintenance_call("maintenance-status",json!({"device_key":key,"request_id":request_id}))
    }
    pub fn return_pda(&self,device_key:&str,session:&str,expected_revision:i64)->Result<Value,RelayError>{
        self.call("return",json!({"device_key":device_key,"session":session,"expected_revision":expected_revision}))
    }
    /// Ingest a decoded wire JSON response from `POST /api/agent/pda-manager/v1/sync`
    /// into local `Store`, returning `(more, state_cursor, policy_rev, devices, stats, ack_seq)`.
    pub fn ingest_sync_page_json(store:&mut Store,raw:Value)->Result<(bool,i64,i64,Vec<Value>,Option<Value>,Option<i64>),RelayError>{
        let cursor=store.state_cursor().map_err(|_|RelayError::LocalStorage)?;
        let (policy_rev,_)=cached_policy(store)?;
        let page:SyncPage=serde_json::from_value(raw).map_err(|_|RelayError::Malformed)?;
        if page.events.len()>100||page.devices.len()>100||page.state_cursor<cursor||page.policy_rev<policy_rev{return Err(RelayError::Malformed);}
        let kpi=page.kpi_snapshot.as_ref().filter(|k|valid_kpi_snapshot(k,page.state_cursor)).cloned();
        let connectivity=page.connectivity.as_ref().map(|c|json!({
            "as_of":c.get("as_of").cloned().unwrap_or(Value::Null),
            "threshold_ms":c.get("threshold_ms").cloned().unwrap_or(Value::Null),
            "online":c.get("online").cloned().unwrap_or(Value::Null),
            "offline":c.get("offline").cloned().unwrap_or(Value::Null),
            "truncated":c.get("truncated").cloned().unwrap_or(Value::Null),
            "devices":c.get("devices").cloned().unwrap_or_else(||json!([])),
        }));
        let resolved_ota_target=match page.ota_target.as_ref(){
            Some(t) if t.get("status").and_then(Value::as_str)==Some("verified")&&t.get("version").and_then(Value::as_str).is_some()=>{
                if let Ok(raw)=serde_json::to_vec(t){
                    let _=store.save_setting("last_verified_ota_target_v1",&raw);
                }
                Some(t.clone())
            }
            Some(t)=>{
                if let Ok(Some(raw))=store.setting("last_verified_ota_target_v1"){
                    if let Ok(mut cached)=serde_json::from_slice::<Value>(&raw){
                        if let Some(obj)=cached.as_object_mut(){
                            obj.insert("stale".into(),Value::Bool(true));
                        }
                        Some(cached)
                    }else{Some(t.clone())}
                }else{Some(t.clone())}
            }
            None=>{
                if let Ok(Some(raw))=store.setting("last_verified_ota_target_v1"){
                    if let Ok(mut cached)=serde_json::from_slice::<Value>(&raw){
                        if let Some(obj)=cached.as_object_mut(){
                            obj.insert("stale".into(),Value::Bool(true));
                        }
                        Some(cached)
                    }else{None}
                }else{None}
            }
        };
        let stats=if page.stats.is_some()||page.pending_repair.is_some()||kpi.is_some()||page.kpi_v2.is_some()||page.kpi_v21.is_some()||connectivity.is_some()
            ||page.policy_exceptions.is_some()||page.manual_assets.is_some()||page.global_policy_revision.is_some()||page.global_package_deny.is_some()
            ||page.delete_modes.is_some()||page.force_return_modes.is_some()||page.asset_update_modes.is_some()||page.timed_lock_modes.is_some()
            ||page.timed_lock_v2.is_some()||page.locate_v1.is_some()||page.locate_modes.is_some()
            ||page.notice_revoke_v1.is_some()||page.shift_v1.is_some()||page.shift_codes.is_some()
            ||page.permission_report_v1.is_some()||page.notice_display_v1.is_some()||resolved_ota_target.is_some(){
            Some(json!({"stats":page.stats,"pending_repair":page.pending_repair,"kpi_snapshot":kpi,"kpi_v2":page.kpi_v2,"kpi_v21":page.kpi_v21,
                "connectivity":connectivity,"policy_exceptions":page.policy_exceptions,"manual_assets":page.manual_assets,
                "global_policy_revision":page.global_policy_revision,"global_package_deny":page.global_package_deny,
                "delete_modes":page.delete_modes,"force_return_modes":page.force_return_modes,
                "asset_update_modes":page.asset_update_modes,"timed_lock_modes":page.timed_lock_modes,
                "timed_lock_v2":page.timed_lock_v2,"locate_v1":page.locate_v1,"locate_modes":page.locate_modes,
                "notice_revoke_v1":page.notice_revoke_v1,
                "shift_v1":page.shift_v1,"shift_codes":page.shift_codes,
                "permission_report_v1":page.permission_report_v1,
                "notice_display_v1":page.notice_display_v1,
                "ota_target":resolved_ota_target}))
        }else{None};
        if let Some(archive)=&page.archive{if archive.len()>100{return Err(RelayError::Malformed);}store.apply_archive(archive).map_err(|_|RelayError::LocalStorage)?;}
        if let Some(rules)=&page.policy{
            if !validate_rules(rules){return Err(RelayError::Malformed);}
            let raw=serde_json::to_vec(&json!({"revision":page.policy_rev,"rules":rules})).map_err(|_|RelayError::Malformed)?;
            store.save_setting("relay_policy_v1",&raw).map_err(|_|RelayError::LocalStorage)?;
        }else if page.policy_rev!=policy_rev{return Err(RelayError::Malformed);}
        let history=store.history_cursor().map_err(|_|RelayError::LocalStorage)?;
        if page.history_floor<0{return Err(RelayError::Malformed);}
        let devices_out=page.devices.clone();
        let next_cursor=page.state_cursor;
        if page.history_gap||page.history_floor>history||store.history_incomplete().map_err(|_|RelayError::LocalStorage)?{
            let records=page.events.iter().map(|e|serde_json::to_string(e).map(|v|(e.seq,v))).collect::<Result<Vec<_>,_>>().map_err(|_|RelayError::Malformed)?;
            let next=store.retain_gap_page(history,page.history_floor,&records).map_err(|_|RelayError::LocalStorage)?;
            store.save_device_page(cursor,page.state_cursor,&page.devices).map_err(|_|RelayError::LocalStorage)?;
            let delivered=page.events.last().map(|e|e.seq).unwrap_or(page.history_floor);
            let ack_seq=((!page.events.is_empty()||page.history_gap)&&delivered>0&&delivered<=next).then_some(delivered);
            return Ok((page.more,next_cursor,page.policy_rev,devices_out,stats,ack_seq));
        }
        // Validate sequence before mutating the projection. A valid authenticated
        // page can still have a local per-device projection gap after account switch.
        let mut previous=0i64;
        for wire in &page.events{
            if wire.seq<=0||(previous>0&&previous.checked_add(1)!=Some(wire.seq))||
                (previous==0&&wire.seq>history.saturating_add(1)){return Err(RelayError::HistoryBootstrap);}
            previous=wire.seq;
        }
        let mut last=0i64;
        let mut projection_gap=false;
        for wire in &page.events{
            if wire.seq<=0||(last>0&&last.checked_add(1)!=Some(wire.seq))||
                (last==0&&wire.seq>history.saturating_add(1)){return Err(RelayError::HistoryBootstrap);}
            let e=&wire.event;
            let loan=LoanEvent{id:&e.id,device:&e.device,revision:e.revision,session:&e.session,employee:&e.employee,name:&e.name,contractor:&e.contractor,at:e.at,returned:e.returned,returned_by:&e.returned_by};
            match store.apply_loan(&loan).map_err(|_|RelayError::LocalStorage)?{
                Apply::Applied if wire.seq>history=>{},
                Apply::Duplicate=>{},
                Apply::Applied=>{projection_gap=true;break;},
                Apply::Gap|Apply::Conflict=>{projection_gap=true;break;},
            }
            last=wire.seq;
        }
        if projection_gap{
            // Retain original authenticated records and flag the historical view
            // incomplete. Never invent missing per-device revisions or erase data.
            let records=page.events.iter().map(|e|serde_json::to_string(e).map(|v|(e.seq,v))).collect::<Result<Vec<_>,_>>().map_err(|_|RelayError::Malformed)?;
            let next=store.retain_gap_page(history,page.history_floor,&records).map_err(|_|RelayError::LocalStorage)?;
            store.save_device_page(cursor,page.state_cursor,&page.devices).map_err(|_|RelayError::LocalStorage)?;
            let ack_seq=page.events.last().map(|e|e.seq).filter(|n|*n<=next);
            return Ok((page.more,next_cursor,page.policy_rev,devices_out,stats,ack_seq));
        }
        store.save_device_page(cursor,page.state_cursor,&page.devices).map_err(|_|RelayError::LocalStorage)?;
        if last>history{store.advance_history_cursor(history,last).map_err(|_|RelayError::LocalStorage)?;}
        let ack_seq=(last>0).then_some(last);
        Ok((page.more,next_cursor,page.policy_rev,devices_out,stats,ack_seq))
    }
    /// Pull one sync page, returning `(more, state_cursor, policy_rev, devices, stats)`.
    pub fn pull_v2(&self,store:&mut Store)->Result<(bool,i64,i64,Vec<Value>,Option<Value>),RelayError>{
        let cursor=store.state_cursor().map_err(|_|RelayError::LocalStorage)?;
        let (policy_rev,_)=cached_policy(store)?;
        let (archive_cursor,archive_after_session)=store.archive_cursor().map_err(|_|RelayError::LocalStorage)?;
        let raw=self.call("sync",json!({"state_cursor":cursor,"policy_rev":policy_rev,"delete_v1":true,"archive_cursor":archive_cursor,"archive_after_session":archive_after_session}))?;
        let (more,next_cursor,next_policy_rev,devices_out,stats,ack_seq)=Self::ingest_sync_page_json(store,raw)?;
        if let Some(seq)=ack_seq{self.call("ack",json!({"seq":seq}))?;}
        Ok((more,next_cursor,next_policy_rev,devices_out,stats))
    }
    /// Acknowledge only after durable local event application and snapshot commit.
    /// A missing history baseline is not silently skipped.
    pub fn pull(&self,store:&mut Store)->Result<(bool,i64,Option<Value>),RelayError>{
        let (more,_cursor,rev,_devices,stats)=self.pull_v2(store)?;
        Ok((more,rev,stats))
    }
}

/// Build the `add-asset` JSON payload matching Backend `ed1581b8f` validation rules:
/// - Sends `asset_state` and `exterior` atomically alongside `model: ""`.
/// - Keeps `condition_state` consistent with `exterior` and `asset_state` so Backend
///   never rejects with 400 `INVALID_EXTERIOR` or `INVALID_ASSET_STATE`.
pub fn add_asset_payload(
    serial: &str,
    condition_state: &str,
    note: &str,
    asset_state: Option<&str>,
    exterior: Option<&str>,
) -> Value {
    let norm_state = asset_state
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .map(|s| match s.as_str() {
            "DAMAGED_SENT_REPAIR" | "SENT_FOR_REPAIR" => "SENT_FOR_REPAIR".to_owned(),
            _ => s,
        });
    let norm_exterior = exterior
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .map(|s| match s.as_str() {
            "INTACT" | "GOOD" => "GOOD".to_owned(),
            "BROKEN_SCREEN" | "SCREEN_BROKEN" => "SCREEN_BROKEN".to_owned(),
            _ => s,
        });
    let raw_cond = condition_state.trim().to_ascii_uppercase();
    let effective_cond = match norm_exterior.as_deref() {
        Some("SCREEN_BROKEN") => "SCREEN_BROKEN",
        Some("GOOD") => {
            if raw_cond == "DAMAGED"
                && !matches!(norm_state.as_deref(), Some("AVAILABLE") | Some("LENT_OUT"))
            {
                "DAMAGED"
            } else {
                "INTACT"
            }
        }
        _ => {
            if raw_cond == "DAMAGED"
                && matches!(norm_state.as_deref(), Some("AVAILABLE") | Some("LENT_OUT"))
            {
                "INTACT"
            } else {
                match raw_cond.as_str() {
                    "SCREEN_BROKEN" => "SCREEN_BROKEN",
                    "DAMAGED" => "DAMAGED",
                    _ => "INTACT",
                }
            }
        }
    };
    let mut body = json!({
        "serial": serial,
        "model": "",
        "condition_state": effective_cond,
        "note": note,
    });
    if let Some(obj) = body.as_object_mut() {
        if let Some(st) = norm_state {
            obj.insert("asset_state".into(), Value::String(st));
        }
        if let Some(ext) = norm_exterior {
            obj.insert("exterior".into(), Value::String(ext));
        }
    }
    body
}

#[cfg(test)]
mod session_tests{
    use super::*;
    #[test]
    #[ignore = "requires exact backend fixture generated by CI"]
    fn backend_wire_deletion_contract(){
        let path=std::env::var("PDAM_CONTRACT_FIXTURE").expect("exact backend fixture required");
        let value:Value=serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(value["backend_sha"].as_str(),Some("ea19c6371e01a19356ac8d2a86ccb7ea95ff783d"));
        let pages=value["pages"].as_array().unwrap();assert_eq!(pages.len(),3);
        let mut store=Store::open(":memory:").unwrap();
        for (i,raw) in pages.iter().enumerate(){
            let page:SyncPage=serde_json::from_value(raw.clone()).unwrap();
            assert!(!page.history_gap);
            for wire in &page.events{
                let e=&wire.event;
                let loan=LoanEvent{id:&e.id,device:&e.device,revision:e.revision,session:&e.session,employee:&e.employee,name:&e.name,contractor:&e.contractor,at:e.at,returned:e.returned,returned_by:&e.returned_by};
                assert!(matches!(store.apply_loan(&loan).unwrap(),Apply::Applied|Apply::Duplicate));
            }
            let cursor=store.state_cursor().unwrap();
            store.save_device_page(cursor,page.state_cursor,&page.devices).unwrap();
            assert_eq!(store.state_cursor().unwrap(),page.state_cursor);
            let history=store.history_page(100,0).unwrap();
            assert_eq!(history.len(),if i==2{2}else{1});
            assert!(history.iter().any(|row|row["returned_at"].is_number()));
            assert_eq!(store.device_page(100,0).unwrap().len(),if i==1{0}else{1});
        }
        println!("PDAM_MANAGER_BACKEND_WIRE_PASS");
    }
    #[test]
    #[ignore = "requires candidate backend fixture generated by tools/pda-relay-contract.mjs --candidate"]
    fn backend_wire_pack1_candidate_contract(){
        let path=std::env::var("PDAM_CANDIDATE_FIXTURE").expect("candidate backend fixture required");
        let value:Value=serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(value["contract_kind"].as_str(),Some("pack1-candidate"));
        let sha=value["backend_sha"].as_str().unwrap_or("");
        assert_eq!(sha.len(),40);
        if let Ok(expected)=std::env::var("PDAM_CANDIDATE_SHA"){if !expected.is_empty(){assert_eq!(sha,expected);}}
        // Lock/unlock assertions
        assert_eq!(value["lock"]["sec_blocked"]["error"].as_str(),Some("PERMANENT_LOCK_DISABLED"));
        assert_eq!(value["lock"]["lock_device_blocked"]["error"].as_str(),Some("PERMANENT_LOCK_DISABLED"));
        assert_eq!(value["lock"]["batch_lock_blocked"]["failure_count"].as_u64(),Some(1));
        assert_eq!(value["lock"]["dev_locked"]["revision"].as_u64(),Some(1));
        assert_eq!(value["lock"]["dev_unlocked"]["revision"].as_u64(),Some(2));
        assert_eq!(value["lock"]["dev_unlocked"]["until_ms"].as_u64(),Some(0));
        // Recall ACK/RESULT replay assertions
        assert_eq!(value["recall"]["ack"]["execute_allowed"].as_bool(),Some(true));
        assert_eq!(value["recall"]["ack_replay"]["duplicate"].as_bool(),Some(true));
        assert_eq!(value["recall"]["ack_replay"]["execute_allowed"].as_bool(),Some(true));
        assert_eq!(value["recall"]["result"]["state"].as_str(),Some("EXECUTED"));
        assert_eq!(value["recall"]["result_replay"]["duplicate"].as_bool(),Some(true));
        // Policy batch assertions
        assert_eq!(value["policy_batch"]["preview"]["results"][0]["status"].as_str(),Some("READY"));
        assert_eq!(value["policy_batch"]["apply"]["results"][0]["status"].as_str(),Some("UPDATED"));
        assert_eq!(value["policy_batch"]["retry"]["idempotent_replay"].as_bool(),Some(true));
        assert_eq!(value["policy_batch"]["device_policy_rev"].as_u64(),Some(1));
        // Fallback notice assertions
        assert!(value["notice"]["after_fallback"]["fallback_notified_at"].as_u64().unwrap_or(0)>0);
        assert_eq!(value["notice"]["after_fallback"]["displayed_at"].as_u64(),Some(0));
        assert!(value["notice"]["after_dismiss"]["displayed_at"].as_u64().unwrap_or(0)>0);
        assert!(value["notice"]["after_dismiss"]["dismissed_at"].as_u64().unwrap_or(0)>0);
        // Consumer SyncPage + Store ingestion
        let pages=value["pages"].as_array().unwrap();assert_eq!(pages.len(),3);
        let mut store=Store::open(":memory:").unwrap();
        for raw in pages{
            let page:SyncPage=serde_json::from_value(raw.clone()).unwrap();
            assert!(!page.history_gap);
            for wire in &page.events{
                let e=&wire.event;
                let loan=LoanEvent{id:&e.id,device:&e.device,revision:e.revision,session:&e.session,employee:&e.employee,name:&e.name,contractor:&e.contractor,at:e.at,returned:e.returned,returned_by:&e.returned_by};
                assert!(matches!(store.apply_loan(&loan).unwrap(),Apply::Applied|Apply::Duplicate));
            }
            let cursor=store.state_cursor().unwrap();
            store.save_device_page(cursor,page.state_cursor,&page.devices).unwrap();
            assert_eq!(store.state_cursor().unwrap(),page.state_cursor);
        }
        let history=store.history_page(100,0).unwrap();
        assert_eq!(history.len(),1);
        assert!(history[0]["returned_at"].is_number());
        assert!(history[0]["returned_by"].as_str().unwrap_or("").contains("owner-test"));
        assert_eq!(store.device_page(100,0).unwrap().len(),1);
        println!("PDAM_MANAGER_CANDIDATE_WIRE_PASS");
    }
    #[test]
    fn opaque_session_requires_valid_token_and_expiry(){
        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        assert!(Session::from_reply(&json!({"token":"a".repeat(64),"expires_at":now+3600000})).is_ok());
        assert!(Session::from_reply(&json!({"token":"bad","expires_at":now+3600000})).is_err());
        assert!(Session::from_reply(&json!({"token":"a".repeat(64),"expires_at":now-1})).is_err());
    }
    #[cfg(feature="test-endpoint")]
    #[test]
    fn test_endpoint_accepts_https_and_loopback_only(){
        for good in ["https://staging.example","https://inventory.supra.cc.cd","http://127.0.0.1:3000","http://localhost:8080"]{assert!(valid_test_base_url(good),"{good}");}
        for bad in ["http://example.com","ftp://localhost","http://127.0.0.1.evil.test","https://user:pass@example.com","http://localhost/path"]{assert!(!valid_test_base_url(bad),"{bad}");}
    }
    #[test]
    fn pack5_a5_decode_preserves_internal_error_code_not_underscore(){
        // Pure sanitization test — never writes to live %LOCALAPPDATA% diagnostics log!
        assert_eq!(sanitize_relay_error_code("internal_error"),"INTERNAL_ERROR");
        assert_eq!(sanitize_relay_error_code("timed_lock_offline_or_stale"),"TIMED_LOCK_OFFLINE_OR_STALE");
        assert_eq!(sanitize_relay_error_code("http-500!bad"),"HTTP500BAD");
        // Verify diagnostics::record_in into isolated temp dir preserves INTERNAL_ERROR + route + status + corr_id
        let tmp=std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("test-profiles").join(format!("supra-pack5-a5-diag-{}",uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let _=crate::diagnostics::record_in(&tmp,1_700_000_000_000,"relay_http:sync","error",&sanitize_relay_error_code("internal_error"),Some(500),42,"corr-p0-500");
        let lines=crate::diagnostics::recent_lines_in(&tmp,5);
        let _=std::fs::remove_dir_all(&tmp);
        assert_eq!(lines.len(),1);
        let entry:Value=serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(entry.get("action").and_then(Value::as_str),Some("relay_http:sync"));
        assert_eq!(entry.get("error_code").and_then(Value::as_str),Some("INTERNAL_ERROR"));
        assert_eq!(entry.get("http_status").and_then(Value::as_u64),Some(500));
        assert_eq!(entry.get("correlation_id").and_then(Value::as_str),Some("corr-p0-500"));
    }
    #[test]
    fn pack5_bd_ingest_sync_page_json_propagates_asset_and_timed_lock_modes(){
        let mut store=Store::open(":memory:").unwrap();
        let raw=json!({
            "events":[],
            "devices":[],
            "state_cursor":5,
            "policy_rev":1,
            "policy":[],
            "history_floor":0,
            "history_gap":false,
            "more":false,
            "asset_update_modes":["safe_no_recall","department_loan_v1"],
            "timed_lock_modes":["atomic_v1","per_target_v1"]
        });
        let (more,cursor,policy_rev,_devs,stats,_ack)=RelayClient::ingest_sync_page_json(&mut store,raw).unwrap();
        assert!(!more);
        assert_eq!(cursor,5);
        assert_eq!(policy_rev,1);
        let st=stats.expect("stats must be emitted even when only capability modes are present");
        assert_eq!(st["asset_update_modes"],json!(["safe_no_recall","department_loan_v1"]));
        assert_eq!(st["timed_lock_modes"],json!(["atomic_v1","per_target_v1"]));

        // Legacy backend without asset_update_modes / timed_lock_modes still parses cleanly
        let legacy=json!({
            "events":[],
            "devices":[],
            "state_cursor":6,
            "policy_rev":1,
            "history_floor":0,
            "history_gap":false,
            "more":false,
            "stats":{"total":0}
        });
        let (_,_,_,_,legacy_st,_)=RelayClient::ingest_sync_page_json(&mut store,legacy).unwrap();
        let lst=legacy_st.unwrap();
        assert!(lst.get("asset_update_modes").and_then(Value::as_array).is_none());
        assert!(lst.get("timed_lock_modes").and_then(Value::as_array).is_none());
    }
    #[test]
    fn pack6_g1_service_fault_classification(){
        assert_eq!(service_fault_from_status(500),Some(ServiceFault::Http5xx(500)));
        assert_eq!(service_fault_from_status(502),Some(ServiceFault::Http5xx(502)));
        assert_eq!(service_fault_from_status(503),Some(ServiceFault::Http5xx(503)));
        assert_eq!(service_fault_from_status(599),Some(ServiceFault::Http5xx(599)));
        assert_eq!(service_fault_from_status(409),None);
        assert_eq!(service_fault_from_status(401),None);
        assert_eq!(service_fault_from_status(403),None);
        assert_eq!(service_fault_from_status(404),None);
        assert_eq!(service_fault_from_status(400),None);
        assert_eq!(service_fault_from_status(429),None);
        assert_eq!(service_fault_from_status(200),None);
    }
}
