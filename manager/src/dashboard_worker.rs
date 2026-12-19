use eframe::egui;
use std::collections::{BTreeMap,BTreeSet};
use supra_pda_manager_core::{fleet_totp,admin_recovery,relay::{RelayClient,RelayError,cached_policy},store::Store};
use crate::vault::{Vault,unhex32};
use serde_json::Value;
use std::{path::PathBuf,sync::{atomic::AtomicBool,mpsc,Arc,Mutex},time::{Duration,Instant,SystemTime,UNIX_EPOCH},thread};
use zeroize::Zeroizing;

fn now()->i64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis().min(i64::MAX as u128) as i64}
fn err(e:RelayError)->String{match e{
    RelayError::Auth=>"Cần xác thực lại tài khoản quản trị".into(),
    RelayError::HistoryBootstrap=>"Thiếu lịch sử đồng bộ; cần phục hồi dữ liệu quản lý".into(),
    RelayError::AuthDetail(code,retry)=>match code{
        "INVALID_CREDENTIALS"=>"Mã xác thực không hợp lệ, đã dùng hoặc tài khoản chưa đủ quyền".into(),
        "PRIVILEGED_CODE_EMAIL_FAILED"=>"Service không gửi được email OTP".into(),
        "PRIVILEGED_AUTH_RATE_LIMITED"|"PRIVILEGED_CODE_COOLDOWN"=>format!("Giới hạn xác thực / gửi mã; thử lại sau {retry} giây"),
        "MANAGER_ID_CONFLICT"=>"Manager ID đã thuộc tài khoản khác".into(),
        "PDA_MANAGER_PASSWORD_REQUIRED"=>"Tài khoản này dùng mật khẩu Inventory, không cần OTP Email".into(),
        "CODE_PENDING_UNTIL_CONSUMED"=>"Mã OTP đã gửi; hãy nhập mã hiện tại trước khi yêu cầu mã mới".into(),
        "PDA_ACTIVE_LOAN_CANNOT_DAMAGE"=>"PDA đang cho mượn; cần trả máy trước khi đánh dấu hư hỏng".into(),
        "PDA_DAMAGED"=>"PDA đã được đánh dấu hư hỏng và không thể cho mượn".into(),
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
fn string<'a>(v:&'a Value,key:&str)->&'a str{v.get(key).and_then(Value::as_str).unwrap_or("")}
fn number(v:&Value,key:&str)->i64{v.get(key).and_then(Value::as_i64).unwrap_or(0)}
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
        let lock_acked=matches!((lock,r.get("lock_received_revision").and_then(Value::as_i64),r.get("lock_applied_revision").and_then(Value::as_i64)),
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
        &&r.get("lock_until_ms").and_then(Value::as_i64).is_some_and(|until|until>=0&&until<=at)
        &&lock_acked&&policy_acked
    })
}
fn valid_apk_job_id(id:&str)->bool{uuid::Uuid::parse_str(id).is_ok_and(|u|u.to_string()==id)}
enum Cmd{
    Login(String,Zeroizing<String>),Resume,ResumeOtp(String,Zeroizing<String>),BeginAuthenticator(bool,Zeroizing<String>),ConfirmAuthenticator(Zeroizing<String>),CancelAuthenticator,RequestCode(String),Logout,Sync,RefreshState,RealtimeWake,
    Otp(String,String),TimedLock(Vec<String>,u32),Return(Vec<(String,String,i64)>),Save(Vec<Edit>,i64),History(u32),
    NoticeSend(String,Vec<String>,String,u32),NoticeStatus(String),
    ApkRemove(String,String,String,u64,String,u32,Zeroizing<String>),
    ApkInspect(PathBuf,PathBuf,PathBuf,PathBuf,Arc<AtomicBool>),ApkSend(String,Vec<String>,u32,supra_pda_manager_core::remote_apk::Manifest,PathBuf,Zeroizing<String>),ApkStatus(String,bool,Zeroizing<String>),
    Approve(String,String,bool,i64,bool,bool),Condition(String,String,i64,bool,bool,Zeroizing<String>),ResetDeviceApproval(String,i64),ResetDeviceApprovalBatch(Vec<(String,i64)>),DeleteDevice(String,String,i64,Zeroizing<String>),ResolveConflict(String,String,i64),MaintenanceRequest(String,String,String,Zeroizing<String>),MaintenanceCancel(String,String,Zeroizing<String>),MaintenanceStatus(String),Exit,
}
struct Update{
    authenticator:Option<(bool,Zeroizing<[u8;32]>)>,
    operator:Option<String>,status:String, rows:Option<Vec<Value>>,
    stats:Option<Value>,
    output:Option<String>,online:bool,authenticated:bool,policy_rev:i64,history:Option<Vec<Value>>,saved:Vec<RuleKey>,saved_rev:Option<i64>,latency:Option<u128>,command_done:bool,maintenance:Option<(String,Value)>,notice:Option<Value>,apk:Option<Value>,apk_manifest:Option<supra_pda_manager_core::remote_apk::Manifest>,apk_last_id:Option<String>,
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
struct Worker{auth_pending:Option<(String,bool,Zeroizing<[u8;32]>,Instant)>,store:Store,legacy_client_id:String,relay:Option<RelayClient>,state_ready:bool,policy_rev:i64,fleet:FleetState,pending:Vec<Value>,discovery_available:bool,maintenance_session:Option<(String,RelayClient)>,apk_session:Option<RelayClient>,stats:Option<Value>}
impl Worker{
    fn open(path:PathBuf,fleet:FleetState)->Result<Self,String>{
        let store=Store::open(path).map_err(|_|"Không mở được dữ liệu local")?;
        let id=match store.setting("manager_id").map_err(|_|"Lỗi SQLite")?{
            Some(x)=>String::from_utf8(x).map_err(|_|"Manager ID lỗi")?,
            None=>{let id=uuid::Uuid::new_v4().to_string();store.save_setting("manager_id",id.as_bytes()).map_err(|_|"Lỗi SQLite")?;id}
        };
        Ok(Self{auth_pending:None,store,legacy_client_id:id,relay:None,state_ready:false,policy_rev:0,fleet,pending:Vec::new(),discovery_available:false,maintenance_session:None,apk_session:None,stats:None})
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
            if let Some(apps)=row.get_mut("apps").and_then(Value::as_array_mut){
                for a in apps{
                    let p=string(a,"package_name");let c=string(a,"cert_hash");
                    let local=map.get(&(device.as_str(),p,c));let global=map.get(&("",p,c));
                    a["effective_allowed"]=if rev<0{Value::Null}else{Value::Bool(local.or(global).copied().unwrap_or_else(||supra_pda_manager_core::default_business_app(p,c)))};
                }
            }
        }
        all.retain(|r|r.get("reapproval_pending").and_then(Value::as_bool)!=Some(true)&&!self.pending.iter().any(|p|number(p,"reapproval")==1&&string(p,"device_key")==string(r,"device_key")));
        for item in &self.pending{let mut row=item.clone();row["pending"]=Value::Bool(true);all.push(row);}
        all.sort_by(|a,b|b.get("pending").is_some().cmp(&a.get("pending").is_some()).then_with(||string(a,"session").is_empty().cmp(&string(b,"session").is_empty())).then_with(||string(a,"serial").cmp(string(b,"serial"))));
        Ok(all)
    }
    fn sync(&mut self)->Result<(),String>{
        let relay=self.relay.as_ref().ok_or("Chưa đăng nhập")?;
        self.stats=None;
        for _ in 0..50{
            let (more,rev,stats)=relay.pull(&mut self.store).map_err(err)?;self.policy_rev=rev;
            if stats.is_some(){self.stats=stats;}
            if !more{
                match relay.pending_devices(){
                    Ok(p)=>{self.pending=p;self.discovery_available=true;}
                    Err(RelayError::Http(404))=>{self.pending.clear();self.discovery_available=false;}
                    Err(e)=>return Err(err(e))
                }
                self.state_ready=true;
                return Ok(());
            }
        }
        Err("Còn dữ liệu đang chờ; đồng bộ tiếp".into())
    }
    fn last_apk_job(&self,name:&str)->Option<String>{
        if !name.eq_ignore_ascii_case("tamnv2"){return None;}
        self.store.setting("owner_apk_last_job_v1").ok().flatten().and_then(|v|String::from_utf8(v).ok()).filter(|id|valid_apk_job_id(id))
    }
    fn owner_proof(&self,proof:&str)->Result<RelayClient,String>{
        if proof.len()==6&&proof.bytes().all(|b|b.is_ascii_digit()){
            self.relay()?.business_step_up(proof).map_err(err)
        }else{RelayClient::login_privileged("tamnv2",proof,self.client_id_for("tamnv2")?).map_err(err)}
    }
    fn apk_client(&mut self,proof:&str)->Result<&RelayClient,String>{
        self.relay()?;
        let saved=crate::vault::remembered_session(&self.store)?.ok_or("Cần phiên OWNER")?;
        if !string(&saved,"username").eq_ignore_ascii_case("tamnv2"){return Err("Chỉ OWNER có quyền phân phối APK".into())}
        if !proof.is_empty(){
            let client=self.owner_proof(proof)?;
            if let Err(e)=client.register(&self.store){client.logout();return Err(err(e))}
            if let Some(old)=self.apk_session.replace(client){old.logout();}
        }
        self.apk_session.as_ref().filter(|c|c.session_valid()).ok_or("Nhập OTP OWNER mới".into())
    }
    fn action(&mut self,cmd:Cmd,out:&mut Update)->Result<String,String>{
        if !self.state_ready&&!matches!(&cmd,Cmd::History(..)|Cmd::Login(..)|Cmd::Resume|Cmd::ResumeOtp(..)|Cmd::RequestCode(..)|Cmd::Logout|Cmd::Sync|Cmd::RefreshState|Cmd::RealtimeWake|Cmd::Exit){return Err("Đã xác thực nhưng chưa xác minh trạng thái PDA; vui lòng đồng bộ".into());}
        let is_totp=matches!(&cmd,Cmd::ResumeOtp(..));
        match cmd{
            Cmd::BeginAuthenticator(fleet,proof)=>{
                let saved=crate::vault::remembered_session(&self.store)?.ok_or("Cần phiên quản trị đã xác thực")?;
                let name=string(&saved,"username").to_owned();
                let result=if fleet{
                    let client=RelayClient::login_privileged(&name,&proof,self.client_id_for(&name)?).map_err(err)?;
                    let result=client.fleet_key().map_err(err).and_then(|v|{
                        let f=FleetClock::from_reply(&v,client.session_deadline())?;
                        Ok(supra_pda_manager_core::authenticator_fleet_seed(&f.key))
                    });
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
                self.relay=None;self.state_ready=false;
                let client=match RelayClient::resume_session(&saved["session"],self.client_id_for(&name)?){Ok(c)=>c,Err(RelayError::Auth|RelayError::Malformed)=>{crate::vault::forget_session(&self.store)?;return Err("Phiên đã hết hạn; cần đăng nhập lại".into());},Err(e)=>return Err(err(e))};
                // Never enable administrative actions on the basis of disk data alone.
                let fleet=match client.fleet_key(){Ok(v)=>v,Err(RelayError::Auth)=>{crate::vault::forget_session(&self.store)?;return Err("Phiên đã bị thu hồi".into());},Err(e)=>return Err(err(e))};
                *self.fleet.lock().map_err(|_|"Lỗi OTP")?=Some(FleetClock::from_reply(&fleet,client.session_deadline())?);
                crate::vault::remember_session(&self.store,&name,&client.saved_session())?;
                self.relay=Some(client);out.apk_last_id=self.last_apk_job(&name);out.operator=Some(name);self.sync()?;out.rows=Some(self.devices()?);Ok("Đã khôi phục phiên đăng nhập".into())
            }
            Cmd::Login(name,proof)|Cmd::ResumeOtp(name,proof)=>{
                self.auth_pending=None;
                if let Some(c)=self.apk_session.take(){c.logout();}
                if let Some(saved)=crate::vault::remembered_session(&self.store).ok().flatten(){RelayClient::forget_remembered(&saved["session"]);}
                crate::vault::forget_session(&self.store)?;
                // Keep the previous in-memory rescue key until a new session replaces it. Failed
                // re-authentication (for example while offline) must not remove offline unlock.
                self.relay=None;self.state_ready=false;self.pending.clear();self.stats=None;
                let id=self.client_id_for(&name)?;
                let mut client=if is_totp{RelayClient::login_authenticator(&name,&proof,id)}else{RelayClient::login_privileged(&name,&proof,id)}.map_err(|e|format!("Xác thực: {}",err(e)))?;
                let registration=match client.register(&self.store){
                    Err(RelayError::AuthDetail("MANAGER_ID_CONFLICT",_))=>{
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
                *self.fleet.lock().map_err(|_|"Lỗi OTP")?=Some(FleetClock::from_reply(&fleet,client.session_deadline())?);
                crate::vault::remember_session(&self.store,&name,&client.saved_session())?;
                out.apk_last_id=self.last_apk_job(&name);
                out.operator=Some(name);
                self.relay=Some(client);
                self.sync()?;
                out.rows=Some(self.devices()?);
                let mut message="Đã đăng nhập và đồng bộ";
                if !is_totp&&!crate::lock::looks_like_login_otp(&proof){
                    if crate::lock::cache_admin_password(&self.store,&proof).is_err(){message="Đã đăng nhập và đồng bộ; chưa lưu được xác minh mật khẩu quản trị";}
                }
                Ok(message.into())
            }
            Cmd::RequestCode(name)=>{RelayClient::request_code(&name).map_err(|e|format!("Gửi OTP: {}",err(e)))?;Ok("Đã yêu cầu gửi OTP Email".into())}
            Cmd::Logout=>{self.auth_pending=None;self.state_ready=false;self.stats=None;if let Some(c)=self.apk_session.take(){c.logout();}let saved=crate::vault::remembered_session(&self.store).ok().flatten();crate::vault::forget_session(&self.store)?;if let Some(saved)=saved{RelayClient::forget_remembered(&saved["session"]);}if let Some((_,relay))=self.maintenance_session.take(){relay.logout();}*self.fleet.lock().map_err(|_|"Lỗi OTP")?=None;self.pending.clear();if let Some(relay)=self.relay.take(){relay.logout();}out.rows=Some(Vec::new());Ok("Đã đăng xuất".into())}
            Cmd::Sync=>{self.sync()?;out.rows=Some(self.devices()?);let relay=self.relay()?;let fleet=relay.fleet_key().map_err(err)?;let next=FleetClock::from_reply(&fleet,relay.session_deadline())?;*self.fleet.lock().map_err(|_|"Lỗi OTP")?=Some(next);Ok("Đã đồng bộ".into())}
            Cmd::RefreshState|Cmd::RealtimeWake=>{self.sync()?;out.rows=Some(self.devices()?);Ok("Đã làm mới trạng thái PDA".into())}
            Cmd::ResetDeviceApproval(device,rev)=>{
                let result=self.relay()?.reset_device_approval(&device,rev).map_err(err)?;
                if result.get("pending").and_then(Value::as_bool)!=Some(true){return Err("Chưa xác nhận yêu cầu chuyển chờ duyệt".into())}
                self.sync()?;out.rows=Some(self.devices()?);Ok("Đã chuyển PDA sang chờ duyệt; chờ PDA xác nhận".into())
            }
            Cmd::DeleteDevice(device,serial,revision,proof)=>{
                self.relay()?;
                let saved=crate::vault::remembered_session(&self.store)?.ok_or("Cần phiên OWNER")?;
                if !string(&saved,"username").eq_ignore_ascii_case("tamnv2"){return Err("Chỉ OWNER có quyền xóa PDA".into())}
                let client=self.owner_proof(&proof)?;
                if let Err(e)=client.register(&self.store){client.logout();return Err(err(e));}
                let result=client.delete_device(&device,&serial,revision);client.logout();
                let response=result.map_err(err)?;
                if response.get("pending").and_then(Value::as_bool)!=Some(true)||number(&response,"revision")<=0{return Err("Chưa xác nhận yêu cầu xóa".into())}
                self.sync()?;out.rows=Some(self.devices()?);
                Ok("Đã gửi yêu cầu xóa; chưa xóa cho đến khi PDA xác nhận an toàn".into())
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
            Cmd::NoticeSend(id,keys,message,ttl)=>{
                if keys.is_empty()||keys.len()>1000||keys.iter().collect::<BTreeSet<_>>().len()!=keys.len()||message.trim().is_empty()||message.encode_utf16().count()>500||!(1..=1440).contains(&ttl){return Err("Thông báo không hợp lệ".into());}
                let reply=self.relay()?.notice_send(&id,&keys,&message,ttl).map_err(err)?;
                if reply.get("message_id").and_then(Value::as_str)!=Some(id.as_str())||reply.get("accepted").and_then(Value::as_u64)!=Some(keys.len() as u64){return Err("Chưa xác nhận đủ PDA; giữ nguyên mã để thử lại".into());}
                out.notice=Some(serde_json::json!({"message_id":id,"accepted":keys.len()}));
                Ok(format!("Service đã nhận thông báo cho {} PDA; chưa xác nhận hiển thị",keys.len()))
            }
            Cmd::NoticeStatus(id)=>{
                let reply=self.relay()?.notice_status(&id).map_err(err)?;
                if reply.get("message_id").and_then(Value::as_str)!=Some(id.as_str())||reply.get("targets").and_then(Value::as_array).is_none(){return Err("Phản hồi thông báo không hợp lệ".into());}
                out.notice=Some(reply);Ok("Đã kiểm tra trạng thái thông báo".into())
            }
            Cmd::TimedLock(keys,minutes)=>{
                if keys.is_empty()||keys.len()>1000||minutes>60{return Err("Lệnh khóa không hợp lệ".into());}
                let reply=self.relay()?.timed_lock(&keys,minutes).map_err(err)?;
                if reply.get("accepted").and_then(Value::as_u64)!=Some(keys.len() as u64){return Err("Service chưa xác nhận đủ thiết bị".into());}
                self.sync()?;out.rows=Some(self.devices()?);
                Ok(format!("Đã gửi lệnh {} cho {} PDA; chờ thiết bị xác nhận",if minutes==0{"mở khóa"}else{"khóa"},keys.len()))
            }
            Cmd::Return(targets)=>{
                if targets.is_empty()||targets.len()>1000||targets.iter().any(|(key,session,rev)|key.len()!=64||session.is_empty()||*rev<0){
                    return Err("Danh sách trả PDA không hợp lệ".into());
                }
                let distinct:BTreeSet<_>=targets.iter().map(|(key,_,_)|key).collect();
                if distinct.len()!=targets.len(){return Err("Trùng PDA trong yêu cầu trả".into());}
                let total=targets.len();let mut accepted=0;let mut failed=Vec::new();
                for (key,session,rev) in targets{
                    match self.relay()?.return_pda(&key,&session,rev){
                        Ok(reply) if reply.get("session").and_then(Value::as_str)==Some(session.as_str())
                            && (reply.get("return_pending").and_then(Value::as_bool)==Some(true)||reply.get("returned").and_then(Value::as_bool)==Some(true))=>accepted+=1,
                        Ok(_)=>failed.push("Phản hồi không khớp phiên".to_owned()),
                        Err(e)=>failed.push(err(e)),
                    }
                }
                match self.sync(){Ok(())=>out.rows=Some(self.devices()?),Err(e)=>return Err(format!("Service nhận {accepted}/{total}; chưa xác minh trạng thái: {e}"))}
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
                match self.sync(){Ok(())=>out.rows=Some(self.devices()?),Err(e)=>{return Err(format!("Đã gửi {accepted}/{total}; chưa xác minh đồng bộ: {e}"));}}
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
                if let Err(e)=client.register(&self.store){client.logout();return Err(err(e));}
                let response=match client.request_repair(&device,&serial,&model){
                    Ok(v)=>v,
                    Err(e)=>{client.logout();return Err(e);}
                };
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
                if let Err(e)=client.register(&self.store){client.logout();return Err(err(e));}
                let result=client.cancel_repair(&device,&id);client.logout();let response=result?;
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
// Socket hints contain no business state. Only the existing authenticated pull
// can advance the SQLite cursor. At most one outstanding wake per watcher.
struct EventWatch{
    stop:Arc<std::sync::atomic::AtomicBool>,
    connected:Arc<std::sync::atomic::AtomicBool>,
    queued:Arc<std::sync::atomic::AtomicBool>,
}
impl EventWatch{
    fn start(token:String,wake:mpsc::Sender<Cmd>)->Self{
        use std::sync::atomic::{AtomicBool,Ordering};
        use futures_util::{SinkExt,StreamExt};
        use tokio_tungstenite::tungstenite::{client::IntoClientRequest,Message,http::HeaderValue};
        let stop=Arc::new(AtomicBool::new(false));let connected=Arc::new(AtomicBool::new(false));let queued=Arc::new(AtomicBool::new(false));
        let (end,live,pending)=(stop.clone(),connected.clone(),queued.clone());
        thread::spawn(move||{
            let token=Zeroizing::new(token);
            let Ok(rt)=tokio::runtime::Builder::new_current_thread().enable_all().build()else{return;};
            rt.block_on(async move{
                let signal=||{if !end.load(Ordering::Acquire)&&!pending.swap(true,Ordering::AcqRel){let _=wake.send(Cmd::RealtimeWake);}};
                let mut retry=2u64;
                while !end.load(Ordering::Acquire){
                    let Ok(mut request)="wss://inventory.supra.cc.cd/api/pda-manager/events".into_client_request()else{break;};
                    let Ok(mut auth)=HeaderValue::from_str(&format!("Bearer {}",token.as_str()))else{break;};auth.set_sensitive(true);
                    request.headers_mut().insert("authorization",auth);
                    if let Ok(Ok((mut ws,_)))=tokio::time::timeout(Duration::from_secs(8),tokio_tungstenite::connect_async(request)).await{
                        if end.load(Ordering::Acquire){break;}
                        live.store(true,Ordering::Release);signal();retry=2;
                        let began=Instant::now();let mut ping=tokio::time::interval(Duration::from_secs(25));
                        ping.tick().await;
                        loop{
                            if end.load(Ordering::Acquire)||began.elapsed()>Duration::from_secs(480){break;}
                            tokio::select!{
                                msg=ws.next()=>match msg{
                                    Some(Ok(Message::Text(t)))=>{if serde_json::from_str::<Value>(t.as_str()).ok().and_then(|v|v.get("type").and_then(Value::as_str).map(str::to_owned)).as_deref()==Some("changed"){signal();}},
                                    Some(Ok(Message::Close(_)))|Some(Err(_))|None=>break,
                                    _=>{}
                                },
                                _=ping.tick()=>{if !matches!(tokio::time::timeout(Duration::from_secs(4),ws.send(Message::Ping(Vec::new().into()))).await,Ok(Ok(()))){break;}},
                                _=tokio::time::sleep(Duration::from_secs(1))=>{}
                            }
                        }
                        let _=tokio::time::timeout(Duration::from_secs(1),ws.close(None)).await;
                    }
                    if live.swap(false,Ordering::AcqRel){signal();}
                    for _ in 0..retry{if end.load(Ordering::Acquire){break;}tokio::time::sleep(Duration::from_secs(1)).await;}
                    retry=(retry*2).min(60);
                }
            });
        });
        Self{stop,connected,queued}
    }
}
impl Drop for EventWatch{fn drop(&mut self){self.stop.store(true,std::sync::atomic::Ordering::Release);}}
fn worker(path:PathBuf,rx:mpsc::Receiver<Cmd>,tx:mpsc::Sender<Update>,ctx:egui::Context,fleet:FleetState,wake:mpsc::Sender<Cmd>){
    let mut worker=match Worker::open(path,fleet.clone()){
        Ok(w)=>w,Err(e)=>{let _=tx.send(Update{authenticator:None,operator:None,status:e,rows:None,stats:None,output:None,online:false,authenticated:false,policy_rev:0,history:None,saved:Vec::new(),saved_rev:None,latency:None,command_done:true,maintenance:None,notice:None,apk:None,apk_manifest:None,apk_last_id:None});ctx.request_repaint();return;}
    };
    let _=tx.send(Update{authenticator:None,operator:None,status:"Chưa đăng nhập".into(),rows:Some(Vec::new()),stats:None,output:None,online:false,authenticated:false,policy_rev:0,history:None,saved:Vec::new(),saved_rev:None,latency:None,command_done:true,maintenance:None,notice:None,apk:None,apk_manifest:None,apk_last_id:None});ctx.request_repaint();
    let mut last_sync=Instant::now();let mut last_key=Instant::now();let mut delay=Duration::from_secs(3);let mut events:Option<EventWatch>=None;
    use std::sync::atomic::Ordering;
    let _=wake.send(Cmd::Resume);
    let mut known_idle=false;
    let mut night_paused=false;
    loop{
        let (cmd,manual)=match rx.recv_timeout(delay){
            Ok(Cmd::Exit)|Err(mpsc::RecvTimeoutError::Disconnected)=>break,
            Ok(Cmd::RealtimeWake)=>{if let Some(e)=&events{e.queued.store(false,Ordering::Release);}if !worker.relay.as_ref().is_some_and(|r|r.session_valid()){continue;}(Cmd::RealtimeWake,false)},
            Ok(c)=>(c,true),
            Err(mpsc::RecvTimeoutError::Timeout)=>{
                // No periodic fleet HTTP fetch during quiet hours when the
                // last verified snapshot is idle and the event stream can
                // still report a real new loan. Explicit actions are unaffected.
                let socket_live=events.as_ref().is_some_and(|e|e.connected.load(Ordering::Acquire));
                if night_hours(now())&&known_idle&&worker.state_ready&&socket_live&&worker.relay.as_ref().is_some_and(|r|r.session_valid()){
                    night_paused=true;delay=Duration::from_secs(60);continue;
                }
                let resume_night=night_paused;night_paused=false;
                if !worker.relay.as_ref().is_some_and(|r|r.session_valid()){if worker.store.setting("remembered_session_v1").ok().flatten().is_some_and(|v|!v.is_empty()){(Cmd::Resume,false)}else if worker.relay.is_some(){(Cmd::Logout,false)}else{continue;}}else if !resume_night&&last_sync.elapsed()<delay{continue;}else{
                last_sync=Instant::now();
                (if last_key.elapsed()>=Duration::from_secs(120){last_key=Instant::now();Cmd::Sync}else{Cmd::RefreshState},false)}
            }
        };
        let mut u=Update{authenticator:None,operator:None,status:String::new(),rows:None,stats:None,output:None,online:false,authenticated:false,policy_rev:0,history:None,saved:Vec::new(),saved_rev:None,latency:None,command_done:true,maintenance:None,notice:None,apk:None,apk_manifest:None,apk_last_id:None};
        u.command_done=manual;
        let started=Instant::now();let login=matches!(&cmd,Cmd::Login(..)|Cmd::Resume|Cmd::ResumeOtp(..));let logout=matches!(&cmd,Cmd::Logout);if login||logout{events.take();}
        let net=matches!(&cmd,Cmd::Sync|Cmd::RefreshState|Cmd::RealtimeWake|Cmd::Login(..)|Cmd::Resume|Cmd::ResumeOtp(..));
        if login||logout{known_idle=false;night_paused=false;}
        u.status=match worker.action(cmd,&mut u){
            Ok(s)=>{if net{u.latency=Some(started.elapsed().as_millis());delay=Duration::from_secs(if events.as_ref().is_some_and(|e|e.connected.load(Ordering::Acquire)){60}else{15});last_sync=Instant::now();}s},
            Err(e)=>{if net{known_idle=false;delay=(delay*2).min(Duration::from_secs(60));last_sync=Instant::now();}e}
        };
        u.stats=worker.stats.clone();
        if login{if let Some(token)=worker.relay.as_ref().and_then(|r|r.realtime_token()){events=Some(EventWatch::start(token,wake.clone()));}}
        u.authenticated=worker.relay.as_ref().is_some_and(|r|r.session_valid());u.online=u.authenticated&&worker.state_ready;u.policy_rev=worker.policy_rev;
        if u.authenticated&&!u.online{u.status=format!("Đã xác thực; đang chờ đồng bộ PDA | {}",u.status);}
        if u.authenticated&&net{u.history=worker.store.journal_rows().ok();}
        if u.online&&net&&worker.store.history_incomplete().unwrap_or(true){u.status.push_str(" | Lịch sử mượn/trả chưa đầy đủ");}
        if u.online&&!worker.discovery_available{u.status.push_str(" | Relay chưa hỗ trợ tự đăng ký.");}
        if let Some(rows)=u.rows.as_ref(){known_idle=u.online&&worker.discovery_available&&night_fleet_idle(rows,now());}
        // Never wipe the fleet key just because the business session expired: the
        // offline Authenticator rescue needs it. Logout and a successful new login
        // are the only places that replace/clear this in-memory key.
        if !u.online{known_idle=false;u.rows=Some(Vec::new());}if !u.authenticated{worker.stats=None;u.stats=None;}
        if tx.send(u).is_err(){break;}ctx.request_repaint();
    }
    if let Ok(mut f)=fleet.lock(){*f=None;}
}

#[cfg(test)]
mod account_id_tests{
    use super::*;
    #[test]fn separate_stable_operator_ids(){
        let store=Store::open(":memory:").unwrap();
        let worker=Worker{auth_pending:None,store,legacy_client_id:uuid::Uuid::new_v4().to_string(),relay:None,state_ready:false,policy_rev:0,fleet:Arc::new(Mutex::new(None)),pending:Vec::new(),discovery_available:false,maintenance_session:None,apk_session:None,stats:None};
        let owner=worker.client_id_for("tamnv2").unwrap();let admin=worker.client_id_for("admin").unwrap();
        assert_eq!(owner,worker.legacy_client_id);assert_ne!(owner,admin);assert_eq!(admin,worker.client_id_for(" ADMIN ").unwrap());assert_ne!(admin,worker.client_id_for("vps").unwrap());assert_ne!(admin,worker.client_id_for("dienhx").unwrap());assert_eq!(worker.client_id_for("dienhx").unwrap(),worker.client_id_for("DIENHX").unwrap());assert!(worker.client_id_for("invalid user").is_err());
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
