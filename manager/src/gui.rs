use native_windows_gui as nwg;
use supra_pda_manager_core::{fleet_totp,admin_recovery,relay::{RelayClient,RelayError},store::Store};
use crate::vault::{Vault,random32,hex,unhex32};
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::{cell::{Cell,RefCell},path::PathBuf,rc::Rc,sync::mpsc,time::{Duration,SystemTime,UNIX_EPOCH},thread};
use zeroize::Zeroizing;

fn now()->i64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis().min(i64::MAX as u128) as i64}
fn err(e:RelayError)->String{match e{
    RelayError::Auth=>"Cần xác thực lại tài khoản quản trị".into(),
    RelayError::HistoryBootstrap=>"Thiếu lịch sử đồng bộ; cần phục hồi dữ liệu quản lý".into(),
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
enum Cmd{
    Login(String,Zeroizing<String>),RequestCode(String),Logout,Sync,
    Vault(Zeroizing<String>),Lock,
    Employee(String),Enroll(String),Pairing(String),Import(String,Zeroizing<String>),
    Otp(String,String,String),Limit(String,u32),Policy(String,String,String,bool,i64),
    Return(String,String,i64),ResolveConflict(String,String,i64),History(u32),Backup(PathBuf,Zeroizing<String>),Restore(PathBuf,Zeroizing<String>),Exit,
}
struct Update{
    status:String, rows:Option<Vec<Value>>, history:Option<Vec<Value>>,
    output:Option<String>,online:bool,unlocked:bool,policy_rev:i64,otp_display:Option<String>,tick_only:bool,
}
struct Worker{store:Store,client_id:String,relay:Option<RelayClient>,vault:Option<Vault>,policy_rev:i64,fleet:Option<Zeroizing<[u8;32]>>}
impl Worker{
    fn open(path:PathBuf)->Result<Self,String>{
        let store=Store::open(path).map_err(|_|"Không mở được dữ liệu local")?;
        let id=match store.setting("manager_id").map_err(|_|"Lỗi SQLite")?{
            Some(x)=>String::from_utf8(x).map_err(|_|"Manager ID lỗi")?,
            None=>{let id=uuid::Uuid::new_v4().to_string();store.save_setting("manager_id",id.as_bytes()).map_err(|_|"Lỗi SQLite")?;id}
        };
        Ok(Self{store,client_id:id,relay:None,vault:None,policy_rev:0,fleet:None})
    }
    fn relay(&self)->Result<&RelayClient,String>{self.relay.as_ref().ok_or("Cần đăng nhập quản trị online".into())}
    fn vault(&self)->Result<&Vault,String>{self.vault.as_ref().ok_or("Cần mở khóa vault".into())}
    fn devices(&self)->Result<Vec<Value>,String>{
        let mut all=Vec::new();let mut offset=0;
        loop{
            let page=self.store.device_page(200,offset).map_err(|_|"Lỗi SQLite")?;
            let n=page.len();
            for item in page{all.push(serde_json::from_str(&item).map_err(|_|"Dữ liệu PDA lỗi")?);}
            if n<200||all.len()>=5000{break;}offset+=200;
        }Ok(all)
    }
    fn sync(&mut self)->Result<(),String>{
        let relay=self.relay.as_ref().ok_or("Chưa đăng nhập")?;
        for _ in 0..50{let (more,rev)=relay.pull(&mut self.store).map_err(err)?;self.policy_rev=rev;if !more{return Ok(());}}
        Err("Còn dữ liệu đang chờ; đồng bộ tiếp".into())
    }
    fn check_employee(&self,code:&str)->Result<String,String>{
        if let Some(relay)=&self.relay{
            match relay.employee(code){
                Ok(Some(e))=>{self.store.cache_employee(&e,now()).map_err(|_|"Lỗi cache nhân viên")?;return Ok(format!("{} • {}",e.name,e.contractor));},
                Ok(None)=>{self.store.remove_employee(code).map_err(|_|"Lỗi cache nhân viên")?;return Err("Mã nhân viên không hoạt động hoặc không tồn tại".into());},
                Err(RelayError::Transport)=>{},
                Err(e)=>return Err(err(e)),
            }
        }
        let e=self.store.cached_employee(code).map_err(|_|"Lỗi cache nhân viên")?.ok_or("Chưa xác minh mã nhân viên trên EXE này trước khi mất mạng")?;
        Ok(format!("{} • {} (cache offline)",e.name,e.contractor))
    }
    fn action(&mut self,cmd:Cmd,out:&mut Update)->Result<String,String>{
        match cmd{
            Cmd::Login(name,proof)=>{
                self.vault=None;self.relay=None;self.fleet=None;
                let client=RelayClient::login_privileged(&name,&proof,self.client_id.clone()).map_err(err)?;
                client.register(&self.store).map_err(err)?;
                let fleet=client.fleet_key().map_err(err)?;
                self.fleet=Some(Zeroizing::new(unhex32(string(&fleet,"secret"))?));
                self.relay=Some(client);
                self.sync()?;
                out.rows=Some(self.devices()?);
                Ok("Đã đăng nhập và đồng bộ".into())
            }
            Cmd::RequestCode(name)=>{RelayClient::request_code(&name).map_err(err)?;Ok("Đã yêu cầu gửi OTP Email".into())}
            Cmd::Logout=>{if let Some(relay)=self.relay.take(){relay.logout();}self.vault=None;self.fleet=None;Ok("Đã khóa quản trị và vault".into())}
            Cmd::Sync=>{self.sync()?;out.rows=Some(self.devices()?);let fleet=self.relay()?.fleet_key().map_err(err)?;self.fleet=Some(Zeroizing::new(unhex32(string(&fleet,"secret"))?));Ok("Đã đồng bộ".into())}
            Cmd::Vault(pass)=>{
                self.vault=None;
                let exists=self.store.setting("vault_check").map_err(|_|"Lỗi SQLite")?.is_some();
                self.vault=Some(if exists{Vault::unlock(&self.store,&pass)?}else{self.relay()?;Vault::create(&self.store,&pass)?});
                Ok("Đã mở vault".into())
            }
            Cmd::Lock=>{self.vault=None;Ok("Đã khóa vault".into())}
            Cmd::Employee(code)=>self.check_employee(&code),
            Cmd::Enroll(device)=>{
                unhex32(&device)?;let vault=self.vault()?;let relay=self.relay()?;
                let keys=match vault.device(&self.store,&device){
                    Ok(keys)=>keys,
                    Err(_)=>{
                        let mut keys=Zeroizing::new([0u8;64]);
                        keys[..32].copy_from_slice(&random32());keys[32..].copy_from_slice(&random32());
                        vault.save_device(&self.store,&device,&keys)?;
                        keys
                    }
                };
                let token=Zeroizing::new(hex(&keys[..32]));
                let digest=hex(&Sha256::digest(token.as_bytes()));
                relay.enroll(&device,&digest).map_err(err)?;
                out.output=Some(format!("{}:{}",token.as_str(),hex(&keys[32..])));
                Ok("Đã đăng ký. Nhập mã ghép nối trực tiếp trên đúng PDA.".into())
            }
            Cmd::Pairing(device)=>{
                self.relay()?;
                let keys=self.vault()?.device(&self.store,&device)?;
                out.output=Some(format!("{}:{}",hex(&keys[..32]),hex(&keys[32..])));
                Ok("Mã ghép nối riêng. Không gửi qua kênh công khai.".into())
            }
            Cmd::Import(device,raw)=>{
                // Transfer only to another already authenticated manager on
                // a trusted local channel; no credential is sent to service.
                self.relay()?;
                let (token,otp)=raw.split_once(':').ok_or("Mã ghép nối không hợp lệ")?;
                let mut keys=Zeroizing::new([0u8;64]);
                keys[..32].copy_from_slice(&unhex32(token)?);
                keys[32..].copy_from_slice(&unhex32(otp)?);
                self.vault()?.save_device(&self.store,&device,&keys)?;
                Ok("Đã nhập khóa PDA vào vault của EXE này".into())
            }
            Cmd::Otp(device,_employee,challenge)=>{
                if !self.relay.as_ref().is_some_and(|r|r.session_valid()){return Err("Cần đăng nhập quản trị".into());}
                let key=self.fleet.as_ref().ok_or("Chưa đồng bộ khóa OTP")?;
                let response=admin_recovery(key,&device,&challenge).map_err(|_|"Mã yêu cầu không hợp lệ")?;
                out.output=Some(response);
                Ok("Mã khôi phục riêng cho PDA, không phụ thuộc giờ máy".into())
            }
            Cmd::Limit(code,limit)=>{self.relay()?.set_limit(&code,limit).map_err(err)?;Ok("Đã cập nhật giới hạn mượn".into())}
            Cmd::Policy(device,pkg,cert,allow,rev)=>{
                let r=self.relay()?.set_policy(&device,&pkg,&cert,allow,rev).map_err(err)?;
                self.policy_rev=number(&r,"policy_rev");Ok("Đã cập nhật phê duyệt APP".into())
            }
            Cmd::Return(device,session,rev)=>{
                self.relay()?.return_pda(&device,&session,rev).map_err(err)?;
                self.sync()?;out.rows=Some(self.devices()?);Ok("Đã gửi yêu cầu trả. Chờ PDA xác nhận.".into())
            }
            Cmd::ResolveConflict(device,session,rev)=>{self.relay()?.resolve_conflict(&device,&session,rev).map_err(err)?;self.sync()?;out.rows=Some(self.devices()?);Ok("Đã yêu cầu hủy phiên xung đột; chờ PDA xác nhận".into())}
            Cmd::History(offset)=>{out.history=Some(self.store.history_page(200,offset).map_err(|_|"Lỗi lịch sử")?);Ok("Lịch sử local".into())}
            Cmd::Backup(path,pass)=>{self.vault()?;crate::vault::export_history(&self.store,&path,&pass)?;Ok("Đã sao lưu lịch sử có mã hóa".into())}
            Cmd::Restore(path,pass)=>{if self.relay.is_some(){return Err("Cần EXE mới chưa đăng nhập".into());}crate::vault::import_history(&mut self.store,&path,&pass)?;Ok("Đã phục hồi. Đăng nhập để đồng bộ tiếp.".into())}
            Cmd::Exit=>Ok(String::new()),
        }
    }
}
fn worker(path:PathBuf,rx:mpsc::Receiver<Cmd>,tx:mpsc::Sender<Update>,notice:nwg::NoticeSender){
    let mut worker=match Worker::open(path){
        Ok(w)=>w,Err(e)=>{let _=tx.send(Update{status:e,rows:None,history:None,output:None,online:false,unlocked:false,policy_rev:0,otp_display:None,tick_only:false});notice.notice();return;}
    };
    let _=tx.send(Update{status:"Chưa đăng nhập".into(),rows:worker.devices().ok(),history:None,output:None,online:false,unlocked:false,policy_rev:0,otp_display:None,tick_only:false});notice.notice();
    let mut last_sync=std::time::Instant::now();
    loop{
        let cmd=match rx.recv_timeout(Duration::from_secs(1)){
            Ok(Cmd::Exit)|Err(mpsc::RecvTimeoutError::Disconnected)=>break,
            Ok(c)=>c,
            Err(mpsc::RecvTimeoutError::Timeout)=>{
                let display=if worker.relay.as_ref().is_some_and(|r|r.session_valid()){
                    worker.fleet.as_ref().map(|k|{let t=now().max(0) as u64/1000;
                        format!("OTP {}  |  {}s",fleet_totp(k,t/30),30-t%30)})
                }else{worker.fleet=None;None};
                if tx.send(Update{status:String::new(),rows:None,history:None,output:None,online:false,unlocked:false,policy_rev:0,otp_display:display,tick_only:true}).is_err(){break;}
                notice.notice();
                if worker.relay.is_none()||last_sync.elapsed()<Duration::from_secs(120){continue;}
                last_sync=std::time::Instant::now();Cmd::Sync
            }
        };
        let mut u=Update{status:String::new(),rows:None,history:None,output:None,online:false,unlocked:false,policy_rev:0,otp_display:None,tick_only:false};
        u.status=match worker.action(cmd,&mut u){Ok(s)=>s,Err(e)=>e};
        u.online=worker.relay.is_some();u.unlocked=worker.vault.is_some();u.policy_rev=worker.policy_rev;
        if tx.send(u).is_err(){break;}notice.notice();
    }
}

#[derive(Default)]
struct Ui{
    window:nwg::Window,notice:nwg::Notice,status:nwg::Label,header:nwg::Label,fleet_label:nwg::Label,
    username:nwg::TextInput,proof:nwg::TextInput,pass:nwg::TextInput,
    device:nwg::TextInput,employee:nwg::TextInput,challenge:nwg::TextInput,limit:nwg::TextInput,
    pairing_import:nwg::TextInput,output:nwg::TextInput,backup_path:nwg::TextInput,backup_pass:nwg::TextInput,
    devices:nwg::ListBox<String>,apps:nwg::ListBox<String>,history:nwg::ListBox<String>,
    login:nwg::Button,logout:nwg::Button,sync:nwg::Button,unlock:nwg::Button,lock:nwg::Button,request_code:nwg::Button,
    lookup:nwg::Button,enroll:nwg::Button,pair:nwg::Button,import:nwg::Button,otp:nwg::Button,
    limit_btn:nwg::Button,allow:nwg::Button,deny:nwg::Button,global_allow:nwg::Button,global_deny:nwg::Button,
    returned:nwg::Button,resolve:nwg::Button,history_btn:nwg::Button,older:nwg::Button,backup:nwg::Button,restore:nwg::Button,
    rows:RefCell<Vec<Value>>,app_rows:RefCell<Vec<Value>>,history_offset:Cell<u32>,
    policy_rev:Cell<i64>,busy:Cell<bool>,
}
impl Ui{
    fn build()->Result<Rc<Self>,nwg::NwgError>{
        let mut u=Self::default();
        nwg::Window::builder().size((1010,760)).position((80,50)).title("SUPRA PDA Manager — 1.0.0 Candidate").build(&mut u.window)?;
        macro_rules! field{($id:ident,$hint:expr,$x:expr,$y:expr,$w:expr,$password:expr)=>{
            nwg::TextInput::builder().position(($x,$y)).size(($w,28)).placeholder_text(Some($hint)).password($password).parent(&u.window).build(&mut u.$id)?;
        }}
        macro_rules! button{($id:ident,$label:expr,$x:expr,$y:expr,$w:expr)=>{
            nwg::Button::builder().position(($x,$y)).size(($w,28)).text($label).parent(&u.window).build(&mut u.$id)?;
        }}
        nwg::Label::builder().position((12,8)).size((980,24)).text("SUPRA PDA MANAGER  |  Pick Pack 1291").parent(&u.window).build(&mut u.header)?;
        field!(username,"Tài khoản Inventory",12,40,150,None);field!(proof,"Mã xác thực / mật khẩu",170,40,190,Some('●'));
        button!(login,"Đăng nhập",368,40,108);button!(logout,"Đăng xuất",484,40,110);button!(sync,"Đồng bộ",602,40,100);button!(request_code,"OTP Email",710,40,108);
        nwg::Label::builder().position((710,78)).size((268,28)).text("OTP • Chưa đăng nhập").parent(&u.window).build(&mut u.fleet_label)?;
        field!(pass,"Mật khẩu vault (≥12 ký tự)",12,76,348,Some('●'));button!(unlock,"Mở / tạo vault",368,76,108);button!(lock,"Khóa vault",484,76,110);
        field!(device,"DeviceKey (64 ký tự)",12,112,510,None);button!(enroll,"Đăng ký PDA",530,112,116);button!(pair,"Mã ghép nối",654,112,116);
        field!(pairing_import,"Mã ghép nối từ EXE được cấp quyền",12,148,510,Some('●'));button!(import,"Nhập khóa PDA",530,148,116);
        field!(employee,"Mã nhân viên",12,184,150,None);button!(lookup,"Xác minh",170,184,98);
        field!(challenge,"Mã yêu cầu OTP 16 số",276,184,240,None);button!(otp,"Khôi phục",524,184,100);
        field!(limit,"Giới hạn số PDA",632,184,130,None);button!(limit_btn,"Lưu giới hạn",770,184,110);
        nwg::TextInput::builder().position((12,220)).size((966,28)).readonly(true).parent(&u.window).build(&mut u.output)?;
        nwg::ListBox::builder().position((12,258)).size((478,220)).collection(Vec::<String>::new()).parent(&u.window).build(&mut u.devices)?;
        nwg::ListBox::builder().position((500,258)).size((478,220)).collection(Vec::<String>::new()).parent(&u.window).build(&mut u.apps)?;
        button!(returned,"Trả PDA",12,486,110);button!(resolve,"Hủy phiên xung đột",130,486,170);button!(allow,"Duyệt riêng",500,486,110);button!(deny,"Khóa riêng",618,486,110);
        button!(global_allow,"Duyệt chung",736,486,110);button!(global_deny,"Khóa chung",854,486,124);
        button!(history_btn,"Lịch sử mới nhất",12,522,130);button!(older,"Trang cũ hơn",150,522,110);
        nwg::ListBox::builder().position((12,558)).size((966,108)).collection(Vec::<String>::new()).parent(&u.window).build(&mut u.history)?;
        field!(backup_path,"Đường dẫn file sao lưu .backup",12,674,426,None);field!(backup_pass,"Mật khẩu sao lưu ≥12 ký tự",446,674,250,Some('●'));
        button!(backup,"Sao lưu",704,674,126);button!(restore,"Phục hồi",838,674,140);
        nwg::Label::builder().position((12,714)).size((966,26)).text("Đang mở dữ liệu local").parent(&u.window).build(&mut u.status)?;
        nwg::Notice::builder().parent(&u.window).build(&mut u.notice)?;
        Ok(Rc::new(u))
    }
    fn selected(&self)->Option<Value>{self.devices.selection().and_then(|i|self.rows.borrow().get(i).cloned())}
    fn selected_app(&self)->Option<Value>{self.apps.selection().and_then(|i|self.app_rows.borrow().get(i).cloned())}
    fn selection_changed(&self){
        if let Some(row)=self.selected(){
            self.device.set_text(string(&row,"device_key"));
            let apps=row.get("apps").and_then(Value::as_array).cloned().unwrap_or_default();
            let labels=apps.iter().map(|a|format!("{} | {}",string(a,"label"),string(a,"package_name"))).collect();
            *self.app_rows.borrow_mut()=apps;self.apps.set_collection(labels);
        }
    }
    fn update(&self,u:Update){
        if u.tick_only{self.fleet_label.set_text(u.otp_display.as_deref().unwrap_or("OTP • Chưa đăng nhập"));return;}
        self.busy.set(false);self.status.set_text(&format!("{}  |  {}  |  Vault {}",u.status,if u.online{"Đã đăng nhập"}else{"Offline / chưa đăng nhập"},if u.unlocked{"mở"}else{"khóa"}));
        self.policy_rev.set(u.policy_rev);
        if let Some(out)=u.output{self.output.set_text(&out);}
        if let Some(rows)=u.rows{
            let key=self.device.text();
            let labels=rows.iter().map(|r|format!("{} | {} | {} | {}{}",string(r,"serial"),string(r,"employee"),string(r,"full_name"),string(r,"contractor"),if !string(r,"conflict_session").is_empty(){" | XUNG ĐỘT"}else{""})).collect();
            let index=rows.iter().position(|r|string(r,"device_key")==key);
            *self.rows.borrow_mut()=rows;self.devices.set_collection(labels);self.devices.set_selection(index);self.selection_changed();
        }
        if let Some(rows)=u.history{
            let labels=rows.iter().map(|r|format!("{} | {} | {} | {} | Nhận: {} | Trả: {}",string(r,"serial"),string(r,"employee"),string(r,"name"),string(r,"contractor"),number(r,"borrowed_at"),r.get("returned_at").and_then(Value::as_i64).map(|v|v.to_string()).unwrap_or_else(||"Chưa trả".into()))).collect();
            self.history.set_collection(labels);
        }
    }
}
pub fn run()->Result<(),String>{
    nwg::init().map_err(|_|"Không khởi tạo được Win32 GUI")?;
    nwg::Font::set_global_family("Segoe UI").map_err(|_|"Không khởi tạo được font")?;
    let ui=Ui::build().map_err(|_|"Không khởi tạo được giao diện")?;
    let (cmd_tx,cmd_rx)=mpsc::channel();let (out_tx,out_rx)=mpsc::channel();
    let path=data_path()?;let notice=ui.notice.sender();
    thread::spawn(move||worker(path,cmd_rx,out_tx,notice));
    let eui=ui.clone();let tx=cmd_tx.clone();
    let handler=nwg::full_bind_event_handler(&ui.window.handle,move|event,_,handle|{
        use nwg::Event as E;
        if event==E::OnWindowClose&&handle==eui.window.handle{let _=tx.send(Cmd::Exit);nwg::stop_thread_dispatch();return;}
        if event==E::OnNotice&&handle==eui.notice.handle{while let Ok(u)=out_rx.try_recv(){eui.update(u);}return;}
        if event==E::OnListBoxSelect&&handle==eui.devices.handle{eui.selection_changed();return;}
        if event!=E::OnButtonClick||eui.busy.get(){return;}
        let device=eui.device.text().trim().to_string();let employee=eui.employee.text().trim().to_string();
        let command=if handle==eui.login.handle{let p=Zeroizing::new(eui.proof.text());eui.proof.set_text("");Some(Cmd::Login(eui.username.text(),p))}
        else if handle==eui.request_code.handle{Some(Cmd::RequestCode(eui.username.text()))}
        else if handle==eui.logout.handle{Some(Cmd::Logout)}
        else if handle==eui.sync.handle{Some(Cmd::Sync)}
        else if handle==eui.unlock.handle{let p=Zeroizing::new(eui.pass.text());eui.pass.set_text("");Some(Cmd::Vault(p))}
        else if handle==eui.lock.handle{Some(Cmd::Lock)}
        else if handle==eui.lookup.handle{Some(Cmd::Employee(employee))}
        else if handle==eui.enroll.handle{Some(Cmd::Enroll(device))}
        else if handle==eui.pair.handle{Some(Cmd::Pairing(device))}
        else if handle==eui.import.handle{let raw=Zeroizing::new(eui.pairing_import.text());eui.pairing_import.set_text("");Some(Cmd::Import(device,raw))}
        else if handle==eui.otp.handle{Some(Cmd::Otp(device,employee,eui.challenge.text().trim().to_string()))}
        else if handle==eui.limit_btn.handle{eui.limit.text().trim().parse::<u32>().ok().map(|n|Cmd::Limit(employee,n))}
        else if handle==eui.returned.handle{eui.selected().filter(|r|!string(r,"session").is_empty()).map(|r|Cmd::Return(string(&r,"device_key").into(),string(&r,"session").into(),number(&r,"loan_rev")))}
        else if handle==eui.resolve.handle{
            eui.selected().filter(|r|!string(r,"conflict_session").is_empty()).and_then(|r|{
                let message=format!("Hủy phiên OTP chưa được service chấp nhận trên PDA {}? PDA sẽ khóa và đồng bộ lại.",string(&r,"serial"));
                let answer=nwg::modal_message(&eui.window,&nwg::MessageParams{title:"Xác nhận xử lý xung đột",content:&message,buttons:nwg::MessageButtons::YesNo,icons:nwg::MessageIcons::Warning});
                if answer==nwg::MessageChoice::Yes{Some(Cmd::ResolveConflict(string(&r,"device_key").into(),string(&r,"conflict_session").into(),number(&r,"state_rev")))}else{None}
            })
        }
        else if handle==eui.allow.handle||handle==eui.deny.handle||handle==eui.global_allow.handle||handle==eui.global_deny.handle{
            eui.selected_app().map(|a|Cmd::Policy(if handle==eui.global_allow.handle||handle==eui.global_deny.handle{String::new()}else{device},
                string(&a,"package_name").into(),string(&a,"cert_hash").into(),handle==eui.allow.handle||handle==eui.global_allow.handle,eui.policy_rev.get()))
        }
        else if handle==eui.history_btn.handle{eui.history_offset.set(0);Some(Cmd::History(0))}
        else if handle==eui.older.handle{let n=eui.history_offset.get().saturating_add(200);eui.history_offset.set(n);Some(Cmd::History(n))}
        else if handle==eui.backup.handle||handle==eui.restore.handle{
            let path=PathBuf::from(eui.backup_path.text().trim());let pass=Zeroizing::new(eui.backup_pass.text());eui.backup_pass.set_text("");
            if path.as_os_str().is_empty(){None}else if handle==eui.backup.handle{Some(Cmd::Backup(path,pass))}else{Some(Cmd::Restore(path,pass))}
        }
        else{None};
        if let Some(c)=command{
            eui.output.set_text("");eui.busy.set(true);eui.status.set_text("Đang xử lý trên luồng nền");
            if tx.send(c).is_err(){eui.busy.set(false);eui.status.set_text("Không kết nối được luồng xử lý");}
        }
    });
    nwg::dispatch_thread_events();nwg::unbind_event_handler(&handler);let _=cmd_tx.send(Cmd::Exit);Ok(())
}
pub fn self_test()->Result<(),String>{
    let s=Store::open(":memory:").map_err(|_|"SQLite")?;
    let v=Vault::create(&s,"synthetic-test-password")?;
    let d="a".repeat(64);let material=[21u8;64];v.save_device(&s,&d,&material)?;
    if *Vault::unlock(&s,"synthetic-test-password")?.device(&s,&d)?!=material{return Err("Vault roundtrip".into());}
    if Vault::unlock(&s,"wrong-test-password").is_ok(){return Err("Vault proof".into());}
    Ok(())
}
