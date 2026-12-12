use native_windows_gui as nwg;
use supra_pda_manager_core::{fleet_totp,admin_recovery,relay::{RelayClient,RelayError,cached_policy},store::Store};
use crate::vault::{Vault,unhex32};
use serde_json::Value;
use std::{cell::{Cell,RefCell},path::PathBuf,rc::Rc,sync::{mpsc,Arc,Mutex},time::{Duration,Instant,SystemTime,UNIX_EPOCH},thread};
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
    Employee(String),
    Otp(String,String,String),Limit(String,u32),Policy(String,String,String,bool,i64),
    Return(String,String,i64),ResolveConflict(String,String,i64),History(u32),Backup(PathBuf,Zeroizing<String>),Restore(PathBuf,Zeroizing<String>),Exit,
}
struct Update{
    status:String, rows:Option<Vec<Value>>, history:Option<Vec<Value>>,
    output:Option<String>,online:bool,policy_rev:i64,otp_display:Option<String>,tick_only:bool,
}
struct FleetClock{key:Zeroizing<[u8;32]>,epoch_ms:u64,anchor:Instant,deadline:Instant}
impl FleetClock{
    fn from_reply(v:&Value,deadline:Instant)->Result<Self,String>{
        let epoch_ms=v.get("server_now_ms").and_then(Value::as_u64).filter(|n|*n>=1704067200000&&*n<=4102444800000).ok_or("Relay chưa cung cấp giờ OTP tin cậy")?;
        Ok(Self{key:Zeroizing::new(unhex32(string(v,"secret"))?),epoch_ms,anchor:Instant::now(),deadline})
    }
    fn display(&self)->Option<String>{
        if Instant::now()>=self.deadline{return None;}
        let t=(self.epoch_ms+self.anchor.elapsed().as_millis() as u64)/1000;
        Some(format!("{}    |    {:02}s",fleet_totp(&self.key,t/30),30-t%30))
    }
}
type FleetState=Arc<Mutex<Option<FleetClock>>>;
struct Worker{store:Store,client_id:String,relay:Option<RelayClient>,policy_rev:i64,fleet:FleetState}
impl Worker{
    fn open(path:PathBuf,fleet:FleetState)->Result<Self,String>{
        let store=Store::open(path).map_err(|_|"Không mở được dữ liệu local")?;
        let id=match store.setting("manager_id").map_err(|_|"Lỗi SQLite")?{
            Some(x)=>String::from_utf8(x).map_err(|_|"Manager ID lỗi")?,
            None=>{let id=uuid::Uuid::new_v4().to_string();store.save_setting("manager_id",id.as_bytes()).map_err(|_|"Lỗi SQLite")?;id}
        };
        Ok(Self{store,client_id:id,relay:None,policy_rev:0,fleet})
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
                    a["effective_allowed"]=if rev<0{Value::Null}else{Value::Bool(local.or(global).copied().unwrap_or(false))};
                }
            }
        }
        all.sort_by(|a,b|string(a,"session").is_empty().cmp(&string(b,"session").is_empty()).then_with(||string(a,"serial").cmp(string(b,"serial"))));
        Ok(all)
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
                self.relay=None;*self.fleet.lock().map_err(|_|"Lỗi OTP")?=None;
                let client=RelayClient::login_privileged(&name,&proof,self.client_id.clone()).map_err(err)?;
                client.register(&self.store).map_err(err)?;
                let fleet=client.fleet_key().map_err(err)?;
                *self.fleet.lock().map_err(|_|"Lỗi OTP")?=Some(FleetClock::from_reply(&fleet,client.session_deadline())?);
                self.relay=Some(client);
                self.sync()?;
                out.rows=Some(self.devices()?);
                Ok("Đã đăng nhập và đồng bộ".into())
            }
            Cmd::RequestCode(name)=>{RelayClient::request_code(&name).map_err(err)?;Ok("Đã yêu cầu gửi OTP Email".into())}
            Cmd::Logout=>{*self.fleet.lock().map_err(|_|"Lỗi OTP")?=None;if let Some(relay)=self.relay.take(){relay.logout();}Ok("Đã đăng xuất".into())}
            Cmd::Sync=>{self.sync()?;out.rows=Some(self.devices()?);let relay=self.relay()?;let fleet=relay.fleet_key().map_err(err)?;let next=FleetClock::from_reply(&fleet,relay.session_deadline())?;*self.fleet.lock().map_err(|_|"Lỗi OTP")?=Some(next);Ok("Đã đồng bộ".into())}
            Cmd::Employee(code)=>self.check_employee(&code),
            Cmd::Otp(device,_employee,challenge)=>{
                if !self.relay.as_ref().is_some_and(|r|r.session_valid()){return Err("Cần đăng nhập quản trị".into());}
                let fleet=self.fleet.lock().map_err(|_|"Lỗi OTP")?;
                let key=fleet.as_ref().ok_or("Chưa đồng bộ khóa OTP")?;
                let response=admin_recovery(&key.key,&device,&challenge).map_err(|_|"Mã yêu cầu không hợp lệ")?;
                out.output=Some(response);
                Ok("Mã khôi phục riêng cho PDA, không phụ thuộc giờ máy".into())
            }
            Cmd::Limit(code,limit)=>{self.relay()?.set_limit(&code,limit).map_err(err)?;Ok("Đã cập nhật giới hạn mượn".into())}
            Cmd::Policy(device,pkg,cert,allow,rev)=>{
                let r=self.relay()?.set_policy(&device,&pkg,&cert,allow,rev).map_err(err)?;
                self.policy_rev=number(&r,"policy_rev");self.sync()?;out.rows=Some(self.devices()?);Ok("Đã gửi chính sách APP • chờ PDA đồng bộ".into())
            }
            Cmd::Return(device,session,rev)=>{
                self.relay()?.return_pda(&device,&session,rev).map_err(err)?;
                self.sync()?;out.rows=Some(self.devices()?);Ok("Đã gửi yêu cầu trả. Chờ PDA xác nhận.".into())
            }
            Cmd::ResolveConflict(device,session,rev)=>{self.relay()?.resolve_conflict(&device,&session,rev).map_err(err)?;self.sync()?;out.rows=Some(self.devices()?);Ok("Đã yêu cầu hủy phiên xung đột; chờ PDA xác nhận".into())}
            Cmd::History(offset)=>{out.history=Some(self.store.history_page(200,offset).map_err(|_|"Lỗi lịch sử")?);Ok("Lịch sử local".into())}
            Cmd::Backup(path,pass)=>{if !self.relay.as_ref().is_some_and(|r|r.session_valid()){return Err("Cần đăng nhập quản trị".into());}crate::vault::export_history(&self.store,&path,&pass)?;Ok("Đã sao lưu lịch sử có mã hóa".into())}
            Cmd::Restore(path,pass)=>{if self.relay.is_some(){return Err("Cần EXE mới chưa đăng nhập".into());}crate::vault::import_history(&mut self.store,&path,&pass)?;Ok("Đã phục hồi. Đăng nhập để đồng bộ tiếp.".into())}
            Cmd::Exit=>Ok(String::new()),
        }
    }
}
fn worker(path:PathBuf,rx:mpsc::Receiver<Cmd>,tx:mpsc::Sender<Update>,notice:nwg::NoticeSender,fleet:FleetState){
    let mut worker=match Worker::open(path,fleet.clone()){
        Ok(w)=>w,Err(e)=>{let _=tx.send(Update{status:e,rows:None,history:None,output:None,online:false,policy_rev:0,otp_display:None,tick_only:false});notice.notice();return;}
    };
    let _=tx.send(Update{status:"Chưa đăng nhập".into(),rows:worker.devices().ok(),history:None,output:None,online:false,policy_rev:0,otp_display:None,tick_only:false});notice.notice();
    let mut last_sync=std::time::Instant::now();
    loop{
        let cmd=match rx.recv_timeout(Duration::from_secs(1)){
            Ok(Cmd::Exit)|Err(mpsc::RecvTimeoutError::Disconnected)=>break,
            Ok(c)=>c,
            Err(mpsc::RecvTimeoutError::Timeout)=>{
                if worker.relay.is_none()||last_sync.elapsed()<Duration::from_secs(120){continue;}
                last_sync=std::time::Instant::now();Cmd::Sync
            }
        };
        let mut u=Update{status:String::new(),rows:None,history:None,output:None,online:false,policy_rev:0,otp_display:None,tick_only:false};
        u.status=match worker.action(cmd,&mut u){Ok(s)=>s,Err(e)=>e};
        u.online=worker.relay.as_ref().is_some_and(|r|r.session_valid());u.policy_rev=worker.policy_rev;
        if tx.send(u).is_err(){break;}notice.notice();
    }
    if let Ok(mut f)=fleet.lock(){*f=None;}
}

#[derive(Default)]
struct Ui{
    window:nwg::Window,notice:nwg::Notice,status:nwg::Label,header:nwg::Label,fleet_label:nwg::Label,device_header:nwg::Label,app_header:nwg::Label,
    username:nwg::TextInput,proof:nwg::TextInput,
    employee:nwg::TextInput,challenge:nwg::TextInput,limit:nwg::TextInput,
    output:nwg::TextInput,backup_path:nwg::TextInput,backup_pass:nwg::TextInput,
    devices:nwg::ListBox<String>,apps:nwg::ListBox<String>,history:nwg::ListBox<String>,
    login:nwg::Button,logout:nwg::Button,sync:nwg::Button,request_code:nwg::Button,
    lookup:nwg::Button,otp:nwg::Button,
    limit_btn:nwg::Button,allow:nwg::Button,deny:nwg::Button,global_allow:nwg::Button,global_deny:nwg::Button,
    returned:nwg::Button,resolve:nwg::Button,history_btn:nwg::Button,older:nwg::Button,backup:nwg::Button,restore:nwg::Button,
    rows:RefCell<Vec<Value>>,visible_rows:RefCell<Vec<Value>>,app_rows:RefCell<Vec<Value>>,history_offset:Cell<u32>,
    search:nwg::TextInput,all_devices:nwg::Button,active_devices:nwg::Button,device_detail:nwg::Label,summary:nwg::Label,
    active_only:Cell<bool>,advanced:nwg::Button,advanced_open:Cell<bool>,otp_font:nwg::Font,header_font:nwg::Font,
    policy_rev:Cell<i64>,busy:Cell<bool>,
}
impl Ui{
    fn build()->Result<Rc<Self>,nwg::NwgError>{
        let mut u=Self::default();
        nwg::Window::builder().size((1140,710)).position((60,40)).title("SUPRA PDA Manager | Pick Pack 1291").build(&mut u.window)?;
        nwg::Font::builder().family("Segoe UI").size(22).weight(700).build(&mut u.otp_font)?;
        nwg::Font::builder().family("Segoe UI").size(17).weight(600).build(&mut u.header_font)?;
        macro_rules! field{($id:ident,$hint:expr,$x:expr,$y:expr,$w:expr,$password:expr)=>{
            nwg::TextInput::builder().position(($x,$y)).size(($w,28)).placeholder_text(Some($hint)).password($password).parent(&u.window).build(&mut u.$id)?;
        }}
        macro_rules! button{($id:ident,$label:expr,$x:expr,$y:expr,$w:expr)=>{
            nwg::Button::builder().position(($x,$y)).size(($w,30)).text($label).parent(&u.window).build(&mut u.$id)?;
        }}
        nwg::Label::builder().position((20,12)).size((740,34)).text("SUPRA PDA Manager").font(Some(&u.header_font)).parent(&u.window).build(&mut u.header)?;
        nwg::Label::builder().position((20,48)).size((740,24)).text("QUẢN LÝ THIẾT BỊ  /  PICK PACK 1291").parent(&u.window).build(&mut u.summary)?;
        nwg::Label::builder().position((850,12)).size((260,40)).text("OTP • ------").font(Some(&u.otp_font)).parent(&u.window).build(&mut u.fleet_label)?;
        field!(username,"Tài khoản Inventory",20,82,175,None);field!(proof,"Mã xác thực quản trị",203,82,205,Some('●'));
        button!(login,"Đăng nhập",416,82,104);button!(logout,"Đăng xuất",528,82,104);
        button!(request_code,"OTP Email (login)",640,82,140);button!(sync,"Làm mới",982,82,128);
        field!(search,"Tìm theo Serial, MNV, tên nhân viên",20,134,345,None);
        button!(active_devices,"Đang mượn",373,134,106);button!(all_devices,"Tất cả PDA",487,134,106);
        nwg::Label::builder().position((20,176)).size((573,24)).text("PDA  •  SERIAL / MNV / NHÂN VIÊN").font(Some(&u.header_font)).parent(&u.window).build(&mut u.device_header)?;
        nwg::Label::builder().position((610,176)).size((500,24)).text("ỨNG DỤNG TRÊN PDA").font(Some(&u.header_font)).parent(&u.window).build(&mut u.app_header)?;
        nwg::ListBox::builder().position((20,210)).size((573,272)).collection(Vec::<String>::new()).parent(&u.window).build(&mut u.devices)?;
        nwg::ListBox::builder().position((610,210)).size((500,272)).collection(Vec::<String>::new()).parent(&u.window).build(&mut u.apps)?;
        nwg::Label::builder().position((20,490)).size((573,40)).text("Chọn một PDA để xem thông tin").parent(&u.window).build(&mut u.device_detail)?;
        button!(returned,"Trả PDA",20,538,120);button!(resolve,"Xử lý xung đột",148,538,156);
        button!(allow,"Bật APP",610,490,118);button!(deny,"Tắt APP",736,490,118);
        button!(global_allow,"Duyệt chung",862,490,120);button!(global_deny,"Khóa chung",990,490,120);
        button!(advanced,"Nghiệp vụ bổ sung",20,582,180);
        button!(history_btn,"Lịch sử",208,582,96);button!(older,"Trang cũ hơn",312,582,114);
        field!(employee,"Mã nhân viên",20,620,145,None);field!(limit,"Giới hạn",173,620,83,None);
        button!(lookup,"Xác minh",264,620,90);button!(limit_btn,"Lưu giới hạn",362,620,116);
        field!(challenge,"Mã yêu cầu OTP 16 số",610,538,216,None);button!(otp,"Khôi phục OTP",834,538,138);
        nwg::TextInput::builder().position((980,538)).size((130,28)).readonly(true).parent(&u.window).build(&mut u.output)?;
        field!(backup_path,"File sao lưu",610,582,212,None);field!(backup_pass,"Mật khẩu ≥12 ký tự",830,582,150,Some('●'));
        button!(backup,"Sao lưu",988,582,122);button!(restore,"Phục hồi",988,620,122);
        nwg::ListBox::builder().position((20,210)).size((1090,272)).collection(Vec::<String>::new()).parent(&u.window).build(&mut u.history)?;
        nwg::Label::builder().position((20,668)).size((1090,26)).text("Đang mở dữ liệu local").parent(&u.window).build(&mut u.status)?;
        nwg::Notice::builder().parent(&u.window).build(&mut u.notice)?;
        u.history.set_visible(false);u.active_only.set(true);
        u.set_advanced(false);
        Ok(Rc::new(u))
    }
    fn set_advanced(&self,show:bool){
        self.advanced_open.set(show);
        self.advanced.set_text(if show{"Thu gọn nghiệp vụ"}else{"Nghiệp vụ bổ sung"});
        self.employee.set_visible(show);self.limit.set_visible(show);self.lookup.set_visible(show);self.limit_btn.set_visible(show);
        self.challenge.set_visible(show);self.otp.set_visible(show);self.output.set_visible(show);
        self.backup_path.set_visible(show);self.backup_pass.set_visible(show);self.backup.set_visible(show);self.restore.set_visible(show);
        self.global_allow.set_visible(show);self.global_deny.set_visible(show);
    }
    fn show_history(&self,show:bool){
        self.history.set_visible(show);self.devices.set_visible(!show);self.apps.set_visible(!show);
        self.history_btn.set_text(if show{"Thiết bị"}else{"Lịch sử"});
    }
    fn selected(&self)->Option<Value>{self.devices.selection().and_then(|i|self.visible_rows.borrow().get(i).cloned())}
    fn filter_rows(&self){
        let key=self.selected().map(|v|string(&v,"device_key").to_owned()).unwrap_or_default();
        let query=self.search.text().trim().to_lowercase();
        let rows=self.rows.borrow();
        let active=rows.iter().filter(|r|!string(r,"session").is_empty()).count();
        self.summary.set_text(&format!("PICK PACK 1291  |  {} PDA đã kết nối  |  {} đang mượn",rows.len(),active));
        let visible:Vec<Value>=rows.iter().filter(|r|{
            (!self.active_only.get()||!string(r,"session").is_empty())&&
            (query.is_empty()||["serial","employee","full_name","model"].iter().any(|k|string(r,k).to_lowercase().contains(&query)))
        }).cloned().collect();
        let labels=visible.iter().map(|r|format!("{}  |  {}  |  {}{}",string(r,"serial"),
            if string(r,"employee").is_empty(){"Chưa mượn"}else{string(r,"employee")},string(r,"full_name"),
            if number(r,"return_pending")!=0{"  • CHỜ TRẢ"}else if !string(r,"conflict_session").is_empty(){"  • XUNG ĐỘT"}else{""})).collect();
        let index=visible.iter().position(|r|string(r,"device_key")==key);
        *self.visible_rows.borrow_mut()=visible;self.devices.set_collection(labels);self.devices.set_selection(index);self.selection_changed();
    }
    fn selected_app(&self)->Option<Value>{self.apps.selection().and_then(|i|self.app_rows.borrow().get(i).cloned())}
    fn selection_changed(&self){
        if let Some(row)=self.selected(){
            let apps=row.get("apps").and_then(Value::as_array).cloned().unwrap_or_default();
            let labels=apps.iter().map(|a|format!("[{}]  {}  |  v{}",match a.get("effective_allowed").and_then(Value::as_bool){Some(true)=>"BẬT",Some(false)=>"TẮT",None=>"CHƯA SYNC"},string(a,"label"),number(a,"version_code"))).collect();
            self.device_detail.set_text(&format!("Serial: {}   |   Model: {}\nMNV: {}  •  {}",string(&row,"serial"),string(&row,"model"),string(&row,"employee"),string(&row,"full_name")));
            *self.app_rows.borrow_mut()=apps;self.apps.set_collection(labels);
        }else{self.app_rows.borrow_mut().clear();self.apps.set_collection(Vec::new());self.device_detail.set_text("Chọn một PDA để xem thông tin");}
    }
    fn update(&self,u:Update){
        if u.tick_only{self.fleet_label.set_text(u.otp_display.as_deref().unwrap_or("OTP • Chưa đăng nhập"));return;}
        self.busy.set(false);self.status.set_text(&format!("{}  |  {}",u.status,if u.online{"Đã đăng nhập"}else{"Offline / chưa đăng nhập"}));
        self.policy_rev.set(u.policy_rev);
        if let Some(out)=u.output{self.output.set_text(&out);}
        if let Some(rows)=u.rows{
            *self.rows.borrow_mut()=rows;self.filter_rows();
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
    let fleet:FleetState=Arc::new(Mutex::new(None));
    let clock=fleet.clone();let otp_tx=out_tx.clone();let otp_notice=ui.notice.sender();
    thread::spawn(move||loop{
        let display=clock.lock().ok().and_then(|f|f.as_ref().and_then(FleetClock::display));
        if otp_tx.send(Update{status:String::new(),rows:None,history:None,output:None,online:false,policy_rev:0,otp_display:display,tick_only:true}).is_err(){break;}
        otp_notice.notice();thread::sleep(Duration::from_secs(1));
    });
    thread::spawn(move||worker(path,cmd_rx,out_tx,notice,fleet));
    let eui=ui.clone();let tx=cmd_tx.clone();
    let handler=nwg::full_bind_event_handler(&ui.window.handle,move|event,_,handle|{
        use nwg::Event as E;
        if event==E::OnWindowClose&&handle==eui.window.handle{let _=tx.send(Cmd::Exit);nwg::stop_thread_dispatch();return;}
        if event==E::OnNotice&&handle==eui.notice.handle{while let Ok(u)=out_rx.try_recv(){eui.update(u);}return;}
        if event==E::OnListBoxSelect&&handle==eui.devices.handle{eui.selection_changed();return;}
        if event==E::OnTextInput&&handle==eui.search.handle{eui.filter_rows();return;}
        if event!=E::OnButtonClick{return;}
        if handle==eui.advanced.handle{eui.set_advanced(!eui.advanced_open.get());return;}
        if handle==eui.active_devices.handle||handle==eui.all_devices.handle{eui.active_only.set(handle==eui.active_devices.handle);eui.show_history(false);eui.filter_rows();return;}
        if eui.busy.get(){return;}
        let device=eui.selected().map(|v|string(&v,"device_key").to_owned()).unwrap_or_default();let employee=eui.employee.text().trim().to_string();
        let command=if handle==eui.login.handle{let p=Zeroizing::new(eui.proof.text());eui.proof.set_text("");Some(Cmd::Login(eui.username.text(),p))}
        else if handle==eui.request_code.handle{Some(Cmd::RequestCode(eui.username.text()))}
        else if handle==eui.logout.handle{Some(Cmd::Logout)}
        else if handle==eui.sync.handle{Some(Cmd::Sync)}
        else if handle==eui.lookup.handle{Some(Cmd::Employee(employee))}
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
            eui.selected_app().filter(|_|!device.is_empty()).map(|a|Cmd::Policy(if handle==eui.global_allow.handle||handle==eui.global_deny.handle{String::new()}else{device},
                string(&a,"package_name").into(),string(&a,"cert_hash").into(),handle==eui.allow.handle||handle==eui.global_allow.handle,eui.policy_rev.get()))
        }
        else if handle==eui.history_btn.handle{
            if eui.history.visible(){eui.show_history(false);None}else{eui.show_history(true);eui.history_offset.set(0);Some(Cmd::History(0))}
        }
        else if handle==eui.older.handle{eui.show_history(true);let n=eui.history_offset.get().saturating_add(200);eui.history_offset.set(n);Some(Cmd::History(n))}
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
