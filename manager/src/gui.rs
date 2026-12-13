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
    Login(String,Zeroizing<String>),RequestCode(String),Logout,Sync,RefreshState,
    Otp(String,String),Policy(String,String,String,bool,i64),
    Approve(String,String),ResolveConflict(String,String,i64),Exit,
}
struct Update{
    status:String, rows:Option<Vec<Value>>,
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
struct Worker{store:Store,client_id:String,relay:Option<RelayClient>,policy_rev:i64,fleet:FleetState,pending:Vec<Value>,discovery_available:bool}
impl Worker{
    fn open(path:PathBuf,fleet:FleetState)->Result<Self,String>{
        let store=Store::open(path).map_err(|_|"Không mở được dữ liệu local")?;
        let id=match store.setting("manager_id").map_err(|_|"Lỗi SQLite")?{
            Some(x)=>String::from_utf8(x).map_err(|_|"Manager ID lỗi")?,
            None=>{let id=uuid::Uuid::new_v4().to_string();store.save_setting("manager_id",id.as_bytes()).map_err(|_|"Lỗi SQLite")?;id}
        };
        Ok(Self{store,client_id:id,relay:None,policy_rev:0,fleet,pending:Vec::new(),discovery_available:false})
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
        for item in &self.pending{let mut row=item.clone();row["pending"]=Value::Bool(true);all.push(row);}
        all.sort_by(|a,b|b.get("pending").is_some().cmp(&a.get("pending").is_some()).then_with(||string(a,"session").is_empty().cmp(&string(b,"session").is_empty())).then_with(||string(a,"serial").cmp(string(b,"serial"))));
        Ok(all)
    }
    fn sync(&mut self)->Result<(),String>{
        let relay=self.relay.as_ref().ok_or("Chưa đăng nhập")?;
        for _ in 0..50{
            let (more,rev)=relay.pull(&mut self.store).map_err(err)?;self.policy_rev=rev;
            if !more{
                match relay.pending_devices(){
                    Ok(p)=>{self.pending=p;self.discovery_available=true;}
                    Err(RelayError::Http(404))=>{self.pending.clear();self.discovery_available=false;}
                    Err(e)=>return Err(err(e))
                }
                return Ok(());
            }
        }
        Err("Còn dữ liệu đang chờ; đồng bộ tiếp".into())
    }
    fn action(&mut self,cmd:Cmd,out:&mut Update)->Result<String,String>{
        match cmd{
            Cmd::Login(name,proof)=>{
                self.relay=None;self.pending.clear();*self.fleet.lock().map_err(|_|"Lỗi OTP")?=None;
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
            Cmd::Logout=>{*self.fleet.lock().map_err(|_|"Lỗi OTP")?=None;self.pending.clear();if let Some(relay)=self.relay.take(){relay.logout();}out.rows=Some(Vec::new());Ok("Đã đăng xuất".into())}
            Cmd::Sync=>{self.sync()?;out.rows=Some(self.devices()?);let relay=self.relay()?;let fleet=relay.fleet_key().map_err(err)?;let next=FleetClock::from_reply(&fleet,relay.session_deadline())?;*self.fleet.lock().map_err(|_|"Lỗi OTP")?=Some(next);Ok("Đã đồng bộ".into())}
            Cmd::RefreshState=>{self.sync()?;out.rows=Some(self.devices()?);Ok("Đã làm mới trạng thái PDA".into())}
            Cmd::Approve(device,credential)=>{
                self.relay()?.approve_device(&device,&credential).map_err(err)?;
                self.sync()?;out.rows=Some(self.devices()?);Ok("Đã duyệt thiết bị; PDA tự đồng bộ OTP".into())
            }
            Cmd::Otp(device,challenge)=>{
                if !self.relay.as_ref().is_some_and(|r|r.session_valid()){return Err("Cần đăng nhập quản trị".into());}
                let fleet=self.fleet.lock().map_err(|_|"Lỗi OTP")?;
                let key=fleet.as_ref().ok_or("Chưa đồng bộ khóa OTP")?;
                let response=admin_recovery(&key.key,&device,&challenge).map_err(|_|"Mã yêu cầu không hợp lệ")?;
                out.output=Some(response);
                Ok("Mã khôi phục riêng cho PDA, không phụ thuộc giờ máy".into())
            }
            Cmd::Policy(device,pkg,cert,allow,rev)=>{
                let r=self.relay()?.set_policy(&device,&pkg,&cert,allow,rev).map_err(err)?;
                self.policy_rev=number(&r,"policy_rev");self.sync()?;out.rows=Some(self.devices()?);Ok("Đã gửi chính sách APP • chờ PDA đồng bộ".into())
            }
            Cmd::ResolveConflict(device,session,rev)=>{self.relay()?.resolve_conflict(&device,&session,rev).map_err(err)?;self.sync()?;out.rows=Some(self.devices()?);Ok("Đã yêu cầu hủy phiên xung đột; chờ PDA xác nhận".into())}
            Cmd::Exit=>Ok(String::new()),
        }
    }
}
fn worker(path:PathBuf,rx:mpsc::Receiver<Cmd>,tx:mpsc::Sender<Update>,notice:nwg::NoticeSender,fleet:FleetState){
    let mut worker=match Worker::open(path,fleet.clone()){
        Ok(w)=>w,Err(e)=>{let _=tx.send(Update{status:e,rows:None,output:None,online:false,policy_rev:0,otp_display:None,tick_only:false});notice.notice();return;}
    };
    let _=tx.send(Update{status:"Chưa đăng nhập".into(),rows:Some(Vec::new()),output:None,online:false,policy_rev:0,otp_display:None,tick_only:false});notice.notice();
    let mut last_sync=Instant::now();let mut last_key=Instant::now();
    loop{
        let cmd=match rx.recv_timeout(Duration::from_secs(1)){
            Ok(Cmd::Exit)|Err(mpsc::RecvTimeoutError::Disconnected)=>break,
            Ok(c)=>c,
            Err(mpsc::RecvTimeoutError::Timeout)=>{
                if !worker.relay.as_ref().is_some_and(|r|r.session_valid())||last_sync.elapsed()<Duration::from_secs(30){continue;}
                last_sync=Instant::now();
                if last_key.elapsed()>=Duration::from_secs(120){last_key=Instant::now();Cmd::Sync}else{Cmd::RefreshState}
            }
        };
        let mut u=Update{status:String::new(),rows:None,output:None,online:false,policy_rev:0,otp_display:None,tick_only:false};
        u.status=match worker.action(cmd,&mut u){Ok(s)=>s,Err(e)=>e};
        u.online=worker.relay.as_ref().is_some_and(|r|r.session_valid());u.policy_rev=worker.policy_rev;
        if u.online&&!worker.discovery_available{u.status.push_str(" | Relay chưa hỗ trợ tự đăng ký.");}
        if !u.online{u.rows=Some(Vec::new());}
        if tx.send(u).is_err(){break;}notice.notice();
    }
    if let Ok(mut f)=fleet.lock(){*f=None;}
}

#[derive(Default)]
struct Ui{
    window:nwg::Window,notice:nwg::Notice,header:nwg::Label,summary:nwg::Label,status:nwg::Label,
    otp_title:nwg::Label,fleet_label:nwg::Label,device_header:nwg::Label,app_header:nwg::Label,device_detail:nwg::Label,
    username:nwg::TextInput,proof:nwg::TextInput,search:nwg::TextInput,challenge:nwg::TextInput,output:nwg::TextInput,
    login:nwg::Button,logout:nwg::Button,request_code:nwg::Button,sync:nwg::Button,
    filter:nwg::Button,approve:nwg::Button,toggle:nwg::Button,global:nwg::Button,recovery:nwg::Button,otp:nwg::Button,resolve:nwg::Button,
    devices:nwg::ListView,apps:nwg::ListView,
    rows:RefCell<Vec<Value>>,visible_rows:RefCell<Vec<Value>>,app_rows:RefCell<Vec<Value>>,
    active_only:Cell<bool>,recover_open:Cell<bool>,online:Cell<bool>,busy:Cell<bool>,rebuilding:Cell<bool>,policy_rev:Cell<i64>,
    otp_font:nwg::Font,header_font:nwg::Font,section_font:nwg::Font,
}
fn pending(v:&Value)->bool{v.get("pending").and_then(Value::as_bool)==Some(true)}
fn identity(v:&Value)->String{format!("{}:{}",string(v,"device_key"),string(v,"credential_hash"))}
fn fingerprint(v:&Value)->String{string(v,"credential_hash").chars().take(12).collect::<String>().to_uppercase()}
fn col(v:&nwg::ListView,text:&str,width:i32){v.insert_column(nwg::InsertListViewColumn{index:None,fmt:None,width:Some(width),text:Some(text.into())});}
impl Ui{
    fn build()->Result<Rc<Self>,nwg::NwgError>{
        let mut u=Self::default();
        nwg::Window::builder().size((1080,600)).position((40,40)).title("SUPRA | PDA Manager").build(&mut u.window)?;
        nwg::Font::builder().family("Segoe UI").size(36).weight(700).build(&mut u.otp_font)?;
        nwg::Font::builder().family("Segoe UI").size(25).weight(600).build(&mut u.header_font)?;
        nwg::Font::builder().family("Segoe UI").size(18).weight(600).build(&mut u.section_font)?;
        macro_rules! field{($id:ident,$hint:expr,$x:expr,$y:expr,$w:expr,$password:expr)=>{
            nwg::TextInput::builder().position(($x,$y)).size(($w,32)).placeholder_text(Some($hint)).password($password).parent(&u.window).build(&mut u.$id)?;
        }}
        macro_rules! button{($id:ident,$label:expr,$x:expr,$y:expr,$w:expr)=>{
            nwg::Button::builder().position(($x,$y)).size(($w,32)).text($label).parent(&u.window).build(&mut u.$id)?;
        }}
        macro_rules! label{($id:ident,$text:expr,$x:expr,$y:expr,$w:expr,$h:expr,$font:expr)=>{
            nwg::Label::builder().position(($x,$y)).size(($w,$h)).text($text).font($font).parent(&u.window).build(&mut u.$id)?;
        }}
        label!(header,"SUPRA  /  PDA Manager",22,16,690,36,Some(&u.header_font));
        label!(summary,"Pick Pack 1291  ·  Chưa đăng nhập",22,58,720,24,None);
        label!(otp_title,"OTP QUẢN TRỊ · 30 GIÂY",780,12,270,24,Some(&u.section_font));
        label!(fleet_label,"------",780,39,270,48,Some(&u.otp_font));
        field!(username,"Tài khoản",22,96,150,None);field!(proof,"Mã xác thực",182,96,178,Some('●'));
        button!(login,"Đăng nhập",370,96,110);button!(request_code,"Gửi mã email",490,96,132);
        button!(logout,"Đăng xuất",794,96,114);button!(sync,"Làm mới",918,96,136);
        field!(search,"Tìm Serial, MNV, họ tên",22,96,420,None);
        button!(filter,"Có MNV",452,96,156);
        label!(device_header,"THIẾT BỊ",22,146,560,28,Some(&u.section_font));
        label!(app_header,"ỨNG DỤNG",616,146,438,28,Some(&u.section_font));
        let flags=nwg::ListViewFlags::VISIBLE|nwg::ListViewFlags::TAB_STOP|nwg::ListViewFlags::SINGLE_SELECTION|nwg::ListViewFlags::ALWAYS_SHOW_SELECTION;
        let ex=nwg::ListViewExFlags::FULL_ROW_SELECT;
        nwg::ListView::builder().position((22,180)).size((578,292)).list_style(nwg::ListViewStyle::Detailed).flags(flags).ex_flags(ex).double_buffer(true).background_color([255,255,255]).text_color([30,49,65]).parent(&u.window).build(&mut u.devices)?;
        nwg::ListView::builder().position((616,180)).size((438,292)).list_style(nwg::ListViewStyle::Detailed).flags(flags).ex_flags(ex).double_buffer(true).background_color([255,255,255]).text_color([30,49,65]).parent(&u.window).build(&mut u.apps)?;
        for (name,width) in [("Serial / ID",185),("MNV",90),("Nhân viên",174),("Trạng thái",110)]{col(&u.devices,name,width);}
        for (name,width) in [("Ứng dụng",226),("Phiên bản",80),("Quyền",108)]{col(&u.apps,name,width);}
        label!(device_detail,"Chọn PDA để xem thông tin",22,480,578,46,None);
        button!(approve,"Duyệt PDA",22,530,138);button!(resolve,"Xử lý phiên",22,530,138);
        button!(recovery,"Khôi phục OTP",170,530,144);
        button!(toggle,"Bật ứng dụng",616,480,160);button!(global,"Áp dụng chung",788,480,170);
        field!(challenge,"Mã yêu cầu 16 số",616,524,186,None);button!(otp,"Sinh mã",812,524,100);
        nwg::TextInput::builder().position((922,524)).size((132,32)).readonly(true).parent(&u.window).build(&mut u.output)?;
        label!(status,"Chưa đăng nhập",22,570,1030,24,None);
        nwg::Notice::builder().parent(&u.window).build(&mut u.notice)?;
        u.active_only.set(true);
        u.apply_visibility();
        Ok(Rc::new(u))
    }
    fn apply_visibility(&self){
        let online=self.online.get();
        self.username.set_visible(!online);self.proof.set_visible(!online);self.login.set_visible(!online);self.request_code.set_visible(!online);
        self.search.set_visible(online);self.filter.set_visible(online);self.logout.set_visible(online);self.sync.set_visible(online);
        let selected=self.selected();
        let waiting=selected.as_ref().is_some_and(pending);
        let actual=selected.is_some()&&!waiting;
        self.approve.set_visible(online&&waiting);
        self.resolve.set_visible(online&&selected.as_ref().is_some_and(|r|!waiting&&!string(r,"conflict_session").is_empty()));
        self.recovery.set_visible(online&&actual);
        self.toggle.set_visible(online&&actual);self.global.set_visible(online&&actual);
        let recover=online&&actual&&self.recover_open.get();
        self.challenge.set_visible(recover);self.otp.set_visible(recover);self.output.set_visible(recover);
        let can=online&&actual&&self.selected_app().and_then(|a|a.get("effective_allowed").and_then(Value::as_bool)).is_some();
        self.toggle.set_enabled(can&&!self.busy.get());self.global.set_enabled(can&&!self.busy.get());
    }
    fn selected(&self)->Option<Value>{self.devices.selected_item().and_then(|i|self.visible_rows.borrow().get(i).cloned())}
    fn selected_app(&self)->Option<Value>{self.apps.selected_item().and_then(|i|self.app_rows.borrow().get(i).cloned())}
    fn filter_rows(&self){
        let key=self.selected().map(|v|identity(&v)).unwrap_or_default();
        let query=self.search.text().trim().to_lowercase();
        let rows=self.rows.borrow();
        let enrolled=rows.iter().filter(|r|!pending(r)).count();
        let active=rows.iter().filter(|r|!string(r,"session").is_empty()).count();
        let waiting=rows.iter().filter(|r|pending(r)).count();
        self.summary.set_text(&format!("Pick Pack 1291    •    {} PDA    |    {} có MNV    |    {} chờ duyệt",enrolled,active,waiting));
        let visible:Vec<Value>=rows.iter().filter(|r|{
            (!self.active_only.get()||pending(r)||!string(r,"session").is_empty())&&
            (query.is_empty()||["serial","employee","full_name","model"].iter().any(|k|string(r,k).to_lowercase().contains(&query)))
        }).cloned().collect();
        drop(rows);
        let index=visible.iter().position(|r|identity(r)==key);
        if *self.visible_rows.borrow()!=visible{
            self.rebuilding.set(true);self.devices.set_redraw(false);self.devices.clear();
            for r in &visible{
                let status=if pending(r){"Chờ duyệt"}else if !string(r,"conflict_session").is_empty(){"Xung đột"}else if number(r,"return_pending")!=0{"Chờ trả"}else if string(r,"session").is_empty(){"Chưa có MNV"}else{"Đang dùng"};
                self.devices.insert_items_row(None,&[string(r,"serial"),string(r,"employee"),string(r,"full_name"),status]);
            }
            *self.visible_rows.borrow_mut()=visible;
            if let Some(i)=index{self.devices.select_item(i,true);}
            self.devices.set_redraw(true);self.devices.invalidate();self.rebuilding.set(false);
        }
        self.selection_changed();
    }
    fn selection_changed(&self){
        let old=self.selected_app().map(|a|string(&a,"package_name").to_owned()).unwrap_or_default();
        let selected=self.selected();
        let mut apps=Vec::new();
        if let Some(row)=selected{
            if pending(&row){
                self.device_detail.set_text(&format!("{}  •  {}\nĐối chiếu mã trên PDA: {}",string(&row,"serial"),string(&row,"model"),fingerprint(&row)));
            }else{
                apps=row.get("apps").and_then(Value::as_array).cloned().unwrap_or_default();
                let target=self.policy_rev.get();
                let rev=|k|row.get(k).and_then(Value::as_i64).unwrap_or(-1);
                let status=if rev("policy_applied_rev")>=target&&target>=0{"Đã áp dụng"}else if rev("policy_received_rev")>=target&&target>=0{"Đã nhận"}else if rev("policy_sent_rev")>=target&&target>=0{"Đã gửi"}else{"Chờ đồng bộ"};
                self.device_detail.set_text(&format!("{}  •  {}\n{}  |  APP: {}",string(&row,"serial"),string(&row,"model"),string(&row,"full_name"),status));
            }
        }else{self.device_detail.set_text(if self.online.get(){"Chọn PDA để xem ứng dụng. PDA mới tự xuất hiện khi có mạng."}else{"Đăng nhập để quản lý PDA."});}
        if *self.app_rows.borrow()!=apps{
            self.rebuilding.set(true);self.apps.set_redraw(false);self.apps.clear();
            let index=apps.iter().position(|a|string(a,"package_name")==old);
            for a in &apps{
                let version=number(a,"version_code").to_string();
                let state=match a.get("effective_allowed").and_then(Value::as_bool){Some(true)=>"Bật",Some(false)=>"Tắt",None=>"Chờ sync"};
                self.apps.insert_items_row(None,&[string(a,"label"),version.as_str(),state]);
            }
            *self.app_rows.borrow_mut()=apps;
            if let Some(i)=index{self.apps.select_item(i,true);}
            self.apps.set_redraw(true);self.apps.invalidate();self.rebuilding.set(false);
        }
        self.app_changed();
    }
    fn app_changed(&self){
        let allowed=self.selected_app().and_then(|a|a.get("effective_allowed").and_then(Value::as_bool));
        self.toggle.set_text(if allowed==Some(true){"Tắt ứng dụng"}else{"Bật ứng dụng"});
        self.apply_visibility();
    }
    fn update(&self,u:Update){
        if u.tick_only{self.fleet_label.set_text(u.otp_display.as_deref().unwrap_or("------"));return;}
        self.busy.set(false);self.online.set(u.online);self.status.set_text(&u.status);self.policy_rev.set(u.policy_rev);
        if let Some(out)=u.output{self.output.set_text(&out);}
        if let Some(rows)=u.rows{*self.rows.borrow_mut()=rows;self.filter_rows();}
        self.apply_visibility();
    }
}
pub fn run()->Result<(),String>{
    nwg::init().map_err(|_|"Không khởi tạo được Win32 GUI")?;
    let mut font=nwg::Font::default();
    nwg::Font::builder().family("Segoe UI").size(16).build(&mut font).map_err(|_|"Không khởi tạo font")?;
    nwg::Font::set_global_default(Some(font));
    let ui=Ui::build().map_err(|_|"Không khởi tạo được giao diện")?;
    let (cmd_tx,cmd_rx)=mpsc::channel();let (out_tx,out_rx)=mpsc::channel();
    let path=data_path()?;let notice=ui.notice.sender();
    let fleet:FleetState=Arc::new(Mutex::new(None));
    let clock=fleet.clone();let otp_tx=out_tx.clone();let otp_notice=ui.notice.sender();
    thread::spawn(move||loop{
        let display=clock.lock().ok().and_then(|f|f.as_ref().and_then(FleetClock::display));
        if otp_tx.send(Update{status:String::new(),rows:None,output:None,online:false,policy_rev:0,otp_display:display,tick_only:true}).is_err(){break;}
        otp_notice.notice();thread::sleep(Duration::from_secs(1));
    });
    thread::spawn(move||worker(path,cmd_rx,out_tx,notice,fleet));
    let eui=ui.clone();let tx=cmd_tx.clone();
    let handler=nwg::full_bind_event_handler(&ui.window.handle,move|event,_,handle|{
        use nwg::Event as E;
        if event==E::OnWindowClose&&handle==eui.window.handle{let _=tx.send(Cmd::Exit);nwg::stop_thread_dispatch();return;}
        if event==E::OnNotice&&handle==eui.notice.handle{while let Ok(u)=out_rx.try_recv(){eui.update(u);}return;}
        if eui.rebuilding.get(){return;}
        if event==E::OnListViewItemChanged&&handle==eui.devices.handle{eui.output.set_text("");eui.challenge.set_text("");eui.recover_open.set(false);eui.selection_changed();return;}
        if event==E::OnListViewItemChanged&&handle==eui.apps.handle{eui.app_changed();return;}
        if event==E::OnTextInput&&handle==eui.search.handle{eui.filter_rows();return;}
        if event!=E::OnButtonClick{return;}
        if handle==eui.filter.handle{let active=!eui.active_only.get();eui.active_only.set(active);eui.filter.set_text(if active{"Có MNV"}else{"Tất cả PDA"});eui.filter_rows();return;}
        if handle==eui.recovery.handle{eui.recover_open.set(!eui.recover_open.get());eui.apply_visibility();return;}
        if eui.busy.get(){return;}
        let selected=eui.selected();let device=selected.as_ref().map(|v|string(v,"device_key").to_owned()).unwrap_or_default();
        let confirm=|title:&str,message:&str|nwg::modal_message(&eui.window,&nwg::MessageParams{title,content:message,buttons:nwg::MessageButtons::YesNo,icons:nwg::MessageIcons::Warning})==nwg::MessageChoice::Yes;
        let command=if handle==eui.login.handle{let p=Zeroizing::new(eui.proof.text());eui.proof.set_text("");Some(Cmd::Login(eui.username.text(),p))}
        else if handle==eui.request_code.handle{Some(Cmd::RequestCode(eui.username.text()))}
        else if handle==eui.logout.handle{Some(Cmd::Logout)}
        else if handle==eui.sync.handle{Some(Cmd::Sync)}
        else if !eui.online.get(){None}
        else if handle==eui.approve.handle{
            selected.as_ref().filter(|r|pending(r)).and_then(|r|{
                let msg=format!("Xác nhận thiết bị {} có mã {} đúng với màn hình PDA?",string(r,"serial"),fingerprint(r));
                if confirm("Duyệt thiết bị",&msg){Some(Cmd::Approve(device.clone(),string(r,"credential_hash").into()))}else{None}
            })
        }
        else if handle==eui.otp.handle{selected.as_ref().filter(|r|!pending(r)).map(|_|Cmd::Otp(device.clone(),eui.challenge.text().trim().to_string()))}
        else if handle==eui.resolve.handle{
            selected.as_ref().filter(|r|!pending(r)&&!string(r,"conflict_session").is_empty()).and_then(|r|{
                if confirm("Xử lý phiên","Hủy phiên nhân viên chưa được service chấp nhận?"){Some(Cmd::ResolveConflict(device.clone(),string(r,"conflict_session").into(),number(r,"state_rev")))}else{None}
            })
        }
        else if handle==eui.toggle.handle||handle==eui.global.handle{
            selected.as_ref().filter(|r|!pending(r)).and_then(|_|eui.selected_app()).and_then(|a|{
                let allow=!a.get("effective_allowed").and_then(Value::as_bool)?;
                let global=handle==eui.global.handle;
                if global&&!confirm("Chính sách chung",&format!("{} {} trên toàn bộ PDA? Ngoại lệ riêng từng máy vẫn ưu tiên.",if allow{"Bật"}else{"Tắt"},string(&a,"label"))){return None;}
                Some(Cmd::Policy(if global{String::new()}else{device.clone()},string(&a,"package_name").into(),string(&a,"cert_hash").into(),allow,eui.policy_rev.get()))
            })
        }else{None};
        if let Some(c)=command{eui.output.set_text("");eui.busy.set(true);eui.status.set_text("Đang xử lý…");eui.apply_visibility();if tx.send(c).is_err(){eui.busy.set(false);eui.status.set_text("Không kết nối được luồng xử lý");eui.apply_visibility();}}
    });
    nwg::dispatch_thread_events();nwg::unbind_event_handler(&handler);let _=cmd_tx.send(Cmd::Exit);Ok(())
}
pub fn self_test()->Result<(),String>{
    let s=Store::open(":memory:").map_err(|_|"SQLite")?;
    let v=Vault::create(&s,"synthetic-test-password")?;
    let d="a".repeat(64);let material=[21u8;64];v.save_device(&s,&d,&material)?;
    if *Vault::unlock(&s,"synthetic-test-password")?.device(&s,&d)?!=material{return Err("Vault roundtrip".into());}
    if Vault::unlock(&s,"wrong-test-password").is_ok(){return Err("Vault proof".into());}
    nwg::init().map_err(|_|"Win32 init")?;
    let ui=Ui::build().map_err(|_|"Win32 dashboard build")?;
    ui.online.set(true);
    *ui.rows.borrow_mut()=vec![serde_json::json!({"device_key":"a".repeat(64),"serial":"SYNTHETIC","session":"test","employee":"NV001","full_name":"Test","apps":[{"package_name":"test.app","label":"Test","version_code":1,"effective_allowed":true}]})];
    ui.filter_rows();
    if ui.devices.len()!=1||ui.devices.column_len()!=4{return Err("Device table".into());}
    ui.devices.select_item(0,true);ui.selection_changed();
    if ui.apps.len()!=1||ui.apps.column_len()!=3{return Err("App table".into());}
    Ok(())
}
