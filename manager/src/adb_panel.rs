//! Local, explicitly selected ADB transports only. Relay/OTA is a separate capability.
use eframe::egui;
use supra_pda_manager_core::adb_engine::{Engine,Device,ApkInfo,InstallResult,valid_debug_address,valid_pair_code};
use zeroize::{Zeroize,Zeroizing};
use std::{collections::BTreeSet,path::PathBuf,sync::{mpsc,Arc,atomic::{AtomicBool,Ordering}},thread};
use sha2::{Sha256,Digest};
use std::io::Read;

#[derive(Clone)]
struct Input{adb:PathBuf,aapt:PathBuf,apk:PathBuf}
#[derive(Clone)]
struct Preview{input:Input,info:ApkInfo,digest:[u8;32],devices:Vec<Device>}
enum Event{Scanned(Result<Preview,String>),Connection(Result<String,String>),Row(String,String),Done}
fn digest(path:&std::path::Path)->Result<[u8;32],String>{
    let mut f=std::fs::File::open(path).map_err(|e|e.to_string())?;
    let mut h=Sha256::new();let mut b=[0u8;65536];
    loop{let n=f.read(&mut b).map_err(|e|e.to_string())?;if n==0{break}h.update(&b[..n]);}
    Ok(h.finalize().into())
}
fn targets(p:&Preview,selected:&BTreeSet<String>)->Vec<String>{
    p.devices.iter().filter(|d|d.state=="device"&&selected.contains(&d.serial)).map(|d|d.serial.clone()).collect()
}
#[derive(Default)]
pub(super) struct Panel{
    pub open:bool,
    adb:String,aapt:String,apk:String,pair_addr:String,pair_code:String,connect_addr:String,preview:Option<Preview>,selected:BTreeSet<String>,
    setup:bool,keyboard:String,optimize:bool,battery:bool,restore:String,business:String,
    rx:Option<mpsc::Receiver<Event>>,cancel:Option<Arc<AtomicBool>>,rows:Vec<(String,String)>,status:String,confirm:bool,
}
impl Drop for Panel{fn drop(&mut self){self.stop();self.pair_code.zeroize();}}
impl Panel{
    pub fn busy(&self)->bool{self.rx.is_some()}
    pub fn stop(&self){if let Some(flag)=&self.cancel{flag.store(true,Ordering::Relaxed);}}
    fn invalidate(&mut self){self.preview=None;self.selected.clear();self.confirm=false;}
    fn poll(&mut self){
        let mut messages=Vec::new();let mut disconnected=false;
        if let Some(rx)=&self.rx{loop{match rx.try_recv(){Ok(e)=>messages.push(e),Err(mpsc::TryRecvError::Empty)=>break,Err(mpsc::TryRecvError::Disconnected)=>{disconnected=true;break}}}}
        let mut finished=false;
        for event in messages{match event{
            Event::Scanned(Ok(p))=>{self.preview=Some(p);self.status="Đã kiểm tra APK và danh sách ADB".into();finished=true;}
            Event::Scanned(Err(e))=>{self.status=e;finished=true;}
            Event::Connection(result)=>{self.status=result.unwrap_or_else(|e|e);finished=true;}
            Event::Row(serial,state)=>self.rows.push((serial,state)),
            Event::Done=>{self.status="Đã kết thúc lượt cài; xem kết quả từng PDA".into();finished=true;}
        }}
        if disconnected&&!finished{self.status="Luồng ADB kết thúc bất thường; kết quả chưa xác nhận".into();}
        if finished||disconnected{self.rx=None;self.cancel=None;self.confirm=false;}
    }
    fn wireless(&mut self,ctx:egui::Context,pair:bool){
        if self.busy(){return}
        let address=if pair{self.pair_addr.trim()}else{self.connect_addr.trim()}.to_owned();
        let code=Zeroizing::new(std::mem::take(&mut self.pair_code));
        let adb=PathBuf::from(self.adb.trim());
        self.invalidate();self.status="Đang xử lý kết nối ADB…".into();
        let (tx,rx)=mpsc::channel();self.rx=Some(rx);
        thread::spawn(move||{
            let result=if pair{Engine::pair(&adb,&address,&code).map(|_|"Đã ghép nối. Nhập IP:cổng CONNECT trên màn hình Wireless debugging chính.".into())}
                else{Engine::connect(&adb,&address).map(|_|"Đã xác nhận ADB online. Quét lại danh sách PDA trước khi cài.".into())};
            let _=tx.send(Event::Connection(result));ctx.request_repaint();
        });
    }
    fn scan(&mut self,ctx:egui::Context){
        self.invalidate();self.rows.clear();self.status="Đang kiểm tra...".into();
        let input=Input{adb:self.adb.trim().into(),aapt:self.aapt.trim().into(),apk:self.apk.trim().into()};
        let (tx,rx)=mpsc::channel();self.rx=Some(rx);
        thread::spawn(move||{
            let result=(||{let e=Engine::new(input.adb.clone(),input.aapt.clone())?;let hash=digest(&input.apk)?;let info=e.inspect_apk(&input.apk)?;let devices=e.devices()?;if digest(&input.apk)?!=hash{return Err("APK đã thay đổi".into())}Ok(Preview{input,info,digest:hash,devices})})();
            let _=tx.send(Event::Scanned(result));ctx.request_repaint();
        });
    }
    fn start(&mut self,ctx:egui::Context){
        let Some(p)=self.preview.clone()else{return};
        let ids=targets(&p,&self.selected);
        if ids.is_empty()||self.busy(){return}
        self.rows.clear();self.confirm=false;self.status="Đang cài APK...".into();
        let setup=self.setup;let keyboard=self.keyboard.trim().to_owned();let optimize=self.optimize;let battery=self.battery;
        let restore=PathBuf::from(self.restore.trim());let business:Vec<PathBuf>=self.business.lines().map(str::trim).filter(|s|!s.is_empty()).map(PathBuf::from).collect();
        let (tx,rx)=mpsc::channel();self.rx=Some(rx);
        let cancel=Arc::new(AtomicBool::new(false));self.cancel=Some(cancel.clone());
        thread::spawn(move||{
            let engine=Engine::new(p.input.adb.clone(),p.input.aapt.clone());
            for serial in ids{
                let result=if cancel.load(Ordering::Relaxed){"Đã dừng – chưa cài".into()}
                else if digest(&p.input.apk).ok()!=Some(p.digest){"Không cài – APK đã thay đổi hoặc không đọc được".into()}
                else{match &engine{
                    Err(e)=>format!("Lỗi ADB: {e}"),
                    Ok(e) if setup=>{
                        let run=(||->Result<String,String>{
                            if e.inspect_apk(&p.input.apk)?.package!="vn.supra.pdalauncher"{return Err("Chọn APK Launcher cho Setup".into())}
                            let mut business_packages=BTreeSet::new();
                            if optimize&&(!restore.is_absolute()||restore.is_dir()){return Err("Chọn đường dẫn tuyệt đối cho nhật ký phục hồi".into())}
                            for apk in &business{
                                let package=e.inspect_apk(apk)?.package;
                                if package=="vn.supra.pdalauncher"{return Err("Launcher phải cài cuối".into())}
                                if !business_packages.insert(package){return Err("APK nghiệp vụ trùng package".into())}
                            }
                            for apk in &business{
                                if cancel.load(Ordering::Relaxed){return Err("Đã dừng".into())}
                                match e.install(&serial,apk)?{InstallResult::Installed{..}|InstallResult::Skipped{..}=>{},InstallResult::Blocked{reason}|InstallResult::Failed{reason}=>return Err(reason)}
                            }
                            if cancel.load(Ordering::Relaxed){return Err("Đã dừng".into())}
                            Ok(e.setup_launcher(&serial,&p.input.apk,if keyboard.is_empty(){None}else{Some(keyboard.as_str())},optimize,battery,&restore,&business_packages)?.join("\n"))
                        })();run.unwrap_or_else(|e|format!("Setup chưa hoàn tất: {e}"))
                    }
                    Ok(e)=>match e.install(&serial,&p.input.apk){
                        Ok(InstallResult::Installed{version})=>format!("Đã cài, xác nhận versionCode {version}"),
                        Ok(InstallResult::Skipped{installed})=>format!("Bỏ qua – đang có versionCode {installed}"),
                        Ok(InstallResult::Blocked{reason})=>format!("Android chặn – kiểm tra trên PDA: {reason}"),
                        Ok(InstallResult::Failed{reason})|Err(reason)=>format!("Chưa thành công: {reason}"),
                    }
                }};
                let _=tx.send(Event::Row(serial,result));ctx.request_repaint();
            }
            let _=tx.send(Event::Done);ctx.request_repaint();
        });
    }
    fn restore_selected(&mut self,ctx:egui::Context){
        let Some(p)=self.preview.clone()else{return};let ids=targets(&p,&self.selected);
        if self.busy()||ids.is_empty(){return}
        let path=PathBuf::from(self.restore.trim());let (tx,rx)=mpsc::channel();self.rx=Some(rx);
        let cancel=Arc::new(AtomicBool::new(false));self.cancel=Some(cancel.clone());
        self.rows.clear();thread::spawn(move||{
            let e=Engine::new(p.input.adb,p.input.aapt);
            for id in ids{if cancel.load(Ordering::Relaxed){break;}let result=match &e{Ok(e)=>e.restore_optional(&id,&path).map(|x|x.join("\n")).unwrap_or_else(|e|e),Err(e)=>e.clone()};let _=tx.send(Event::Row(id,result));ctx.request_repaint();}
            let _=tx.send(Event::Done);ctx.request_repaint();
        });
    }
    pub fn show(&mut self,ctx:&egui::Context,allowed:bool){
        self.poll();
        if !allowed{self.stop();self.confirm=false;self.selected.clear();self.preview=None;self.pair_code.zeroize();}
        if !self.open{return}
        let mut open=self.open;
        egui::Window::new("SUPRA PDA Setup 1291").open(&mut open).default_width(850.0).min_width(640.0).default_height(650.0).vscroll(true).show(ctx,|ui|{
            let ready=allowed&&!self.busy();
            ui.spacing_mut().item_spacing=egui::vec2(8.0,8.0);
            ui.heading("SETUP PDA");
            ui.label("ADB trực tiếp • Chỉ thực thi trên thiết bị được chọn");
            ui.separator();
            ui.columns(2,|cols|{
                cols[0].group(|ui|{
                    ui.strong("01   CÔNG CỤ & APK");
                    let mut changed=false;
                    ui.add_enabled_ui(ready,|ui|{
                        for (label,value,hint) in [("ADB",&mut self.adb,"Đường dẫn adb.exe"),("AAPT",&mut self.aapt,"Đường dẫn aapt.exe"),("APK",&mut self.apk,"Đường dẫn APK")]{
                            ui.label(label);
                            changed|=ui.add(egui::TextEdit::singleline(value).hint_text(hint).desired_width(f32::INFINITY)).changed();
                        }
                    });
                    if changed{self.invalidate();}
                });
                cols[1].group(|ui|{
                    ui.strong("02   KẾT NỐI THIẾT BỊ");
                    ui.label("USB: cắm thiết bị đã cho phép USB debugging rồi kiểm tra danh sách.");
                    ui.separator();
                    ui.label("Wi-Fi • Ghép nối");
                    ui.add_enabled_ui(ready,|ui|{
                        ui.horizontal(|ui|{
                            let w=(ui.available_width()-100.0).max(90.0);
                            ui.add_sized([w,30.0],egui::TextEdit::singleline(&mut self.pair_addr).hint_text("IP:cổng PAIRING"));
                            ui.add_sized([80.0,30.0],egui::TextEdit::singleline(&mut self.pair_code).password(true).hint_text("Mã 6 số"));
                        });
                    });
                    if ui.add_enabled(ready&&valid_debug_address(self.pair_addr.trim())&&valid_pair_code(&self.pair_code),egui::Button::new("Ghép nối")).clicked(){self.wireless(ctx.clone(),true);}
                    ui.label("Wi-Fi • Kết nối (cổng khác với PAIRING)");
                    ui.add_enabled_ui(ready,|ui|{ui.add(egui::TextEdit::singleline(&mut self.connect_addr).hint_text("IP:cổng CONNECT").desired_width(f32::INFINITY));});
                    if ui.add_enabled(ready&&valid_debug_address(self.connect_addr.trim())&&(self.pair_addr.trim().is_empty()||self.pair_addr.trim()!=self.connect_addr.trim()),egui::Button::new("Kết nối")).clicked(){self.wireless(ctx.clone(),false);}
                });
            });
            ui.group(|ui|{
                ui.strong("03   CẤU HÌNH NGHIỆP VỤ");
                let mut changed=false;
                ui.add_enabled_ui(ready,|ui|{
                    ui.horizontal_wrapped(|ui|{
                        changed|=ui.selectable_value(&mut self.setup,false,"Cài APK").changed();
                        changed|=ui.selectable_value(&mut self.setup,true,"Setup PDA toàn diện").changed();
                    });
                    if self.setup{
                        ui.columns(2,|cols|{
                            cols[0].label("APK nghiệp vụ • Một đường dẫn tuyệt đối mỗi dòng");
                            changed|=cols[0].add(egui::TextEdit::multiline(&mut self.business).desired_rows(4).desired_width(f32::INFINITY)).changed();
                            cols[0].label("Launcher được cài cuối cùng.");
                            cols[1].label("IME component (tùy chọn)");
                            changed|=cols[1].add(egui::TextEdit::singleline(&mut self.keyboard).desired_width(f32::INFINITY)).changed();
                            changed|=cols[1].checkbox(&mut self.battery,"Miễn tối ưu pin cho Launcher").changed();
                            changed|=cols[1].checkbox(&mut self.optimize,"Tắt ứng dụng Google dư thừa theo allowlist").changed();
                            cols[1].label("Nhật ký phục hồi • Đường dẫn");
                            changed|=cols[1].add(egui::TextEdit::singleline(&mut self.restore).desired_width(f32::INFINITY)).changed();
                        });
                    }
                });
                if changed{self.confirm=false;}
            });
            ui.group(|ui|{
                ui.horizontal_wrapped(|ui|{
                    ui.strong("04   KIỂM TRA & THỰC THI");
                    if ui.add_enabled(ready&&!self.adb.trim().is_empty()&&!self.aapt.trim().is_empty()&&!self.apk.trim().is_empty(),egui::Button::new("Kiểm tra APK / PDA")).clicked(){self.scan(ctx.clone());}
                });
                if let Some(p)=self.preview.clone(){
                    ui.label(format!("{} • versionCode {}",p.info.package,p.info.version));
                    ui.add_enabled_ui(ready&&!self.confirm,|ui|{
                        ui.horizontal_wrapped(|ui|{
                            if ui.button("Chọn tất cả ADB online").clicked(){self.selected=p.devices.iter().filter(|d|d.state=="device").map(|d|d.serial.clone()).collect();}
                            if ui.button("Bỏ chọn").clicked(){self.selected.clear();}
                            ui.label(format!("Đã chọn: {}",targets(&p,&self.selected).len()));
                        });
                        egui::ScrollArea::vertical().id_salt("adb-targets").max_height(128.0).show(ui,|ui|{
                            egui::Grid::new("adb-devices-grid").num_columns(2).spacing([18.0,6.0]).striped(true).show(ui,|ui|{
                                ui.strong("Thiết bị ADB");ui.strong("Trạng thái");ui.end_row();
                                for d in &p.devices{
                                    let mut checked=self.selected.contains(&d.serial);
                                    if ui.add_enabled(d.state=="device",egui::Checkbox::new(&mut checked,&d.serial)).changed(){if checked{self.selected.insert(d.serial.clone());}else{self.selected.remove(&d.serial);}}
                                    ui.label(&d.state);ui.end_row();
                                }
                            });
                        });
                    });
                    let n=targets(&p,&self.selected).len();
                    ui.horizontal_wrapped(|ui|{
                        if self.setup&&ui.add_enabled(ready&&n>0&&!self.restore.trim().is_empty(),egui::Button::new("Khôi phục Google apps đã tắt")).clicked(){self.restore_selected(ctx.clone());}
                        if self.confirm{
                            ui.label(format!("Xác nhận {} trên {} PDA đã chọn?",p.info.package,n));
                            if ui.add_enabled(ready&&n>0&&(!self.setup||!self.optimize||!self.restore.trim().is_empty()),egui::Button::new("Xác nhận cài / Setup")).clicked(){self.start(ctx.clone());}
                            if ui.button("Hủy").clicked(){self.confirm=false;}
                        }else if ui.add_enabled(ready&&n>0,egui::Button::new(format!("{} ({n} PDA)",if self.setup{"Setup PDA"}else{"Cài APK"}))).clicked(){self.confirm=true;}
                    });
                }else{ui.label("Chưa có danh sách thiết bị đã kiểm tra.");}
            });
            ui.group(|ui|{
                ui.horizontal_wrapped(|ui|{
                    ui.strong("05   TIẾN TRÌNH & KẾT QUẢ");
                    if self.busy(){ui.spinner();if ui.button("Dừng sau thao tác hiện tại").clicked(){self.stop();}}
                    if !self.rows.is_empty()&&ui.button("Sao chép kết quả").clicked(){
                        let report=self.rows.iter().map(|(serial,state)|format!("{serial}: {state}")).collect::<Vec<_>>().join("\n");
                        ctx.copy_text(report);
                    }
                });
                ui.label(if self.status.is_empty(){"Đang chờ thao tác".to_owned()}else{self.status.clone()});
                egui::ScrollArea::vertical().id_salt("adb-results").max_height(160.0).show(ui,|ui|{
                    for (serial,state) in &self.rows{ui.strong(serial);ui.label(state);ui.separator();}
                });
            });
        });
        self.open=open;
        if !open{self.stop();self.confirm=false;self.pair_code.zeroize();}
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn only_explicitly_selected_online_transports(){
        let p=Preview{input:Input{adb:"a".into(),aapt:"b".into(),apk:"c".into()},info:ApkInfo{package:"vn.test".into(),version:1},digest:[0;32],devices:vec![Device{serial:"A".into(),state:"device".into()},Device{serial:"B".into(),state:"unauthorized".into()},Device{serial:"C".into(),state:"device".into()}]};
        assert_eq!(targets(&p,&["A".into(),"B".into(),"missing".into()].into_iter().collect()),vec!["A".to_owned()]);
    }
}
