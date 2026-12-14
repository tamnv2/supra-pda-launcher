//! Per-user Windows integration. No service, elevation or scheduled task.
use tray_icon::{TrayIcon,TrayIconBuilder,Icon,TrayIconEvent,MouseButton,menu::{Menu,MenuItem,MenuEvent}};
use std::{sync::mpsc,thread};
use windows_sys::Win32::{Foundation::{HANDLE,HWND,CloseHandle,GetLastError,ERROR_ALREADY_EXISTS},System::Threading::{CreateMutexW,CreateEventW,OpenEventW,SetEvent,WaitForMultipleObjects},UI::WindowsAndMessaging::{FindWindowW,ShowWindowAsync,SetForegroundWindow,IsIconic,IsWindow,IsWindowVisible,SendMessageTimeoutW,SMTO_ABORTIFHUNG,SMTO_BLOCK,WM_NULL,SW_RESTORE,SW_SHOW}};
const TITLE:&str="SUPRA PDA Manager | Pick Pack 1291";
const NAME:&str="SUPRA PDA Manager";
fn wide(s:&str)->Vec<u16>{s.encode_utf16().chain(std::iter::once(0)).collect()}
pub struct SingleInstance(HANDLE,HANDLE);
const SHOW_EVENT:&str="Local\\SUPRA_PDA_MANAGER_SHOW_1291";
impl SingleInstance{
    pub fn acquire()->Result<Option<Self>,String>{unsafe{
        let mutex=CreateMutexW(std::ptr::null(),0,wide("Local\\SUPRA_PDA_MANAGER_1291").as_ptr());
        if mutex.is_null(){return Err("Không tạo được khóa phiên Windows".into());}
        if GetLastError()==ERROR_ALREADY_EXISTS{
            CloseHandle(mutex);
            // The first instance may still be initializing its named event.
            for _ in 0..40{
                let event=OpenEventW(0x0002,0,wide(SHOW_EVENT).as_ptr());
                if !event.is_null(){
                    let sent=SetEvent(event)!=0;CloseHandle(event);
                    if sent{
                        // Also restore the native HWND, independent of an egui paint.
                        let hwnd=FindWindowW(std::ptr::null(),wide(TITLE).as_ptr());
                        reveal(hwnd as usize);
                        return if wait_for_visible_manager(){Ok(None)}else{Err("Manager đang chạy nhưng cửa sổ không phản hồi. Không tạo tiến trình thứ hai để tránh xung đột dữ liệu.".into())};
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            let hwnd=FindWindowW(std::ptr::null(),wide(TITLE).as_ptr());
            if reveal(hwnd as usize)&&wait_for_visible_manager(){return Ok(None);}
            return Err("Manager đang chạy nhưng chưa nhận được yêu cầu mở cửa sổ. Thử lại; không khởi tạo phiên trùng.".into());
        }
        let event=CreateEventW(std::ptr::null(),0,0,wide(SHOW_EVENT).as_ptr());
        if event.is_null(){CloseHandle(mutex);return Err("Không tạo được sự kiện mở Manager".into());}
        Ok(Some(Self(mutex,event)))
    }}
}
impl Drop for SingleInstance{fn drop(&mut self){unsafe{CloseHandle(self.1);CloseHandle(self.0);}}}
fn run_key()->Result<winreg::RegKey,String>{
    use winreg::{RegKey,enums::*};
    RegKey::predef(HKEY_CURRENT_USER).create_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Run").map(|x|x.0).map_err(|_|"Windows không cho phép cấu hình Startup".into())
}
pub fn startup_enabled()->Result<bool,String>{
    use winreg::{RegKey,enums::*};
    let cfg=RegKey::predef(HKEY_CURRENT_USER).create_subkey("Software\\SUPRA\\PDA Manager").map_err(|_|"Không đọc được cài đặt Startup")?.0;
    let enabled=cfg.get_value::<u32,_>("Startup").unwrap_or(1)!=0;
    set_startup(enabled)?;Ok(enabled)
}
pub fn set_startup(on:bool)->Result<(),String>{
    use winreg::{RegKey,enums::*};
    let key=run_key()?;
    let cfg=RegKey::predef(HKEY_CURRENT_USER).create_subkey("Software\\SUPRA\\PDA Manager").map_err(|_|"Không mở được cài đặt Startup")?.0;
    if on{
        let exe=std::env::current_exe().map_err(|_|"Không xác định được vị trí EXE")?;
        let command=format!("\"{}\" --background",exe.display());
        key.set_value(NAME,&command).map_err(|_|"Không lưu được Startup".to_string())?;cfg.set_value("Startup",&1u32).map_err(|_|"Không lưu được tùy chọn".into())
    }else{
        if key.get_value::<String,_>(NAME).is_ok(){key.delete_value(NAME).map_err(|_|"Không tắt được Startup".to_string())?;}cfg.set_value("Startup",&0u32).map_err(|_|"Không lưu được tùy chọn".into())
    }
}
// Only the duplicate launcher waits here, not the primary UI or sync worker.
fn wait_for_visible_manager()->bool{
    let deadline=std::time::Instant::now()+std::time::Duration::from_secs(5);
    while std::time::Instant::now()<deadline{
        unsafe{
            let hwnd=FindWindowW(std::ptr::null(),wide(TITLE).as_ptr());
            if !hwnd.is_null()&&IsWindowVisible(hwnd)!=0&&IsIconic(hwnd)==0{
                let mut result=0usize;
                if SendMessageTimeoutW(hwnd,WM_NULL,0,0,SMTO_ABORTIFHUNG|SMTO_BLOCK,500,&mut result)!=0{return true;}
            }
        }
        thread::sleep(std::time::Duration::from_millis(100));
    }
    false
}
/// Native visibility is independent of WGPU/egui paint scheduling.
/// Keep the HWND as an integer when crossing threads; never own/destroy it.
pub fn reveal(window:usize)->bool{unsafe{
    let hwnd=window as HWND;
    if hwnd.is_null()||IsWindow(hwnd)==0{return false;}
    ShowWindowAsync(hwnd,if IsIconic(hwnd)!=0{SW_RESTORE}else{SW_SHOW});
    SetForegroundWindow(hwnd);
    true
}}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Action{Show,Exit}
#[derive(Clone)]
struct Wake{window:usize,ctx:eframe::egui::Context,tx:mpsc::Sender<Action>}
impl Wake{
    fn dispatch(&self,action:Action){
        // Queue first so a restored window cannot render before its intent exists.
        if self.tx.send(action).is_ok(){
            reveal(self.window);
            self.ctx.request_repaint();
        }
    }
}
struct ShowListener{stop:HANDLE,join:Option<thread::JoinHandle<()>>}
impl ShowListener{
    fn start(wake:Wake)->Result<Self,String>{unsafe{
        let event=OpenEventW(0x00100000,0,wide(SHOW_EVENT).as_ptr());
        if event.is_null(){return Err("Không mở được sự kiện khôi phục cửa sổ".into());}
        let stop=CreateEventW(std::ptr::null(),1,0,std::ptr::null());
        if stop.is_null(){CloseHandle(event);return Err("Không tạo được sự kiện dừng".into());}
        let (event_value,stop_value)=(event as usize,stop as usize);
        let join=match thread::Builder::new().name("pda-window-wake".into()).spawn(move||{
            let handles=[stop_value as HANDLE,event_value as HANDLE];
            loop{
                match WaitForMultipleObjects(2,handles.as_ptr(),0,u32::MAX){
                    1=>wake.dispatch(Action::Show),
                    _=>break,
                }
            }
            CloseHandle(handles[1]);
        }){
            Ok(j)=>j,Err(_)=>{CloseHandle(event);CloseHandle(stop);return Err("Không tạo được luồng mở cửa sổ".into());}
        };
        Ok(Self{stop,join:Some(join)})
    }}
}
impl Drop for ShowListener{fn drop(&mut self){unsafe{SetEvent(self.stop);}if let Some(j)=self.join.take(){let _=j.join();}unsafe{CloseHandle(self.stop);}}}
pub struct Tray{_icon:TrayIcon,_listener:ShowListener,rx:mpsc::Receiver<Action>,wake:Wake}
impl Tray{
    pub fn new(ctx:&eframe::egui::Context,window:usize,on_sync:impl Fn()+Send+Sync+'static)->Result<Self,String>{
        if window==0||unsafe{IsWindow(window as HWND)}==0{return Err("Không lấy được cửa sổ Windows; không bật chế độ chạy nền".into());}
        let menu=Menu::new();
        let show=MenuItem::new("Mở phần mềm",true,None);
        let sync=MenuItem::new("Đồng bộ dữ liệu",true,None);
        let exit=MenuItem::new("Thoát",true,None);
        menu.append_items(&[&show,&sync,&exit]).map_err(|_|"Không tạo được menu tray")?;
        let rgba=crate::brand_icon::rgba(32);
        let icon=Icon::from_rgba(rgba,32,32).map_err(|_|"Icon tray không hợp lệ")?;
        let tray=TrayIconBuilder::new().with_menu(Box::new(menu)).with_tooltip(NAME).with_icon(icon).build().map_err(|_|"Không tạo được tray")?;
        let (tx,rx)=mpsc::channel();
        let wake=Wake{window,ctx:ctx.clone(),tx};
        let listener=ShowListener::start(wake.clone())?;
        let (show_id,sync_id,exit_id)=(show.id().clone(),sync.id().clone(),exit.id().clone());
        let menu_wake=wake.clone();
        MenuEvent::set_event_handler(Some(move|e:MenuEvent|{
            if e.id==show_id{menu_wake.dispatch(Action::Show);}
            else if e.id==exit_id{menu_wake.dispatch(Action::Exit);}
            else if e.id==sync_id{on_sync();}
        }));
        let click_wake=wake.clone();
        TrayIconEvent::set_event_handler(Some(move|e:TrayIconEvent|{
            if matches!(e,TrayIconEvent::DoubleClick{button:MouseButton::Left,..}|TrayIconEvent::Click{button:MouseButton::Left,button_state:tray_icon::MouseButtonState::Up,..}){click_wake.dispatch(Action::Show);}
        }));
        Ok(Self{_icon:tray,_listener:listener,rx,wake})
    }
    pub fn actions(&self)->Vec<Action>{self.rx.try_iter().collect()}
    pub fn window(&self)->usize{self.wake.window}
    // Test fixture only: external CI commands invoke the exact same tray dispatch.
    // Never enabled in production; does not touch account data or startup registry.
    pub fn start_review(&self,marker:std::path::PathBuf){
        let wake=self.wake.clone();
        thread::spawn(move||{
            let deadline=std::time::Instant::now()+std::time::Duration::from_secs(90);
            let _=std::fs::write(marker.with_extension("ready"),wake.window.to_string());
            while std::time::Instant::now()<deadline{
                if let Ok(command)=std::fs::read_to_string(&marker){
                    let _=std::fs::remove_file(&marker);
                    match command.trim(){
                        "show"=>wake.dispatch(Action::Show),
                        "exit"=>{wake.dispatch(Action::Exit);return;}
                        _=>{}
                    }
                }
                thread::sleep(std::time::Duration::from_millis(100));
            }
        });
    }
}
