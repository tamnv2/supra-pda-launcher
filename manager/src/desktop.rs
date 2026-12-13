//! Per-user Windows integration. No service, elevation or scheduled task.
use tray_icon::{TrayIcon,TrayIconBuilder,Icon,TrayIconEvent,MouseButton,menu::{Menu,MenuItem,MenuEvent}};
use windows_sys::Win32::{Foundation::{HANDLE,CloseHandle,GetLastError,ERROR_ALREADY_EXISTS},System::Threading::{CreateMutexW,CreateEventW,OpenEventW,SetEvent,WaitForSingleObject},UI::WindowsAndMessaging::{FindWindowW,ShowWindow,SetForegroundWindow,SW_RESTORE}};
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
            let event=OpenEventW(0x0002,0,wide(SHOW_EVENT).as_ptr());
            if !event.is_null(){SetEvent(event);CloseHandle(event);return Ok(None);}
            let hwnd=FindWindowW(std::ptr::null(),wide(TITLE).as_ptr());
            if !hwnd.is_null(){ShowWindow(hwnd,SW_RESTORE);SetForegroundWindow(hwnd);}
            return Ok(None);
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
pub enum Action{Show,Sync,Exit}
pub struct Tray{_icon:TrayIcon,show:MenuItem,sync:MenuItem,exit:MenuItem}
impl Tray{
    pub fn new()->Result<Self,String>{
        let menu=Menu::new();
        let show=MenuItem::new("Mở phần mềm",true,None);
        let sync=MenuItem::new("Đồng bộ dữ liệu",true,None);
        let exit=MenuItem::new("Thoát",true,None);
        menu.append_items(&[&show,&sync,&exit]).map_err(|_|"Không tạo được menu tray")?;
        let mut rgba=vec![0u8;32*32*4];
        // Consistent SUPRA purple shield with white outline, actual pixels not glyphs.
        for y in 0..32i32{for x in 0..32i32{let dx=(x-16).abs();let edge=if y<8{(y-2)*2}else if y<20{12}else{(30-y)*12/10};if y>=3&&y<30&&dx<=edge{let i=((y*32+x)*4)as usize;let c=if dx>=edge-1||y==3||y==29{[224,219,255,255]}else{[89,62,215,255]};rgba[i..i+4].copy_from_slice(&c);}}}
        let icon=Icon::from_rgba(rgba,32,32).map_err(|_|"Icon tray không hợp lệ")?;
        let tray=TrayIconBuilder::new().with_menu(Box::new(menu)).with_tooltip(NAME).with_icon(icon).build().map_err(|_|"Không tạo được tray")?;
        Ok(Self{_icon:tray,show,sync,exit})
    }
    pub fn actions(&self)->Vec<Action>{
        let mut out=Vec::new();
        unsafe{let event=OpenEventW(0x00100000,0,wide(SHOW_EVENT).as_ptr());if !event.is_null(){if WaitForSingleObject(event,0)==0{out.push(Action::Show);}CloseHandle(event);}}
        while let Ok(e)=MenuEvent::receiver().try_recv(){if &e.id==self.show.id(){out.push(Action::Show);}else if &e.id==self.sync.id(){out.push(Action::Sync);}else if &e.id==self.exit.id(){out.push(Action::Exit);}}
        while let Ok(e)=TrayIconEvent::receiver().try_recv(){if matches!(e,TrayIconEvent::DoubleClick{button:MouseButton::Left,..}){out.push(Action::Show);}}
        out
    }
}
