#![cfg_attr(target_os="windows",windows_subsystem="windows")]
#[cfg(windows)]
mod brand_icon;
#[cfg(windows)]
mod vault;
#[cfg(windows)]
mod device_secret;
#[cfg(windows)]
mod lock;
#[cfg(windows)]
mod offline_rescue;
#[cfg(windows)]
mod gui;
#[cfg(windows)]
mod desktop;
#[cfg(all(windows,debug_assertions,feature="ui-preview"))]
fn main(){
    let _=env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).try_init();
    let args:Vec<_>=std::env::args_os().skip(1).collect();
    let mut i=0;
    while i<args.len(){
        let a=args[i].to_string_lossy();
        if a=="--ui-review"{i+=2;continue;}
        if matches!(a.as_ref(),"--ui-preview"|"--ui-review-light"|"--ui-review-dark"|"--ui-review-1366"|"--ui-review-1920"|"--ui-review-compact"|"--ui-review-autosize"|"--ui-preview-main"|"--ui-preview-lock"|"--ui-preview-idle-popup"|"--ui-preview-notice-send"|"--ui-preview-notice-active"|"--ui-preview-notice-error"|"--ui-preview-history"|"--ui-preview-recall"|"--ui-preview-otp"|"--ui-preview-manual"|"--ui-preview-policy"|"--ui-preview-lock-dialog"|"--ui-preview-shift"){i+=1;continue;}
        native_windows_gui::simple_message("SUPRA PDA Manager — UI Preview","Bản debug này chỉ mở UI Preview; các lệnh production bị vô hiệu hóa.");
        std::process::exit(2);
    }
    if let Err(error)=gui::run_ui_preview(){native_windows_gui::simple_message("SUPRA PDA Manager — UI Preview",&error);std::process::exit(2);}
}
#[cfg(all(windows,not(all(debug_assertions,feature="ui-preview"))))]
fn main(){
    let _=env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).try_init();
    let args:Vec<_>=std::env::args_os().collect();
    if args.get(1).is_some_and(|a|a=="--apply-manager-ota"){
        if let Err(e)=supra_pda_manager_core::manager_ota::apply(&args){native_windows_gui::simple_message("SUPRA PDA Manager OTA",&e);std::process::exit(1);}
        return;
    }
    if let Some(i)=args.iter().position(|a|a=="--maintenance-capabilities"){
        let Some(path)=args.get(i+1)else{std::process::exit(2);};
        let value=serde_json::json!({"version":env!("CARGO_PKG_VERSION"),"protocol":"OWNER_MAINTENANCE_GUI_V1","minimum_apk":"0.4.3","status":"CANDIDATE"});
        // Capability discovery is read-only; never an authorization or a revoke command.
        std::process::exit(if std::fs::write(path,value.to_string()).is_ok(){0}else{2});
    }
    if std::env::args().any(|a|a=="--self-test"){
        std::process::exit(if gui::self_test().is_ok(){0}else{1});
    }
    #[cfg(not(all(debug_assertions,feature="ui-preview")))]
    if args.iter().any(|a|a=="--ui-preview"){
        native_windows_gui::simple_message("SUPRA PDA Manager — UI Preview","UI Preview chỉ có trong bản debug build với Cargo feature ui-preview. Không có đăng nhập hoặc thao tác thật nào được bỏ qua.");
        std::process::exit(2);
    }
    let _single=if gui::review_path().is_none(){match desktop::SingleInstance::acquire(){Ok(Some(lock))=>Some(lock),Ok(None)=>return,Err(e)=>{native_windows_gui::simple_message("SUPRA PDA Manager",&e);return;}}}else{None};
    if let Err(error)=gui::run(){
        if let Some(path)=gui::review_path(){
            let _=std::fs::write(path.with_extension("error.txt"),&error);
            eprintln!("{error}");std::process::exit(2);
        }
        native_windows_gui::simple_message("SUPRA PDA Manager",&error);
    }
}
#[cfg(not(windows))]
fn main(){eprintln!("SUPRA PDA Manager requires Windows.");}
