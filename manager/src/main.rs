#![cfg_attr(target_os="windows",windows_subsystem="windows")]
#[cfg(windows)]
mod vault;
#[cfg(windows)]
mod gui;
#[cfg(windows)]
fn main(){
    let _=env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).try_init();
    if std::env::args().any(|a|a=="--self-test"){
        std::process::exit(if gui::self_test().is_ok(){0}else{1});
    }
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
