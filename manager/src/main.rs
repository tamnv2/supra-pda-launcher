#![cfg_attr(target_os="windows",windows_subsystem="windows")]
#[cfg(windows)]
mod vault;
#[cfg(windows)]
mod gui;
#[cfg(windows)]
fn main(){
    if std::env::args().any(|a|a=="--self-test"){
        std::process::exit(if gui::self_test().is_ok(){0}else{1});
    }
    if let Err(error)=gui::run(){native_windows_gui::simple_message("SUPRA PDA Manager",&error);}
}
#[cfg(not(windows))]
fn main(){eprintln!("SUPRA PDA Manager requires Windows.");}
