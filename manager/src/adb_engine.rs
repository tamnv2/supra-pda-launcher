//! Native ADB command core. The caller must select an authorized device and
//! run these blocking operations on a worker thread, not the UI thread.
use std::{ffi::{OsStr,OsString},path::{Path,PathBuf},process::{Child,Command,Stdio},io::{self,Read,Write},thread,time::{Duration,Instant}};
use std::sync::{atomic::{AtomicBool,AtomicUsize,Ordering},Arc};
const MAX_COMMAND_OUTPUT_BYTES:usize=8*1024*1024;
const OUTPUT_READ_CHUNK:usize=8192;
const OUTPUT_DRAIN_GRACE:Duration=Duration::from_millis(250);
const OUTPUT_CANCEL_GRACE:Duration=Duration::from_secs(1);
const CHILD_REAP_GRACE:Duration=Duration::from_secs(2);
fn output_cancelled(cancel:Option<&AtomicBool>)->bool{cancel.is_some_and(|flag|flag.load(Ordering::Acquire))}
fn reserve_output_bytes(total:&AtomicUsize,requested:usize)->usize{
    let mut used=total.load(Ordering::Relaxed);
    loop{
        let allowed=MAX_COMMAND_OUTPUT_BYTES.saturating_sub(used).min(requested);
        match total.compare_exchange_weak(used,used+allowed,Ordering::Relaxed,Ordering::Relaxed){
            Ok(_)=>return allowed,Err(actual)=>used=actual
        }
    }
}
fn read_bounded(mut reader:Box<dyn Read+Send>,total:Arc<AtomicUsize>,overflow:Arc<AtomicBool>)->io::Result<Vec<u8>>{
    let mut output=Vec::new();let mut chunk=[0;OUTPUT_READ_CHUNK];
    loop{
        let read=reader.read(&mut chunk)?;if read==0{break}
        let allowed=reserve_output_bytes(&total,read);output.extend_from_slice(&chunk[..allowed]);
        if allowed<read{overflow.store(true,Ordering::Release);}
        // Keep draining after reaching the shared cap so the child cannot block
        // on a full pipe; bytes beyond the retained budget are discarded.
    }
    Ok(output)
}
fn kill_direct_child(child:&mut Child)->Result<(),String>{
    if let Err(kill_error)=child.kill(){
        return match child.try_wait(){
            Ok(Some(_))=>Ok(()),
            Ok(None)=>Err(format!("Could not kill ADB child: {kill_error}; process may remain running and its handle will be detached")),
            Err(wait_error)=>Err(format!("Could not kill or inspect ADB child: {kill_error}; {wait_error}; process may remain running and its handle will be detached")),
        }
    }
    let deadline=Instant::now()+CHILD_REAP_GRACE;
    loop{
        match child.try_wait(){
            Ok(Some(_))=>return Ok(()),
            Ok(None) if Instant::now()<deadline=>thread::sleep(Duration::from_millis(5)),
            Ok(None)=>return Err("ADB child did not exit within the bounded cleanup window after kill; process may remain running and its handle will be detached".into()),
            Err(error)=>return Err(format!("Could not reap ADB child after kill: {error}; process may remain running and its handle will be detached")),
        }
    }
}
fn join_output_readers(out:thread::JoinHandle<io::Result<Vec<u8>>>,err:thread::JoinHandle<io::Result<Vec<u8>>>)->Result<(Vec<u8>,Vec<u8>),String>{
    let grace=Instant::now()+OUTPUT_DRAIN_GRACE;
    while (!out.is_finished()||!err.is_finished())&&Instant::now()<grace{thread::sleep(Duration::from_millis(5));}
    let out_cancel=if out.is_finished(){Ok(())}else{cancel_reader_io(&out)};
    let err_cancel=if err.is_finished(){Ok(())}else{cancel_reader_io(&err)};
    let out=match out_cancel{
        Ok(())=>match out.join(){Ok(Ok(bytes))=>Ok(bytes),Ok(Err(e))=>Err(format!("ADB stdout read failed: {e}")),Err(_)=>Err("ADB stdout reader panicked".into())},
        // Dropping a failed-to-cancel handle detaches it; the returned error names the leak explicitly.
        Err(error)=>{drop(out);Err(format!("stdout reader thread was detached/leaked after cancellation failed: {error}"))}
    };
    let err=match err_cancel{
        Ok(())=>match err.join(){Ok(Ok(bytes))=>Ok(bytes),Ok(Err(e))=>Err(format!("ADB stderr read failed: {e}")),Err(_)=>Err("ADB stderr reader panicked".into())},
        Err(error)=>{drop(err);Err(format!("stderr reader thread was detached/leaked after cancellation failed: {error}"))}
    };
    match(out,err){(Ok(out),Ok(err))=>Ok((out,err)),(Err(out),Err(err))=>Err(format!("ADB output reader cleanup failed: {out}; {err}")),(Err(error),_)|(_,Err(error))=>Err(format!("ADB output reader cleanup failed: {error}"))}
}
#[cfg(windows)]
fn cancel_reader_io(reader:&thread::JoinHandle<io::Result<Vec<u8>>>)->Result<(),String>{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{GetLastError,ERROR_NOT_FOUND};
    #[link(name="kernel32")]
    unsafe extern "system"{fn CancelSynchronousIo(thread_handle:*mut std::ffi::c_void)->i32;}
    let handle=reader.as_raw_handle();
    let deadline=Instant::now()+OUTPUT_CANCEL_GRACE;
    while !reader.is_finished(){
        let cancelled=unsafe{CancelSynchronousIo(handle as _)};
        if cancelled==0{let error=unsafe{GetLastError()};if error!=ERROR_NOT_FOUND{return Err(format!("CancelSynchronousIo failed with Windows error {error}"));}}
        if reader.is_finished(){return Ok(())}
        if Instant::now()>=deadline{return Err(format!("CancelSynchronousIo did not finish the output reader within {:?}; reader may be detached/leaked",OUTPUT_CANCEL_GRACE));}
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}
#[cfg(not(windows))]
fn cancel_reader_io(_reader:&thread::JoinHandle<io::Result<Vec<u8>>>)->Result<(),String>{Err("synchronous pipe cancellation is unsupported on this platform".into())}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Device { pub serial:String, pub state:String }
// This identity is local to the authorized ADB operation, never a registry key.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct TargetIdentity { pub identity:String,pub model:String,pub sdk:u32,pub fingerprint:String }
impl TargetIdentity{
    pub fn serial_label(&self)->&str{
        if self.identity.starts_with("local-android-id:"){"Android ID cục bộ"}else{&self.identity}
    }
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ApkInfo { pub package:String, pub version:u64 }
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum InstallResult { Skipped{installed:u64}, Installed{version:u64}, Blocked{reason:String}, Failed{reason:String} }

fn parse_apk_paths(raw:&str)->Result<Vec<String>,String>{
    let mut paths=Vec::new();
    for line in raw.lines().map(str::trim).filter(|l|!l.is_empty()){
        let p=line.strip_prefix("package:").ok_or("Unexpected package path response")?;
        if p.len()>1024||!p.starts_with('/')||!p.ends_with(".apk")||
            p.split('/').skip(1).any(|v|v.is_empty()||v=="."||v=="..")||
            !p.bytes().all(|b|b.is_ascii_alphanumeric()||b"/._-+=~".contains(&b))||
            !["/data/app/","/system/","/system_ext/","/product/","/vendor/","/odm/","/oem/","/apex/"].iter().any(|root|p.starts_with(root)){
            return Err("APK code path not verified".into())
        }
        if paths.iter().any(|v|v==p){return Err("Duplicate APK code path".into())}
        paths.push(p.to_owned());
    }
    if paths.is_empty()||paths.len()>32{return Err("APK paths unavailable or ambiguous".into())}
    paths.sort();Ok(paths)
}
fn file_sha256(path:&Path)->Result<String,String>{
    use sha2::{Sha256,Digest};
    let mut f=std::fs::File::open(path).map_err(|e|e.to_string())?;
    let mut h=Sha256::new();let mut b=[0u8;65536];
    loop{let n=f.read(&mut b).map_err(|e|e.to_string())?;if n==0{break}h.update(&b[..n]);}
    Ok(format!("{:x}",h.finalize()))
}
fn valid_serial(s:&str)->bool {
    !s.is_empty() && !s.starts_with('-') && s.bytes().all(|b|b.is_ascii_alphanumeric() || b"._:-[]".contains(&b))
}
fn valid_package(s:&str)->bool {
    s.contains('.') && s.split('.').all(|p|!p.is_empty() && p.bytes().next().is_some_and(|b|b.is_ascii_alphabetic()) && p.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'))
}
// Wireless debugging displays a numeric IP and port; never accept shell syntax,
// a hostname alias, a missing port or a pairing code in an address.
pub fn valid_debug_address(s:&str)->bool {
    s.parse::<std::net::SocketAddr>().is_ok_and(|a|a.port()!=0&&!a.ip().is_unspecified()&&!a.ip().is_multicast())
}
pub fn valid_pair_code(s:&str)->bool{s.len()==6&&s.bytes().all(|b|b.is_ascii_digit())}
pub fn parse_devices(s:&str)->Vec<Device>{
    s.lines().filter_map(|line|{
        let mut fields=line.split_whitespace();
        let serial=fields.next()?;let state=fields.next()?;
        if !valid_serial(serial)||!matches!(state,"device"|"offline"|"unauthorized"|"recovery"|"sideload"|"bootloader"){return None}
        Some(Device{serial:serial.into(),state:state.into()})
    }).collect()
}
pub fn parse_badging(s:&str)->Result<ApkInfo,String>{
    let line=s.lines().find(|l|l.starts_with("package: ")).ok_or("Missing APK package metadata")?;
    fn get_field<'a>(line:&'a str,key:&str)->Option<&'a str>{
        let prefix=format!("{key}='");
        line.split_whitespace().find_map(|p|p.strip_prefix(&prefix).and_then(|p|p.strip_suffix('\'')))
    }
    let package=get_field(line,"name").filter(|s|valid_package(s)).ok_or("Invalid APK package name")?;
    let version=get_field(line,"versionCode").and_then(|s|s.parse::<u64>().ok()).filter(|v|*v>0).ok_or("Invalid APK versionCode")?;
    if get_field(line,"versionCodeMajor").is_some_and(|v|v!="0"){return Err("APK long versionCode not supported by this inspector".into())}
    Ok(ApkInfo{package:package.into(),version})
}
// pm's package filter is a substring match. Never confuse similarly named packages.
pub fn parse_installed(s:&str,package:&str)->Result<Option<u64>,String>{
    let expected=format!("package:{package}");
    let mut found=None;
    for line in s.lines(){
        let mut fields=line.split_whitespace();
        if fields.next()!=Some(expected.as_str()){continue}
        let version=fields.find_map(|f|f.strip_prefix("versionCode:")).and_then(|v|v.parse::<u64>().ok()).ok_or("Missing installed versionCode")?;
        if found.replace(version).is_some(){return Err("Ambiguous installed package metadata".into())}
    }
    Ok(found)
}
fn valid_component(s:&str)->bool{
    s.split_once('/').is_some_and(|(p,c)|valid_package(p)&&!c.is_empty()&&c.bytes().all(|b|b.is_ascii_alphanumeric()||b"._$".contains(&b)))
}
fn has_launcher_owner(s:&str)->bool{
    let mut block=false;
    for l in s.lines(){let line=l.trim();if line.starts_with("Device Owner:"){block=true;}
        else if line.starts_with("Profile Owner")||line.starts_with("Active admin")||line.starts_with("Enabled Device Admins"){block=false;}
        if block&&(line.contains("vn.supra.pdalauncher/.LauncherAdminReceiver")||line.contains("vn.supra.pdalauncher/vn.supra.pdalauncher.LauncherAdminReceiver")){return true}
    }false
}
pub fn parse_signer(s:&str)->Result<String,String>{
    let mut hashes=Vec::new();
    for l in s.lines(){
        if let Some((head,digest))=l.trim().split_once(" certificate SHA-256 digest: "){
            if let Some(index)=head.strip_prefix("Signer #"){
                if index.parse::<u32>().is_err(){continue}
                let h=digest.trim().to_ascii_lowercase();
                if h.len()!=64||!h.bytes().all(|b|b.is_ascii_hexdigit()){return Err("Invalid APK signer digest".into())}
                hashes.push(h);
            }
        }
    }
    if hashes.len()!=1{return Err("Exactly one verified APK signer required".into())}
    Ok(hashes.remove(0))
}
// Exact UI package allowlists from the supplied Unified R7. No providers, sync adapters or security packages.
const OPTIONAL_GOOGLE:[&str;17]=["com.google.android.youtube","com.google.android.music","com.google.android.videos","com.google.android.play.games","com.google.android.apps.youtube.music","com.google.android.apps.books","com.google.android.apps.magazines","com.google.android.apps.podcasts","com.google.android.apps.tv","com.google.android.contacts","com.android.contacts","com.google.android.apps.docs","com.google.android.googlequicksearchbox","com.google.android.apps.googleassistant","com.google.android.apps.photos","com.google.android.calendar","com.android.calendar"];
// Never disable these packages even if a future allowlist edit mentions them.
// HOME and IME packages are resolved dynamically in optimize_optional.
const PROTECTED_GOOGLE_PACKAGES:[&str;7]=[
    "com.google.android.gms","com.google.android.gsf","com.android.vending",
    "com.google.android.webview","com.android.webview",
    "com.google.android.inputmethod.latin","com.android.inputmethod.latin",
];
fn protected_google_package(pkg:&str)->bool{
    PROTECTED_GOOGLE_PACKAGES.iter().any(|protected|pkg==*protected||pkg.strip_prefix(protected).is_some_and(|tail|tail.starts_with('.')))
}
const R7_BATTERY:[(&str,&str,&str);10]=[
    ("global","window_animation_scale","0.5"),("global","transition_animation_scale","0.5"),
    ("global","animator_duration_scale","0.5"),("system","screen_off_timeout","60000"),
    ("system","screen_brightness_mode","0"),("system","screen_brightness","77"),
    ("system","accelerometer_rotation","0"),("system","haptic_feedback_enabled","0"),
    ("system","sound_effects_enabled","0"),("global","stay_on_while_plugged_in","0")
];
fn valid_setting_value(s:&str)->bool{
    if s=="null"{return true}
    if s.is_empty()||s.len()>32{return false}
    let v=s.strip_prefix('-').unwrap_or(s);
    let mut parts=v.split('.');
    let digits=|p:&str|!p.is_empty()&&p.bytes().all(|b|b.is_ascii_digit());
    parts.next().is_some_and(digits)&&parts.next().map_or(true,digits)&&parts.next().is_none()
}
// dumpsys may print the active package and its original hidden system APK.
// Only the exact package inside the active Packages section is authoritative.
fn package_enabled_state(raw:&str,pkg:&str)->Result<u8,String>{
    if !valid_package(pkg){return Err("Invalid package name".into())}
    let mut active=false;let mut matched=false;let mut found=false;let mut state=None;
    for raw_line in raw.lines(){
        let line=raw_line.trim();
        if line=="Packages:"{active=true;matched=false;continue}
        if !raw_line.starts_with(char::is_whitespace)&&!line.is_empty(){active=false;matched=false;}
        if !active{continue}
        if let Some(rest)=line.strip_prefix("Package ["){
            matched=rest.split_once(']').is_some_and(|(name,_)|name==pkg);
            if matched{if found{return Err("Ambiguous active package record".into())}found=true;}
            continue
        }
        if matched&&line.starts_with("User 0:"){
            if state.is_some(){return Err("Ambiguous active user-0 package state".into())}
            state=Some(line.split_whitespace().find_map(|f|f.strip_prefix("enabled=")).and_then(|v|v.parse::<u8>().ok()).filter(|v|*v<=4).ok_or("Unknown package enabled state")?);
        }
    }
    state.ok_or_else(||"Missing exact active user-0 package state".into())
}
fn backup_fingerprint(raw:&str)->Result<&str,String>{
    if raw.is_empty()||raw.eq_ignore_ascii_case("unknown")||raw.chars().any(char::is_control){Err("Firmware fingerprint unconfirmed".into())}else{Ok(raw)}
}
// Parallel PDA workers share one restore log. Format the whole line first and
// append it under one lock so two workers cannot interleave fragments.
static BACKUP_LOG_LOCK:std::sync::Mutex<()>=std::sync::Mutex::new(());
#[cfg(test)]
fn append_backup_log(log:&mut std::fs::File,lines:&[String])->std::io::Result<()>{
    let _guard=BACKUP_LOG_LOCK.lock().unwrap_or_else(|p|p.into_inner());
    append_backup_log_unlocked(log,lines)
}
fn append_backup_log_unlocked(log:&mut std::fs::File,lines:&[String])->std::io::Result<()>{
    for line in lines{log.write_all(line.as_bytes())?;log.write_all(b"\n")?;}
    log.sync_all()
}
fn package_list(raw:&str)->std::collections::BTreeSet<&str>{
    raw.lines().filter_map(|l|l.trim().strip_prefix("package:")).filter(|p|valid_package(p)).collect()
}
// Package metadata is evidence only; never invoke scanner services or collect barcode data.
fn scanner_candidates(raw:&str)->Vec<String>{
    package_list(raw).into_iter().filter(|p|{
        let name=p.to_ascii_lowercase();
        ["scanner","barcode","scandecode","newland","urovo"].iter().any(|n|name.contains(n))
    }).take(100).map(str::to_owned).collect()
}
fn scanner_package_evidence(candidates:&[String],versions:Option<&str>,enabled:Option<&str>,disabled:Option<&str>)->String{
    let enabled=enabled.map(package_list);
    let disabled=disabled.map(package_list);
    candidates.iter().filter(|p|valid_package(p)).map(|p|{
        let version=versions.and_then(|raw|parse_installed(raw,p).ok().flatten()).map(|v|v.to_string()).unwrap_or_else(||"UNAVAILABLE".into());
        let state=match (enabled.as_ref(),disabled.as_ref()){
            (Some(e),Some(d))=>match(e.contains(p.as_str()),d.contains(p.as_str())){
                (true,false)=>"ENABLED",(false,true)=>"DISABLED",_=>"UNCONFIRMED"
            },
            _=>"UNCONFIRMED",
        };
        format!("{p} versionCode={version} state={state}")
    }).collect::<Vec<_>>().join("; ")
}
fn optional_reason(pkg:&str,all:&std::collections::BTreeSet<&str>,disabled:&std::collections::BTreeSet<&str>,protected:&std::collections::BTreeSet<String>)->&'static str{
    if protected.contains(pkg)||protected_google_package(pkg){"PROTECTED"}
    else if !all.contains(pkg){"NOT_INSTALLED"}
    else if disabled.contains(pkg){"ALREADY_DISABLED"}
    else{"CANDIDATE"}
}
// R7 discovery: exact online endpoint, including a uniquely matching mDNS transport.
pub fn discover_adb()->Option<PathBuf>{
    let mut paths=Vec::new();
    if let Some(local)=std::env::var_os("LOCALAPPDATA"){paths.push(PathBuf::from(local).join("SUPRA-PDA-Manager").join("platform-tools").join(if cfg!(windows){"adb.exe"}else{"adb"}));}
    if let Ok(exe)=std::env::current_exe(){if let Some(root)=exe.parent(){paths.push(root.join("platform-tools").join("adb.exe"));paths.push(root.join("adb.exe"));}}
    #[cfg(windows)] paths.push(PathBuf::from(r"C:\ADB\platform-tools\adb.exe"));
    if let Some(path)=std::env::var_os("PATH"){paths.extend(std::env::split_paths(&path).map(|p|p.join(if cfg!(windows){"adb.exe"}else{"adb"})));}
    paths.into_iter().find(|p|p.is_absolute()&&p.is_file())
}
#[cfg(windows)]
fn verify_adb_signature_with_cancel(adb:&Path,cancel:Option<&AtomicBool>)->Result<(),String>{
    let root=std::env::var_os("SystemRoot").ok_or("Windows SystemRoot unavailable")?;
    let ps=PathBuf::from(root).join("System32").join("WindowsPowerShell").join("v1.0").join("powershell.exe");
    let script="$s=(Get-AuthenticodeSignature -LiteralPath $env:SUPRA_ADB_PATH).Status; $c=(Get-AuthenticodeSignature -LiteralPath $env:SUPRA_ADB_PATH).SignerCertificate.Subject; Write-Output $s; Write-Output $c";
    let args=["-NoLogo","-NoProfile","-NonInteractive","-Command",script].map(OsString::from);
    let (success,text)=Engine::output_with_wait(&ps,&args,None,Some(("SUPRA_ADB_PATH",adb.as_os_str())),None,cancel)?;
    if !success||!text.lines().any(|l|l.trim()=="Valid")||!text.to_ascii_lowercase().contains("google"){
        return Err("ADB tải về không có chữ ký Authenticode hợp lệ của Google".into())
    }
    Ok(())
}
/// S4: find ADB, otherwise download/extract the official Platform-Tools.
/// Only an explicit UI action or worker operation calls this; tests never download.
#[cfg(windows)]
struct StagingDir<'a>{path:&'a Path}
#[cfg(windows)]
impl Drop for StagingDir<'_>{fn drop(&mut self){let _=std::fs::remove_dir_all(self.path);}}
pub fn ensure_adb()->Result<PathBuf,String>{ensure_adb_with_cancel(None)}
pub fn ensure_adb_with_cancel(cancel:Option<&AtomicBool>)->Result<PathBuf,String>{
    if output_cancelled(cancel){return Err("ADB bootstrap cancelled; rescan before retry".into())}
        if let Some(p)=discover_adb(){return if output_cancelled(cancel){Err("ADB bootstrap cancelled; rescan before retry".into())}else{Ok(p)}}
    #[cfg(not(windows))]{return Err("Tự động tải Platform-Tools chỉ hỗ trợ Windows; hãy cài ADB thủ công".into())}
    #[cfg(windows)]{
        use std::io::Read as _;
        let local=std::env::var_os("LOCALAPPDATA").map(PathBuf::from).ok_or("Thiếu LOCALAPPDATA để lưu Platform-Tools")?;
        let base=local.join("SUPRA-PDA-Manager");std::fs::create_dir_all(&base).map_err(|e|e.to_string())?;
        let stamp=uuid::Uuid::new_v4().to_string();
        let staging=base.join(format!("download-{stamp}"));std::fs::create_dir_all(&staging).map_err(|e|e.to_string())?;
        let _staging_cleanup=StagingDir{path:&staging};
        let zip=staging.join("platform-tools.zip");
        let client=reqwest::blocking::Client::builder().https_only(true).connect_timeout(Duration::from_secs(15)).timeout(Duration::from_secs(180))
            .redirect(reqwest::redirect::Policy::limited(5)).user_agent("SUPRA-PDA-Manager-Setup").build().map_err(|e|e.to_string())?;
        if output_cancelled(cancel){return Err("ADB bootstrap cancelled; rescan before retry".into())}
        let request_deadline=Instant::now()+Duration::from_secs(180);
        let response=loop{
            if output_cancelled(cancel){return Err("ADB bootstrap cancelled; rescan before retry".into())}
            match client.get("https://dl.google.com/android/repository/platform-tools-latest-windows.zip").send(){
                Ok(response)=>break response,
                Err(error) if error.is_timeout()&&Instant::now()<request_deadline=>thread::sleep(Duration::from_millis(100)),
                Err(error)=>return Err(format!("Không tải được Platform-Tools: {error}"))
            }
        };
        if response.status()!=reqwest::StatusCode::OK{return Err(format!("Nguồn Platform-Tools trả về HTTP {}",response.status()))}
        const LIMIT:u64=128*1024*1024;
        if response.content_length().is_some_and(|n|n>LIMIT){return Err("Gói Platform-Tools vượt giới hạn".into())}
        let mut response=response.take(LIMIT+1);let mut data=Vec::new();let mut chunk=[0;16*1024];
        loop{
            if output_cancelled(cancel){return Err("ADB bootstrap cancelled; rescan before retry".into())}
            if Instant::now()>=request_deadline{return Err("Platform-Tools download timed out".into())}
            match response.read(&mut chunk){Ok(0)=>break,Ok(n)=>data.extend_from_slice(&chunk[..n]),Err(error) if error.kind()==std::io::ErrorKind::TimedOut&&!output_cancelled(cancel)&&Instant::now()<request_deadline=>continue,Err(error)=>return Err(error.to_string())}
        }
        if data.len() as u64>LIMIT{return Err("Gói Platform-Tools vượt giới hạn".into())}
        if output_cancelled(cancel){return Err("ADB bootstrap cancelled; rescan before retry".into())}
        std::fs::write(&zip,&data).map_err(|e|e.to_string())?;
        let extract=staging.join("extract");std::fs::create_dir_all(&extract).map_err(|e|e.to_string())?;
        let root=std::env::var_os("SystemRoot").ok_or("Windows SystemRoot unavailable")?;
        let ps=PathBuf::from(root).join("System32").join("WindowsPowerShell").join("v1.0").join("powershell.exe");
        let args=["-NoLogo","-NoProfile","-NonInteractive","-Command","$root=$env:SUPRA_ADB_STAGE; Expand-Archive -LiteralPath (Join-Path $root platform-tools.zip) -DestinationPath (Join-Path $root extract) -Force"].map(OsString::from);
        let (success,_)=Engine::output_with_wait(&ps,&args,None,Some(("SUPRA_ADB_STAGE",staging.as_os_str())),None,cancel)?;
        if !success{return Err("Không giải nén được Platform-Tools chính thức".into())}
        let downloaded=extract.join("platform-tools");let adb=downloaded.join("adb.exe");
        if !adb.is_file(){return Err("Gói Platform-Tools thiếu adb.exe".into())}
        if output_cancelled(cancel){return Err("ADB bootstrap cancelled; rescan before retry".into())}
        verify_adb_signature_with_cancel(&adb,cancel)?;
        let final_dir=base.join("platform-tools");
        if output_cancelled(cancel){return Err("ADB bootstrap cancelled; rescan before retry".into())}
        if final_dir.exists(){
            let old=base.join(format!("platform-tools-old-{stamp}"));
            std::fs::rename(&final_dir,&old).map_err(|e|e.to_string())?;
            if let Err(e)=std::fs::rename(&downloaded,&final_dir){let _=std::fs::rename(&old,&final_dir);return Err(e.to_string())}
            let _=std::fs::remove_dir_all(&old);
        }else{std::fs::rename(&downloaded,&final_dir).map_err(|e|e.to_string())?;}
        let _=std::fs::remove_dir_all(&staging);
        let adb=final_dir.join("adb.exe");if !adb.is_file(){return Err("Không tìm thấy adb.exe sau giải nén".into())}
        Ok(adb)
    }
}
// S3: locate installed Java/SDK automatically; never require manual env setup.
#[cfg(windows)]
fn push_java_candidates(root:&Path,exe:&str,out:&mut Vec<PathBuf>){
    // Android Studio installs a JBR directly at <root>\bin\java.exe.
    out.push(root.join("bin").join(exe));
    if let Ok(entries)=std::fs::read_dir(root){for entry in entries.filter_map(Result::ok){for probe in [entry.path().join("bin").join(exe),entry.path().join("jbr").join("bin").join(exe)]{out.push(probe);}}}
}
fn find_java()->Result<PathBuf,String>{
    let exe=if cfg!(windows){"java.exe"}else{"java"};
    let mut candidates=Vec::new();
    if let Some(home)=std::env::var_os("JAVA_HOME"){candidates.push(PathBuf::from(home).join("bin").join(exe));}
    if let Some(path)=std::env::var_os("PATH"){candidates.extend(std::env::split_paths(&path).map(|p|p.join(exe)));}
    #[cfg(windows)]{
        let pf=std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap_or_else(||PathBuf::from(r"C:\Program Files"));
        let local=std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let mut roots=vec![pf.join("Android").join("Android Studio").join("jbr"),pf.join("Android").join("Android Studio").join("jre"),pf.join("Eclipse Adoptium"),pf.join("Microsoft"),pf.join("Java")];
        if let Some(local)=local{roots.push(local.join("Programs").join("Android Studio").join("jbr"));}
        for root in roots{push_java_candidates(&root,exe,&mut candidates);}
    }
    candidates.into_iter().find(|p|p.is_absolute()&&p.is_file()).ok_or("Không tìm thấy Java (JAVA_HOME/PATH/Android Studio JBR); kiểm tra cài đặt Java".into())
}
fn build_tools_version(name:&str)->(u64,u64,u64){
    let mut parts=name.split('.').map(|p|p.parse::<u64>().unwrap_or(0));
    (parts.next().unwrap_or(0),parts.next().unwrap_or(0),parts.next().unwrap_or(0))
}
fn find_apksigner_jar()->Result<PathBuf,String>{
    let mut roots=Vec::new();
    for key in ["ANDROID_SDK_ROOT","ANDROID_HOME"]{if let Some(v)=std::env::var_os(key){roots.push(PathBuf::from(v));}}
    if let Some(local)=std::env::var_os("LOCALAPPDATA"){roots.push(PathBuf::from(local).join("Android").join("Sdk"));}
    #[cfg(windows)]{if let Some(pf)=std::env::var_os("ProgramFiles"){roots.push(PathBuf::from(pf).join("Android").join("Sdk"));}}
    let mut jars=Vec::new();
    for sdk in roots{
        if let Ok(entries)=std::fs::read_dir(sdk.join("build-tools")){
            for entry in entries.filter_map(Result::ok){let jar=entry.path().join("lib").join("apksigner.jar");if jar.is_file(){jars.push((build_tools_version(&entry.file_name().to_string_lossy()),jar));}}
        }
    }
    jars.sort_by(|a,b|a.0.cmp(&b.0).then_with(||a.1.cmp(&b.1)));
    jars.pop().map(|(_,jar)|jar).ok_or("Không tìm thấy Android SDK build-tools/apksigner.jar; kiểm tra cài đặt Android SDK".into())
}
fn qr_pair_endpoints(raw:&str,service:&str)->std::collections::BTreeSet<String>{
    raw.lines().filter_map(|line|{
        let f:Vec<_>=line.split_whitespace().collect();
        if f.len()==3&&f[0].trim_end_matches('.')==service&&f[1].trim_end_matches('.')=="_adb-tls-pairing._tcp"&&valid_debug_address(f[2]){
            Some(f[2].to_owned())
        }else{None}
    }).collect()
}
fn qr_paired_guid(raw:&str)->Option<String>{
    let mut results=raw.lines().filter_map(|line|{
        let line=line.trim();
        let line=line.strip_prefix("Enter pairing code:").map(str::trim_start).unwrap_or(line);
        let tail=line.strip_prefix("Successfully paired to ")?;
        let (_,guid)=tail.rsplit_once(" [guid=")?;
        let guid=guid.strip_suffix(']')?;
        if guid.len()<=128&&guid.starts_with("adb-")&&guid[4..].bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')&&guid.len()>4{Some(guid.to_owned())}else{None}
    });
    let guid=results.next()?;
    if results.next().is_some(){None}else{Some(guid)}
}
fn qr_connect_endpoints(raw:&str,guid:&str)->std::collections::BTreeSet<String>{
    raw.lines().filter_map(|line|{
        let f:Vec<_>=line.split_whitespace().collect();
        if f.len()==3&&f[0].trim_end_matches('.')==guid&&f[1].trim_end_matches('.')=="_adb-tls-connect._tcp"&&valid_debug_address(f[2]){Some(f[2].to_owned())}else{None}
    }).collect()
}
#[cfg(test)]
#[test]
fn qr_session_matches_exact_service_and_guid(){
    let raw="studio-abcdefghij _adb-tls-pairing._tcp. 192.168.1.2:1234\nstudio-other _adb-tls-pairing._tcp 192.168.1.3:1234\nstudio-abcdefghij _adb-tls-connect._tcp 192.168.1.2:5678";
    assert_eq!(qr_pair_endpoints(raw,"studio-abcdefghij").into_iter().collect::<Vec<_>>(),vec!["192.168.1.2:1234".to_owned()]);
    assert_eq!(qr_paired_guid("Successfully paired to 192.168.1.2:1234 [guid=adb-TEST-xyz]").as_deref(),Some("adb-TEST-xyz"));
    assert_eq!(qr_paired_guid("Enter pairing code: Successfully paired to 192.168.1.2:1234 [guid=adb-TEST-xyz]").as_deref(),Some("adb-TEST-xyz"));
    assert!(qr_paired_guid("Enter pairing code: Failed: [guid=adb-TEST-xyz]").is_none());
    assert!(qr_paired_guid("Failed: [guid=adb-TEST-xyz]").is_none());
    assert_eq!(qr_connect_endpoints(raw,"adb-TEST-xyz").into_iter().collect::<Vec<_>>(),Vec::<String>::new());
    assert_eq!(qr_connect_endpoints("adb-TEST-xyz _adb-tls-connect._tcp. 192.168.1.9:5555\nother _adb-tls-connect._tcp 1.2.3.4:5","adb-TEST-xyz").into_iter().collect::<Vec<_>>(),vec!["192.168.1.9:5555".to_owned()]);
}
fn parse_discovery_endpoints(raw:&str)->Vec<(String,String)>{
    let mut result=std::collections::BTreeSet::new();
    for line in raw.lines(){
        let fields:Vec<_>=line.split_whitespace().collect();
        if fields.len()!=3||!valid_debug_address(fields[2]){continue}
        let kind=match fields[1].trim_end_matches('.'){
            "_adb-tls-pairing._tcp"=>"PAIRING",
            "_adb-tls-connect._tcp"=>"CONNECT",
            _=>continue,
        };
        result.insert((kind.to_owned(),fields[2].to_owned()));
    }
    result.into_iter().collect()
}
// Collect specific technical fields, never raw Wi-Fi/package dumps or SSID/BSSID/credentials.
fn profile_detail(key:&str,raw:&str)->String{
    let mut out=Vec::new();
    match key{
        "network_ipv4"=>{
            for line in raw.lines(){
                let words:Vec<_>=line.split_whitespace().collect();
                if words.first()==Some(&"inet"){
                    if let Some((ip,prefix))=words.get(1).and_then(|v|v.split_once('/')){
                        if ip.parse::<std::net::Ipv4Addr>().is_ok()&&prefix.parse::<u8>().is_ok_and(|n|n<=32){out.push(format!("{ip}/{prefix}"));}
                    }
                }
            }
        }
        "network_default_route"=>{
            for line in raw.lines(){
                let words:Vec<_>=line.split_whitespace().collect();
                if words.first()!=Some(&"default"){continue}
                for pair in words.windows(2){
                    if pair[0]=="via"&&pair[1].parse::<std::net::Ipv4Addr>().is_ok(){out.push(format!("gateway={}",pair[1]));}
                }
            }
        }
        "wifi_link"=>{
            for (label,field) in [("RSSI:","rssi_dbm"),("Link speed:","link_mbps"),("Frequency:","frequency_mhz") ]{
                if let Some((_,tail))=raw.split_once(label){
                    if let Some(value)=tail.trim_start().split(|c:char|c!= '-'&&!c.is_ascii_digit()).next().and_then(|v|v.parse::<i32>().ok()){out.push(format!("{field}={value}"));}
                }
            }
        }
        "launcher_package"|"google_services"=>{
            for line in raw.lines(){
                let t=line.trim();
                for field in ["versionCode=","versionName=","firstInstallTime=","lastUpdateTime="]{
                    if let Some(v)=t.strip_prefix(field){
                        let value=if field=="versionCode="{v.split_whitespace().next().unwrap_or("")}else{v};
                        if !value.is_empty()&&value.len()<=100&&value.chars().all(|c|c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'|' '|'+'|':')){out.push(format!("{field}{value}"));}
                    }
                }
            }
        }
        "webview_provider"=>{
            for line in raw.lines(){
                if let Some(t)=line.trim().strip_prefix("Current WebView package"){
                    if t.len()<=200&&t.chars().all(|c|c.is_ascii_alphanumeric()||matches!(c,'('|')'|'.'|'_'|'-'|' '|':'|',')){out.push(t.trim().to_owned());}
                }
            }
        }
        "ime_list"=>for line in raw.lines(){let t=line.trim();if t.len()<=200&&t.contains('/')&&t.chars().all(|c|c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'/'|'$')){out.push(t.to_owned());}},
        _=>{}
    }
    out.sort();out.dedup();out.into_iter().take(100).collect::<Vec<_>>().join("; ")
}
fn online_endpoint(address:&str,devices:&[Device],mdns:&str)->Option<String>{
    let endpoint=address.parse::<std::net::SocketAddr>().ok()?;
    if devices.iter().any(|d|d.serial==address&&d.state=="device"){return Some(address.to_owned())}
    let mut aliases=std::collections::BTreeSet::new();
    for line in mdns.lines(){
        let f:Vec<_>=line.split_whitespace().collect();
        if f.len()!=3||f[1].trim_end_matches('.')!="_adb-tls-connect._tcp"||f[2].parse::<std::net::SocketAddr>().ok()!=Some(endpoint){continue}
        let name=f[0];let service=f[1].trim_end_matches('.');
        for candidate in [name.to_owned(),format!("{name}.{service}"),format!("{name}.{service}.local"),format!("{name}.{service}.local.")]{if devices.iter().any(|d|d.serial==candidate&&d.state=="device"){aliases.insert(candidate);}}
    }
    if aliases.len()==1{aliases.into_iter().next()}else{None}
}
pub fn connect_address(pair:&str,entered:&str)->Option<String>{
    let entered=entered.trim();
    let addr=if let Ok(port)=entered.parse::<u16>(){
        let mut ep=pair.trim().parse::<std::net::SocketAddr>().ok()?;ep.set_port(port);ep.to_string()
    }else{entered.to_owned()};
    if !valid_debug_address(&addr)||addr.parse::<std::net::SocketAddr>().ok()==pair.trim().parse::<std::net::SocketAddr>().ok(){None}else{Some(addr)}
}
// Match the R7 warehouse model families without treating arbitrary model
// strings as warehouse devices. The generic profile keeps extra personal apps.
// R7 HOME candidates must be genuine system launchers, not setup/resolver
// activities or a third-party HOME that could disappear during maintenance.
fn stock_home_candidates<'a>(homes:&'a str,system:&str)->Vec<&'a str>{
    let packages=package_list(system);
    let mut result:Vec<_>=homes.lines().map(str::trim).filter(|v|{
        if !valid_component(v){return false}
        let Some((pkg,_))=v.split_once('/')else{return false};
        let lower=v.to_ascii_lowercase();
        pkg!="vn.supra.pdalauncher"&&packages.contains(pkg)&&
            !["fallbackhome","resolveractivity","setupwizard","provision"].iter().any(|x|lower.contains(x))
    }).collect();
    result.sort_unstable();result.dedup();result
}
fn normalized_component(v:&str)->Option<String>{
    if !valid_component(v){return None}
    let (p,c)=v.split_once('/')?;
    Some(if c.starts_with('.') {format!("{p}/{p}{c}")}else{v.to_owned()})
}
fn resolved_home(raw:&str)->Option<&str>{
    let mut values=raw.lines().map(str::trim).filter(|v|valid_component(v));
    let value=values.next()?;if values.next().is_some(){None}else{Some(value)}
}
fn no_launch_activity(raw:&str,pkg:&str)->bool{
    raw.to_ascii_lowercase().contains("no activity found")&&!raw.contains(&format!("{pkg}/"))
}
fn local_backup_id(raw:&str)->Option<String>{
    if raw.len()!=16||!raw.bytes().all(|b|b.is_ascii_hexdigit())||raw=="0000000000000000"{return None}
    Some(format!("local-android-id:{}",raw.to_ascii_lowercase()))
}
fn warehouse_model(model:&str)->bool{
    let m=model.trim().to_ascii_uppercase();
    ["MT90","NLS-MT90","NLS MT90","NLSMT90","DT50"].into_iter().any(|prefix|
        m==prefix||m.strip_prefix(prefix).is_some_and(|tail|tail.starts_with('-')||tail.starts_with(' ')))
}
fn verified_setup(home:bool,guard:bool,guard_enabled:bool,permission:bool,time:bool,zone:bool,keyboard:bool)->bool{
    home&&guard&&guard_enabled&&permission&&time&&zone&&keyboard
}
fn owner_preflight(policy:&str,users:&str)->&'static str{
    if has_launcher_owner(policy){return "OWNER"}
    if !policy.lines().any(|l|l.trim().starts_with("Current Device Policy Manager state")){return "UNKNOWN_POLICY"}
    if policy.lines().any(|l|{let l=l.trim();l.starts_with("Device Owner:")||l.starts_with("Profile Owner")}){return "OTHER_OWNER"}
    if !users.lines().any(|l|l.trim()=="Users:"){return "UNKNOWN_USERS"}
    let mut ids=Vec::new();
    for l in users.lines().map(str::trim).filter(|l|l.starts_with("UserInfo{")){
        let Some(id)=l.strip_prefix("UserInfo{").and_then(|s|s.split(':').next()).and_then(|s|s.parse::<u32>().ok())else{return "UNKNOWN_USERS"};
        ids.push(id);
    }
    if ids.len()>1{"MULTIPLE_USERS"}else if ids==[0]{"ELIGIBLE_TO_TRY"}else{"UNKNOWN_USERS"}
}
// R7: no raw account names/tokens in diagnostics.
fn account_summary(raw:&str)->(Vec<u32>,std::collections::BTreeSet<String>){
    let counts=raw.lines().filter_map(|l|l.trim().strip_prefix("Accounts:")?.trim().parse().ok()).collect();
    let types=raw.lines().filter_map(|l|l.trim().strip_prefix("Account {")?.rsplit_once(", type=")?.1.strip_suffix('}')).filter(|s|!s.is_empty()&&s.len()<=128&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_.-".contains(&b))).map(str::to_owned).collect();
    (counts,types)
}
const NO_EXIT_CODE:i32=-1;
const PERMISSION_EVIDENCE_LIMIT:usize=180;
#[derive(Clone,Copy,PartialEq,Eq,Debug)]
enum PermissionStatus{Granted,Unsupported,UserActionRequired,Failed}
impl PermissionStatus{
    fn as_str(self)->&'static str{match self{Self::Granted=>"GRANTED",Self::Unsupported=>"UNSUPPORTED_BY_ADB",Self::UserActionRequired=>"USER_ACTION_REQUIRED",Self::Failed=>"FAILED"}}
}
fn shell_detail(args:&[&str])->String{
    let label=args.first().copied().unwrap_or("shell");
    if matches!(label,"pm"|"cmd"|"dpm"|"getprop"|"ime"|"date"|"dumpsys"){args.join(" ")}
    else if label=="settings"{args.iter().take(5).copied().collect::<Vec<_>>().join(" ")}
    else{args.iter().take(2).copied().collect::<Vec<_>>().join(" ")}
}
fn shell_error_output(text:&str)->bool{
    text.lines().any(|l|l.trim_start().starts_with("Error:")||l.contains("SecurityException")||l.contains("Exception occurred"))
}
fn permission_unsupported(text:&str)->bool{
    let lower=text.to_ascii_lowercase();
    ["unknown appop","unknown operation","unknown permission","unknown command","unknown service",
        "not changeable","not a changeable permission type","unsupported","not supported","no such operation",
        "no such permission","not implemented","can't find service","cannot find service","operation not supported"]
        .iter().any(|marker|lower.contains(marker))
}
fn permission_denied(text:&str)->bool{
    let lower=text.to_ascii_lowercase();
    ["permission denied","permission denial","denied","deny","granted=false","allow=false","not allowed","not permitted",
        "securityexception","operation not permitted","failed","failure"]
        .iter().any(|marker|lower.contains(marker))
}
fn permission_status(grant_exit:i32,grant_out:&str,readback_exit:i32,readback_out:&str,verified:bool)->PermissionStatus{
    if verified&&grant_exit==0&&readback_exit==0&&!shell_error_output(grant_out)&&!shell_error_output(readback_out){return PermissionStatus::Granted}
    let combined=format!("{grant_out}\n{readback_out}");
    if permission_unsupported(&combined){PermissionStatus::Unsupported}
    else if grant_exit==NO_EXIT_CODE||readback_exit==NO_EXIT_CODE{PermissionStatus::Unsupported}
    else if permission_denied(&combined)||grant_exit!=0||readback_exit!=0{PermissionStatus::Failed}
    else{PermissionStatus::UserActionRequired}
}
// Evidence is single-line, secret-redacted and bounded so it is safe in UI/log rows.
fn permission_evidence(raw:&str,marker:&str)->String{
    let lines=raw.lines().map(str::trim).filter(|l|!l.is_empty()).collect::<Vec<_>>();
    let readable=if marker.is_empty(){lines.clone()}else{lines.iter().copied().filter(|l|l.contains(marker)).collect::<Vec<_>>()};
    let selected=if readable.is_empty(){lines.join(" | ")}else{readable.join(" | ")};
    let sanitized=crate::adb_log::sanitize_record(&selected);
    let single=sanitized.split_whitespace().collect::<Vec<_>>().join(" ").replace('•',"|");
    if single.is_empty(){"(không có)".into()}
    else if single.chars().count()>PERMISSION_EVIDENCE_LIMIT{
        let mut cut=single.chars().take(PERMISSION_EVIDENCE_LIMIT-1).collect::<String>();cut.push('…');cut
    }else{single}
}
fn permission_line(scope:&str,grant_exit:i32,grant_out:&str,readback_exit:i32,readback_out:&str,marker:&str,verified:bool)->String{
    let status=permission_status(grant_exit,grant_out,readback_exit,readback_out,verified);
    let mut parts=vec![status.as_str().to_owned(),scope.to_owned(),format!("exit {grant_exit}")];
    if status!=PermissionStatus::Granted{
        let grant=permission_evidence(grant_out,"");
        if grant!="(không có)"{parts.push(format!("grant: {grant}"));}
    }
    parts.push(format!("readback(exit {readback_exit}): {}",permission_evidence(readback_out,marker)));
    if status==PermissionStatus::UserActionRequired{parts.push("DEFERRED_DEVICE".into());}
    parts.join(" • ")
}
fn verify_cert_pin(pinned:Option<&str>,actual:&str)->Result<(),String>{
    match pinned{
        Some(pin) if pin==actual=>Ok(()),
        Some(_)=>Err("Chữ ký APK khác signing_cert_sha256 trong Permission Policy; không cấp quyền".into()),
        None=>Ok(()),
    }
}
fn verify_policy_apk_signature(policy:&crate::permission_policy::AppPermissionPolicy,signer:&str,sdk:u32)->Result<(),String>{
    verify_cert_pin(policy.signing_cert_sha256.as_deref(),signer).map_err(|e|format!("Package {}: {e}",policy.package_name))?;
    if sdk<policy.min_sdk{return Err(format!("PDA SDK {sdk} thấp hơn min_sdk {} của {}",policy.min_sdk,policy.package_name));}
    Ok(())
}
/// A policy permission is failed only when its structured row is FAILED.
/// UNSUPPORTED_BY_ADB, USER_ACTION_REQUIRED and GRANTED are not errors here.
pub fn permission_failure(lines:&[String])->bool{
    lines.iter().any(|line|{
        let mut parts=line.split(" • ");
        if parts.next()!=Some("FAILED"){return false}
        let Some(package)=parts.next() else{return false};
        !package.is_empty()&&package.len()<=160&&package.contains('.')&&package.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'.'||b==b'_')
    })
}
struct VerifiedInstalledApk{
    version:u64,
    paths:Vec<String>,
    expected:String,
    signer:String,
}
/// Run the launcher privilege phases only after the APK signature gate has
/// passed. Owner, Guard and permission failures stop later phases.
fn run_launcher_privileged_phases(
    signature:Result<(),String>,
    device_owner:impl FnOnce()->Result<Vec<String>,String>,
    guard:impl FnOnce()->Result<(Vec<String>,bool,bool),String>,
    permissions:impl FnOnce()->Result<Vec<String>,String>,
)->Result<(Vec<String>,Vec<String>,bool,bool,Vec<String>),String>{
    signature?;
    let owner=device_owner()?;
    let (guard,guard_ok,guard_enabled)=guard()?;
    let permissions=permissions()?;
    Ok((owner,guard,guard_ok,guard_enabled,permissions))
}
/// A retained installed Launcher was not replaced by the local setup APK, so
/// its signer must be verified from the device before any privileged phase.
fn launcher_signature_after_install(
    source_signature:Result<(),String>,
    retained_installed:bool,
    verify_installed:impl FnOnce()->Result<(),String>,
)->Result<(),String>{
    source_signature?;
    if retained_installed{verify_installed()}else{Ok(())}
}
fn cert_unpinned_line(package:&str,actual:&str)->String{
    format!("CERT_UNPINNED • {package} • signer={actual}")
}
fn unsupported_permission_line(package:&str,permission:&str,reason:&str)->String{
    format!("UNSUPPORTED_BY_ADB • {package} • {permission} • {reason}")
}
fn permission_applicable_sdk(permission:&str,sdk:u32)->bool{
    !(permission=="android.permission.POST_NOTIFICATIONS"&&sdk<33)
}
fn oem_profile_matches(profile:&str,model:&str)->bool{
    !profile.is_empty()&&model.split(|c:char|!c.is_ascii_alphanumeric()).any(|part|part.eq_ignore_ascii_case(profile))
}
type Progress=std::sync::Arc<dyn Fn(&str,&str)+Send+Sync>;
#[derive(Clone)]
pub struct Engine { adb:PathBuf, aapt:PathBuf, progress:Option<Progress>, cancel:Option<Arc<AtomicBool>> }
impl Engine {
    pub fn new(adb:PathBuf,aapt:PathBuf)->Result<Self,String>{
        if !adb.is_absolute()||!adb.is_file(){return Err("Select an absolute path to existing ADB".into())}
        if !aapt.as_os_str().is_empty()&&(!aapt.is_absolute()||!aapt.is_file()){return Err("Invalid optional AAPT path".into())}
        Ok(Self{adb,aapt,progress:None,cancel:None})
    }
    pub fn with_progress(mut self,progress:impl Fn(&str,&str)+Send+Sync+'static)->Self{self.progress=Some(std::sync::Arc::new(progress));self}
    pub fn with_cancel(mut self,cancel:Arc<AtomicBool>)->Self{self.cancel=Some(cancel);self}
    pub fn emit_progress(&self,serial:&str,message:&str){if let Some(p)=&self.progress{p(serial,message);}}
    pub fn cancellation_requested(&self)->bool{output_cancelled(self.cancel.as_deref())}
    fn output_with_wait(exe:&Path,args:&[OsString],input:Option<&[u8]>,env:Option<(&str,&OsStr)>,wait:Option<&dyn Fn(u64)>,cancel:Option<&AtomicBool>)->Result<(bool,String),String>{
        Self::output_with_wait_timeout(exe,args,input,env,wait,cancel,None)
    }
    fn output_with_wait_timeout(exe:&Path,args:&[OsString],input:Option<&[u8]>,env:Option<(&str,&OsStr)>,wait:Option<&dyn Fn(u64)>,cancel:Option<&AtomicBool>,timeout_override:Option<Duration>)->Result<(bool,String),String>{
        Self::output_with_wait_code(exe,args,input,env,wait,cancel,timeout_override).map(|(code,text)|(code==0,text))
    }
    fn output_with_wait_code(exe:&Path,args:&[OsString],input:Option<&[u8]>,env:Option<(&str,&OsStr)>,wait:Option<&dyn Fn(u64)>,cancel:Option<&AtomicBool>,timeout_override:Option<Duration>)->Result<(i32,String),String>{
        let mut command_log=crate::adb_log::CommandLog::new(exe,args);
        if output_cancelled(cancel){command_log.cancelled();return Err("ADB command cancelled before start; rescan before retry".into())}
        let mut cmd=Command::new(exe);
        cmd.args(args);
        if let Some((k,v))=env{cmd.env(k,v);}
        #[cfg(windows)] {use std::os::windows::process::CommandExt;cmd.creation_flags(0x08000000);}
        let is_install=args.iter().any(|a|a==OsStr::new("install"));
        let is_bootstrap=args.iter().any(|arg|arg.to_string_lossy().contains("Expand-Archive"));
        let timeout=timeout_override.unwrap_or_else(||if is_install||is_bootstrap{Duration::from_secs(180)}else{Duration::from_secs(45)});
        cmd.stdin(if input.is_some(){Stdio::piped()}else{Stdio::null()}).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child=cmd.spawn().map_err(|e|e.to_string())?;
        if let Some(data)=input{
            let result=child.stdin.take().ok_or("Missing ADB stdin").and_then(|mut pipe|pipe.write_all(data).and_then(|_|pipe.write_all(b"\n")).map_err(|_|"ADB pairing input failed"));
            if let Err(e)=result{return match kill_direct_child(&mut child){Ok(())=>Err(e.into()),Err(cleanup)=>Err(format!("{e}; child cleanup failed: {cleanup}"))}}
        }
        let stdout=child.stdout.take().expect("piped stdout");
        let stderr=child.stderr.take().expect("piped stderr");
        // Drain both streams concurrently, with one shared per-command memory cap.
        let total=Arc::new(AtomicUsize::new(0));let overflow=Arc::new(AtomicBool::new(false));
        let out_total=total.clone();let out_overflow=overflow.clone();
        let err_total=total;let err_overflow=overflow.clone();
        let out=thread::spawn(move||read_bounded(Box::new(stdout),out_total,out_overflow));
        let err=thread::spawn(move||read_bounded(Box::new(stderr),err_total,err_overflow));
        let started=Instant::now();let deadline=started+timeout;
        let mut next_notice=10;let mut failure=None;let mut status=None;let mut child_cleanup_error=None;
        loop{
            if output_cancelled(cancel){command_log.cancelled();failure=Some("ADB command cancelled; device result may be unconfirmed; rescan before retry".to_owned());break}
            if overflow.load(Ordering::Acquire){command_log.finish(false);failure=Some("ADB/SDK output exceeded the 8 MiB command limit; result unconfirmed, rescan before retry".to_owned());break}
            let elapsed=started.elapsed().as_secs();
            if elapsed>=next_notice{if let Some(report)=wait{report(elapsed);}next_notice=elapsed+10;}
            match child.try_wait(){
                Ok(Some(done))=>{status=Some(done);break},
                Ok(None) if Instant::now()<deadline=>thread::sleep(Duration::from_millis(50)),
                Ok(None)=>{command_log.timed_out();failure=Some(if is_install{"INSTALL_TIMEOUT: chưa xác nhận kết quả; kiểm tra cảnh báo trên PDA, không tự thử lại".to_owned()}else{"ADB/SDK command timed out; device result unconfirmed, rescan before retry".to_owned()});break},
                Err(error)=>{failure=Some(format!("ADB process wait failed: {error}"));break}
            }
        }
        if failure.is_some()&&status.is_none(){if let Err(error)=kill_direct_child(&mut child){child_cleanup_error=Some(error);}}
        if status.is_some(){
            let drain_deadline=Instant::now()+OUTPUT_DRAIN_GRACE;
            while !out.is_finished()||!err.is_finished(){
                if output_cancelled(cancel){command_log.cancelled();failure=Some("ADB command cancelled while draining output; rescan before retry".into());break}
                if overflow.load(Ordering::Acquire){command_log.finish(false);failure=Some("ADB/SDK output exceeded the 8 MiB command limit; result unconfirmed, rescan before retry".into());break}
                if Instant::now()>=drain_deadline{command_log.finish(false);failure=Some("ADB/SDK output stream remained open after process exit; result unconfirmed, rescan before retry".into());break}
                thread::sleep(Duration::from_millis(5));
            }
        }
        let readers=join_output_readers(out,err);
        if let Some(mut error)=failure{
            if let Some(cleanup)=child_cleanup_error{error.push_str(&format!("; child cleanup failed: {cleanup}"));}
            return match readers{Ok(_)=>Err(error),Err(cleanup)=>Err(format!("{error}; output cleanup failed: {cleanup}"))}
        }
        let (out,err)=match readers{Ok(readers)=>readers,Err(error)=>{command_log.finish(false);return Err(error)}};
        if overflow.load(Ordering::Acquire){command_log.finish(false);return Err("ADB/SDK output exceeded the 8 MiB command limit; result unconfirmed, rescan before retry".into())}
        let status=status.ok_or_else(||"ADB process ended without a status".to_owned())?;
        let mut text=String::from_utf8_lossy(&out).into_owned();
        if !err.is_empty(){text.push('\n');text.push_str(&String::from_utf8_lossy(&err));}
        command_log.finish(status.success());
        Ok((status.code().unwrap_or(NO_EXIT_CODE),text))
    }
    fn adb(&self,args:&[&str])->Result<(bool,String),String>{
        self.adb_with_cancel(args,self.cancel.as_deref())
    }
    fn adb_with_cancel(&self,args:&[&str],cancel:Option<&AtomicBool>)->Result<(bool,String),String>{
        Self::output_with_wait(&self.adb,&args.iter().map(|s|OsString::from(*s)).collect::<Vec<_>>(),None,None,None,cancel)
    }
    fn adb_code(&self,args:&[&str])->Result<(i32,String),String>{
        Self::output_with_wait_code(&self.adb,&args.iter().map(|s|OsString::from(*s)).collect::<Vec<_>>(),None,None,None,self.cancel.as_deref(),None)
    }
    pub fn pair(adb:&Path,address:&str,code:&str)->Result<(),String>{
        Self::pair_with_cancel(adb,address,code,None)
    }
    pub fn pair_with_cancel(adb:&Path,address:&str,code:&str,cancel:Option<&AtomicBool>)->Result<(),String>{
        if !adb.is_absolute()||!adb.is_file(){return Err("Select an existing absolute adb path".into())}
        if !valid_debug_address(address)||!valid_pair_code(code){return Err("Invalid pairing address or six-digit code".into())}
        // Pass the pairing code only through stdin; never put it in arguments,
        // logs, saved settings, or returned errors.
        let result=Self::output_with_wait(adb,&["pair".into(),address.into()],Some(code.as_bytes()),None,None,cancel);
        match result{
            Ok((true,text)) if qr_paired_guid(&text).is_some()=>Ok(()),
            Err(error) if error.starts_with("ADB command cancelled")=>Err(error),
            _=>Err("ADB pairing not confirmed. Keep the PDA pairing dialog open and retry with its current code/port.".into())
        }
    }
    /// QR pairing: only the unique service requested by this session is eligible.
    /// The ADB daemon auto-connects the GUID returned by the TLS pairing handshake.
    pub fn pair_qr(adb:&Path,service:&str,secret:&str,cancel:&std::sync::atomic::AtomicBool,observe:&dyn Fn(&str))->Result<(),String>{
        use std::sync::atomic::Ordering;
        let started=Instant::now();
        let note=|message:String|{let seconds=started.elapsed().as_secs();observe(&format!("[{:02}:{:02}] {message}",seconds/60,seconds%60));};
        if !adb.is_absolute()||!adb.is_file()||service.len()!=17||!service.starts_with("studio-")||
            !service[7..].bytes().all(|b|b.is_ascii_alphanumeric())||
            secret.len()!=24||!secret.bytes().all(|b|b.is_ascii_alphanumeric()){
            return Err("QR session or ADB path invalid".into())
        }
        let engine=Self::new(adb.to_path_buf(),PathBuf::new())?;
        let (ok,version)=engine.adb_with_cancel(&["version"],Some(cancel))?;
        if !ok{return Err("ADB version unavailable; check platform-tools or use manual pairing.".into())}
        note(format!("adb version: {}",version.lines().next().unwrap_or("(không có)").trim()));
        let find_deadline=started+Duration::from_secs(90);
        let mut last_mdns=String::new();
        let address=loop{
            if cancel.load(Ordering::Relaxed){return Err("QR pairing cancelled".into())}
            if Instant::now()>=find_deadline{return Err("QR expired: no matching mDNS pairing service within 90 seconds. Check Wi-Fi/mDNS or use manual pairing.".into())}
            let (ok,raw)=engine.adb_with_cancel(&["mdns","services"],Some(cancel))?;
            if !ok{return Err("ADB mDNS unavailable; check platform-tools or use manual pairing.".into())}
            let summary=raw.lines().map(str::trim).filter(|line|!line.is_empty()).collect::<Vec<_>>().join(" | ");
            if summary!=last_mdns{
                note(format!("adb mdns services: {}",if summary.is_empty(){"(chưa thấy dịch vụ)"}else{summary.as_str()}));
                last_mdns=summary;
            }
            let endpoints=qr_pair_endpoints(&raw,service);
            if endpoints.len()>1{note("Có nhiều dịch vụ pairing trùng phiên QR; dừng để tránh ghép sai PDA".into());return Err("Ambiguous QR pairing endpoint; create a new QR.".into())}
            if let Some(address)=endpoints.into_iter().next(){note(format!("Thấy dịch vụ pairing khớp phiên QR: {address}"));break address}
            thread::sleep(Duration::from_millis(750));
        };
        if cancel.load(Ordering::Relaxed)||Instant::now()>=find_deadline{return Err("QR session ended".into())}
        note("Đang gửi mã ghép nối TLS qua stdin (không ghi mã vào nhật ký)".into());
        let (ok,raw)=Self::output_with_wait(adb,&["pair".into(),address.into()],Some(secret.as_bytes()),None,None,Some(cancel))?;
        let guid=if ok{qr_paired_guid(&raw)}else{None}.ok_or("QR TLS pairing not confirmed; create a new QR.")?;
        note(format!("Kết quả pair: {} • GUID {guid}",if ok{"ADB báo thành công"}else{"ADB báo thất bại"}));
        let transport=format!("{guid}._adb-tls-connect._tcp");
        let connect_deadline=started+Duration::from_secs(120);
        let mut last_devices=String::new();let mut last_connect_mdns=String::new();let mut attempted=std::collections::BTreeSet::new();
        loop{
            if cancel.load(Ordering::Relaxed){return Err("QR cancelled; pairing may already exist, verify on PDA.".into())}
            if Instant::now()>=connect_deadline{return Err("QR paired, but exact ADB transport not confirmed online within 120 seconds total. Check authorization on PDA, Wireless debugging, Wi-Fi/NAT, or try manual CONNECT.".into())}
            let devices=engine.devices_with_cancel(Some(cancel))?;
            let summary=devices.iter().map(|d|format!("{} {}",d.serial,d.state)).collect::<Vec<_>>().join(" | ");
            if summary!=last_devices{
                note(format!("adb devices -l: {}",if summary.is_empty(){"(chưa có thiết bị)"}else{summary.as_str()}));
                last_devices=summary;
            }
            let candidate=devices.iter().find(|d|d.state=="device"&&(d.serial==transport||d.serial==format!("{transport}.")||attempted.contains(&d.serial)));
            if let Some(device)=candidate{
                let hardware=engine.adb_with_cancel(&["-s",&device.serial,"shell","getprop","ro.serialno"],Some(cancel)).and_then(|(ok,text)|if ok{Ok(text)}else{Err(text)}).map(|value|value.trim().to_owned()).unwrap_or_default();
                if hardware.is_empty(){note(format!("Transport {} ở trạng thái device nhưng chưa đọc được getprop ro.serialno; chưa xác nhận serial",device.serial));return Err("ADB transport online nhưng chưa xác minh được serial PDA. Kiểm tra lại kết nối; chưa coi là thành công.".into())}
                note(format!("Đã xác nhận ADB online: transport {} state=device, serial thiết bị {}",device.serial,hardware));
                return Ok(())
            }
            let (ok,mdns)=engine.adb_with_cancel(&["mdns","services"],Some(cancel))?;
            if ok{
                let connect_addresses=qr_connect_endpoints(&mdns,&guid);
                let relevant=mdns.clone();
                if relevant!=last_connect_mdns{
                    note(format!("adb mdns services (connect): {}",relevant.lines().map(str::trim).filter(|l|!l.is_empty()).collect::<Vec<_>>().join(" | ")));
                    last_connect_mdns=relevant;
                }
                if connect_addresses.len()>1{note("Có nhiều endpoint connect cho cùng GUID; không tự chọn".into());return Err("Ambiguous ADB TLS connect endpoint for this GUID; create a new QR.".into())}
                if let Some(endpoint)=connect_addresses.into_iter().next(){
                    if attempted.insert(endpoint.clone()){
                        note(format!("Thấy endpoint _adb-tls-connect._tcp cho GUID: {endpoint}; gọi adb connect"));
                        let (connected,raw)=engine.adb_with_cancel(&["connect",endpoint.as_str()],Some(cancel))?;
                        note(format!("Kết quả adb connect {endpoint}: {}",raw.lines().map(str::trim).find(|l|!l.is_empty()).unwrap_or("(không có phản hồi)").chars().take(300).collect::<String>()));
                        if !connected{note("adb connect báo lỗi; tiếp tục theo dõi transport cho tới hết thời gian".into());}
                    }
                }
            }
            thread::sleep(Duration::from_millis(750));
        }
    }
    pub fn connect(adb:&Path,address:&str)->Result<(),String>{Self::connect_with_cancel(adb,address,None)}
    pub fn connect_with_cancel(adb:&Path,address:&str,cancel:Option<&AtomicBool>)->Result<(),String>{
        if !adb.is_absolute()||!adb.is_file()||!valid_debug_address(address){return Err("Invalid adb path or debug address".into())}
        let find=||->Result<Option<String>,String>{
            let (ok,raw)=Self::output_with_wait(adb,&["devices".into(),"-l".into()],None,None,None,cancel)?;
            if !ok{return Err("Cannot read ADB transports".into())}
            let devices=parse_devices(&raw);
            if let Some(serial)=online_endpoint(address,&devices,""){return Ok(Some(serial))}
            let mdns=Self::output_with_wait(adb,&["mdns".into(),"services".into()],None,None,None,cancel).ok().filter(|r|r.0).map(|r|r.1).unwrap_or_default();
            Ok(online_endpoint(address,&devices,&mdns))
        };
        if find()?.is_some(){return Ok(())}
        let _=Self::output_with_wait(adb,&["connect".into(),address.into()],None,None,None,cancel)?;
        for _ in 0..6{
            if cancel.is_some_and(|flag|flag.load(Ordering::Relaxed)){return Err("ADB connection cancelled; rescan before retry".into())}
            if find()?.is_some(){return Ok(())}
            thread::sleep(Duration::from_millis(50));
        }
        let ep=address.parse::<std::net::SocketAddr>().map_err(|_|"Invalid CONNECT endpoint")?;
        let tcp=match std::net::TcpStream::connect_timeout(&ep,Duration::from_secs(3)){Ok(_)=>"REACHABLE".into(),Err(e)=>format!("{:?}",e.kind())};
        Err(format!("Connection not confirmed (TCP {tcp}); check current CONNECT port, pairing, Wi-Fi/NAT and authorization. No other PDA selected."))
    }
    pub fn devices(&self)->Result<Vec<Device>,String>{
        self.devices_with_cancel(self.cancel.as_deref())
    }
    fn devices_with_cancel(&self,cancel:Option<&AtomicBool>)->Result<Vec<Device>,String>{
        let (ok,text)=self.adb_with_cancel(&["devices","-l"],cancel)?;
        if !ok{return Err(text)}
        Ok(parse_devices(&text))
    }
    /// mDNS endpoints are discovery hints only, never authorized ADB targets.
    pub fn discovery_endpoints(&self)->Result<Vec<(String,String)>,String>{
        let (ok,raw)=self.adb(&["mdns","services"])?;
        if !ok{return Err("ADB mDNS discovery unavailable".into())}
        Ok(parse_discovery_endpoints(&raw))
    }
    fn require_device(&self,serial:&str)->Result<(),String>{
        if !valid_serial(serial)||!self.devices()?.iter().any(|d|d.serial==serial&&d.state=="device"){return Err("Selected ADB device is not authorized and online".into())}
        Ok(())
    }
    pub fn inspect_apk(&self,path:&Path)->Result<ApkInfo,String>{
        if self.aapt.as_os_str().is_empty(){Self::inspect_r7_manifest_with_cancel(path,self.cancel.as_deref())}
        else{Self::inspect_apk_with_cancel(&self.aapt,path,self.cancel.as_deref())}
    }
    #[cfg(test)]
    fn inspect_r7_manifest(path:&Path)->Result<ApkInfo,String>{Self::inspect_r7_manifest_with_cancel(path,None)}
    #[cfg(not(windows))]
    fn inspect_r7_manifest_with_cancel(_path:&Path,cancel:Option<&AtomicBool>)->Result<ApkInfo,String>{
        if output_cancelled(cancel){Err("APK inspection cancelled".into())}else{Err("R7 manifest reader requires Windows PowerShell; supply AAPT on other platforms".into())}
    }
    #[cfg(windows)]
    fn inspect_r7_manifest_with_cancel(path:&Path,cancel:Option<&AtomicBool>)->Result<ApkInfo,String>{
        if output_cancelled(cancel){return Err("APK inspection cancelled".into())}
        if !path.is_absolute()||!path.is_file()||!path.extension().and_then(OsStr::to_str).is_some_and(|s|s.eq_ignore_ascii_case("apk")){return Err("Select an existing absolute APK path".into())}
        let root=std::env::var_os("SystemRoot").ok_or("Windows SystemRoot unavailable")?;
        let ps=PathBuf::from(root).join("System32").join("WindowsPowerShell").join("v1.0").join("powershell.exe");
        if !ps.is_absolute()||!ps.is_file(){return Err("Windows PowerShell unavailable".into())}
        // Fixed command; the selected path is supplied as data, never interpolated.
        let bytes:Vec<u8>=R7_MANIFEST_SCRIPT.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut encoded=String::new();
        const B64:&[u8;64]=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for chunk in bytes.chunks(3){
            let a=chunk[0] as usize;let b=chunk.get(1).copied().unwrap_or(0) as usize;let c=chunk.get(2).copied().unwrap_or(0) as usize;
            encoded.push(B64[a>>2] as char);encoded.push(B64[((a&3)<<4)|(b>>4)] as char);
            encoded.push(if chunk.len()>1{B64[((b&15)<<2)|(c>>6)] as char}else{'='});
            encoded.push(if chunk.len()>2{B64[c&63] as char}else{'='});
        }
        let args=["-NoLogo".into(),"-NoProfile".into(),"-NonInteractive".into(),"-EncodedCommand".into(),OsString::from(encoded)];
        let (ok,out)=Self::output_with_wait(&ps,&args,None,Some(("SUPRA_R7_APK_PATH",path.as_os_str())),None,cancel)?;
        if !ok{return Err("R7 could not read APK manifest; malformed/split APK or unsupported metadata".into())}
        let mut rows=out.lines().filter_map(|l|l.trim().strip_prefix("SUPRA_R7_MANIFEST="));
        let raw=rows.next().ok_or("Missing R7 manifest result")?;
        if rows.next().is_some(){return Err("Ambiguous manifest result".into())}
        let value:serde_json::Value=serde_json::from_str(raw).map_err(|_|"Invalid R7 manifest result")?;
        let package=value.get("Package").and_then(|v|v.as_str()).filter(|p|valid_package(p)).ok_or("Invalid APK package")?;
        let version=value.get("Code").and_then(|v|v.as_u64()).filter(|v|*v>0).ok_or("Invalid APK versionCode")?;
        Ok(ApkInfo{package:package.to_owned(),version})
    }
    pub fn inspect_apk_with(aapt:&Path,path:&Path)->Result<ApkInfo,String>{
        Self::inspect_apk_with_cancel(aapt,path,None)
    }
    pub fn inspect_apk_with_cancel(aapt:&Path,path:&Path,cancel:Option<&AtomicBool>)->Result<ApkInfo,String>{
        if output_cancelled(cancel){return Err("APK inspection cancelled".into())}
        if !aapt.is_absolute()||!aapt.is_file(){return Err("Invalid aapt path".into())}
        if !path.is_absolute()||!path.is_file()||!path.extension().and_then(OsStr::to_str).is_some_and(|s|s.eq_ignore_ascii_case("apk")){return Err("Select an existing absolute APK path".into())}
        let args=["dump".into(),"badging".into(),path.as_os_str().to_owned()];
        let (ok,text)=Self::output_with_wait(aapt,&args,None,None,None,cancel)?;
        if !ok{return Err(text)}
        parse_badging(&text)
    }
    pub fn inspect_signer(java:&Path,jar:&Path,path:&Path)->Result<String,String>{
        Self::inspect_signer_with_cancel(java,jar,path,None)
    }
    pub fn inspect_signer_with_cancel(java:&Path,jar:&Path,path:&Path,cancel:Option<&AtomicBool>)->Result<String,String>{
        if output_cancelled(cancel){return Err("APK inspection cancelled".into())}
        if !java.is_absolute()||!java.is_file()||!jar.is_absolute()||!jar.is_file(){return Err("Select java.exe and Android SDK apksigner.jar".into())}
        let args=["-jar".into(),jar.as_os_str().to_owned(),"verify".into(),"--print-certs".into(),path.as_os_str().to_owned()];
        let (ok,out)=Self::output_with_wait(java,&args,None,None,None,cancel)?;
        if !ok{return Err("APK signature verification failed".into())}
        parse_signer(&out)
    }
    fn shell(&self,serial:&str,args:&[&str])->Result<String,String>{
        // Report command names, not raw results (which may contain device/account data).
        let detail=shell_detail(args);
        self.emit_progress(serial,&format!("RUN adb shell {detail}"));
        let result=(||{
            self.require_device(serial)?;
            let mut command=vec!["-s",serial,"shell"];command.extend_from_slice(args);
            let (ok,out)=self.adb(&command)?;
            if !ok||shell_error_output(&out){return Err(out)}
            Ok(out.trim().to_owned())
        })();
        self.emit_progress(serial,&format!("{} adb shell {detail}",if result.is_ok(){"DONE"}else{"FAIL"}));
        result
    }
    // Probe keeps the real exit code and keeps "Error:" output for evidence.
    fn shell_probe(&self,serial:&str,args:&[&str])->Result<(i32,String),String>{
        let detail=shell_detail(args);
        self.emit_progress(serial,&format!("RUN adb shell {detail}"));
        let result=(||{
            self.require_device(serial)?;
            let mut command=vec!["-s",serial,"shell"];command.extend_from_slice(args);
            let (code,out)=self.adb_code(&command)?;
            Ok((code,out.trim().to_owned()))
        })();
        self.emit_progress(serial,&format!("{} adb shell {detail}",if result.is_ok(){"DONE"}else{"FAIL"}));
        result
    }
    fn shell_probe_or_error(&self,serial:&str,args:&[&str])->(i32,String){
        match self.shell_probe(serial,args){Ok(value)=>value,Err(error)=>(NO_EXIT_CODE,error)}
    }
    fn hardware_serial(&self,serial:&str)->Result<String,String>{
        let mut hardware=self.shell(serial,&["getprop","ro.serialno"])?;
        if hardware.is_empty()||hardware.eq_ignore_ascii_case("unknown"){
            hardware=self.shell(serial,&["getprop","ro.boot.serialno"])?;
        }
        if hardware.is_empty()||hardware.eq_ignore_ascii_case("unknown")||!valid_serial(&hardware){return Err("Hardware serial unconfirmed".into())}
        Ok(hardware)
    }
    // R7 restricts device operations to Android user 0. Local Android ID is
    // only a backup identity when hardware serial is unavailable, never an
    // enrollment or maintenance identity.
    pub fn require_user_zero(&self,serial:&str)->Result<(),String>{
        if self.shell(serial,&["am","get-current-user"])?!="0"{return Err("Android user 0 required; no changes to another user".into())}
        Ok(())
    }
    fn optimizer_identity(&self,serial:&str)->Result<String,String>{
        self.require_user_zero(serial)?;
        if let Ok(hardware)=self.hardware_serial(serial){return Ok(hardware)}
        let local=self.shell(serial,&["settings","--user","0","get","secure","android_id"])?;
        local_backup_id(&local).ok_or("No stable local backup identity; no configuration changes".into())
    }
    pub fn target_identity(&self,serial:&str)->Result<TargetIdentity,String>{
        let identity=self.optimizer_identity(serial)?;
        let model=self.shell(serial,&["getprop","ro.product.model"])?;
        if model.is_empty()||model.eq_ignore_ascii_case("unknown"){return Err("Model not confirmed".into())}
        let sdk=self.shell(serial,&["getprop","ro.build.version.sdk"])?.parse::<u32>().map_err(|_|"Android SDK not confirmed")?;
        if sdk==0{return Err("Android SDK not confirmed".into())}
        let raw=self.shell(serial,&["getprop","ro.build.fingerprint"])?;
        let fingerprint=backup_fingerprint(&raw)?.to_owned();
        Ok(TargetIdentity{identity,model,sdk,fingerprint})
    }
    /// Remove Launcher only after a verified server repair receipt for this
    /// physical serial and a second local readback of stock HOME / no admin.
    pub fn uninstall_handed_over_launcher(&self,serial:&str,approved_serial:&str)->Result<Vec<String>,String>{
        self.require_user_zero(serial)?;
        let identity=self.target_identity(serial)?;
        if identity.identity.starts_with("local-android-id:")||!identity.identity.eq_ignore_ascii_case(approved_serial){return Err("Serial vật lý không khớp biên nhận bàn giao".into());}
        let policy=self.shell(serial,&["dumpsys","device_policy"])?;
        let users=self.shell(serial,&["pm","list","users"])?;
        if owner_preflight(&policy,&users)!="ELIGIBLE_TO_TRY"||policy.contains("vn.supra.pdalauncher/"){return Err("Launcher hoặc chính sách quản trị chưa được thu hồi xác minh".into());}
        let services=self.shell(serial,&["settings","--user","0","get","secure","enabled_accessibility_services"])?;
        if services.split(':').any(|v|v.starts_with("vn.supra.pdalauncher/")){return Err("Guard Launcher vẫn hoạt động".into());}
        let homes=self.shell(serial,&["cmd","package","query-activities","--brief","--components","--user","0","-a","android.intent.action.MAIN","-c","android.intent.category.HOME"])?;
        let system=self.shell(serial,&["pm","list","packages","-s","--user","0"])?;
        let candidates=stock_home_candidates(&homes,&system);
        let current=self.shell(serial,&["cmd","package","resolve-activity","--brief","--user","0","-a","android.intent.action.MAIN","-c","android.intent.category.HOME"])?;
        let home=resolved_home(&current).filter(|v|candidates.iter().any(|x|normalized_component(x)==normalized_component(v))).or_else(||if candidates.len()==1{Some(candidates[0])}else{None}).ok_or("Không xác minh được Home Android duy nhất")?;
        if self.target_identity(serial)?!=identity{return Err("Thiết bị đã thay đổi".into());}
        self.shell(serial,&["cmd","package","set-home-activity","--user","0",home])?;
        let readback=self.shell(serial,&["cmd","package","resolve-activity","--brief","--user","0","-a","android.intent.action.MAIN","-c","android.intent.category.HOME"])?;
        if !resolved_home(&readback).is_some_and(|v|normalized_component(v)==normalized_component(home)){return Err("Khôi phục Home chưa xác minh; chưa gỡ Launcher".into());}
        if self.target_identity(serial)?!=identity{return Err("Thiết bị đã thay đổi".into());}
        if self.installed(serial,"vn.supra.pdalauncher")?.is_some(){
            let out=self.shell(serial,&["pm","uninstall","--user","0","vn.supra.pdalauncher"])?;
            if !out.lines().any(|l|l.trim()=="Success"){return Err("Android chưa xác nhận gỡ Launcher".into());}
        }
        if self.installed(serial,"vn.supra.pdalauncher")?.is_some(){return Err("Launcher vẫn còn cài đặt".into());}
        let after=self.shell(serial,&["cmd","package","resolve-activity","--brief","--user","0","-a","android.intent.action.MAIN","-c","android.intent.category.HOME"])?;
        if self.target_identity(serial)?!=identity||!resolved_home(&after).is_some_and(|v|normalized_component(v)==normalized_component(home)){return Err("Chưa xác minh Home sau gỡ".into());}
        Ok(vec![format!("PASS • Home Android: {home}"),"PASS • Launcher đã gỡ cho user 0".into()])
    }

    /// Compatibility wrapper for the Báo hàng package. All five managed APKs
    /// now use the same versioned Permission Policy path.
    pub fn configure_bao_hang(&self,serial:&str,apk:&Path,expected:&str)->Result<Vec<String>,String>{
        self.configure_apk_permissions(serial,apk,expected)
    }
    /// Apply the versioned Permission Policy to one installed APK. The source
    /// APK signature and the installed code hash are verified before any
    /// mutation; a pinned signing certificate mismatch fails closed. When the
    /// policy deliberately leaves the certificate unpinned, the actual signer
    /// digest is reported with CERT_UNPINNED rather than a fabricated hash.
    pub fn configure_apk_permissions(&self,serial:&str,apk:&Path,expected:&str)->Result<Vec<String>,String>{
        let policies=crate::permission_policy::builtin().map_err(|e|format!("Permission Policy không hợp lệ: {e}"))?;
        let identity=self.target_identity(serial)?;
        let info=self.inspect_apk(apk)?;
        let policy=policies.app(&info.package).ok_or_else(||format!("APK {} không có trong Permission Policy; không cấp quyền",info.package))?;
        if file_sha256(apk)?!=expected{return Err("APK nguồn không khớp SHA256 đã xác minh; không cấp quyền".into());}
        let java=find_java()?;
        let jar=find_apksigner_jar()?;
        let signer=Self::inspect_signer_with_cancel(&java,&jar,apk,self.cancel.as_deref())?;
        verify_policy_apk_signature(policy,&signer,identity.sdk)?;
        let paths=self.installed_apk_paths(serial,&info.package)?;
        if paths.len()!=1||self.installed_file_sha256(serial,&paths[0])?!=expected||self.target_identity(serial)?!=identity{return Err(format!("APK {} đang cài không khớp SHA256",info.package));}
        let verify=||->Result<(),String>{
            if self.target_identity(serial)?!=identity||self.installed_apk_paths(serial,&info.package)?!=paths||self.installed_file_sha256(serial,&paths[0])?!=expected{return Err(format!("Thiết bị hoặc APK {} đã thay đổi",info.package));}Ok(())
        };
        let mut lines=Vec::new();
        if policy.signing_cert_sha256.is_none(){lines.push(cert_unpinned_line(&info.package,&signer));}
        lines.extend(self.apply_app_permission_policy(serial,policy,&identity,&verify)?);
        Ok(lines)
    }
    /// Apply the versioned Permission Policy to an already installed package.
    /// The installed APK is extracted and its signer verified before any
    /// mutation; a pinned certificate mismatch fails closed. Used when the PDA
    /// already holds a newer version than setup-apk (no downgrade) and when
    /// configuring an existing Launcher without a local APK.
    fn verify_installed_apk_signature(&self,serial:&str,package:&str,policy:&crate::permission_policy::AppPermissionPolicy,sdk:u32)->Result<VerifiedInstalledApk,String>{
        let version=self.installed(serial,package)?.ok_or_else(||format!("APK {package} chưa được cài; không cấp quyền"))?;
        if sdk<policy.min_sdk{return Err(format!("PDA SDK {sdk} thấp hơn min_sdk {} của {}",policy.min_sdk,package));}
        let paths=self.installed_apk_paths(serial,package)?;
        if paths.len()!=1{return Err(format!("APK {package} đang cài không xác minh được (split APK)"));}
        let expected=self.installed_file_sha256(serial,&paths[0])?;
        let export_dir=std::env::temp_dir().join(format!("supra-permission-{}",uuid::Uuid::new_v4()));
        let signer=(||->Result<String,String>{
            self.export_apk(serial,package,&export_dir)?;
            let file=export_dir.join(format!("01-{}",paths[0].rsplit('/').next().ok_or("Invalid APK path")?));
            if !file.is_file(){return Err(format!("Không trích xuất được APK đang cài của {package}"))}
            let java=find_java()?;
            let jar=find_apksigner_jar()?;
            Self::inspect_signer_with_cancel(&java,&jar,&file,self.cancel.as_deref())
        })();
        let _=std::fs::remove_dir_all(&export_dir);
        let signer=signer?;
        verify_policy_apk_signature(policy,&signer,sdk)?;
        Ok(VerifiedInstalledApk{version,paths,expected,signer})
    }
    pub fn configure_installed_apk_permissions(&self,serial:&str,package:&str)->Result<Vec<String>,String>{
        if !valid_package(package){return Err("Invalid package name".into())}
        let policies=crate::permission_policy::builtin().map_err(|e|format!("Permission Policy không hợp lệ: {e}"))?;
        let policy=policies.app(package).ok_or_else(||format!("APK {package} không có trong Permission Policy; không cấp quyền"))?;
        let identity=self.target_identity(serial)?;
        let verified=self.verify_installed_apk_signature(serial,package,policy,identity.sdk)?;
        let verify=||->Result<(),String>{
            if self.target_identity(serial)?!=identity||self.installed(serial,package)?!=Some(verified.version)||self.installed_apk_paths(serial,package)?!=verified.paths||self.installed_file_sha256(serial,&verified.paths[0])?!=verified.expected{return Err(format!("Thiết bị hoặc APK {package} đã thay đổi"));}Ok(())
        };
        let mut lines=Vec::new();
        if policy.signing_cert_sha256.is_none(){lines.push(cert_unpinned_line(package,&verified.signer));}
        lines.extend(self.apply_app_permission_policy(serial,policy,&identity,&verify)?);
        Ok(lines)
    }
    fn apply_app_permission_policy(&self,serial:&str,policy:&crate::permission_policy::AppPermissionPolicy,identity:&TargetIdentity,verify:&dyn Fn()->Result<(),String>)->Result<Vec<String>,String>{
        let package=&policy.package_name;
        let mut lines=Vec::new();
        for op in &policy.appops{
            verify()?;
            let (label,set_code,set_out,get_code,get_out,marker,verified)=if op=="NOTIFICATION_ALLOW_DND"{
                let (set_code,set_out)=self.shell_probe_or_error(serial,&["cmd","notification","allow_dnd",package]);
                let (read_code,read_out)=self.shell_probe_or_error(serial,&["settings","--user","0","get","secure","enabled_notification_policy_access_packages"]);
                let verified=read_out.split(':').any(|p|p==package.as_str());
                ("Không làm phiền".to_owned(),set_code,set_out,read_code,read_out,package.clone(),verified)
            }else{
                let (set_code,set_out)=self.shell_probe_or_error(serial,&["cmd","appops","set","--user","0",package,op,"allow"]);
                let (get_code,get_out)=self.shell_probe_or_error(serial,&["cmd","appops","get","--user","0",package,op]);
                let marker=format!("{op}:");
                let verified=get_out.lines().any(|l|l.trim_start().starts_with(&format!("{op}: allow")));
                (format!("appop {op}"),set_code,set_out,get_code,get_out,marker,verified)
            };
            lines.push(permission_line(&format!("{} • {}",package,label),set_code,&set_out,get_code,&get_out,&marker,verified));
        }
        if policy.battery_exemption{
            verify()?;
            let battery_arg=format!("+{package}");
            let (battery_code,battery_out)=self.shell_probe_or_error(serial,&["cmd","deviceidle","whitelist",&battery_arg]);
            let (battery_read_code,battery_read_out)=self.shell_probe_or_error(serial,&["dumpsys","deviceidle","whitelist"]);
            let battery_verified=battery_read_out.lines().any(|l|l.split(',').any(|p|p==package.as_str()));
            lines.push(permission_line(&format!("{} • Không tối ưu pin",package),battery_code,&battery_out,battery_read_code,&battery_read_out,package,battery_verified));
        }
        for permission in &policy.permissions{
            verify()?;
            if !permission_applicable_sdk(permission,identity.sdk){
                lines.push(unsupported_permission_line(package,permission,&format!("Android SDK {} < 33",identity.sdk)));
                continue;
            }
            let (grant_code,grant_out)=self.shell_probe_or_error(serial,&["pm","grant","--user","0",package,permission]);
            let (read_code,read_out)=self.shell_probe_or_error(serial,&["dumpsys","package",package]);
            let granted=read_out.lines().any(|l|l.trim_start().starts_with(&format!("{permission}: granted=true")));
            lines.push(permission_line(&format!("{} • {}",package,permission),grant_code,&grant_out,read_code,&read_out,&format!("{permission}: granted="),granted));
        }
        if let Ok(model)=self.shell(serial,&["getprop","ro.product.model"]){
            for (profile,oem) in &policy.oem_profiles{
                if !oem_profile_matches(profile,&model){continue}
                for vendor in &oem.vendor_packages{
                    verify()?;
                    let state=self.shell(serial,&["dumpsys","package",vendor]).ok().and_then(|raw|package_enabled_state(&raw,vendor).ok());
                    let label=match state{Some(0)|Some(1)=>"ENABLED",Some(3)=>"DISABLED_UNCHANGED",Some(_)=>"STATE_UNCONFIRMED",None=>"NOT_INSTALLED_OR_UNCONFIRMED"};
                    lines.push(format!("OEM_PROFILE {profile} {} • {} • {vendor} {label} • vendor packages are never disabled",oem.strategy,package));
                }
            }
        }
        verify()?;
        Ok(lines)
    }

    pub fn setup_launcher(&self,serial:&str,path:&Path,keyboard:Option<&str>,optimize:bool,battery:bool,restore:&Path,business_packages:&std::collections::BTreeSet<String>)->Result<Vec<String>,String>{
        self.configure_launcher(serial,Some(path),keyboard,optimize,battery,restore,business_packages)
    }
    pub fn configure_existing_launcher(&self,serial:&str,keyboard:Option<&str>,optimize:bool,battery:bool,restore:&Path,business_packages:&std::collections::BTreeSet<String>)->Result<Vec<String>,String>{
        self.configure_launcher(serial,None,keyboard,optimize,battery,restore,business_packages)
    }
    /// Verify the Launcher APK signer before any Device Owner, Guard or
    /// permission mutation. A local setup APK is checked before install; an
    /// existing installation is extracted and checked before configuration.
    fn verify_launcher_apk_signature(&self,serial:&str,path:Option<&Path>,sdk:u32)->Result<(),String>{
        const PKG:&str="vn.supra.pdalauncher";
        let policies=crate::permission_policy::builtin().map_err(|e|format!("Permission Policy không hợp lệ: {e}"))?;
        let policy=policies.app(PKG).ok_or_else(||format!("APK {PKG} không có trong Permission Policy; không cấp quyền"))?;
        if let Some(path)=path{
            let java=find_java()?;
            let jar=find_apksigner_jar()?;
            let signer=Self::inspect_signer_with_cancel(&java,&jar,path,self.cancel.as_deref())?;
            verify_policy_apk_signature(policy,&signer,sdk)
        }else{
            self.verify_installed_apk_signature(serial,PKG,policy,sdk).map(|_|())
        }
    }
    fn configure_launcher(&self,serial:&str,path:Option<&Path>,keyboard:Option<&str>,optimize:bool,_battery:bool,restore:&Path,business_packages:&std::collections::BTreeSet<String>)->Result<Vec<String>,String>{
        const PKG:&str="vn.supra.pdalauncher";
        const ADMIN:&str="vn.supra.pdalauncher/.LauncherAdminReceiver";
        const HOME:&str="vn.supra.pdalauncher/.MainActivity";
        const GUARD:&str="vn.supra.pdalauncher/.GuardService";
        self.require_user_zero(serial)?;
        if let Some(path)=path{if self.inspect_apk(path)?.package!=PKG{return Err("Setup requires Launcher APK".into())}}
        else if self.installed(serial,PKG)?.is_none(){return Err("Launcher is not installed; install it before configuration".into())}
        if let Some(ime)=keyboard{if !valid_component(ime){return Err("Invalid keyboard component".into())}}
        let hardware=self.hardware_serial(serial)?;
        if optimize&&(!restore.is_absolute()||restore.is_dir()){return Err("Choose an absolute restore log path before setup".into())}
        let model=self.shell(serial,&["getprop","ro.product.model"])?;
        let sdk=self.shell(serial,&["getprop","ro.build.version.sdk"])?;
        let sdk_value=sdk.parse::<u32>().unwrap_or(0);
        if sdk_value<29{return Err("Setup requires Android 10+".into())}
        let source_signature=self.verify_launcher_apk_signature(serial,path,sdk_value);
        if let Err(error)=&source_signature{return Err(error.clone())}
        let mut lines=vec![format!("Serial {hardware} • {model} • API {sdk}")];
        let mut retained_installed=false;
        if let Some(path)=path{
            match self.install(serial,path)?{
                InstallResult::Installed{version}=>lines.push(format!("Launcher installed {version}")),
                InstallResult::Skipped{installed}=>{retained_installed=true;lines.push(format!("Launcher retained {installed}"));},
                InstallResult::Blocked{reason}|InstallResult::Failed{reason}=>return Err(reason)
            }
        }
        // When the newer installed Launcher is retained, the local APK signer
        // check does not cover the code left on the PDA; verify the installed
        // APK before Device Owner, Guard or permission changes.
        let signature=launcher_signature_after_install(source_signature,retained_installed,||self.verify_launcher_apk_signature(serial,None,sdk_value));
        if let Err(error)=&signature{return Err(error.clone())}
        // R7 preserves a verified stock HOME before changing Launcher.
        let homes=self.shell(serial,&["cmd","package","query-activities","--brief","--components","--user","0","-a","android.intent.action.MAIN","-c","android.intent.category.HOME"])?;
        let system=self.shell(serial,&["pm","list","packages","-s","--user","0"])?;
        let stock=stock_home_candidates(&homes,&system);
        if stock.is_empty(){return Err("No verified fallback HOME; Launcher configuration stopped".into())}
        let original=self.shell(serial,&["cmd","package","resolve-activity","--brief","--user","0","-a","android.intent.action.MAIN","-c","android.intent.category.HOME"])?;
        if restore.is_absolute(){
            let current=resolved_home(&original).filter(|v|stock.iter().any(|candidate|normalized_component(candidate)==normalized_component(v)));
            if let Some(current)=current{
                let fp_raw=self.shell(serial,&["getprop","ro.build.fingerprint"])?;
                let fp=backup_fingerprint(&fp_raw)?;
                let home_path=restore.with_extension("home.tsv");
                let _backup_guard=BACKUP_LOG_LOCK.lock().unwrap_or_else(|p|p.into_inner());
                let old=if home_path.exists(){std::fs::read_to_string(&home_path).map_err(|e|e.to_string())?}else{String::new()};
                let recorded=old.lines().any(|l|l.split('\t').next()==Some(hardware.as_str()));
                if !recorded{
                    let mut file=std::fs::OpenOptions::new().create(true).append(true).open(&home_path).map_err(|e|e.to_string())?;
                    writeln!(file,"{hardware}\t{fp}\t{current}").map_err(|e|e.to_string())?;file.sync_all().map_err(|e|e.to_string())?;
                }
            }
        }
        let owners=self.shell(serial,&["dumpsys","device_policy"])?;
        let users=self.shell(serial,&["pm","list","users"]).unwrap_or_default();
        let preflight=owner_preflight(&owners,&users);
        lines.push(format!("Owner preflight: {preflight}"));
        if matches!(preflight,"OTHER_OWNER"|"UNKNOWN_POLICY"){return Err("Other or unconfirmed Android management policy; configuration stopped".into())}
        let (owner_lines,guard_lines,guard_ok,guard_enabled,policy_lines)=run_launcher_privileged_phases(
            signature,
            ||{
                let mut owner_lines=Vec::new();
                if preflight=="ELIGIBLE_TO_TRY"{
                    let command=self.shell(serial,&["dpm","set-device-owner","--user","0",ADMIN]);
                    if command.as_ref().err().is_some_and(|e|{let s=e.to_ascii_lowercase();s.contains("unknown option")||s.contains("invalid option")||s.contains("unknown command")||s.contains("usage:")}){
                        if let Err(e)=self.shell(serial,&["dpm","set-device-owner",ADMIN]){owner_lines.push(format!("Owner compatibility result: {e}"));}
                    }else if let Err(e)=command{owner_lines.push(format!("Owner request result: {e}"));}
                }
                let owner=has_launcher_owner(&self.shell(serial,&["dumpsys","device_policy"])?);
                owner_lines.push(if owner{"Device Owner PASS".into()}else{"Device Owner NOT_CONFIRMED • Standard fallback; no reset/account removal".into()});
                if !owner{
                    if let Ok(raw)=self.shell(serial,&["dumpsys","account"]){
                        let (counts,types)=account_summary(&raw);
                        owner_lines.push(format!("Owner diagnostics • account counts {counts:?} • types {types:?} (no account names)"));
                    }
                }
                Ok(owner_lines)
            },
            ||{
                let mut guard_lines=Vec::new();
                let current=self.shell(serial,&["settings","--user","0","get","secure","enabled_accessibility_services"])?;
                let mut services:Vec<&str>=current.split(':').filter(|s|!s.is_empty()&&*s!="null").collect();
                if services.iter().any(|s|!valid_component(s)){return Err("Existing accessibility component malformed; preserved".into())}
                if !services.contains(&GUARD){services.push(GUARD);}
                let combined=services.join(":");
                self.shell(serial,&["settings","--user","0","put","secure","enabled_accessibility_services",&combined])?;
                self.shell(serial,&["settings","--user","0","put","secure","accessibility_enabled","1"])?;
                let verified=self.shell(serial,&["settings","--user","0","get","secure","enabled_accessibility_services"])?;
                let guard_ok=verified.split(':').any(|v|v==GUARD);
                let guard_enabled=self.shell(serial,&["settings","--user","0","get","secure","accessibility_enabled"]).is_ok_and(|v|v=="1");
                guard_lines.push(if guard_ok&&guard_enabled{"Guard PASS".into()}else{"Guard NOT_CONFIRMED".into()});
                Ok((guard_lines,guard_ok,guard_enabled))
            },
            ||self.configure_installed_apk_permissions(serial,PKG),
        )?;
        lines.extend(owner_lines);
        lines.extend(guard_lines);
        let permission_ok=!permission_failure(&policy_lines);
        lines.extend(policy_lines);
        let mut time_ok=false;let mut zone_ok=false;
        for k in ["auto_time","auto_time_zone"]{
            let ok=self.shell(serial,&["settings","put","global",k,"1"]).is_ok()&&self.shell(serial,&["settings","get","global",k]).is_ok_and(|v|v=="1");
            if k=="auto_time"{time_ok=ok;}else{zone_ok=ok;}
            lines.push(format!("{k} {}",if ok{"PASS"}else{"NOT_CONFIRMED"}));
        }
        let epoch=self.shell(serial,&["date","+%s"]).ok().and_then(|s|s.parse::<u64>().ok());
        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok().map(|d|d.as_secs());
        lines.push(if epoch.zip(now).is_some_and(|(a,b)|a.abs_diff(b)<=60){"Device clock within PC 60s PASS".into()}else{"Device clock NOT_CONFIRMED".into()});
        let mut keyboard_ok=keyboard.is_none();
        if let Some(ime)=keyboard{
            let list=self.shell(serial,&["ime","list","-a","-s"])?;
            if !list.lines().any(|l|l.trim()==ime){lines.push("Keyboard NOT_INSTALLED".into());}
            else{
                keyboard_ok=self.shell(serial,&["ime","enable",ime]).is_ok()&&self.shell(serial,&["ime","set",ime]).is_ok()&&self.shell(serial,&["settings","--user","0","get","secure","default_input_method"]).is_ok_and(|v|v==ime);
                lines.push(format!("Keyboard {}",if keyboard_ok{"PASS"}else{"NOT_CONFIRMED"}));
            }
        }
        self.shell(serial,&["cmd","package","set-home-activity","--user","0",HOME])?;
        let home=self.shell(serial,&["cmd","package","resolve-activity","--brief","--user","0","-a","android.intent.action.MAIN","-c","android.intent.category.HOME"])?;
        let home_ok=resolved_home(&home).is_some_and(|v|normalized_component(v)==normalized_component(HOME));
        lines.push(if home_ok{"HOME PASS".into()}else{"HOME NOT_CONFIRMED • select default Home".into()});
        if home_ok{self.shell(serial,&["am","start","--user","0","-n",HOME])?;}
        let configuration_ok=verified_setup(home_ok,guard_ok,guard_enabled,permission_ok,time_ok,zone_ok,keyboard_ok);
        lines.push(if configuration_ok{"LAUNCHER_CONFIGURATION_PASS • check enrollment separately".into()}else{"LAUNCHER_CONFIGURATION_NOT_CONFIRMED".into()});
        if optimize{
            if configuration_ok{
                lines.extend(self.optimize_optional(serial,restore,business_packages)?);
            }else{lines.push("OPTIMIZER_SKIPPED • Launcher configuration not verified".into());}
        }
        Ok(lines)
    }
    // Standalone R7 menu 4; full setup calls this same implementation only after HOME.
    pub fn optimize_optional(&self,serial:&str,restore:&Path,business_packages:&std::collections::BTreeSet<String>)->Result<Vec<String>,String>{
        const PKG:&str="vn.supra.pdalauncher";
        if !restore.is_absolute()||restore.is_dir(){return Err("Choose an absolute backup file path".into())}
        let hardware=self.optimizer_identity(serial)?;
        let sdk=self.shell(serial,&["getprop","ro.build.version.sdk"])?;
        if sdk.parse::<u32>().unwrap_or(0)<26{return Err("Optimizer requires Android 8 or later".into())}
        let mut lines=Vec::new();
        let all_raw=self.shell(serial,&["pm","list","packages","--user","0"])?;
        let disabled_raw=self.shell(serial,&["pm","list","packages","-d","--user","0"])?;
        let all=package_list(&all_raw);let disabled=package_list(&disabled_raw);
        if all.is_empty(){return Err("OPTIMIZER_NOT_CONFIRMED: empty package inventory; no packages changed".into())}
        let mut protected=business_packages.clone();
        protected.insert(PKG.into());
        for pkg in PROTECTED_GOOGLE_PACKAGES{protected.insert(pkg.into());}
        protected.extend(crate::permission_policy::protected_oem_packages());
        let home=self.shell(serial,&["cmd","package","query-activities","--brief","--components","--user","0","-a","android.intent.action.MAIN","-c","android.intent.category.HOME"])?;
        let imes=self.shell(serial,&["ime","list","-a","-s"])?;
        if !home.lines().any(|l|valid_component(l.trim()))||!imes.lines().any(|l|valid_component(l.trim())){return Err("HOME/IME inventory not verified; no optimizer mutation".into())}
        let admins=self.shell(serial,&["dumpsys","device_policy"])?;
        let services=self.shell(serial,&["settings","get","secure","enabled_accessibility_services"])?;
        if !admins.lines().any(|l|l.contains("Device Policy Manager state")){return Err("Device policy not verified; no optimizer mutation".into())}
        for pkg in OPTIONAL_GOOGLE{
            let marker=format!("{pkg}/");
            if [&home,&imes,&services].iter().any(|s|s.contains(&marker))||admins.contains(pkg){protected.insert(pkg.into());}
        }
        let fingerprint_raw=self.shell(serial,&["getprop","ro.build.fingerprint"])?;
        let fingerprint=backup_fingerprint(&fingerprint_raw)?;
        let mut candidates=0;let mut verified=0;
        // Full setup runs the complete 17-package allowlist on every model.
        // Existence, protection and enabled state are verified before any disable.
        for pkg in OPTIONAL_GOOGLE{
            let reason=optional_reason(pkg,&all,&disabled,&protected);
            if reason!="CANDIDATE"{lines.push(format!("OPTIMIZER_SKIP {pkg} {reason}"));continue}
            candidates+=1;
            // Check physical identity again before mutation and keep a durable restore record.
            if self.optimizer_identity(serial)?!=hardware{return Err("Hardware serial changed; stop setup".into())}
            let state=match self.shell(serial,&["dumpsys","package",pkg]).and_then(|v|package_enabled_state(&v,pkg)){
                Ok(v)=>v,Err(e)=>{lines.push(format!("OPTIMIZER_NOT_CONFIRMED {pkg}: {e}; no change"));continue}
            };
            if !matches!(state,0|1){lines.push(format!("OPTIMIZER_SKIP {pkg} ORIGINAL_DISABLED_STATE"));candidates-=1;continue}
            if self.installed(serial,pkg)?.is_none(){lines.push(format!("OPTIMIZER_SKIP {pkg} NOT_INSTALLED_BEFORE_DISABLE"));candidates-=1;continue}
            if self.shell(serial,&["getprop","ro.build.fingerprint"])?!=fingerprint{return Err("Firmware changed; stop optimizer".into())}
            let _backup_guard=BACKUP_LOG_LOCK.lock().unwrap_or_else(|p|p.into_inner());
            let prior=if restore.exists(){std::fs::read_to_string(restore).map_err(|e|e.to_string())?}else{String::new()};
            let records:Vec<_>=prior.lines().map(|l|l.split('\t').collect::<Vec<_>>()).filter(|v|v.first()==Some(&hardware.as_str())&&(v.get(1)==Some(&pkg)||v.get(2)==Some(&pkg))).collect();
            if records.iter().any(|v|v.len()!=4||v[1]!=fingerprint||!matches!(v[3],"0"|"1")){return Err("Legacy or mismatched backup; choose a new restore log before changing packages".into())}
            if records.is_empty(){
                let mut log=std::fs::OpenOptions::new().create(true).append(true).open(restore).map_err(|e|e.to_string())?;
                append_backup_log_unlocked(&mut log,&[format!("{hardware}\t{fingerprint}\t{pkg}\t{state}")]).map_err(|e|e.to_string())?;
            }
            drop(_backup_guard);
            let result=self.shell(serial,&["pm","disable-user","--user","0",pkg]);
            let ok=result.is_ok()&&self.shell(serial,&["pm","list","packages","-d","--user","0"]).is_ok_and(|v|package_list(&v).contains(pkg))&&self.shell(serial,&["dumpsys","package",pkg]).is_ok_and(|v|package_enabled_state(&v,pkg)==Ok(3))
                &&self.shell(serial,&["cmd","package","resolve-activity","--brief","--user","0","-a","android.intent.action.MAIN","-c","android.intent.category.LAUNCHER","-p",pkg]).is_ok_and(|v|no_launch_activity(&v,pkg));
            if ok{verified+=1;}
            lines.push(format!("OPTIMIZER {} {pkg}",if ok{"PASS"}else{"NOT_CONFIRMED"}));
            if let Err(e)=result{lines.push(format!("Disable result: {e}"));}
        }
        lines.push(format!("OPTIMIZER_SUMMARY installed={} candidates={candidates} verified={verified} not_confirmed={}",all.len(),candidates-verified));
        if candidates==0{lines.push("OPTIMIZER_NO_CANDIDATES; see per-package reasons".into());}
        Ok(lines)
    }
    pub fn restore_optional(&self,serial:&str,restore:&Path)->Result<Vec<String>,String>{
        let hardware=self.optimizer_identity(serial)?;
        let fingerprint_raw=self.shell(serial,&["getprop","ro.build.fingerprint"])?;
        let fingerprint=backup_fingerprint(&fingerprint_raw)?;
        let data=std::fs::read_to_string(restore).map_err(|e|e.to_string())?;
        let mut plan=std::collections::BTreeMap::new();
        for line in data.lines(){
            let v:Vec<_>=line.split('\t').collect();
            if v.first()!=Some(&hardware.as_str()){continue}
            if v.len()!=4||v[1]!=fingerprint||!OPTIONAL_GOOGLE.contains(&v[2])||!matches!(v[3],"0"|"1"){return Err("Legacy, invalid or firmware-mismatched restore log; no changes".into())}
            if plan.insert(v[2],v[3]).is_some_and(|old|old!=v[3]){return Err("Conflicting original package states; no changes".into())}
        }
        if plan.is_empty(){return Err("No restore entries for this hardware serial and firmware".into())}
        let mut results=Vec::new();
        for (p,state) in plan{
            if self.optimizer_identity(serial)?!=hardware||self.shell(serial,&["getprop","ro.build.fingerprint"])?!=fingerprint{return Err("Device identity changed; stop restore".into())}
            let original=state.parse::<u8>().map_err(|_|"Invalid original state")?;
            let current=match self.shell(serial,&["dumpsys","package",p]).and_then(|v|package_enabled_state(&v,p)){
                Ok(v)=>v,Err(e)=>{results.push(format!("{p} NOT_CONFIRMED • {e}; no change"));continue}
            };
            if current==original{results.push(format!("{p} ALREADY_RESTORED"));continue}
            if current!=3{results.push(format!("{p} NOT_CONFIRMED • current state changed outside optimizer"));continue}
            let verb=if original==0{"default-state"}else{"enable"};
            let ok=self.shell(serial,&["pm",verb,"--user","0",p]).is_ok()&&self.shell(serial,&["dumpsys","package",p]).is_ok_and(|v|package_enabled_state(&v,p)==Ok(original));
            results.push(format!("{p} {}",if ok{"RESTORED"}else{"NOT_CONFIRMED"}));
        }
        Ok(results)
    }
    // Separate R7 menu 5. Keep the exact battery settings profile and original state.
    pub fn optimize_battery(&self,serial:&str,restore:&Path)->Result<Vec<String>,String>{
        if !restore.is_absolute()||restore.is_dir(){return Err("Choose an absolute backup file path".into())}
        let hardware=self.optimizer_identity(serial)?;
        let fp_raw=self.shell(serial,&["getprop","ro.build.fingerprint"])?;
        let fp=backup_fingerprint(&fp_raw)?;
        let sdk=self.shell(serial,&["getprop","ro.build.version.sdk"])?;
        if sdk.parse::<u32>().unwrap_or(0)<26{return Err("Battery profile requires Android 8 or later".into())}
        let file=restore.with_extension("battery.tsv");
        let prior=if file.exists(){std::fs::read_to_string(&file).map_err(|e|e.to_string())?}else{String::new()};
        let mut backup=std::collections::BTreeMap::new();
        for line in prior.lines(){
            let v:Vec<_>=line.split('\t').collect();
            if v.first()!=Some(&hardware.as_str()){continue}
            if v.len()!=5||v[1]!=fp||!R7_BATTERY.iter().any(|(n,k,_)|*n==v[2]&&*k==v[3])||!valid_setting_value(v[4]){return Err("Invalid or firmware-mismatched battery backup; no changes".into())}
            if backup.insert((v[2],v[3]),v[4]).is_some_and(|old|old!=v[4]){return Err("Conflicting battery backup; no changes".into())}
        }
        // Read every setting before making any changes, so a vendor refusal cannot
        // cause an unrecorded partial write.
        let mut values=Vec::new();
        for (ns,key,target) in R7_BATTERY{
            let old=self.shell(serial,&["settings","--user","0","get",ns,key])?;
            if !valid_setting_value(&old){return Err(format!("Unknown original setting {ns}/{key}; no changes"))}
            values.push((ns,key,target,old));
        }
        let _backup_guard=BACKUP_LOG_LOCK.lock().unwrap_or_else(|p|p.into_inner());
        let prior=if file.exists(){std::fs::read_to_string(&file).map_err(|e|e.to_string())?}else{String::new()};
        backup.clear();
        for line in prior.lines(){
            let v:Vec<_>=line.split('\t').collect();
            if v.first()!=Some(&hardware.as_str()){continue}
            if v.len()!=5||v[1]!=fp||!R7_BATTERY.iter().any(|(n,k,_)|*n==v[2]&&*k==v[3])||!valid_setting_value(v[4]){return Err("Invalid or firmware-mismatched battery backup; no changes".into())}
            if backup.insert((v[2],v[3]),v[4]).is_some_and(|old|old!=v[4]){return Err("Conflicting battery backup; no changes".into())}
        }
        let mut out=std::fs::OpenOptions::new().create(true).append(true).open(&file).map_err(|e|e.to_string())?;
        let new_lines=values.iter().filter(|(ns,key,_,_)|!backup.contains_key(&(*ns,*key)))
            .map(|(ns,key,_,old)|format!("{hardware}\t{fp}\t{ns}\t{key}\t{old}")).collect::<Vec<_>>();
        append_backup_log_unlocked(&mut out,&new_lines).map_err(|e|e.to_string())?;
        drop(_backup_guard);
        let mut lines=Vec::new();
        for (ns,key,target,_) in values{
            if self.optimizer_identity(serial)?!=hardware||self.shell(serial,&["getprop","ro.build.fingerprint"])?!=fp{return Err("Device identity changed; stop battery profile".into())}
            let ok=self.shell(serial,&["settings","--user","0","put",ns,key,target]).is_ok()&&self.shell(serial,&["settings","--user","0","get",ns,key]).is_ok_and(|v|v==target);
            lines.push(format!("BATTERY {ns}/{key} {}",if ok{"PASS"}else{"NOT_CONFIRMED"}));
        }
        Ok(lines)
    }
    pub fn restore_battery(&self,serial:&str,restore:&Path)->Result<Vec<String>,String>{
        let hardware=self.optimizer_identity(serial)?;
        let fp_raw=self.shell(serial,&["getprop","ro.build.fingerprint"])?;
        let fp=backup_fingerprint(&fp_raw)?;
        let data=std::fs::read_to_string(restore.with_extension("battery.tsv")).map_err(|e|e.to_string())?;
        let mut plan=std::collections::BTreeMap::new();
        for line in data.lines(){
            let v:Vec<_>=line.split('\t').collect();
            if v.first()!=Some(&hardware.as_str()){continue}
            if v.len()!=5||v[1]!=fp||!R7_BATTERY.iter().any(|(n,k,_)|*n==v[2]&&*k==v[3])||!valid_setting_value(v[4]){return Err("Invalid or firmware-mismatched battery backup; no changes".into())}
            if plan.insert((v[2],v[3]),v[4]).is_some_and(|old|old!=v[4]){return Err("Conflicting battery backup; no changes".into())}
        }
        if plan.is_empty(){return Err("No battery backup for selected hardware and firmware".into())}
        let mut lines=Vec::new();
        for ((ns,key),old) in plan{
            if self.optimizer_identity(serial)?!=hardware||self.shell(serial,&["getprop","ro.build.fingerprint"])?!=fp{return Err("Device identity changed; stop restore".into())}
            let result=if old=="null"{self.shell(serial,&["settings","--user","0","delete",ns,key])}else{self.shell(serial,&["settings","--user","0","put",ns,key,old])};
            let ok=result.is_ok()&&self.shell(serial,&["settings","--user","0","get",ns,key]).is_ok_and(|v|v==old);
            lines.push(format!("RESTORE {ns}/{key} {}",if ok{"PASS"}else{"NOT_CONFIRMED"}));
        }
        Ok(lines)
    }
    /// Read-only technical profile. Explicit allowlist; never collects accounts,
    /// pairing secrets, logs, Wi-Fi credentials or unrestricted system dumps.
    pub fn device_profile(&self,serial:&str,full:bool)->Result<Vec<String>,String>{
        let identity=self.target_identity(serial)?;
        let mut rows=vec![format!("model: {}",identity.model),format!("sdk: {}",identity.sdk),
            format!("fingerprint: {}",identity.fingerprint),format!("physical_serial: {}",identity.serial_label())];
        let quick:&[(&str,&[&str])]=&[
            ("manufacturer",&["getprop","ro.product.manufacturer"]),
            ("android",&["getprop","ro.build.version.release"]),
            ("abi",&["getprop","ro.product.cpu.abilist"]),
            ("security_patch",&["getprop","ro.build.version.security_patch"]),
            ("screen_size",&["wm","size"]),("screen_density",&["wm","density"]),
            ("storage",&["df","-k","/data"]),
            ("battery",&["dumpsys","battery"]),
            ("home",&["cmd","package","resolve-activity","--brief","--user","0","-a","android.intent.action.MAIN","-c","android.intent.category.HOME"]),
        ];
        let more:&[(&str,&[&str])]=&[
            ("board",&["getprop","ro.product.board"]),
            ("product",&["getprop","ro.product.name"]),
            ("ram",&["cat","/proc/meminfo"]),
            ("uptime",&["cat","/proc/uptime"]),
            ("timezone",&["getprop","persist.sys.timezone"]),
            ("locale",&["getprop","persist.sys.locale"]),
            ("power_saver",&["settings","get","global","low_power"]),
            ("user_id",&["am","get-current-user"]),
            ("package_versions",&["pm","list","packages","--show-versioncode","--user","0"]),
            ("third_party_packages",&["pm","list","packages","-3","--user","0"]),
            ("hardware",&["getprop","ro.hardware"]),
            ("build",&["getprop","ro.build.display.id"]),
            ("kernel",&["uname","-r"]),
            ("auto_time",&["settings","get","global","auto_time"]),
            ("auto_time_zone",&["settings","get","global","auto_time_zone"]),
            ("developer_options",&["settings","get","global","development_settings_enabled"]),
            ("adb_enabled",&["settings","get","global","adb_enabled"]),
            ("wireless_debugging",&["settings","get","global","adb_wifi_enabled"]),
            ("default_ime",&["settings","get","secure","default_input_method"]),
            ("verifier_adb",&["settings","get","global","verifier_verify_adb_installs"]),
            ("verifier_packages",&["settings","get","global","package_verifier_enable"]),
            ("wifi_enabled",&["settings","get","global","wifi_on"]),
            ("network_ipv4",&["ip","-4","addr","show","scope","global"]),
            ("network_default_route",&["ip","-4","route","show","default"]),
            ("wifi_link",&["cmd","wifi","status"]),
            ("launcher_package",&["dumpsys","package","vn.supra.pdalauncher"]),
            ("google_services",&["dumpsys","package","com.google.android.gms"]),
            ("webview_provider",&["dumpsys","webviewupdate"]),
            ("ime_list",&["ime","list","-s"]),
            ("packages",&["pm","list","packages","--user","0"]),
            ("disabled_packages",&["pm","list","packages","-d","--user","0"]),
            ("system_packages",&["pm","list","packages","-s","--user","0"]),
        ];
        let mut inventory_cache=std::collections::BTreeMap::<&str,String>::new();
        for (index,(key,args)) in quick.iter().chain(if full{more.iter()}else{more[..0].iter()}).enumerate(){
            // Read-only scan in bounded groups. Every shell still checks the
            // selected online transport; discard results on identity mismatch.
            if index%8==0&&self.target_identity(serial)?!=identity{return Err("ADB target identity changed during profile".into())}
            match self.shell(serial,args){
                Ok(raw)=>{
                    if matches!(*key,"packages"|"package_versions"|"disabled_packages"){inventory_cache.insert(*key,raw.clone());}
                    let safe=if *key=="battery"{
                        raw.lines().filter(|line|{
                            let k=line.trim().split(':').next().unwrap_or("");
                            matches!(k,"AC powered"|"USB powered"|"Wireless powered"|"Dock powered"|"status"|"health"|"present"|"level"|"scale"|"voltage"|"temperature"|"Charge counter"|"UPDATES STOPPED")
                        }).map(str::trim).collect::<Vec<_>>().join("; ")
                    }else if *key=="home"{
                        // resolve-activity --brief can prepend a priority/match line.
                        // Export the unique resolved component, never the metadata line.
                        resolved_home(&raw).unwrap_or("").to_owned()
                    }else if matches!(*key,"network_ipv4"|"network_default_route"|"wifi_link"|"launcher_package"|"google_services"|"webview_provider"|"ime_list"){
                        profile_detail(key,&raw)
                    }else if *key=="ram"{
                        raw.lines().filter(|l|l.starts_with("MemTotal:")||l.starts_with("MemAvailable:")||l.starts_with("MemFree:")).collect::<Vec<_>>().join("; ")
                    }else if matches!(*key,"packages"|"disabled_packages"|"system_packages"|"third_party_packages"|"package_versions"){
                        raw.lines().filter(|l|l.starts_with("package:")&&l.chars().all(|c|c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|':'|' '))).take(4000).collect::<Vec<_>>().join("\n")
                    }else{raw.chars().take(4096).collect::<String>()};
                    rows.push(format!("{key}: {}",if safe.trim().is_empty()||safe.trim()=="null"{"UNAVAILABLE".into()}else{safe}));
                }
                Err(_)=>rows.push(format!("{key}: UNAVAILABLE (query failed or unsupported)")),
            }
        }
        let users=self.shell(serial,&["pm","list","users"]);
        match (self.shell(serial,&["dumpsys","device_policy"]),&users){
            (Ok(policy),Ok(users))=>rows.push(format!("owner_preflight: {}",owner_preflight(&policy,users))),
            _=>rows.push("owner_preflight: UNAVAILABLE".into()),
        }
        if full{
            // Read-only candidate evidence. Names do not establish vendor API support.
            if self.target_identity(serial)?!=identity{return Err("ADB target identity changed before scanner inventory".into())}
            match inventory_cache.get("packages"){
                Some(raw)=>{
                    let candidates=scanner_candidates(raw);
                    rows.push(if candidates.is_empty(){"scanner_candidates: UNAVAILABLE (no recognizable package names)".into()}else{format!("scanner_candidates: {}",candidates.join("; "))});
                    if !candidates.is_empty(){
                        let enabled=self.shell(serial,&["pm","list","packages","-e","--user","0"]).ok();
                        let details=scanner_package_evidence(&candidates,inventory_cache.get("package_versions").map(String::as_str),enabled.as_deref(),inventory_cache.get("disabled_packages").map(String::as_str));
                        rows.push(format!("scanner_package_evidence: {details}"));
                    }else{rows.push("scanner_package_evidence: UNAVAILABLE".into());}
                }
                None=>{rows.push("scanner_candidates: UNAVAILABLE".into());rows.push("scanner_package_evidence: UNAVAILABLE".into());}
            }
            rows.push("scanner_config: NOT_VERIFIED (vendor API required; no scan data collected)".into());
            // Only the count and numeric Android user IDs, never profile names.
            match users{
                Ok(raw)=>{
                    let ids=raw.lines().filter_map(|l|l.split("UserInfo{").nth(1)?.split(':').next()?.parse::<u32>().ok()).collect::<Vec<_>>();
                    rows.push(if ids.is_empty(){"android_users: UNAVAILABLE".into()}else{format!("android_users: {ids:?}")});
                }
                Err(_)=>rows.push("android_users: UNAVAILABLE".into()),
            }
        }
        let launcher_version=if let Some(raw)=inventory_cache.get("package_versions").filter(|raw|raw.lines().any(|l|l.starts_with("package:"))&&!raw.contains("Unknown option")){parse_installed(raw,"vn.supra.pdalauncher")}else{self.installed(serial,"vn.supra.pdalauncher")};
        match launcher_version{
            Ok(Some(v))=>rows.push(format!("launcher_version_code: {v}")),
            Ok(None)=>rows.push("launcher_version_code: NOT_INSTALLED".into()),
            Err(_)=>rows.push("launcher_version_code: UNAVAILABLE".into()),
        }
        if self.target_identity(serial)?!=identity{return Err("ADB target identity changed during profile".into())}
        Ok(rows)
    }
    /// Deep diagnostics: aggregate only, no raw logcat or bugreport content.
    pub fn deep_device_profile(&self,serial:&str)->Result<Vec<String>,String>{
        let identity=self.target_identity(serial)?;
        let mut rows=self.device_profile(serial,true)?;
        if self.target_identity(serial)?!=identity{return Err("ADB target identity changed before deep diagnostics".into())}
        for (key,args) in [
            ("launcher_memory",vec!["dumpsys","meminfo","vn.supra.pdalauncher"]),
            ("launcher_pid",vec!["pidof","vn.supra.pdalauncher"]),
        ]{
            if self.target_identity(serial)?!=identity{return Err("ADB target identity changed during diagnostics".into())}
            match self.shell(serial,&args){
                Ok(raw)=>{
                    let value=if key=="launcher_memory"{raw.lines().filter(|l|l.trim_start().starts_with("TOTAL PSS:")||l.trim_start().starts_with("TOTAL RSS:")||l.trim_start().starts_with("TOTAL ")).take(5).map(str::trim).collect::<Vec<_>>().join("; ")}else if raw.chars().all(|c|c.is_ascii_digit()||c.is_ascii_whitespace()){raw}else{String::new()};
                    rows.push(format!("{key}: {}",if value.is_empty(){"UNAVAILABLE".into()}else{value}));
                }
                Err(_)=>rows.push(format!("{key}: UNAVAILABLE")),
            }
        }
        // Count Launcher-specific exit reasons from the system exit-info service, not raw logs.
        // Android 10 / vendor firmware may not expose this service.
        if self.target_identity(serial)?!=identity{return Err("ADB target identity changed before exit diagnostics".into())}
        match self.shell(serial,&["dumpsys","activity","exit-info","vn.supra.pdalauncher"]){
            Ok(raw)=>{
                let mut crash=0usize;let mut anr=0usize;let mut found=false;
                for line in raw.lines(){
                    let text=line.trim();
                    if text.contains("reason="){
                        found=true;
                        if text.contains("(CRASH)")||text.contains("(CRASH_NATIVE)"){crash+=1;}
                        if text.contains("(ANR)"){anr+=1;}
                    }
                }
                rows.push(if found{format!("launcher_exit_counts: crash={crash}; anr={anr} (retained records only)")}else{"launcher_exit_counts: UNAVAILABLE (no recognized records)".into()});
            }
            Err(_)=>rows.push("launcher_exit_counts: UNAVAILABLE".into()),
        }
        rows.push("raw_logcat: NOT_COLLECTED (privacy; separate authorized field investigation)".into());
        if self.target_identity(serial)?!=identity{return Err("ADB target identity changed during diagnostics".into())}
        Ok(rows)
    }
    pub fn verification_status(&self,serial:&str)->Result<Vec<String>,String>{
        let mut lines=Vec::new();
        for key in ["verifier_verify_adb_installs","package_verifier_enable"]{
            let v=self.shell(serial,&["settings","get","global",key])?;
            if !matches!(v.as_str(),"0"|"1"|"null"){return Err("Unknown verification preference".into())}
            lines.push(format!("{key}: {v}"));
        }
        lines.push("Read-only: preferences do not establish Play Protect state; verify actual PDA warning and APK signer. No verification policy changed.".into());
        Ok(lines)
    }
    pub fn adb_diagnostics(&self)->Result<Vec<String>,String>{
        let (ok,version)=self.adb(&["version"])?;
        if !ok{return Err("ADB version could not be verified".into())}
        let mut lines=vec![version];
        let devices=self.devices()?;
        for d in devices{lines.push(format!("{} | {}",d.serial,d.state));}
        for args in [["mdns","check"],["mdns","services"]]{if let Ok((true,out))=self.adb(&args){lines.push(out);}}
        Ok(lines)
    }
    // R7 menu 8: read-only audit, never emit the raw account dump.
    pub fn audit(&self,serial:&str)->Result<Vec<String>,String>{
        let model=self.shell(serial,&["getprop","ro.product.model"])?;
        let sdk=self.shell(serial,&["getprop","ro.build.version.sdk"])?;
        let firmware=self.shell(serial,&["getprop","ro.build.fingerprint"])?;
        let policy=self.shell(serial,&["dumpsys","device_policy"])?;
        let users=self.shell(serial,&["pm","list","users"])?;
        let mut lines=vec![format!("{model} | SDK {sdk}"),format!("Firmware: {firmware}"),format!("Owner: {}",owner_preflight(&policy,&users))];
        if let Ok(raw)=self.shell(serial,&["dumpsys","account"]){let (counts,types)=account_summary(&raw);lines.push(format!("Account counts: {counts:?}; types: {types:?}"));}
        for (label,args) in [("SYSTEM PACKAGES",vec!["pm","list","packages","-s","--user","0"]),("THIRD PARTY PACKAGES",vec!["pm","list","packages","-3","--user","0"]),("DISABLED PACKAGES",vec!["pm","list","packages","-d","--user","0"])]{
            let raw=self.shell(serial,&args)?;
            let packages=package_list(&raw);
            lines.push(format!("{label}: {}",packages.len()));lines.extend(packages.into_iter().map(str::to_owned));
        }
        lines.push("APK verification: preserved; actual PDA warnings require inspection.".into());
        Ok(lines)
    }
    pub fn installed(&self,serial:&str,package:&str)->Result<Option<u64>,String>{
        self.require_device(serial)?;
        if !valid_package(package){return Err("Invalid package name".into())}
        let (ok,text)=self.adb(&["-s",serial,"shell","pm","list","packages","--show-versioncode","--user","0",package])?;
        if !ok||text.lines().any(|l|l.trim_start().starts_with("Error:")||l.contains("Unknown option")){return Err(text)}
        parse_installed(&text,package)
    }
    fn installed_apk_paths(&self,serial:&str,package:&str)->Result<Vec<String>,String>{
        self.require_user_zero(serial)?;
        if !valid_package(package){return Err("Invalid package name".into())}
        parse_apk_paths(&self.shell(serial,&["pm","path","--user","0",package])?)
    }
    fn installed_file_sha256(&self,serial:&str,path:&str)->Result<String,String>{
        let raw=self.shell(serial,&["sha256sum",path])?;
        let mut rows=raw.lines();let line=rows.next().ok_or("APK digest unavailable")?;
        if rows.next().is_some(){return Err("Ambiguous APK digest".into())}
        let digest=line.split_whitespace().next().ok_or("APK digest unavailable")?;
        if digest.len()!=64||!digest.bytes().all(|b|b.is_ascii_hexdigit()){return Err("APK digest unavailable".into())}
        Ok(digest.to_ascii_lowercase())
    }
    /// Export code APKs only, not app data. Explicit package and fresh local destination.
    pub fn export_apk(&self,serial:&str,package:&str,dir:&Path)->Result<Vec<String>,String>{
        if !dir.is_absolute()||dir.exists(){return Err("Export requires a new absolute directory".into())}
        let identity=self.target_identity(serial)?;
        let version=self.installed(serial,package)?.ok_or("Package not installed")?;
        let paths=self.installed_apk_paths(serial,package)?;
        std::fs::create_dir(dir).map_err(|e|e.to_string())?;
        let work=(||->Result<Vec<String>,String>{
            let mut lines=vec![format!("Package: {package} | versionCode: {version}")];
            for (idx,p) in paths.iter().enumerate(){
                if self.target_identity(serial)?!=identity{return Err("PDA identity changed".into())}
                let filename=format!("{:02}-{}",idx+1,p.rsplit('/').next().ok_or("Invalid APK path")?);
                let file=dir.join(&filename);
                let expected=self.installed_file_sha256(serial,p)?;
                let (ok,_)=Self::output_with_wait(&self.adb,&["-s".into(),serial.into(),"pull".into(),p.as_str().into(),file.as_os_str().to_owned()],None,None,None,self.cancel.as_deref())?;
                if !ok||!file.is_file()||file_sha256(&file)?!=expected{return Err("APK export digest not confirmed".into())}
                if self.installed_file_sha256(serial,p)?!=expected{return Err("APK changed during export".into())}
                lines.push(format!("PASS {filename} | SHA256 {expected}"));
            }
            if self.target_identity(serial)?!=identity||self.installed(serial,package)?!=Some(version)||self.installed_apk_paths(serial,package)?!=paths{return Err("Package or target changed during export".into())}
            std::fs::write(dir.join("MANIFEST.txt"),lines.join("\n")).map_err(|e|e.to_string())?;
            lines.push(format!("Exported: {}",dir.display()));Ok(lines)
        })();
        if work.is_err(){let _=std::fs::remove_dir_all(dir);}
        work
    }
    /// Verify both APK signatures against the currently installed Launcher before
    /// standard ADB update. No fresh installation or signer migration in this action.
    pub fn update_official_launcher(&self,serial:&str,path:&Path,expected_code:u64,expected_sha:&str,export_dir:&Path,expected_identity:&TargetIdentity,cancel:&std::sync::atomic::AtomicBool)->Result<Vec<String>,String>{
        const PKG:&str="vn.supra.pdalauncher";
        let info=self.inspect_apk(path)?;
        if info.package!=PKG||info.version!=expected_code||file_sha256(path)?!=expected_sha{return Err("Sai package, versionCode hoặc SHA256 của Launcher".into())}
        if &self.target_identity(serial)?!=expected_identity{return Err("PDA đã thay đổi".into())}
        let installed=self.installed(serial,PKG)?.ok_or("Launcher chưa được cài; dùng nghiệp vụ Setup đầy đủ")?;
        if installed>info.version{return Err("PDA có versionCode mới hơn; không hạ cấp".into())}
        let java=find_java()?;
        let jar=find_apksigner_jar()?;
        let signer=Self::inspect_signer_with_cancel(&java,&jar,path,self.cancel.as_deref())?;
        self.export_apk(serial,PKG,export_dir)?;
        let old_paths=self.installed_apk_paths(serial,PKG)?;
        if old_paths.len()!=1{return Err("Launcher split APK chưa được hỗ trợ".into())}
        let old=export_dir.join(format!("01-{}",old_paths[0].rsplit('/').next().ok_or("Invalid APK path")?));
        if Self::inspect_signer_with_cancel(&java,&jar,&old,self.cancel.as_deref())?!=signer{return Err("Chữ ký Launcher không khớp; từ chối cập nhật".into())}
        if &self.target_identity(serial)?!=expected_identity||self.installed(serial,PKG)?!=Some(installed)||self.installed_file_sha256(serial,&old_paths[0])?!=file_sha256(&old)?{return Err("PDA/APK thay đổi sau khi xác minh".into())}
        if cancel.load(std::sync::atomic::Ordering::Relaxed){return Err("Đã dừng trước khi cài".into())}
        let (result,notice)=self.install_prepared_report(serial,path,&info,expected_sha)?;
        match result{
            InstallResult::Installed{version} if version==expected_code=>{},
            InstallResult::Skipped{installed} if installed==expected_code&&notice==Some("IDENTICAL_APK_SHA256")=>{},
            InstallResult::Blocked{reason}|InstallResult::Failed{reason}=>return Err(reason),
            _=>return Err("Không xác nhận được phiên bản Launcher".into())
        }
        let paths=self.installed_apk_paths(serial,PKG)?;
        if paths.len()!=1||self.installed_file_sha256(serial,&paths[0])?!=expected_sha||self.installed(serial,PKG)?!=Some(expected_code)||&self.target_identity(serial)?!=expected_identity{return Err("Không xác minh được SHA/versionCode sau cài".into())}
        Ok(vec![format!("PASS Launcher • versionCode {expected_code} • chữ ký và SHA256 đã xác minh{}",notice.map(|n|format!(" • {n}")).unwrap_or_default())])
    }
    // Standard ADB install only. No downgrade, uninstall, verification bypass,
    // security-setting changes or generic success when the device refuses.
    pub fn install(&self,serial:&str,path:&Path)->Result<InstallResult,String>{
        self.install_report(serial,path).map(|r|r.0)
    }
    // R7: APK success and warnings are distinct; never infer Play Protect was disabled.
    pub fn install_report(&self,serial:&str,path:&Path)->Result<(InstallResult,Option<&'static str>),String>{
        let expected=file_sha256(path)?;
        let info=self.inspect_apk(path)?;
        self.install_prepared_report(serial,path,&info,&expected)
    }
    /// Manifest metadata is bound to the SHA-256 by the reviewed plan.
    /// Recheck the same bytes before any mutation, without re-reading the manifest.
    pub fn install_prepared_report(&self,serial:&str,path:&Path,info:&ApkInfo,expected_sha:&str)->Result<(InstallResult,Option<&'static str>),String>{
        self.require_user_zero(serial)?;
        if !valid_package(&info.package)||info.version==0||!path.is_absolute()||file_sha256(path)?!=expected_sha{return Err("APK_INPUT_CHANGED: APK metadata/digest không còn hợp lệ".into())}
        if let Some(installed)=self.installed(serial,&info.package)?{
            if installed>info.version{return Ok((InstallResult::Skipped{installed},Some("NEWER_VERSION_NO_DOWNGRADE")))}
            if installed==info.version{
                let paths=self.installed_apk_paths(serial,&info.package)?;
                if paths.len()!=1{return Ok((InstallResult::Blocked{reason:"Same version but split APK content cannot be verified against a single APK".into()},None))}
                let identity=self.target_identity(serial)?;
                let current=self.installed_file_sha256(serial,&paths[0])?;
                if self.target_identity(serial)?!=identity||self.installed_apk_paths(serial,&info.package)?!=paths{return Err("Package/target changed during comparison".into())}
                if current==expected_sha{return Ok((InstallResult::Skipped{installed},Some("IDENTICAL_APK_SHA256")))}
                return Ok((InstallResult::Blocked{reason:"Same versionCode, different APK SHA256. Refuse silent skip or overwrite; provide a new verified version.".into()},None))
            }
        }
        self.require_device(serial)?;
        self.emit_progress(serial,&format!("RUN install {} versionCode {} • nếu Android/Play Protect hỏi, xem và xác nhận trực tiếp trên PDA (chờ tối đa 180s)",info.package,info.version));
        let waiting=|seconds|self.emit_progress(serial,&format!("WAIT {} • {seconds}s • nếu PDA đang hỏi xác nhận, xử lý trên PDA; không tự bỏ qua bảo mật",info.package));
        // Standard install; no verifier changes, silent acceptance or auto-click.
        let result=Self::output_with_wait(&self.adb,&["-s".into(),serial.into(),"install".into(),"-r".into(),"--user".into(),"0".into(),path.as_os_str().to_owned()],None,None,Some(&waiting),self.cancel.as_deref());
        self.emit_progress(serial,&format!("{} install {}",if result.as_ref().is_ok_and(|(ok,text)|*ok&&text.lines().any(|l|l.trim()=="Success")){"ADB SUCCESS • verifying installed version"}else{"FAIL / BLOCKED"},info.package));
        let (ok,text)=result?;
        let lower=text.to_ascii_lowercase();
        if !ok||!text.lines().any(|l|l.trim()=="Success"){
            if ["verification","blocked","user_restricted","install_failed_aborted","play protect"].iter().any(|x|lower.contains(x)){
                return Ok((InstallResult::Blocked{reason:text},None))
            }
            return Ok((InstallResult::Failed{reason:text},None))
        }
        let notice=if ["play protect","install_failed_verification","verification_failure","verification_timeout","harmful app","unsafe app"].iter().any(|v|lower.contains(v)){Some("VERIFICATION_NOTICE")}
            else if lower.lines().any(|l|l.trim_start().starts_with("warning:")){Some("ADB_WARNING")}else{None};
        match self.installed(serial,&info.package)?{
            Some(version) if version==info.version=>Ok((InstallResult::Installed{version},notice)),
            _=>Ok((InstallResult::Failed{reason:"Install returned Success but installed version was not confirmed".into()},notice))
        }
    }
}

// Read-Manifest derived from the supplied Unified R7 PDA_SETUP.ps1.
// Input ZIP SHA256: 7ca42835247497ef66cfb0cab587dc092b26fcee8c14eeaeb5e3dd0d99ec7ed4.
// Read-only AXML parsing: no ADB commands, verifier changes, or enrollment.
#[cfg(windows)]
const R7_MANIFEST_SCRIPT:&str=r#"
$ErrorActionPreference='Stop'
function U16([byte[]]$b,[int]$p){[BitConverter]::ToUInt16($b,$p)}
function U32([byte[]]$b,[int]$p){[BitConverter]::ToUInt32($b,$p)}
function Length8([byte[]]$b,[int]$p){
    $v=[int]$b[$p];if($v -band 128){return @((($v -band 127)*256+[int]$b[$p+1]),($p+2))};return @($v,($p+1))
}
function Read-Manifest([string]$path){
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z=[IO.Compression.ZipFile]::OpenRead($path)
    try{
        $e=$z.GetEntry('AndroidManifest.xml')
        if(!$e -or $e.Length -gt 16777216){throw 'Manifest missing or too large'}
        $st=$e.Open();$ms=[IO.MemoryStream]::new()
        try{$st.CopyTo($ms);[byte[]]$b=$ms.ToArray()}finally{$st.Dispose();$ms.Dispose()}
    }finally{$z.Dispose()}
    if($b.Length -lt 8 -or (U16 $b 0) -ne 3 -or (U32 $b 4) -ne $b.Length){throw 'Invalid AXML'}
    $p=[int](U16 $b 2);$pool=@();$found=$false
    if($p -lt 8){throw 'Invalid AXML header'}
    while($p+8 -le $b.Length){
        $type=U16 $b $p;$h=[int](U16 $b ($p+2));$n=[long](U32 $b ($p+4))
        if($h -lt 8 -or $n -lt $h -or $p+$n -gt $b.Length){throw 'Invalid AXML chunk'}
        if($type -eq 1){
            if($h -lt 28){throw 'Invalid AXML pool'}
            $count=[long](U32 $b ($p+8));$flags=U32 $b ($p+16);$start=[long](U32 $b ($p+20))
            if($count -gt 200000 -or $h+4*$count -gt $n -or $start -ge $n){throw 'AXML pool bounds'}
            $pool=New-Object 'System.String[]' ([int]$count)
            for($i=0;$i -lt $count;$i++){
                $q=[long]$p+$start+(U32 $b ($p+$h+4*$i))
                if($q -lt $p+$start -or $q+2 -gt $p+$n){throw 'AXML offset bounds'}
                if($flags -band 256){
                    $a=Length8 $b ([int]$q);$a=Length8 $b ([int]$a[1]);$len=[int]$a[0];$q=[int]$a[1]
                    if($q+$len -gt $p+$n){throw 'AXML UTF8 bounds'}
                    $pool[$i]=[Text.Encoding]::UTF8.GetString($b,[int]$q,$len)
                }else{
                    $len=[long](U16 $b ([int]$q));$q+=2
                    if($len -band 32768){$len=(($len -band 32767)*65536)+(U16 $b ([int]$q));$q+=2}
                    if($q+2*$len -gt $p+$n){throw 'AXML UTF16 bounds'}
                    $pool[$i]=[Text.Encoding]::Unicode.GetString($b,[int]$q,[int](2*$len))
                }
            }
        }
        if($type -eq 258){
            if($n -lt 36 -or !$pool.Count){throw 'AXML element'}
            $name=U32 $b ($p+20)
            if($name -ge $pool.Count -or $pool[$name] -ne 'manifest'){throw 'Missing manifest root'}
            $a=$p+16+(U16 $b ($p+24));$size=U16 $b ($p+26);$ct=U16 $b ($p+28)
            if($size -lt 20 -or $a -lt $p+36 -or $a+$size*$ct -gt $p+$n){throw 'AXML attributes'}
            $m=@{}
            for($i=0;$i -lt $ct;$i++){
                $q=$a+$i*$size;$ni=U32 $b ($q+4);if($ni -ge $pool.Count){throw 'AXML name'}
                $key=$pool[$ni];if($key -notin @('package','versionCode','versionCodeMajor','versionName','split')){continue}
                if($m.ContainsKey($key)){throw 'Duplicate manifest attribute'}
                $raw=U32 $b ($q+8);$kind=$b[$q+15];$val=U32 $b ($q+16)
                if($key -in @('versionCode','versionCodeMajor') -and $kind -in @(16,17)){$m[$key]=[long]$val}
                elseif($raw -ne [uint32]::MaxValue -and $raw -lt $pool.Count){$m[$key]=$pool[$raw]}
                elseif($kind -eq 3 -and $val -lt $pool.Count){$m[$key]=$pool[$val]}
                else{$m[$key]=[long]$val}
            }
            $found=$true;break
        }
        $p=[int]($p+$n)
    }
    if(!$found -or $m.package -notmatch '^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$' -or !$m.ContainsKey('versionCode') -or $m.split){throw 'Invalid or split APK'}
    $code=[long]$m.versionCode
    if($m.ContainsKey('versionCodeMajor')){$code=([long]$m.versionCodeMajor -shl 32) -bor ($code -band 4294967295L)}
    if($code -lt 1){throw 'Invalid versionCode'}
    [pscustomobject]@{Package=$m.package;Code=$code}
}
$m=Read-Manifest $env:SUPRA_R7_APK_PATH
[Console]::WriteLine(('SUPRA_R7_MANIFEST='+($m | ConvertTo-Json -Compress)))
"#;

#[cfg(test)]
mod tests{
    use super::*;
    fn test_temp_dir(name:&str)->PathBuf{
        let primary=std::env::temp_dir().join(format!("{name}-{}",uuid::Uuid::new_v4()));
        if std::fs::create_dir_all(&primary).is_ok(){return primary}
        let fallback=std::env::current_dir().expect("test working directory").join(".tmp").join(format!("{name}-{}",uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&fallback).expect("create test fallback directory");
        fallback
    }
    #[test]fn discovery_keeps_authorization_state(){
        let ds=parse_devices("List of devices attached\nABC device product:x\n192.168.1.5:5555 unauthorized\nXYZ offline\n");
        assert_eq!(ds.len(),3);assert_eq!(ds[1].state,"unauthorized");assert!(!valid_serial("-s"));
    }
    #[test]fn wireless_addresses_and_codes_are_strict(){
        for good in ["192.168.1.20:37001","127.0.0.1:45002","[fe80::1234]:4567"]{assert!(valid_debug_address(good));}
        for bad in ["192.168.1.20","192.168.1.20:0","192.168.1.20:65536","-s","1.2.3.4:55;cmd","0.0.0.0:123","224.0.0.1:123"]{assert!(!valid_debug_address(bad));}
        assert!(valid_pair_code("001234"));assert!(!valid_pair_code("12345"));assert!(!valid_pair_code("12a456"));
    }
    #[test]fn apk_code_paths_are_explicit_and_safe(){
        assert_eq!(parse_apk_paths("package:/data/app/~~abc==/com.example-xyz==/base.apk").unwrap().len(),1);
        assert_eq!(parse_apk_paths("package:/product/app/IME/IME.apk").unwrap().len(),1);
        for invalid in ["package:/data/user/0/com.example/private.apk","package:/data/app/a/../b.apk","package:/data/app/a;id.apk","package:/data/app/a.apk\npackage:/data/app/a.apk","Error: no package",""]{assert!(parse_apk_paths(invalid).is_err());}
    }
    #[test]fn profile_home_readback_uses_unique_component(){
        assert_eq!(resolved_home("priority=0 preferredOrder=0 match=0x108000\nvn.supra.pdalauncher/.MainActivity\n"),Some("vn.supra.pdalauncher/.MainActivity"));
        assert_eq!(resolved_home("No activity found"),None);
        assert_eq!(resolved_home("vn.supra.pdalauncher/.MainActivity\ncom.android.launcher3/.Launcher"),None);
    }
    #[test]fn scanner_inventory_is_bounded_exact_and_read_only_evidence(){
        let candidates=scanner_candidates("package:com.newland.scanner\npackage:com.urovo.barcode\npackage:com.newland.scanner\npackage:other.app\npackage:com.scanner;bad");
        assert_eq!(candidates,vec!["com.newland.scanner".to_owned(),"com.urovo.barcode".to_owned()]);
        let v="package:com.newland.scanner versionCode:42\npackage:com.newland.scanner.extra versionCode:99";
        let e="package:com.newland.scanner";
        let d="package:com.urovo.barcode";
        let report=scanner_package_evidence(&candidates,Some(v),Some(e),Some(d));
        assert!(report.contains("com.newland.scanner versionCode=42 state=ENABLED"));
        assert!(report.contains("com.urovo.barcode versionCode=UNAVAILABLE state=DISABLED"));
        assert!(scanner_package_evidence(&candidates,Some(v),Some(e),None).contains("state=UNCONFIRMED"));
        assert!(scanner_package_evidence(&candidates,Some(v),Some(e),Some(e)).contains("state=UNCONFIRMED"));
    }
    #[test]fn profile_details_do_not_export_wifi_secrets(){
        let raw="SSID: PRIVATE, BSSID: 01:02:03:04:05:06, RSSI: -61, Link speed: 144Mbps, Frequency: 5180MHz, password=SECRET";
        let safe=profile_detail("wifi_link",raw);
        assert!(safe.contains("rssi_dbm=-61"));assert!(safe.contains("frequency_mhz=5180"));
        assert!(!safe.contains("PRIVATE"));assert!(!safe.contains("SECRET"));assert!(!safe.contains("01:02"));
    }
    #[test]fn discovery_only_accepts_typed_valid_endpoints(){
        let raw="abc _adb-tls-pairing._tcp. 192.168.8.97:34591\nabc _adb-tls-connect._tcp. 192.168.8.97:45000\nabc _adb-tls-connect._tcp. 192.168.8.97:45000\nwrong _other._tcp 192.168.8.97:12345\nwrong _adb-tls-connect._tcp invalid";
        assert_eq!(parse_discovery_endpoints(raw),vec![("CONNECT".into(),"192.168.8.97:45000".into()),("PAIRING".into(),"192.168.8.97:34591".into())]);
    }
    #[test]fn owner_and_component_validation(){
        assert!(has_launcher_owner("Device Owner:\n admin=ComponentInfo{vn.supra.pdalauncher/.LauncherAdminReceiver}"));
        assert!(!has_launcher_owner("Profile Owner:\n admin=ComponentInfo{vn.supra.pdalauncher/.LauncherAdminReceiver}"));
        assert!(valid_component("com.example.ime/.Keyboard"));assert!(!valid_component("com.example.ime/.Keyboard;id"));
    }
    #[test]fn optimizer_protects_selected_business_and_reports_absent_and_disabled(){
        let all=package_list("package:com.google.android.youtube\npackage:com.google.android.music\npackage:com.google.android.videos\npackage:com.google.android.play.games.extra\n");
        let disabled=package_list("package:com.google.android.music\n");
        let protected=["com.google.android.youtube".to_owned()].into_iter().collect();
        assert_eq!(optional_reason(OPTIONAL_GOOGLE[0],&all,&disabled,&protected),"PROTECTED");
        assert_eq!(optional_reason(OPTIONAL_GOOGLE[1],&all,&disabled,&protected),"ALREADY_DISABLED");
        assert_eq!(optional_reason(OPTIONAL_GOOGLE[2],&all,&disabled,&protected),"CANDIDATE");
        assert_eq!(optional_reason(OPTIONAL_GOOGLE[3],&all,&disabled,&protected),"NOT_INSTALLED");
    }
    #[test]fn r7_endpoint_and_owner_diagnostics(){
        let ds=parse_devices("adb-one._adb-tls-connect._tcp device\nadb-two._adb-tls-connect._tcp device\nemulator-5554 device");
        let mdns="adb-one _adb-tls-connect._tcp. 192.168.31.160:44675\nadb-two _adb-tls-connect._tcp. 192.168.31.161:44675";
        assert_eq!(online_endpoint("192.168.31.160:44675",&ds,mdns).as_deref(),Some("adb-one._adb-tls-connect._tcp"));
        assert!(online_endpoint("192.168.31.160:37751",&ds,mdns).is_none());
        assert!(online_endpoint("192.168.31.160:44675",&ds,&format!("{mdns}\nadb-two _adb-tls-connect._tcp. 192.168.31.160:44675")).is_none());
        assert_eq!(connect_address("127.0.0.1:45001","45002").as_deref(),Some("127.0.0.1:45002"));
        assert!(connect_address("127.0.0.1:45001","45001").is_none());
        let policy="Current Device Policy Manager state:";
        assert_eq!(owner_preflight(policy,"Users:\n UserInfo{0:Owner:13} running"),"ELIGIBLE_TO_TRY");
        assert_eq!(owner_preflight(policy,"Users:\n UserInfo{0:Owner:13}\n UserInfo{10:Work:30}"),"MULTIPLE_USERS");
        assert_eq!(owner_preflight("unknown","Users:"),"UNKNOWN_POLICY");
        let (counts,types)=account_summary("Accounts: 1\n Account {name=private@example.com, type=com.google}");
        assert_eq!(counts,vec![1]);assert!(types.contains("com.google"));assert!(!format!("{types:?}").contains('@'));
        assert_eq!(package_enabled_state("Packages:\n  Package [com.example.app] (abc):\n    User 0: installed=true enabled=3\nHidden system packages:\n  Package [com.example.app] (def):\n    User 0: installed=true enabled=0","com.example.app").unwrap(),3);
        assert!(package_enabled_state("Packages:\n  Package [com.example.app] (abc):\n    User 10: enabled=1","com.example.app").is_err());
        assert!(package_enabled_state("Packages:\n  Package [com.example.app] (abc):\n    User 0: enabled=1\n    User 0: enabled=3","com.example.app").is_err());
        assert!(package_enabled_state("Packages:\n  Package [com.example.other] (abc):\n    User 0: enabled=1","com.example.app").is_err());
        assert_eq!(OPTIONAL_GOOGLE.len(),17);
        assert_eq!(R7_BATTERY.len(),10);
        for v in ["null","0","77","0.5","-1"]{assert!(valid_setting_value(v));}
        for v in ["","1;cmd","1.2.3","1e9","-",".5"]{assert!(!valid_setting_value(v));}
    }
    #[cfg(windows)]
    #[test]fn r7_reads_binary_manifest_without_aapt(){
        // Minimal synthetic ZIP/AXML metadata fixture; not an installable APK.
        let hex="504b0304140000000800aeba8d5dfa464ab48f000000e400000013000000416e64726f69644d616e69666573742e786d6c4d8d410ec22010453f4553123624eace03b86a5c7901d7de41a2d4a0111a681b171ed77be8a093d44f7e667803f325145e0004d678529d8325802d2669f28abc21efc84add6df0adcb3deabab3a79bbd38183386260f5db24deb1ffd901cb41e5dca3e867d3c7f1f4cb783bdc6547657c2e0f88bc49b55f8928ee4fcc2cabc2ad980ac9849aec4cc82fbd91f2b7f3e504b01021403140000000800aeba8d5dfa464ab48f000000e4000000130000000000000000000000800100000000416e64726f69644d616e69666573742e786d6c504b0506000000000100010041000000c00000000000";
        let bytes:Vec<u8>=(0..hex.len()).step_by(2).map(|i|u8::from_str_radix(&hex[i..i+2],16).unwrap()).collect();
        let root=test_temp_dir("supra-r7");let file=root.join("fixture.apk");
        std::fs::write(&file,bytes).unwrap();
        let result=Engine::inspect_r7_manifest(&file);
        let _=std::fs::remove_dir_all(root);
        assert_eq!(result.unwrap(),ApkInfo{package:"vn.supra.fixture".into(),version:4294967315});
    }
    #[test]fn r7_configuration_must_be_verified_before_optimizer(){
        assert!(warehouse_model("NLS-MT90"));assert!(warehouse_model("NLS MT90"));assert!(warehouse_model("DT50-X"));
        assert!(!warehouse_model("DT500"));assert!(!warehouse_model("generic"));
        assert!(verified_setup(true,true,true,true,true,true,true));
        for i in 0..7{let mut v=[true;7];v[i]=false;assert!(!verified_setup(v[0],v[1],v[2],v[3],v[4],v[5],v[6]));}
    }
    #[test]fn permission_reporting_has_four_explicit_states(){
        let ok=permission_line("cd.cc.supra.inventory.beta • Thông báo",0,"",0,"  SYSTEM_ALERT_WINDOW: allow; time=+1s  \n","SYSTEM_ALERT_WINDOW:",true);
        assert_eq!(ok,"GRANTED • cd.cc.supra.inventory.beta • Thông báo • exit 0 • readback(exit 0): SYSTEM_ALERT_WINDOW: allow; time=+1s");
        let denied=permission_line("cd.cc.supra.inventory.beta • Chạy nền",1,"Error: Permission Denial: writing permission",0,"RUN_IN_BACKGROUND: deny","RUN_IN_BACKGROUND:",false);
        assert!(denied.starts_with("FAILED • cd.cc.supra.inventory.beta • Chạy nền • exit 1 • "),"{denied}");
        assert!(denied.contains("grant: Error: Permission Denial: writing permission"),"{denied}");
        assert!(denied.contains("readback(exit 0): RUN_IN_BACKGROUND: deny"),"{denied}");
        assert!(!denied.contains("DEFERRED_DEVICE"),"{denied}");
        let unsupported=permission_line("cd.cc.supra.inventory.beta • Chạy nền không hạn chế",0,"Error: Unknown operation string: RUN_ANY_IN_BACKGROUND",0,"Error: Unknown operation string: RUN_ANY_IN_BACKGROUND","RUN_ANY_IN_BACKGROUND:",false);
        assert!(unsupported.starts_with("UNSUPPORTED_BY_ADB • cd.cc.supra.inventory.beta • Chạy nền không hạn chế • exit 0 • "),"{unsupported}");
        assert!(unsupported.contains("grant: Error: Unknown operation string: RUN_ANY_IN_BACKGROUND"),"{unsupported}");
        assert!(unsupported.contains("readback(exit 0): Error: Unknown operation string: RUN_ANY_IN_BACKGROUND"),"{unsupported}");
        assert!(!unsupported.contains("DEFERRED_DEVICE"),"{unsupported}");
        let unchangeable=permission_line("vn.supra.pdalauncher • READ_PHONE_STATE",0,"",1,"java.lang.SecurityException: Permission is not a changeable permission type","android.permission.READ_PHONE_STATE: granted=",false);
        assert!(unchangeable.starts_with("UNSUPPORTED_BY_ADB • vn.supra.pdalauncher • READ_PHONE_STATE • exit 0 • "),"{unchangeable}");
        assert!(unchangeable.contains("readback(exit 1): java.lang.SecurityException: Permission is not a changeable permission type"),"{unchangeable}");
        assert!(!unchangeable.contains("DEFERRED_DEVICE"),"{unchangeable}");
        let user_action=permission_line("cd.cc.supra.inventory.beta • Thông báo",0,"",0,"","",false);
        assert!(user_action.starts_with("USER_ACTION_REQUIRED • "),"{user_action}");
        assert!(user_action.ends_with(" • DEFERRED_DEVICE"),"{user_action}");
    }
    #[test]fn permission_evidence_extracts_sanitizes_and_bounds(){
        let raw="Uid mode: SYSTEM_ALERT_WINDOW: allow; time=+42s\nOther line\nSYSTEM_ALERT_WINDOW: allow";
        assert_eq!(permission_evidence(raw,"SYSTEM_ALERT_WINDOW:"),"Uid mode: SYSTEM_ALERT_WINDOW: allow; time=+42s | SYSTEM_ALERT_WINDOW: allow");
        assert_eq!(permission_evidence("line one\nline two","missing"),"line one | line two");
        assert_eq!(permission_evidence("  \n\t ","x"),"(không có)");
        let secret=permission_evidence("READ_PHONE_STATE: token=supersecret123 granted=true","READ_PHONE_STATE:");
        assert_eq!(secret,"[REDACTED sensitive setup data]");
        assert!(!secret.contains("supersecret123"));
        let bounded=permission_evidence(&"x".repeat(500),"");
        assert_eq!(bounded.chars().count(),PERMISSION_EVIDENCE_LIMIT);
        assert!(bounded.ends_with('…'));
        assert_eq!(permission_evidence("OK • fake",""),"OK | fake");
    }
    #[test]fn permission_ok_requires_matching_readback_and_clean_commands(){
        assert_eq!(permission_status(0,"",0,"READ_PHONE_STATE: granted=false",false),PermissionStatus::Failed);
        assert_eq!(permission_status(0,"Error: Unknown appop: FOO",0,"FOO: allow",true),PermissionStatus::Unsupported);
        assert_eq!(permission_status(0,"",0,"READ_PHONE_STATE: granted=true",true),PermissionStatus::Granted);
        assert_eq!(permission_status(1,"",1,"",false),PermissionStatus::Failed);
        assert_eq!(permission_status(-1,"ADB device not found",-1,"ADB device not found",false),PermissionStatus::Unsupported);
        assert_eq!(permission_status(0,"",0,"",false),PermissionStatus::UserActionRequired,"clean command without readback is reported for user action, not success");
    }
    #[test]fn certificate_pin_and_sdk_gate_are_fail_closed(){
        let actual="a".repeat(64);
        assert!(verify_cert_pin(Some(&actual),&actual).is_ok());
        assert!(verify_cert_pin(Some(&"b".repeat(64)),&actual).is_err());
        assert!(verify_cert_pin(None,&actual).is_ok());
        let line=cert_unpinned_line("vn.supra.pdalauncher",&actual);
        assert!(line.starts_with("CERT_UNPINNED • vn.supra.pdalauncher • signer="),"{line}");
        assert!(line.contains(&actual),"{line}");
        assert!(!permission_applicable_sdk("android.permission.POST_NOTIFICATIONS",30));
        assert!(permission_applicable_sdk("android.permission.POST_NOTIFICATIONS",33));
        assert!(permission_applicable_sdk("android.permission.READ_PHONE_STATE",30));
        let sdk30=unsupported_permission_line("cd.cc.supra.inventory.beta","android.permission.POST_NOTIFICATIONS","Android SDK 30 < 33");
        assert!(sdk30.starts_with("UNSUPPORTED_BY_ADB • cd.cc.supra.inventory.beta • android.permission.POST_NOTIFICATIONS"),"{sdk30}");
    }
    #[test]fn launcher_policy_requires_signature_gate_before_grants(){
        let set=crate::permission_policy::builtin().expect("policy");
        let launcher=set.app("vn.supra.pdalauncher").expect("launcher policy");
        assert!(launcher.permissions.iter().any(|p|p=="android.permission.READ_PHONE_STATE"));
        assert!(launcher.battery_exemption);
        let actual="a".repeat(64);
        let mut pinned=launcher.clone();
        pinned.signing_cert_sha256=Some("b".repeat(64));
        assert!(verify_policy_apk_signature(&pinned,&actual,29).is_err());
        pinned.signing_cert_sha256=Some(actual.clone());
        assert!(verify_policy_apk_signature(&pinned,&actual,29).is_ok());
        assert!(verify_policy_apk_signature(&pinned,&actual,28).is_err());
        assert!(verify_policy_apk_signature(launcher,&actual,29).is_ok());
    }
    #[test]fn permission_failure_accepts_only_failed_rows(){
        let failed=vec!["FAILED • cd.cc.supra.inventory.beta • Thông báo • exit 1 • grant: denied".to_owned()];
        let unsupported=vec!["UNSUPPORTED_BY_ADB • cd.cc.supra.inventory.beta • android.permission.POST_NOTIFICATIONS • Android SDK 30 < 33".to_owned()];
        let granted=vec!["GRANTED • cd.cc.supra.inventory.beta • Thông báo • exit 0".to_owned()];
        let user=vec!["USER_ACTION_REQUIRED • cd.cc.supra.inventory.beta • Thông báo • exit 0".to_owned()];
        assert!(permission_failure(&failed));
        assert!(!permission_failure(&unsupported));
        assert!(!permission_failure(&granted));
        assert!(!permission_failure(&user));
        assert!(!permission_failure(&["FAILED • not a package • x".to_owned()]));
    }
    #[test]fn launcher_signature_gate_precedes_owner_guard_and_permissions(){
        let events=std::cell::RefCell::new(Vec::new());
        let blocked=run_launcher_privileged_phases(
            Err("cert mismatch".into()),
            ||{events.borrow_mut().push("owner");Ok(Vec::new())},
            ||{events.borrow_mut().push("guard");Ok((Vec::new(),true,true))},
            ||{events.borrow_mut().push("permissions");Ok(Vec::new())},
        );
        assert!(blocked.is_err());
        assert!(events.borrow().is_empty(),"signature failure must stop before owner/guard/permissions");
        let allowed=run_launcher_privileged_phases(
            Ok(()),
            ||{events.borrow_mut().push("owner");Ok(Vec::new())},
            ||{events.borrow_mut().push("guard");Ok((Vec::new(),true,true))},
            ||{events.borrow_mut().push("permissions");Ok(Vec::new())},
        );
        assert!(allowed.is_ok());
        assert_eq!(*events.borrow(),vec!["owner","guard","permissions"]);
    }
    #[test]fn newer_installed_launcher_with_wrong_signature_blocks_before_owner_and_guard(){
        // The local setup APK itself can be signed correctly (source Ok), but
        // when the newer Launcher already on the PDA is retained, its installed
        // signer must be checked against the Permission Policy. A mismatch must
        // stop before Device Owner, Guard and permission grants.
        let source=Ok(());
        let retained_installed=true;
        let signature=launcher_signature_after_install(source,retained_installed,
            ||Err("Chữ ký APK khác signing_cert_sha256 trong Permission Policy; không cấp quyền".into()));
        assert!(signature.is_err(),"retained newer Launcher with a wrong signer must fail closed");
        let events=std::cell::RefCell::new(Vec::new());
        let blocked=run_launcher_privileged_phases(
            signature,
            ||{events.borrow_mut().push("owner");Ok(Vec::new())},
            ||{events.borrow_mut().push("guard");Ok((Vec::new(),true,true))},
            ||{events.borrow_mut().push("permissions");Ok(Vec::new())},
        );
        assert!(blocked.is_err());
        assert!(events.borrow().is_empty(),"retained newer Launcher with a wrong signer must be blocked before Owner/Guard/permissions");
        let verified=launcher_signature_after_install(Ok(()),true,||Ok(()));
        assert!(verified.is_ok(),"matching installed signer allows later phases");
    }
    #[test]fn optional_google_allowlist_covers_every_app_and_protects_core_packages(){
        assert_eq!(OPTIONAL_GOOGLE.len(),17);
        for protected in ["com.google.android.gms","com.google.android.gsf","com.android.vending","com.google.android.webview","com.google.android.inputmethod.latin"]{
            assert!(protected_google_package(protected),"{protected}");
        }
        assert!(OPTIONAL_GOOGLE.iter().all(|pkg|!protected_google_package(pkg)));
        let all:std::collections::BTreeSet<&str>=OPTIONAL_GOOGLE.iter().copied().chain(["com.google.android.gms","com.android.vending"]).collect();
        let protected=std::collections::BTreeSet::new();
        assert_eq!(optional_reason("com.google.android.gms",&all,&std::collections::BTreeSet::new(),&protected),"PROTECTED");
        assert_eq!(optional_reason("com.android.vending",&all,&std::collections::BTreeSet::new(),&protected),"PROTECTED");
        for pkg in OPTIONAL_GOOGLE{
            assert_eq!(optional_reason(pkg,&all,&std::collections::BTreeSet::new(),&protected),"CANDIDATE","{pkg}");
        }
    }
    #[test]fn r7_stock_home_and_disabled_activity_are_verified(){
        let homes="com.vendor.home/.Home\ncom.vendor.home/.Home\ncom.android.settings/.FallbackHome\ncom.android.setupwizard/.SetupWizard\ncom.third.party/.Home\nvn.supra.pdalauncher/.MainActivity";
        let system="package:com.vendor.home\npackage:com.android.settings\npackage:com.android.setupwizard\npackage:vn.supra.pdalauncher";
        assert_eq!(stock_home_candidates(homes,system),vec!["com.vendor.home/.Home"]);
        assert!(stock_home_candidates(homes,"").is_empty());
        assert_eq!(normalized_component("com.vendor.home/.Home"),normalized_component("com.vendor.home/com.vendor.home.Home"));
        assert!(resolved_home("com.vendor.home/.Home\ncom.other.home/.Main").is_none());
        assert!(no_launch_activity("No activity found","com.google.android.youtube"));
        assert!(!no_launch_activity("No activity found\ncom.google.android.youtube/.Main","com.google.android.youtube"));
        assert!(!no_launch_activity("","com.google.android.youtube"));
    }
    #[test]fn r7_local_backup_identity_is_strict(){
        assert_eq!(local_backup_id("A0123456789ABCDE").as_deref(),Some("local-android-id:a0123456789abcde"));
        for invalid in ["","null","unknown","0000000000000000","123","0123456789abcdeg","0123456789abcdef\n"]{assert!(local_backup_id(invalid).is_none());}
    }
    #[test]fn parallel_backup_append_keeps_lines_intact(){
        let root=test_temp_dir("supra-backup");let path=root.join("backup.tsv");
        let mut handles=Vec::new();
        for worker in 0..4{
            let path=path.clone();
            handles.push(std::thread::spawn(move||{
                let mut log=std::fs::OpenOptions::new().create(true).append(true).open(&path).unwrap();
                for batch in 0..20{
                    let lines=(0..10).map(|i|format!("T{worker}\t{}\t{}",batch*10+i,"x".repeat(64))).collect::<Vec<_>>();
                    append_backup_log(&mut log,&lines).unwrap();
                }
            }));
        }
        for handle in handles{handle.join().unwrap();}
        let text=std::fs::read_to_string(&path).unwrap();
        let _=std::fs::remove_dir_all(root);
        let lines=text.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(),800);
        assert!(lines.iter().all(|line|{let f=line.split('\t').collect::<Vec<_>>();f.len()==3&&f[2].len()==64&&f[2].chars().all(|c|c=='x')}));
    }
    #[test]fn parallel_backup_check_and_append_deduplicates(){
        let root=test_temp_dir("supra-backup-once");let path=root.join("backup.tsv");
        let start=std::sync::Arc::new(std::sync::Barrier::new(3));
        let handles=(0..3).map(|_|{let path=path.clone();let start=start.clone();std::thread::spawn(move||{
            start.wait();
            let _guard=BACKUP_LOG_LOCK.lock().unwrap_or_else(|p|p.into_inner());
            let old=std::fs::read_to_string(&path).unwrap_or_default();
            if !old.lines().any(|line|line.starts_with("device-1\t")){
                let mut log=std::fs::OpenOptions::new().create(true).append(true).open(&path).unwrap();
                append_backup_log_unlocked(&mut log,&["device-1\tfingerprint\tpackage\t1".into()]).unwrap();
            }
        })}).collect::<Vec<_>>();
        for handle in handles{handle.join().unwrap();}
        let text=std::fs::read_to_string(&path).unwrap();let _=std::fs::remove_dir_all(root);
        assert_eq!(text.lines().count(),1);
    }
    #[cfg(windows)]
    #[test]fn java_discovery_probes_android_studio_jbr_directly(){
        let root=test_temp_dir("supra-java");
        let bin=root.join("bin");std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("java.exe"),b"fixture").unwrap();
        let mut candidates=Vec::new();
        push_java_candidates(&root,"java.exe",&mut candidates);
        let expected=bin.join("java.exe");
        assert_eq!(candidates.first(),Some(&expected));
        let _=std::fs::remove_dir_all(&root);
    }
    #[test]fn build_tools_versions_sort_numerically(){
        assert!(build_tools_version("34.0.0")>build_tools_version("8.1.0"));
        assert!(build_tools_version("35.0.1")>build_tools_version("34.9.9"));
    }
    #[test]fn metadata_requires_exact_package(){
        assert_eq!(parse_badging("package: name='vn.supra.test' versionCode='19' versionName='1.9'").unwrap(),ApkInfo{package:"vn.supra.test".into(),version:19});
        assert!(parse_badging("package: name='bad;command' versionCode='19'").is_err());
        assert!(parse_badging("package: name='vn.supra.test' versionCode='19' versionCodeMajor='1'").is_err());
        assert_eq!(parse_installed("package:vn.supra.test.other versionCode:88\npackage:vn.supra.test versionCode:19","vn.supra.test").unwrap(),Some(19));
        assert_eq!(parse_installed("package:vn.supra.test.other versionCode:88","vn.supra.test").unwrap(),None);
        assert!(parse_installed("package:vn.supra.test","vn.supra.test").is_err());
    }
    fn output_child_args()->Vec<OsString>{["--exact","adb_engine::tests::output_capture_child_helper","--nocapture"].into_iter().map(OsString::from).collect()}
    #[test]fn output_capture_child_helper(){
        let Ok(mode)=std::env::var("SUPRA_OUTPUT_CAPTURE_TEST_MODE")else{return};
        match mode.as_str(){
            "write"=>{print!("OUT-CANARY");eprint!("ERR-CANARY");},
            "sleep"=>thread::sleep(Duration::from_secs(2)),
            "spawn-pipe-holder"=>{
                let exe=std::env::current_exe().unwrap();
                let _child=Command::new(exe).args(output_child_args()).env("SUPRA_OUTPUT_CAPTURE_TEST_MODE","sleep").stdin(Stdio::null()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).spawn().unwrap();
                println!("direct child exited; descendant retains captured pipes");
            }
            _=>panic!("unknown output capture helper mode"),
        }
    }
    #[test]fn stdout_and_stderr_share_the_eight_mib_cap(){
        let total=Arc::new(AtomicUsize::new(0));let overflow=Arc::new(AtomicBool::new(false));
        let out=read_bounded(Box::new(std::io::repeat(0).take((MAX_COMMAND_OUTPUT_BYTES/2) as u64)),total.clone(),overflow.clone()).unwrap();
        let err=read_bounded(Box::new(std::io::repeat(0).take((MAX_COMMAND_OUTPUT_BYTES/2+1) as u64)),total,overflow.clone()).unwrap();
        assert_eq!(out.len()+err.len(),MAX_COMMAND_OUTPUT_BYTES);assert!(overflow.load(Ordering::Acquire));
    }
    #[test]fn bounded_reader_drains_bytes_after_capture_limit(){
        struct CountedReader{remaining:usize,read:Arc<AtomicUsize>}
        impl Read for CountedReader{
            fn read(&mut self,buffer:&mut [u8])->io::Result<usize>{
                let count=self.remaining.min(buffer.len());buffer[..count].fill(b'x');self.remaining-=count;
                self.read.fetch_add(count,Ordering::Relaxed);Ok(count)
            }
        }
        let consumed=Arc::new(AtomicUsize::new(0));let overflow=Arc::new(AtomicBool::new(false));
        let output=read_bounded(Box::new(CountedReader{remaining:MAX_COMMAND_OUTPUT_BYTES+OUTPUT_READ_CHUNK,read:consumed.clone()}),Arc::new(AtomicUsize::new(0)),overflow.clone()).unwrap();
        assert_eq!(output.len(),MAX_COMMAND_OUTPUT_BYTES);
        assert_eq!(consumed.load(Ordering::Relaxed),MAX_COMMAND_OUTPUT_BYTES+OUTPUT_READ_CHUNK);
        assert!(overflow.load(Ordering::Acquire));
    }
    #[test]fn command_timeout_kills_direct_child_and_joins_readers(){
        let exe=std::env::current_exe().unwrap();let args=output_child_args();let started=Instant::now();
        let result=Engine::output_with_wait_timeout(&exe,&args,None,Some(("SUPRA_OUTPUT_CAPTURE_TEST_MODE",OsStr::new("sleep"))),None,None,Some(Duration::from_millis(100)));
        assert!(result.unwrap_err().contains("timed out"));assert!(started.elapsed()<Duration::from_secs(3));
    }
    #[test]fn command_cancellation_kills_direct_child_and_joins_readers(){
        let exe=std::env::current_exe().unwrap();let args=output_child_args();let cancel=Arc::new(AtomicBool::new(false));let worker_cancel=cancel.clone();
        let started=Instant::now();let worker=thread::spawn(move||Engine::output_with_wait_timeout(&exe,&args,None,Some(("SUPRA_OUTPUT_CAPTURE_TEST_MODE",OsStr::new("sleep"))),None,Some(worker_cancel.as_ref()),Some(Duration::from_secs(5))));
        thread::sleep(Duration::from_millis(300));cancel.store(true,Ordering::Release);
        assert!(worker.join().unwrap().unwrap_err().contains("cancelled"));assert!(started.elapsed()<Duration::from_secs(3));
    }
    #[cfg(windows)]
    #[test]fn inherited_pipe_does_not_block_indefinitely_and_reports_cleanup_result(){
        let exe=std::env::current_exe().unwrap();let args=output_child_args();let started=Instant::now();
        let result=Engine::output_with_wait_timeout(&exe,&args,None,Some(("SUPRA_OUTPUT_CAPTURE_TEST_MODE",OsStr::new("spawn-pipe-holder"))),None,None,Some(Duration::from_secs(5)));
        assert!(started.elapsed()<Duration::from_secs(3));
        let error=result.unwrap_err();assert!(error.contains("stream remained open")||error.contains("detached/leaked"),"{error}");
    }
    #[cfg(not(windows))]
    #[test]fn unsupported_pipe_cancel_returns_bounded_explicit_leak_error(){
        let out=thread::spawn(||{thread::sleep(Duration::from_secs(2));Ok::<Vec<u8>,io::Error>(Vec::new())});
        let err=thread::spawn(||{thread::sleep(Duration::from_secs(2));Ok::<Vec<u8>,io::Error>(Vec::new())});let started=Instant::now();
        let error=join_output_readers(out,err).unwrap_err();
        assert!(error.contains("detached/leaked"),"{error}");assert!(started.elapsed()<Duration::from_secs(1));
    }
}
