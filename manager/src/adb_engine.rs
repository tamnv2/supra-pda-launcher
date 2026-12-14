//! Native ADB command core. The caller must select an authorized device and
//! run these blocking operations on a worker thread, not the UI thread.
use std::{ffi::{OsStr,OsString},path::{Path,PathBuf},process::{Command,Stdio},io::{Read,Write},thread,time::{Duration,Instant}};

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
const CORE_OPTIONAL_COUNT:usize=9;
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
fn package_list(raw:&str)->std::collections::BTreeSet<&str>{
    raw.lines().filter_map(|l|l.trim().strip_prefix("package:")).filter(|p|valid_package(p)).collect()
}
fn optional_reason(pkg:&str,all:&std::collections::BTreeSet<&str>,disabled:&std::collections::BTreeSet<&str>,protected:&std::collections::BTreeSet<String>)->&'static str{
    if protected.contains(pkg){"PROTECTED"}
    else if !all.contains(pkg){"NOT_INSTALLED"}
    else if disabled.contains(pkg){"ALREADY_DISABLED"}
    else{"CANDIDATE"}
}
// R7 discovery: exact online endpoint, including a uniquely matching mDNS transport.
pub fn discover_adb()->Option<PathBuf>{
    let mut paths=Vec::new();
    if let Ok(exe)=std::env::current_exe(){if let Some(root)=exe.parent(){paths.push(root.join("platform-tools").join("adb.exe"));paths.push(root.join("adb.exe"));}}
    #[cfg(windows)] paths.push(PathBuf::from(r"C:\ADB\platform-tools\adb.exe"));
    if let Some(path)=std::env::var_os("PATH"){paths.extend(std::env::split_paths(&path).map(|p|p.join(if cfg!(windows){"adb.exe"}else{"adb"})));}
    paths.into_iter().find(|p|p.is_absolute()&&p.is_file())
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
        "ime_list"=>for line in raw.lines(){let t=line.trim();if t.len()<=200&&t.contains('/')&&t.chars().all(|c|c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'/'|'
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
type Progress=std::sync::Arc<dyn Fn(&str,&str)+Send+Sync>;
pub struct Engine { adb:PathBuf, aapt:PathBuf, progress:Option<Progress> }
impl Engine {
    pub fn new(adb:PathBuf,aapt:PathBuf)->Result<Self,String>{
        if !adb.is_absolute()||!adb.is_file(){return Err("Select an absolute path to existing ADB".into())}
        if !aapt.as_os_str().is_empty()&&(!aapt.is_absolute()||!aapt.is_file()){return Err("Invalid optional AAPT path".into())}
        Ok(Self{adb,aapt,progress:None})
    }
    pub fn with_progress(mut self,progress:impl Fn(&str,&str)+Send+Sync+'static)->Self{self.progress=Some(std::sync::Arc::new(progress));self}
    pub fn emit_progress(&self,serial:&str,message:&str){if let Some(p)=&self.progress{p(serial,message);}}
    fn output(exe:&Path,args:&[OsString])->Result<(bool,String),String>{
        Self::output_with_input(exe,args,None)
    }
    fn output_with_input(exe:&Path,args:&[OsString],input:Option<&[u8]>)->Result<(bool,String),String>{
        Self::output_with_env(exe,args,input,None)
    }
    fn output_with_env(exe:&Path,args:&[OsString],input:Option<&[u8]>,env:Option<(&str,&OsStr)>)->Result<(bool,String),String>{
        let mut cmd=Command::new(exe);
        cmd.args(args);
        if let Some((k,v))=env{cmd.env(k,v);}
        #[cfg(windows)] {use std::os::windows::process::CommandExt;cmd.creation_flags(0x08000000);}
        let is_install=args.iter().any(|a|a==OsStr::new("install"));
        let timeout=if is_install{Duration::from_secs(300)}else{Duration::from_secs(45)};
        cmd.stdin(if input.is_some(){Stdio::piped()}else{Stdio::null()}).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child=cmd.spawn().map_err(|e|e.to_string())?;
        if let Some(data)=input{
            let result=child.stdin.take().ok_or("Missing ADB stdin").and_then(|mut pipe|pipe.write_all(data).and_then(|_|pipe.write_all(b"\n")).map_err(|_|"ADB pairing input failed"));
            if let Err(e)=result{let _=child.kill();let _=child.wait();return Err(e.into())}
        }
        let stdout=child.stdout.take().expect("piped stdout");
        let stderr=child.stderr.take().expect("piped stderr");
        // Drain both streams concurrently so a verbose adb process cannot block on a pipe.
        let read=|mut r:Box<dyn Read+Send>|{
            let mut bytes=Vec::new();r.read_to_end(&mut bytes).map(|_|bytes)
        };
        let out=thread::spawn(move||read(Box::new(stdout)));
        let err=thread::spawn(move||read(Box::new(stderr)));
        let deadline=Instant::now()+timeout;
        let status=loop{
            match child.try_wait(){
                Ok(Some(status))=>break status,
                Ok(None) if Instant::now()<deadline=>thread::sleep(Duration::from_millis(50)),
                Ok(None)=>{let _=child.kill();let _=child.wait();return Err("ADB/SDK command timed out; device result unconfirmed, rescan before retry".into())},
                Err(e)=>{let _=child.kill();let _=child.wait();return Err(e.to_string())}
            }
        };
        // A spawned daemon can retain a pipe even after the command exits.
        while !out.is_finished()||!err.is_finished(){
            if Instant::now()>=deadline{return Err("ADB/SDK output timed out; device result unconfirmed".into())}
            thread::sleep(Duration::from_millis(20));
        }
        let out=out.join().map_err(|_|"ADB stdout reader failed")?.map_err(|e|e.to_string())?;
        let err=err.join().map_err(|_|"ADB stderr reader failed")?.map_err(|e|e.to_string())?;
        let mut text=String::from_utf8_lossy(&out).into_owned();
        if !err.is_empty(){text.push('\n');text.push_str(&String::from_utf8_lossy(&err));}
        Ok((status.success(),text))
    }
    fn adb(&self,args:&[&str])->Result<(bool,String),String>{
        Self::output(&self.adb,&args.iter().map(|s|OsString::from(*s)).collect::<Vec<_>>())
    }
    pub fn pair(adb:&Path,address:&str,code:&str)->Result<(),String>{
        if !adb.is_absolute()||!adb.is_file(){return Err("Select an existing absolute adb path".into())}
        if !valid_debug_address(address)||!valid_pair_code(code){return Err("Invalid pairing address or six-digit code".into())}
        // Pass the pairing code only through stdin; never put it in arguments,
        // logs, saved settings, or returned errors.
        let result=Self::output_with_input(adb,&["pair".into(),address.into()],Some(code.as_bytes()));
        match result{
            Ok((true,text)) if text.lines().any(|l|l.trim_start().starts_with("Successfully paired to "))=>Ok(()),
            _=>Err("ADB pairing not confirmed. Keep the PDA pairing dialog open and retry with its current code/port.".into())
        }
    }
    pub fn connect(adb:&Path,address:&str)->Result<(),String>{
        if !adb.is_absolute()||!adb.is_file()||!valid_debug_address(address){return Err("Invalid adb path or debug address".into())}
        let find=||->Result<Option<String>,String>{
            let (ok,raw)=Self::output(adb,&["devices".into(),"-l".into()])?;
            if !ok{return Err("Cannot read ADB transports".into())}
            let devices=parse_devices(&raw);
            if let Some(serial)=online_endpoint(address,&devices,""){return Ok(Some(serial))}
            let mdns=Self::output(adb,&["mdns".into(),"services".into()]).ok().filter(|r|r.0).map(|r|r.1).unwrap_or_default();
            Ok(online_endpoint(address,&devices,&mdns))
        };
        if find()?.is_some(){return Ok(())}
        let _=Self::output(adb,&["connect".into(),address.into()])?;
        for _ in 0..6{
            if find()?.is_some(){return Ok(())}
            thread::sleep(Duration::from_millis(500));
        }
        let ep=address.parse::<std::net::SocketAddr>().map_err(|_|"Invalid CONNECT endpoint")?;
        let tcp=match std::net::TcpStream::connect_timeout(&ep,Duration::from_secs(3)){Ok(_)=>"REACHABLE".into(),Err(e)=>format!("{:?}",e.kind())};
        Err(format!("Connection not confirmed (TCP {tcp}); check current CONNECT port, pairing, Wi-Fi/NAT and authorization. No other PDA selected."))
    }
    pub fn devices(&self)->Result<Vec<Device>,String>{
        let (ok,text)=self.adb(&["devices","-l"])?;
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
        if self.aapt.as_os_str().is_empty(){Self::inspect_r7_manifest(path)}
        else{Self::inspect_apk_with(&self.aapt,path)}
    }
    #[cfg(not(windows))]
    fn inspect_r7_manifest(_path:&Path)->Result<ApkInfo,String>{Err("R7 manifest reader requires Windows PowerShell; supply AAPT on other platforms".into())}
    #[cfg(windows)]
    fn inspect_r7_manifest(path:&Path)->Result<ApkInfo,String>{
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
        let (ok,out)=Self::output_with_env(&ps,&args,None,Some(("SUPRA_R7_APK_PATH",path.as_os_str())))?;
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
        if !aapt.is_absolute()||!aapt.is_file(){return Err("Invalid aapt path".into())}
        if !path.is_absolute()||!path.is_file()||!path.extension().and_then(OsStr::to_str).is_some_and(|s|s.eq_ignore_ascii_case("apk")){return Err("Select an existing absolute APK path".into())}
        let (ok,text)=Self::output(aapt,&["dump".into(),"badging".into(),path.as_os_str().to_owned()])?;
        if !ok{return Err(text)}
        parse_badging(&text)
    }
    pub fn inspect_signer(java:&Path,jar:&Path,path:&Path)->Result<String,String>{
        if !java.is_absolute()||!java.is_file()||!jar.is_absolute()||!jar.is_file(){return Err("Select java.exe and Android SDK apksigner.jar".into())}
        let (ok,out)=Self::output(java,&["-jar".into(),jar.as_os_str().to_owned(),"verify".into(),"--print-certs".into(),path.as_os_str().to_owned()])?;
        if !ok{return Err("APK signature verification failed".into())}
        parse_signer(&out)
    }
    fn shell(&self,serial:&str,args:&[&str])->Result<String,String>{
        // Report command names, not raw results (which may contain device/account data).
        let label=args.first().copied().unwrap_or("shell");
        let detail=if matches!(label,"pm"|"cmd"|"dpm"|"getprop"|"ime"|"date"|"dumpsys"){args.join(" ")}
            else if label=="settings"{args.iter().take(5).copied().collect::<Vec<_>>().join(" ")}
            else{args.iter().take(2).copied().collect::<Vec<_>>().join(" ")};
        self.emit_progress(serial,&format!("RUN adb shell {detail}"));
        let result=(||{
            self.require_device(serial)?;
            let mut command=vec!["-s",serial,"shell"];command.extend_from_slice(args);
            let (ok,out)=self.adb(&command)?;
            if !ok||out.lines().any(|l|l.trim_start().starts_with("Error:")||l.contains("SecurityException")||l.contains("Exception occurred")){return Err(out)}
            Ok(out.trim().to_owned())
        })();
        self.emit_progress(serial,&format!("{} adb shell {detail}",if result.is_ok(){"DONE"}else{"FAIL"}));
        result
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
    pub fn setup_launcher(&self,serial:&str,path:&Path,keyboard:Option<&str>,optimize:bool,battery:bool,restore:&Path,business_packages:&std::collections::BTreeSet<String>)->Result<Vec<String>,String>{
        self.configure_launcher(serial,Some(path),keyboard,optimize,battery,restore,business_packages)
    }
    pub fn configure_existing_launcher(&self,serial:&str,keyboard:Option<&str>,optimize:bool,restore:&Path,business_packages:&std::collections::BTreeSet<String>)->Result<Vec<String>,String>{
        self.configure_launcher(serial,None,keyboard,optimize,false,restore,business_packages)
    }
    fn configure_launcher(&self,serial:&str,path:Option<&Path>,keyboard:Option<&str>,optimize:bool,battery:bool,restore:&Path,business_packages:&std::collections::BTreeSet<String>)->Result<Vec<String>,String>{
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
        if sdk.parse::<u32>().unwrap_or(0)<29{return Err("Setup requires Android 10+".into())}
        let mut lines=vec![format!("Serial {hardware} • {model} • API {sdk}")];
        if let Some(path)=path{
            match self.install(serial,path)?{
                InstallResult::Installed{version}=>lines.push(format!("Launcher installed {version}")),
                InstallResult::Skipped{installed}=>lines.push(format!("Launcher retained {installed}")),
                InstallResult::Blocked{reason}|InstallResult::Failed{reason}=>return Err(reason)
            }
        }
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
        if preflight=="ELIGIBLE_TO_TRY"{
            let command=self.shell(serial,&["dpm","set-device-owner","--user","0",ADMIN]);
            if command.as_ref().err().is_some_and(|e|{let s=e.to_ascii_lowercase();s.contains("unknown option")||s.contains("invalid option")||s.contains("unknown command")||s.contains("usage:")}){
                if let Err(e)=self.shell(serial,&["dpm","set-device-owner",ADMIN]){lines.push(format!("Owner compatibility result: {e}"));}
            }else if let Err(e)=command{lines.push(format!("Owner request result: {e}"));}
        }
        let owner=has_launcher_owner(&self.shell(serial,&["dumpsys","device_policy"])?);
        lines.push(if owner{"Device Owner PASS".into()}else{"Device Owner NOT_CONFIRMED • Standard fallback; no reset/account removal".into()});
        if !owner{
            if let Ok(raw)=self.shell(serial,&["dumpsys","account"]){
                let (counts,types)=account_summary(&raw);
                lines.push(format!("Owner diagnostics • account counts {counts:?} • types {types:?} (no account names)"));
            }
        }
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
        lines.push(if guard_ok&&guard_enabled{"Guard PASS".into()}else{"Guard NOT_CONFIRMED".into()});
        let permission=self.shell(serial,&["pm","grant","--user","0",PKG,"android.permission.READ_PHONE_STATE"]);
        let permission_ok=permission.is_ok();
        lines.push(if permission_ok{"READ_PHONE_STATE request accepted".into()}else{"READ_PHONE_STATE NOT_CONFIRMED".into()});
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
        if battery{
            let ok=self.shell(serial,&["dumpsys","deviceidle","whitelist","+vn.supra.pdalauncher"]).is_ok()&&self.shell(serial,&["dumpsys","deviceidle","whitelist"]).is_ok_and(|v|v.lines().any(|l|l.split(',').any(|p|p==PKG)));
            lines.push(format!("Battery exemption {}",if ok{"PASS"}else{"NOT_CONFIRMED"}));
        }
        self.shell(serial,&["cmd","package","set-home-activity","--user","0",HOME])?;
        let home=self.shell(serial,&["cmd","package","resolve-activity","--brief","--user","0","-a","android.intent.action.MAIN","-c","android.intent.category.HOME"])?;
        let home_ok=home.lines().any(|l|l.trim()==HOME||l.trim()=="vn.supra.pdalauncher/vn.supra.pdalauncher.MainActivity");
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
        let model=self.shell(serial,&["getprop","ro.product.model"])?;
        let sdk=self.shell(serial,&["getprop","ro.build.version.sdk"])?;
        if sdk.parse::<u32>().unwrap_or(0)<26{return Err("Optimizer requires Android 8 or later".into())}
        let mut lines=Vec::new();
        let all_raw=self.shell(serial,&["pm","list","packages","--user","0"])?;
        let disabled_raw=self.shell(serial,&["pm","list","packages","-d","--user","0"])?;
        let all=package_list(&all_raw);let disabled=package_list(&disabled_raw);
        if all.is_empty(){return Err("OPTIMIZER_NOT_CONFIRMED: empty package inventory; no packages changed".into())}
        let mut protected=business_packages.clone();
        protected.insert(PKG.into());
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
        let warehouse=warehouse_model(&model)||serial.strip_prefix("emulator-").is_some_and(|v|!v.is_empty()&&v.bytes().all(|b|b.is_ascii_digit()));
        let prior=if restore.exists(){std::fs::read_to_string(restore).map_err(|e|e.to_string())?}else{String::new()};
        let mut log=std::fs::OpenOptions::new().create(true).append(true).open(restore).map_err(|e|e.to_string())?;
        let mut candidates=0;let mut verified=0;
        for (index,pkg) in OPTIONAL_GOOGLE.into_iter().enumerate(){
            if index>=CORE_OPTIONAL_COUNT&&!warehouse{lines.push(format!("OPTIMIZER_SKIP {pkg} KEEP_USER_CHOICE"));continue;}
            let reason=optional_reason(pkg,&all,&disabled,&protected);
            if reason!="CANDIDATE"{lines.push(format!("OPTIMIZER_SKIP {pkg} {reason}"));continue}
            candidates+=1;
            // Check physical identity again before mutation and keep a durable restore record.
            if self.optimizer_identity(serial)?!=hardware{return Err("Hardware serial changed; stop setup".into())}
            let state=match self.shell(serial,&["dumpsys","package",pkg]).and_then(|v|package_enabled_state(&v,pkg)){
                Ok(v)=>v,Err(e)=>{lines.push(format!("OPTIMIZER_NOT_CONFIRMED {pkg}: {e}; no change"));continue}
            };
            if !matches!(state,0|1){lines.push(format!("OPTIMIZER_SKIP {pkg} ORIGINAL_DISABLED_STATE"));candidates-=1;continue}
            if self.shell(serial,&["getprop","ro.build.fingerprint"])?!=fingerprint{return Err("Firmware changed; stop optimizer".into())}
            let records:Vec<_>=prior.lines().map(|l|l.split('\t').collect::<Vec<_>>()).filter(|v|v.first()==Some(&hardware.as_str())&&(v.get(1)==Some(&pkg)||v.get(2)==Some(&pkg))).collect();
            if records.iter().any(|v|v.len()!=4||v[1]!=fingerprint||!matches!(v[3],"0"|"1")){return Err("Legacy or mismatched backup; choose a new restore log before changing packages".into())}
            if records.is_empty(){writeln!(log,"{hardware}\t{fingerprint}\t{pkg}\t{state}").map_err(|e|e.to_string())?;log.sync_all().map_err(|e|e.to_string())?;}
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
        let mut out=std::fs::OpenOptions::new().create(true).append(true).open(&file).map_err(|e|e.to_string())?;
        for (ns,key,_,old) in &values{
            if !backup.contains_key(&(*ns,*key)){writeln!(out,"{hardware}\t{fp}\t{ns}\t{key}\t{old}").map_err(|e|e.to_string())?;}
        }
        out.sync_all().map_err(|e|e.to_string())?;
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
        for (key,args) in quick.iter().chain(if full{more.iter()}else{more[..0].iter()}){
            // Revalidate the same identity throughout the read-only scan.
            if self.target_identity(serial)?!=identity{return Err("ADB target identity changed during profile".into())}
            match self.shell(serial,args){
                Ok(raw)=>{
                    let safe=if *key=="battery"{
                        raw.lines().filter(|line|{
                            let k=line.trim().split(':').next().unwrap_or("");
                            matches!(k,"AC powered"|"USB powered"|"Wireless powered"|"Dock powered"|"status"|"health"|"present"|"level"|"scale"|"voltage"|"temperature"|"Charge counter"|"UPDATES STOPPED")
                        }).map(str::trim).collect::<Vec<_>>().join("; ")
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
        {
            match (self.shell(serial,&["dumpsys","device_policy"]),self.shell(serial,&["pm","list","users"])){
                (Ok(policy),Ok(users))=>rows.push(format!("owner_preflight: {}",owner_preflight(&policy,&users))),
                _=>rows.push("owner_preflight: UNAVAILABLE".into()),
            }
        }
        if full{
            // Package names are candidates, not proof of scanner functionality.
            match self.shell(serial,&["pm","list","packages","--user","0"]){
                Ok(raw)=>{
                    let candidates=raw.lines().filter_map(|l|l.trim().strip_prefix("package:")).filter(|p|valid_package(p)).filter(|p|{
                        let p=p.to_ascii_lowercase();
                        ["scanner","barcode","scandecode","newland","urovo"].iter().any(|n|p.contains(n))
                    }).take(100).collect::<Vec<_>>();
                    rows.push(if candidates.is_empty(){"scanner_candidates: UNAVAILABLE (no recognizable package names)".into()}else{format!("scanner_candidates: {}",candidates.join("; "))});
                }
                Err(_)=>rows.push("scanner_candidates: UNAVAILABLE".into()),
            }
            rows.push("scanner_config: NOT_VERIFIED (vendor API required; no scan data collected)".into());
            // Only the count and numeric Android user IDs, never profile names.
            match self.shell(serial,&["pm","list","users"]){
                Ok(raw)=>{
                    let ids=raw.lines().filter_map(|l|l.split("UserInfo{").nth(1)?.split(':').next()?.parse::<u32>().ok()).collect::<Vec<_>>();
                    rows.push(if ids.is_empty(){"android_users: UNAVAILABLE".into()}else{format!("android_users: {ids:?}")});
                }
                Err(_)=>rows.push("android_users: UNAVAILABLE".into()),
            }
        }
        match self.installed(serial,"vn.supra.pdalauncher"){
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
        for (key,args) in [
            ("launcher_memory",vec!["dumpsys","meminfo","vn.supra.pdalauncher"]),
            ("launcher_pid",vec!["pidof","vn.supra.pdalauncher"]),
        ]{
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
    // Standard ADB install only. No downgrade, uninstall, verification bypass,
    // security-setting changes or generic success when the device refuses.
    pub fn install(&self,serial:&str,path:&Path)->Result<InstallResult,String>{
        self.install_report(serial,path).map(|r|r.0)
    }
    // R7: APK success and warnings are distinct; never infer Play Protect was disabled.
    pub fn install_report(&self,serial:&str,path:&Path)->Result<(InstallResult,Option<&'static str>),String>{
        self.require_user_zero(serial)?;
        let info=self.inspect_apk(path)?;
        if let Some(installed)=self.installed(serial,&info.package)?{
            if installed>=info.version{return Ok((InstallResult::Skipped{installed},None))}
        }
        self.require_device(serial)?;
        self.emit_progress(serial,&format!("RUN install {} versionCode {}",info.package,info.version));
        let result=Self::output(&self.adb,&["-s".into(),serial.into(),"install".into(),"-r".into(),"--user".into(),"0".into(),path.as_os_str().to_owned()]);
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
    #[test]fn discovery_keeps_authorization_state(){
        let ds=parse_devices("List of devices attached\nABC device product:x\n192.168.1.5:5555 unauthorized\nXYZ offline\n");
        assert_eq!(ds.len(),3);assert_eq!(ds[1].state,"unauthorized");assert!(!valid_serial("-s"));
    }
    #[test]fn wireless_addresses_and_codes_are_strict(){
        for good in ["192.168.1.20:37001","127.0.0.1:45002","[fe80::1234]:4567"]{assert!(valid_debug_address(good));}
        for bad in ["192.168.1.20","192.168.1.20:0","192.168.1.20:65536","-s","1.2.3.4:55;cmd","0.0.0.0:123","224.0.0.1:123"]{assert!(!valid_debug_address(bad));}
        assert!(valid_pair_code("001234"));assert!(!valid_pair_code("12345"));assert!(!valid_pair_code("12a456"));
    }
    #[test]fn profile_details_do_not_export_wifi_secrets(){
        let raw="SSID: PRIVATE, BSSID: 01:02:03:04:05:06, RSSI: -61, Link speed: 144Mbps, Frequency: 5180MHz, password=SECRET";
        let safe=profile_detail("wifi_link",raw);
        assert!(safe.contains("rssi_dbm=-61"));assert!(safe.contains("frequency_mhz=5180"));
        assert!(!safe.contains("PRIVATE"));assert!(!safe.contains("SECRET"));assert!(!safe.contains("01:02"));
        assert_eq!(profile_detail("network_ipv4","    inet 192.168.1.2/24 brd 192.168.1.255 scope global wlan0"),"192.168.1.2/24");
        assert_eq!(profile_detail("network_default_route","default via 192.168.1.1 dev wlan0"),"gateway=192.168.1.1");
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
        let file=std::env::temp_dir().join(format!("supra-r7-{}.apk",uuid::Uuid::new_v4()));
        std::fs::write(&file,bytes).unwrap();
        let result=Engine::inspect_r7_manifest(&file);
        let _=std::fs::remove_file(file);
        assert_eq!(result.unwrap(),ApkInfo{package:"vn.supra.fixture".into(),version:4294967315});
    }
    #[test]fn r7_configuration_must_be_verified_before_optimizer(){
        assert!(warehouse_model("NLS-MT90"));assert!(warehouse_model("NLS MT90"));assert!(warehouse_model("DT50-X"));
        assert!(!warehouse_model("DT500"));assert!(!warehouse_model("generic"));
        assert!(verified_setup(true,true,true,true,true,true,true));
        for i in 0..7{let mut v=[true;7];v[i]=false;assert!(!verified_setup(v[0],v[1],v[2],v[3],v[4],v[5],v[6]));}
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
    #[test]fn metadata_requires_exact_package(){
        assert_eq!(parse_badging("package: name='vn.supra.test' versionCode='19' versionName='1.9'").unwrap(),ApkInfo{package:"vn.supra.test".into(),version:19});
        assert!(parse_badging("package: name='bad;command' versionCode='19'").is_err());
        assert!(parse_badging("package: name='vn.supra.test' versionCode='19' versionCodeMajor='1'").is_err());
        assert_eq!(parse_installed("package:vn.supra.test.other versionCode:88\npackage:vn.supra.test versionCode:19","vn.supra.test").unwrap(),Some(19));
        assert_eq!(parse_installed("package:vn.supra.test.other versionCode:88","vn.supra.test").unwrap(),None);
        assert!(parse_installed("package:vn.supra.test","vn.supra.test").is_err());
    }
}
)){out.push(t.to_owned());}},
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
type Progress=std::sync::Arc<dyn Fn(&str,&str)+Send+Sync>;
pub struct Engine { adb:PathBuf, aapt:PathBuf, progress:Option<Progress> }
impl Engine {
    pub fn new(adb:PathBuf,aapt:PathBuf)->Result<Self,String>{
        if !adb.is_absolute()||!adb.is_file(){return Err("Select an absolute path to existing ADB".into())}
        if !aapt.as_os_str().is_empty()&&(!aapt.is_absolute()||!aapt.is_file()){return Err("Invalid optional AAPT path".into())}
        Ok(Self{adb,aapt,progress:None})
    }
    pub fn with_progress(mut self,progress:impl Fn(&str,&str)+Send+Sync+'static)->Self{self.progress=Some(std::sync::Arc::new(progress));self}
    pub fn emit_progress(&self,serial:&str,message:&str){if let Some(p)=&self.progress{p(serial,message);}}
    fn output(exe:&Path,args:&[OsString])->Result<(bool,String),String>{
        Self::output_with_input(exe,args,None)
    }
    fn output_with_input(exe:&Path,args:&[OsString],input:Option<&[u8]>)->Result<(bool,String),String>{
        Self::output_with_env(exe,args,input,None)
    }
    fn output_with_env(exe:&Path,args:&[OsString],input:Option<&[u8]>,env:Option<(&str,&OsStr)>)->Result<(bool,String),String>{
        let mut cmd=Command::new(exe);
        cmd.args(args);
        if let Some((k,v))=env{cmd.env(k,v);}
        #[cfg(windows)] {use std::os::windows::process::CommandExt;cmd.creation_flags(0x08000000);}
        let is_install=args.iter().any(|a|a==OsStr::new("install"));
        let timeout=if is_install{Duration::from_secs(300)}else{Duration::from_secs(45)};
        cmd.stdin(if input.is_some(){Stdio::piped()}else{Stdio::null()}).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child=cmd.spawn().map_err(|e|e.to_string())?;
        if let Some(data)=input{
            let result=child.stdin.take().ok_or("Missing ADB stdin").and_then(|mut pipe|pipe.write_all(data).and_then(|_|pipe.write_all(b"\n")).map_err(|_|"ADB pairing input failed"));
            if let Err(e)=result{let _=child.kill();let _=child.wait();return Err(e.into())}
        }
        let stdout=child.stdout.take().expect("piped stdout");
        let stderr=child.stderr.take().expect("piped stderr");
        // Drain both streams concurrently so a verbose adb process cannot block on a pipe.
        let read=|mut r:Box<dyn Read+Send>|{
            let mut bytes=Vec::new();r.read_to_end(&mut bytes).map(|_|bytes)
        };
        let out=thread::spawn(move||read(Box::new(stdout)));
        let err=thread::spawn(move||read(Box::new(stderr)));
        let deadline=Instant::now()+timeout;
        let status=loop{
            match child.try_wait(){
                Ok(Some(status))=>break status,
                Ok(None) if Instant::now()<deadline=>thread::sleep(Duration::from_millis(50)),
                Ok(None)=>{let _=child.kill();let _=child.wait();return Err("ADB/SDK command timed out; device result unconfirmed, rescan before retry".into())},
                Err(e)=>{let _=child.kill();let _=child.wait();return Err(e.to_string())}
            }
        };
        // A spawned daemon can retain a pipe even after the command exits.
        while !out.is_finished()||!err.is_finished(){
            if Instant::now()>=deadline{return Err("ADB/SDK output timed out; device result unconfirmed".into())}
            thread::sleep(Duration::from_millis(20));
        }
        let out=out.join().map_err(|_|"ADB stdout reader failed")?.map_err(|e|e.to_string())?;
        let err=err.join().map_err(|_|"ADB stderr reader failed")?.map_err(|e|e.to_string())?;
        let mut text=String::from_utf8_lossy(&out).into_owned();
        if !err.is_empty(){text.push('\n');text.push_str(&String::from_utf8_lossy(&err));}
        Ok((status.success(),text))
    }
    fn adb(&self,args:&[&str])->Result<(bool,String),String>{
        Self::output(&self.adb,&args.iter().map(|s|OsString::from(*s)).collect::<Vec<_>>())
    }
    pub fn pair(adb:&Path,address:&str,code:&str)->Result<(),String>{
        if !adb.is_absolute()||!adb.is_file(){return Err("Select an existing absolute adb path".into())}
        if !valid_debug_address(address)||!valid_pair_code(code){return Err("Invalid pairing address or six-digit code".into())}
        // Pass the pairing code only through stdin; never put it in arguments,
        // logs, saved settings, or returned errors.
        let result=Self::output_with_input(adb,&["pair".into(),address.into()],Some(code.as_bytes()));
        match result{
            Ok((true,text)) if text.lines().any(|l|l.trim_start().starts_with("Successfully paired to "))=>Ok(()),
            _=>Err("ADB pairing not confirmed. Keep the PDA pairing dialog open and retry with its current code/port.".into())
        }
    }
    pub fn connect(adb:&Path,address:&str)->Result<(),String>{
        if !adb.is_absolute()||!adb.is_file()||!valid_debug_address(address){return Err("Invalid adb path or debug address".into())}
        let find=||->Result<Option<String>,String>{
            let (ok,raw)=Self::output(adb,&["devices".into(),"-l".into()])?;
            if !ok{return Err("Cannot read ADB transports".into())}
            let devices=parse_devices(&raw);
            if let Some(serial)=online_endpoint(address,&devices,""){return Ok(Some(serial))}
            let mdns=Self::output(adb,&["mdns".into(),"services".into()]).ok().filter(|r|r.0).map(|r|r.1).unwrap_or_default();
            Ok(online_endpoint(address,&devices,&mdns))
        };
        if find()?.is_some(){return Ok(())}
        let _=Self::output(adb,&["connect".into(),address.into()])?;
        for _ in 0..6{
            if find()?.is_some(){return Ok(())}
            thread::sleep(Duration::from_millis(500));
        }
        let ep=address.parse::<std::net::SocketAddr>().map_err(|_|"Invalid CONNECT endpoint")?;
        let tcp=match std::net::TcpStream::connect_timeout(&ep,Duration::from_secs(3)){Ok(_)=>"REACHABLE".into(),Err(e)=>format!("{:?}",e.kind())};
        Err(format!("Connection not confirmed (TCP {tcp}); check current CONNECT port, pairing, Wi-Fi/NAT and authorization. No other PDA selected."))
    }
    pub fn devices(&self)->Result<Vec<Device>,String>{
        let (ok,text)=self.adb(&["devices","-l"])?;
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
        if self.aapt.as_os_str().is_empty(){Self::inspect_r7_manifest(path)}
        else{Self::inspect_apk_with(&self.aapt,path)}
    }
    #[cfg(not(windows))]
    fn inspect_r7_manifest(_path:&Path)->Result<ApkInfo,String>{Err("R7 manifest reader requires Windows PowerShell; supply AAPT on other platforms".into())}
    #[cfg(windows)]
    fn inspect_r7_manifest(path:&Path)->Result<ApkInfo,String>{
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
        let (ok,out)=Self::output_with_env(&ps,&args,None,Some(("SUPRA_R7_APK_PATH",path.as_os_str())))?;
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
        if !aapt.is_absolute()||!aapt.is_file(){return Err("Invalid aapt path".into())}
        if !path.is_absolute()||!path.is_file()||!path.extension().and_then(OsStr::to_str).is_some_and(|s|s.eq_ignore_ascii_case("apk")){return Err("Select an existing absolute APK path".into())}
        let (ok,text)=Self::output(aapt,&["dump".into(),"badging".into(),path.as_os_str().to_owned()])?;
        if !ok{return Err(text)}
        parse_badging(&text)
    }
    pub fn inspect_signer(java:&Path,jar:&Path,path:&Path)->Result<String,String>{
        if !java.is_absolute()||!java.is_file()||!jar.is_absolute()||!jar.is_file(){return Err("Select java.exe and Android SDK apksigner.jar".into())}
        let (ok,out)=Self::output(java,&["-jar".into(),jar.as_os_str().to_owned(),"verify".into(),"--print-certs".into(),path.as_os_str().to_owned()])?;
        if !ok{return Err("APK signature verification failed".into())}
        parse_signer(&out)
    }
    fn shell(&self,serial:&str,args:&[&str])->Result<String,String>{
        // Report command names, not raw results (which may contain device/account data).
        let label=args.first().copied().unwrap_or("shell");
        let detail=if matches!(label,"pm"|"cmd"|"dpm"|"getprop"|"ime"|"date"|"dumpsys"){args.join(" ")}
            else if label=="settings"{args.iter().take(5).copied().collect::<Vec<_>>().join(" ")}
            else{args.iter().take(2).copied().collect::<Vec<_>>().join(" ")};
        self.emit_progress(serial,&format!("RUN adb shell {detail}"));
        let result=(||{
            self.require_device(serial)?;
            let mut command=vec!["-s",serial,"shell"];command.extend_from_slice(args);
            let (ok,out)=self.adb(&command)?;
            if !ok||out.lines().any(|l|l.trim_start().starts_with("Error:")||l.contains("SecurityException")||l.contains("Exception occurred")){return Err(out)}
            Ok(out.trim().to_owned())
        })();
        self.emit_progress(serial,&format!("{} adb shell {detail}",if result.is_ok(){"DONE"}else{"FAIL"}));
        result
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
    pub fn setup_launcher(&self,serial:&str,path:&Path,keyboard:Option<&str>,optimize:bool,battery:bool,restore:&Path,business_packages:&std::collections::BTreeSet<String>)->Result<Vec<String>,String>{
        self.configure_launcher(serial,Some(path),keyboard,optimize,battery,restore,business_packages)
    }
    pub fn configure_existing_launcher(&self,serial:&str,keyboard:Option<&str>,optimize:bool,restore:&Path,business_packages:&std::collections::BTreeSet<String>)->Result<Vec<String>,String>{
        self.configure_launcher(serial,None,keyboard,optimize,false,restore,business_packages)
    }
    fn configure_launcher(&self,serial:&str,path:Option<&Path>,keyboard:Option<&str>,optimize:bool,battery:bool,restore:&Path,business_packages:&std::collections::BTreeSet<String>)->Result<Vec<String>,String>{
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
        if sdk.parse::<u32>().unwrap_or(0)<29{return Err("Setup requires Android 10+".into())}
        let mut lines=vec![format!("Serial {hardware} • {model} • API {sdk}")];
        if let Some(path)=path{
            match self.install(serial,path)?{
                InstallResult::Installed{version}=>lines.push(format!("Launcher installed {version}")),
                InstallResult::Skipped{installed}=>lines.push(format!("Launcher retained {installed}")),
                InstallResult::Blocked{reason}|InstallResult::Failed{reason}=>return Err(reason)
            }
        }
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
        if preflight=="ELIGIBLE_TO_TRY"{
            let command=self.shell(serial,&["dpm","set-device-owner","--user","0",ADMIN]);
            if command.as_ref().err().is_some_and(|e|{let s=e.to_ascii_lowercase();s.contains("unknown option")||s.contains("invalid option")||s.contains("unknown command")||s.contains("usage:")}){
                if let Err(e)=self.shell(serial,&["dpm","set-device-owner",ADMIN]){lines.push(format!("Owner compatibility result: {e}"));}
            }else if let Err(e)=command{lines.push(format!("Owner request result: {e}"));}
        }
        let owner=has_launcher_owner(&self.shell(serial,&["dumpsys","device_policy"])?);
        lines.push(if owner{"Device Owner PASS".into()}else{"Device Owner NOT_CONFIRMED • Standard fallback; no reset/account removal".into()});
        if !owner{
            if let Ok(raw)=self.shell(serial,&["dumpsys","account"]){
                let (counts,types)=account_summary(&raw);
                lines.push(format!("Owner diagnostics • account counts {counts:?} • types {types:?} (no account names)"));
            }
        }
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
        lines.push(if guard_ok&&guard_enabled{"Guard PASS".into()}else{"Guard NOT_CONFIRMED".into()});
        let permission=self.shell(serial,&["pm","grant","--user","0",PKG,"android.permission.READ_PHONE_STATE"]);
        let permission_ok=permission.is_ok();
        lines.push(if permission_ok{"READ_PHONE_STATE request accepted".into()}else{"READ_PHONE_STATE NOT_CONFIRMED".into()});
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
        if battery{
            let ok=self.shell(serial,&["dumpsys","deviceidle","whitelist","+vn.supra.pdalauncher"]).is_ok()&&self.shell(serial,&["dumpsys","deviceidle","whitelist"]).is_ok_and(|v|v.lines().any(|l|l.split(',').any(|p|p==PKG)));
            lines.push(format!("Battery exemption {}",if ok{"PASS"}else{"NOT_CONFIRMED"}));
        }
        self.shell(serial,&["cmd","package","set-home-activity","--user","0",HOME])?;
        let home=self.shell(serial,&["cmd","package","resolve-activity","--brief","--user","0","-a","android.intent.action.MAIN","-c","android.intent.category.HOME"])?;
        let home_ok=home.lines().any(|l|l.trim()==HOME||l.trim()=="vn.supra.pdalauncher/vn.supra.pdalauncher.MainActivity");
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
        let model=self.shell(serial,&["getprop","ro.product.model"])?;
        let sdk=self.shell(serial,&["getprop","ro.build.version.sdk"])?;
        if sdk.parse::<u32>().unwrap_or(0)<26{return Err("Optimizer requires Android 8 or later".into())}
        let mut lines=Vec::new();
        let all_raw=self.shell(serial,&["pm","list","packages","--user","0"])?;
        let disabled_raw=self.shell(serial,&["pm","list","packages","-d","--user","0"])?;
        let all=package_list(&all_raw);let disabled=package_list(&disabled_raw);
        if all.is_empty(){return Err("OPTIMIZER_NOT_CONFIRMED: empty package inventory; no packages changed".into())}
        let mut protected=business_packages.clone();
        protected.insert(PKG.into());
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
        let warehouse=warehouse_model(&model)||serial.strip_prefix("emulator-").is_some_and(|v|!v.is_empty()&&v.bytes().all(|b|b.is_ascii_digit()));
        let prior=if restore.exists(){std::fs::read_to_string(restore).map_err(|e|e.to_string())?}else{String::new()};
        let mut log=std::fs::OpenOptions::new().create(true).append(true).open(restore).map_err(|e|e.to_string())?;
        let mut candidates=0;let mut verified=0;
        for (index,pkg) in OPTIONAL_GOOGLE.into_iter().enumerate(){
            if index>=CORE_OPTIONAL_COUNT&&!warehouse{lines.push(format!("OPTIMIZER_SKIP {pkg} KEEP_USER_CHOICE"));continue;}
            let reason=optional_reason(pkg,&all,&disabled,&protected);
            if reason!="CANDIDATE"{lines.push(format!("OPTIMIZER_SKIP {pkg} {reason}"));continue}
            candidates+=1;
            // Check physical identity again before mutation and keep a durable restore record.
            if self.optimizer_identity(serial)?!=hardware{return Err("Hardware serial changed; stop setup".into())}
            let state=match self.shell(serial,&["dumpsys","package",pkg]).and_then(|v|package_enabled_state(&v,pkg)){
                Ok(v)=>v,Err(e)=>{lines.push(format!("OPTIMIZER_NOT_CONFIRMED {pkg}: {e}; no change"));continue}
            };
            if !matches!(state,0|1){lines.push(format!("OPTIMIZER_SKIP {pkg} ORIGINAL_DISABLED_STATE"));candidates-=1;continue}
            if self.shell(serial,&["getprop","ro.build.fingerprint"])?!=fingerprint{return Err("Firmware changed; stop optimizer".into())}
            let records:Vec<_>=prior.lines().map(|l|l.split('\t').collect::<Vec<_>>()).filter(|v|v.first()==Some(&hardware.as_str())&&(v.get(1)==Some(&pkg)||v.get(2)==Some(&pkg))).collect();
            if records.iter().any(|v|v.len()!=4||v[1]!=fingerprint||!matches!(v[3],"0"|"1")){return Err("Legacy or mismatched backup; choose a new restore log before changing packages".into())}
            if records.is_empty(){writeln!(log,"{hardware}\t{fingerprint}\t{pkg}\t{state}").map_err(|e|e.to_string())?;log.sync_all().map_err(|e|e.to_string())?;}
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
        let mut out=std::fs::OpenOptions::new().create(true).append(true).open(&file).map_err(|e|e.to_string())?;
        for (ns,key,_,old) in &values{
            if !backup.contains_key(&(*ns,*key)){writeln!(out,"{hardware}\t{fp}\t{ns}\t{key}\t{old}").map_err(|e|e.to_string())?;}
        }
        out.sync_all().map_err(|e|e.to_string())?;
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
        for (key,args) in quick.iter().chain(if full{more.iter()}else{more[..0].iter()}){
            // Revalidate the same identity throughout the read-only scan.
            if self.target_identity(serial)?!=identity{return Err("ADB target identity changed during profile".into())}
            match self.shell(serial,args){
                Ok(raw)=>{
                    let safe=if *key=="battery"{
                        raw.lines().filter(|line|{
                            let k=line.trim().split(':').next().unwrap_or("");
                            matches!(k,"AC powered"|"USB powered"|"Wireless powered"|"Dock powered"|"status"|"health"|"present"|"level"|"scale"|"voltage"|"temperature"|"Charge counter"|"UPDATES STOPPED")
                        }).map(str::trim).collect::<Vec<_>>().join("; ")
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
        {
            match (self.shell(serial,&["dumpsys","device_policy"]),self.shell(serial,&["pm","list","users"])){
                (Ok(policy),Ok(users))=>rows.push(format!("owner_preflight: {}",owner_preflight(&policy,&users))),
                _=>rows.push("owner_preflight: UNAVAILABLE".into()),
            }
        }
        if full{
            // Package names are candidates, not proof of scanner functionality.
            match self.shell(serial,&["pm","list","packages","--user","0"]){
                Ok(raw)=>{
                    let candidates=raw.lines().filter_map(|l|l.trim().strip_prefix("package:")).filter(|p|valid_package(p)).filter(|p|{
                        let p=p.to_ascii_lowercase();
                        ["scanner","barcode","scandecode","newland","urovo"].iter().any(|n|p.contains(n))
                    }).take(100).collect::<Vec<_>>();
                    rows.push(if candidates.is_empty(){"scanner_candidates: UNAVAILABLE (no recognizable package names)".into()}else{format!("scanner_candidates: {}",candidates.join("; "))});
                }
                Err(_)=>rows.push("scanner_candidates: UNAVAILABLE".into()),
            }
            rows.push("scanner_config: NOT_VERIFIED (vendor API required; no scan data collected)".into());
            // Only the count and numeric Android user IDs, never profile names.
            match self.shell(serial,&["pm","list","users"]){
                Ok(raw)=>{
                    let ids=raw.lines().filter_map(|l|l.split("UserInfo{").nth(1)?.split(':').next()?.parse::<u32>().ok()).collect::<Vec<_>>();
                    rows.push(if ids.is_empty(){"android_users: UNAVAILABLE".into()}else{format!("android_users: {ids:?}")});
                }
                Err(_)=>rows.push("android_users: UNAVAILABLE".into()),
            }
        }
        match self.installed(serial,"vn.supra.pdalauncher"){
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
        for (key,args) in [
            ("launcher_memory",vec!["dumpsys","meminfo","vn.supra.pdalauncher"]),
            ("launcher_pid",vec!["pidof","vn.supra.pdalauncher"]),
        ]{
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
    // Standard ADB install only. No downgrade, uninstall, verification bypass,
    // security-setting changes or generic success when the device refuses.
    pub fn install(&self,serial:&str,path:&Path)->Result<InstallResult,String>{
        self.install_report(serial,path).map(|r|r.0)
    }
    // R7: APK success and warnings are distinct; never infer Play Protect was disabled.
    pub fn install_report(&self,serial:&str,path:&Path)->Result<(InstallResult,Option<&'static str>),String>{
        self.require_user_zero(serial)?;
        let info=self.inspect_apk(path)?;
        if let Some(installed)=self.installed(serial,&info.package)?{
            if installed>=info.version{return Ok((InstallResult::Skipped{installed},None))}
        }
        self.require_device(serial)?;
        self.emit_progress(serial,&format!("RUN install {} versionCode {}",info.package,info.version));
        let result=Self::output(&self.adb,&["-s".into(),serial.into(),"install".into(),"-r".into(),"--user".into(),"0".into(),path.as_os_str().to_owned()]);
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
    #[test]fn discovery_keeps_authorization_state(){
        let ds=parse_devices("List of devices attached\nABC device product:x\n192.168.1.5:5555 unauthorized\nXYZ offline\n");
        assert_eq!(ds.len(),3);assert_eq!(ds[1].state,"unauthorized");assert!(!valid_serial("-s"));
    }
    #[test]fn wireless_addresses_and_codes_are_strict(){
        for good in ["192.168.1.20:37001","127.0.0.1:45002","[fe80::1234]:4567"]{assert!(valid_debug_address(good));}
        for bad in ["192.168.1.20","192.168.1.20:0","192.168.1.20:65536","-s","1.2.3.4:55;cmd","0.0.0.0:123","224.0.0.1:123"]{assert!(!valid_debug_address(bad));}
        assert!(valid_pair_code("001234"));assert!(!valid_pair_code("12345"));assert!(!valid_pair_code("12a456"));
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
        let file=std::env::temp_dir().join(format!("supra-r7-{}.apk",uuid::Uuid::new_v4()));
        std::fs::write(&file,bytes).unwrap();
        let result=Engine::inspect_r7_manifest(&file);
        let _=std::fs::remove_file(file);
        assert_eq!(result.unwrap(),ApkInfo{package:"vn.supra.fixture".into(),version:4294967315});
    }
    #[test]fn r7_configuration_must_be_verified_before_optimizer(){
        assert!(warehouse_model("NLS-MT90"));assert!(warehouse_model("NLS MT90"));assert!(warehouse_model("DT50-X"));
        assert!(!warehouse_model("DT500"));assert!(!warehouse_model("generic"));
        assert!(verified_setup(true,true,true,true,true,true,true));
        for i in 0..7{let mut v=[true;7];v[i]=false;assert!(!verified_setup(v[0],v[1],v[2],v[3],v[4],v[5],v[6]));}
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
    #[test]fn metadata_requires_exact_package(){
        assert_eq!(parse_badging("package: name='vn.supra.test' versionCode='19' versionName='1.9'").unwrap(),ApkInfo{package:"vn.supra.test".into(),version:19});
        assert!(parse_badging("package: name='bad;command' versionCode='19'").is_err());
        assert!(parse_badging("package: name='vn.supra.test' versionCode='19' versionCodeMajor='1'").is_err());
        assert_eq!(parse_installed("package:vn.supra.test.other versionCode:88\npackage:vn.supra.test versionCode:19","vn.supra.test").unwrap(),Some(19));
        assert_eq!(parse_installed("package:vn.supra.test.other versionCode:88","vn.supra.test").unwrap(),None);
        assert!(parse_installed("package:vn.supra.test","vn.supra.test").is_err());
    }
}
