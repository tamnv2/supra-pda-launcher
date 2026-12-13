//! Native ADB command core. The caller must select an authorized device and
//! run these blocking operations on a worker thread, not the UI thread.
use std::{ffi::{OsStr,OsString},path::{Path,PathBuf},process::{Command,Stdio},io::{Read,Write},thread,time::{Duration,Instant}};

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Device { pub serial:String, pub state:String }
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
const OPTIONAL_GOOGLE:[&str;5]=["com.google.android.youtube","com.google.android.music","com.google.android.videos","com.google.android.play.games","com.google.android.apps.youtube.music"];
fn package_list(raw:&str)->std::collections::BTreeSet<&str>{
    raw.lines().filter_map(|l|l.trim().strip_prefix("package:")).filter(|p|valid_package(p)).collect()
}
fn optional_reason(pkg:&str,all:&std::collections::BTreeSet<&str>,disabled:&std::collections::BTreeSet<&str>,protected:&std::collections::BTreeSet<String>)->&'static str{
    if protected.contains(pkg){"PROTECTED"}
    else if !all.contains(pkg){"NOT_INSTALLED"}
    else if disabled.contains(pkg){"ALREADY_DISABLED"}
    else{"CANDIDATE"}
}
pub struct Engine { adb:PathBuf, aapt:PathBuf }
impl Engine {
    pub fn new(adb:PathBuf,aapt:PathBuf)->Result<Self,String>{
        if !adb.is_absolute()||!adb.is_file()||!aapt.is_absolute()||!aapt.is_file(){return Err("Select absolute paths to existing Android SDK adb and aapt executables".into())}
        Ok(Self{adb,aapt})
    }
    fn output(exe:&Path,args:&[OsString])->Result<(bool,String),String>{
        Self::output_with_input(exe,args,None)
    }
    fn output_with_input(exe:&Path,args:&[OsString],input:Option<&[u8]>)->Result<(bool,String),String>{
        let mut cmd=Command::new(exe);
        cmd.args(args);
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
        let (ok,_)=Self::output(adb,&["connect".into(),address.into()])?;
        if !ok{return Err("ADB connect command failed".into())}
        let (ok,devices)=Self::output(adb,&["devices".into(),"-l".into()])?;
        if ok&&parse_devices(&devices).iter().any(|d|d.serial==address&&d.state=="device"){Ok(())}
        else{Err("Connection not confirmed online; use the debugging main-screen port, not the pairing port.".into())}
    }
    pub fn devices(&self)->Result<Vec<Device>,String>{
        let (ok,text)=self.adb(&["devices","-l"])?;
        if !ok{return Err(text)}
        Ok(parse_devices(&text))
    }
    fn require_device(&self,serial:&str)->Result<(),String>{
        if !valid_serial(serial)||!self.devices()?.iter().any(|d|d.serial==serial&&d.state=="device"){return Err("Selected ADB device is not authorized and online".into())}
        Ok(())
    }
    pub fn inspect_apk(&self,path:&Path)->Result<ApkInfo,String>{Self::inspect_apk_with(&self.aapt,path)}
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
        self.require_device(serial)?;
        let mut command=vec!["-s",serial,"shell"];command.extend_from_slice(args);
        let (ok,out)=self.adb(&command)?;
        if !ok||out.lines().any(|l|l.trim_start().starts_with("Error:")||l.contains("SecurityException")||l.contains("Exception occurred")){return Err(out)}
        Ok(out.trim().to_owned())
    }
    fn hardware_serial(&self,serial:&str)->Result<String,String>{
        let mut hardware=self.shell(serial,&["getprop","ro.serialno"])?;
        if hardware.is_empty()||hardware.eq_ignore_ascii_case("unknown"){
            hardware=self.shell(serial,&["getprop","ro.boot.serialno"])?;
        }
        if hardware.is_empty()||hardware.eq_ignore_ascii_case("unknown")||!valid_serial(&hardware){return Err("Hardware serial unconfirmed".into())}
        Ok(hardware)
    }
    pub fn setup_launcher(&self,serial:&str,path:&Path,keyboard:Option<&str>,optimize:bool,battery:bool,restore:&Path,business_packages:&std::collections::BTreeSet<String>)->Result<Vec<String>,String>{
        const PKG:&str="vn.supra.pdalauncher";
        const ADMIN:&str="vn.supra.pdalauncher/.LauncherAdminReceiver";
        const HOME:&str="vn.supra.pdalauncher/.MainActivity";
        const GUARD:&str="vn.supra.pdalauncher/.GuardService";
        if self.inspect_apk(path)?.package!=PKG{return Err("Setup requires Launcher APK".into())}
        if let Some(ime)=keyboard{if !valid_component(ime){return Err("Invalid keyboard component".into())}}
        let hardware=self.hardware_serial(serial)?;
        if optimize&&(!restore.is_absolute()||restore.is_dir()){return Err("Choose an absolute restore log path before setup".into())}
        let model=self.shell(serial,&["getprop","ro.product.model"])?;
        let sdk=self.shell(serial,&["getprop","ro.build.version.sdk"])?;
        if sdk.parse::<u32>().unwrap_or(0)<29{return Err("Setup requires Android 10+".into())}
        let mut lines=vec![format!("Serial {hardware} • {model} • API {sdk}")];
        match self.install(serial,path)?{
            InstallResult::Installed{version}=>lines.push(format!("Launcher installed {version}")),
            InstallResult::Skipped{installed}=>lines.push(format!("Launcher retained {installed}")),
            InstallResult::Blocked{reason}|InstallResult::Failed{reason}=>return Err(reason)
        }
        let owners=self.shell(serial,&["dumpsys","device_policy"])?;
        if !has_launcher_owner(&owners){
            let command=self.shell(serial,&["dpm","set-device-owner","--user","0",ADMIN]);
            if command.as_ref().err().is_some_and(|e|{let s=e.to_ascii_lowercase();s.contains("unknown option")||s.contains("invalid option")||s.contains("unknown command")||s.contains("usage:")}){
                if let Err(e)=self.shell(serial,&["dpm","set-device-owner",ADMIN]){lines.push(format!("Owner compatibility result: {e}"));}
            }else if let Err(e)=command{lines.push(format!("Owner request result: {e}"));}
        }
        let owner=has_launcher_owner(&self.shell(serial,&["dumpsys","device_policy"])?);
        lines.push(if owner{"Device Owner PASS".into()}else{"Device Owner NOT_CONFIRMED • Standard fallback; no reset/account removal".into()});
        let current=self.shell(serial,&["settings","get","secure","enabled_accessibility_services"])?;
        let mut services:Vec<&str>=current.split(':').filter(|s|!s.is_empty()&&*s!="null").collect();
        if services.iter().any(|s|!valid_component(s)){return Err("Existing accessibility component malformed; preserved".into())}
        if !services.contains(&GUARD){services.push(GUARD);}
        let combined=services.join(":");
        self.shell(serial,&["settings","put","secure","enabled_accessibility_services",&combined])?;
        self.shell(serial,&["settings","put","secure","accessibility_enabled","1"])?;
        let verified=self.shell(serial,&["settings","get","secure","enabled_accessibility_services"])?;
        lines.push(if verified.split(':').any(|v|v==GUARD){"Guard PASS".into()}else{"Guard NOT_CONFIRMED".into()});
        let permission=self.shell(serial,&["pm","grant",PKG,"android.permission.READ_PHONE_STATE"]);
        lines.push(if permission.is_ok(){"READ_PHONE_STATE request accepted".into()}else{"READ_PHONE_STATE NOT_CONFIRMED".into()});
        for k in ["auto_time","auto_time_zone"]{
            let ok=self.shell(serial,&["settings","put","global",k,"1"]).is_ok()&&self.shell(serial,&["settings","get","global",k]).is_ok_and(|v|v=="1");
            lines.push(format!("{k} {}",if ok{"PASS"}else{"NOT_CONFIRMED"}));
        }
        let epoch=self.shell(serial,&["date","+%s"]).ok().and_then(|s|s.parse::<u64>().ok());
        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok().map(|d|d.as_secs());
        lines.push(if epoch.zip(now).is_some_and(|(a,b)|a.abs_diff(b)<=60){"Device clock within PC 60s PASS".into()}else{"Device clock NOT_CONFIRMED".into()});
        if let Some(ime)=keyboard{
            let list=self.shell(serial,&["ime","list","-s"])?;
            if !list.lines().any(|l|l.trim()==ime){lines.push("Keyboard NOT_INSTALLED".into());}
            else{
                let ok=self.shell(serial,&["ime","enable",ime]).is_ok()&&self.shell(serial,&["ime","set",ime]).is_ok()&&self.shell(serial,&["settings","get","secure","default_input_method"]).is_ok_and(|v|v==ime);
                lines.push(format!("Keyboard {}",if ok{"PASS"}else{"NOT_CONFIRMED"}));
            }
        }
        if battery{
            let ok=self.shell(serial,&["dumpsys","deviceidle","whitelist","+vn.supra.pdalauncher"]).is_ok()&&self.shell(serial,&["dumpsys","deviceidle","whitelist"]).is_ok_and(|v|v.lines().any(|l|l.split(',').any(|p|p==PKG)));
            lines.push(format!("Battery exemption {}",if ok{"PASS"}else{"NOT_CONFIRMED"}));
        }
        if optimize{
            let all_raw=self.shell(serial,&["pm","list","packages","--user","0"])?;
            let disabled_raw=self.shell(serial,&["pm","list","packages","-d","--user","0"])?;
            let all=package_list(&all_raw);let disabled=package_list(&disabled_raw);
            if all.is_empty(){return Err("OPTIMIZER_NOT_CONFIRMED: empty package inventory; no packages changed".into())}
            let mut protected=business_packages.clone();
            protected.insert(PKG.into());
            let home=self.shell(serial,&["cmd","package","resolve-activity","--brief","-a","android.intent.action.MAIN","-c","android.intent.category.HOME"])?;
            let imes=self.shell(serial,&["ime","list","-s"])?;
            let admins=self.shell(serial,&["dumpsys","device_policy"])?;
            let services=self.shell(serial,&["settings","get","secure","enabled_accessibility_services"])?;
            for pkg in OPTIONAL_GOOGLE{
                let marker=format!("{pkg}/");
                if [&home,&imes,&admins,&services].iter().any(|s|s.contains(&marker)){protected.insert(pkg.into());}
            }
            let mut log=std::fs::OpenOptions::new().create(true).append(true).open(restore).map_err(|e|e.to_string())?;
            let mut candidates=0;let mut verified=0;
            for pkg in OPTIONAL_GOOGLE{
                let reason=optional_reason(pkg,&all,&disabled,&protected);
                if reason!="CANDIDATE"{lines.push(format!("OPTIMIZER_SKIP {pkg} {reason}"));continue}
                candidates+=1;
                // Check physical identity again before mutation and keep a durable restore record.
                if self.hardware_serial(serial)?!=hardware{return Err("Hardware serial changed; stop setup".into())}
                writeln!(log,"{hardware}\t{pkg}").map_err(|e|e.to_string())?;log.sync_all().map_err(|e|e.to_string())?;
                let result=self.shell(serial,&["pm","disable-user","--user","0",pkg]);
                let ok=result.is_ok()&&self.shell(serial,&["pm","list","packages","-d","--user","0"]).is_ok_and(|v|package_list(&v).contains(pkg));
                if ok{verified+=1;}
                lines.push(format!("OPTIMIZER {} {pkg}",if ok{"PASS"}else{"NOT_CONFIRMED"}));
                if let Err(e)=result{lines.push(format!("Disable result: {e}"));}
            }
            lines.push(format!("OPTIMIZER_SUMMARY installed={} candidates={candidates} verified={verified} not_confirmed={}",all.len(),candidates-verified));
            if candidates==0{lines.push("OPTIMIZER_NO_CANDIDATES; see per-package reasons".into());}
        }
        let _=self.shell(serial,&["cmd","package","set-home-activity","--user","0",HOME]);
        let home=self.shell(serial,&["cmd","package","resolve-activity","--brief","-a","android.intent.action.MAIN","-c","android.intent.category.HOME"])?;
        lines.push(if home.lines().any(|l|l.trim()==HOME||l.trim()=="vn.supra.pdalauncher/vn.supra.pdalauncher.MainActivity"){"HOME PASS".into()}else{"HOME NOT_CONFIRMED • select default Home".into()});
        let _=self.shell(serial,&["am","start","-n",HOME])?;
        Ok(lines)
    }
    pub fn restore_optional(&self,serial:&str,restore:&Path)->Result<Vec<String>,String>{
        let hardware=self.hardware_serial(serial)?;
        let data=std::fs::read_to_string(restore).map_err(|e|e.to_string())?;
        let mut results=Vec::new();let mut seen=std::collections::BTreeSet::new();
        for line in data.lines(){
            let Some((s,p))=line.split_once('\t')else{continue};
            if s!=hardware||!OPTIONAL_GOOGLE.contains(&p)||!seen.insert(p){continue}
            let ok=self.shell(serial,&["pm","enable","--user","0",p]).is_ok()&&self.shell(serial,&["pm","list","packages","-e","--user","0"]).is_ok_and(|v|v.lines().any(|l|l.trim()==format!("package:{p}")));
            results.push(format!("{p} {}",if ok{"RESTORED"}else{"NOT_CONFIRMED"}));
        }
        if results.is_empty(){return Err("No recorded restore entries for this hardware serial".into())}Ok(results)
    }
    fn installed(&self,serial:&str,package:&str)->Result<Option<u64>,String>{
        let (ok,text)=self.adb(&["-s",serial,"shell","pm","list","packages","--show-versioncode","--user","0",package])?;
        if !ok||text.lines().any(|l|l.trim_start().starts_with("Error:")||l.contains("Unknown option")){return Err(text)}
        parse_installed(&text,package)
    }
    // Standard ADB install only. No downgrade, uninstall, verification bypass,
    // security-setting changes or generic success when the device refuses.
    pub fn install(&self,serial:&str,path:&Path)->Result<InstallResult,String>{
        self.require_device(serial)?;
        let info=self.inspect_apk(path)?;
        if let Some(installed)=self.installed(serial,&info.package)?{
            if installed>=info.version{return Ok(InstallResult::Skipped{installed})}
        }
        self.require_device(serial)?;
        let (ok,text)=Self::output(&self.adb,&["-s".into(),serial.into(),"install".into(),"-r".into(),path.as_os_str().to_owned()])?;
        if !ok||!text.lines().any(|l|l.trim()=="Success"){
            if ["VERIFICATION","BLOCKED","USER_RESTRICTED","INSTALL_FAILED_ABORTED"].iter().any(|x|text.contains(x)){
                return Ok(InstallResult::Blocked{reason:text})
            }
            return Ok(InstallResult::Failed{reason:text})
        }
        match self.installed(serial,&info.package)?{
            Some(version) if version==info.version=>Ok(InstallResult::Installed{version}),
            _=>Ok(InstallResult::Failed{reason:"Install returned Success but installed version was not confirmed".into()})
        }
    }
}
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
    #[test]fn metadata_requires_exact_package(){
        assert_eq!(parse_badging("package: name='vn.supra.test' versionCode='19' versionName='1.9'").unwrap(),ApkInfo{package:"vn.supra.test".into(),version:19});
        assert!(parse_badging("package: name='bad;command' versionCode='19'").is_err());
        assert!(parse_badging("package: name='vn.supra.test' versionCode='19' versionCodeMajor='1'").is_err());
        assert_eq!(parse_installed("package:vn.supra.test.other versionCode:88\npackage:vn.supra.test versionCode:19","vn.supra.test").unwrap(),Some(19));
        assert_eq!(parse_installed("package:vn.supra.test.other versionCode:88","vn.supra.test").unwrap(),None);
        assert!(parse_installed("package:vn.supra.test","vn.supra.test").is_err());
    }
}
