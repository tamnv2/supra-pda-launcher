//! Integrated Unified R8 local setup. The supplied Unified R7 is the
//! business reference; no Inventory ticket or remote APK transport here.
use eframe::egui;
use supra_pda_manager_core::adb_engine::{Engine,Device,TargetIdentity,ApkInfo,InstallResult,valid_debug_address,valid_pair_code,connect_address,discover_adb,ensure_adb_with_cancel,permission_failure};
use zeroize::{Zeroize,Zeroizing};
use std::{collections::{BTreeMap,BTreeSet},path::{Path,PathBuf},sync::{mpsc,Arc,atomic::{AtomicBool,Ordering}},thread,io::{Read,Write}};
use sha2::{Sha256,Digest};

const LAUNCHER:&str="vn.supra.pdalauncher";
const DEFAULT_APK_DIR:&str=r"C:\ADB\platform-tools\setup-apk";
fn endpoint_text(value:&str)->Option<String>{
    let address=value.trim().parse::<std::net::SocketAddr>().ok()?.to_string();
    valid_debug_address(&address).then_some(address)
}
// Rows are addressed by a stable id, not by their position in the list. This
// keeps async results, validation and removal bound to the device the user
// typed even after another row is added or deleted.
#[derive(Clone)]
struct ManualRow{id:u64,connect:String,pair:String,code:Zeroizing<String>}
impl ManualRow{
    fn new(id:u64)->Self{Self{id,connect:String::new(),pair:String::new(),code:Zeroizing::new(String::new())}}
}
struct ManualDevice{id:u64,label:String,connect:String,pair:Option<(String,Zeroizing<String>)>}
struct ManualOutcome{id:u64,label:String,pair_result:Option<Result<(),String>>,connect_result:Option<Result<(),String>>}
fn manual_outcome_line(outcome:&ManualOutcome)->String{
    let mut parts=Vec::new();
    if let Some(result)=&outcome.pair_result{parts.push(match result{Ok(())=>"Ghép nối: OK".to_owned(),Err(error)=>format!("Ghép nối: LỖI — {error}")});}
    if let Some(result)=&outcome.connect_result{parts.push(match result{Ok(())=>"Kết nối: OK".to_owned(),Err(error)=>format!("Kết nối: LỖI — {error}")});}
    if outcome.pair_result.as_ref().is_some_and(|result|result.is_err()){parts.push("Kết nối: BỎ QUA do ghép nối lỗi".into());}
    if parts.is_empty(){"Chưa có kết quả".into()}else{parts.join(" • ")}
}
// Every pairing attempt runs before the first connect attempt. A failed pair
// only and always suppresses the connect of that same row; other rows continue.
fn run_manual_devices<P,C>(devices:Vec<ManualDevice>,mut pair:P,mut connect:C)->Vec<ManualOutcome>
where P:FnMut(&str,&str)->Result<(),String>,C:FnMut(&str)->Result<(),String>{
    let mut outcomes=devices.iter().map(|device|ManualOutcome{id:device.id,label:device.label.clone(),pair_result:None,connect_result:None}).collect::<Vec<_>>();
    let mut pair_ok=vec![true;devices.len()];
    for (index,device) in devices.iter().enumerate(){
        if let Some((address,code))=&device.pair{
            let result=pair(address,code.as_str());
            pair_ok[index]=result.is_ok();
            outcomes[index].pair_result=Some(result);
        }
    }
    for (index,device) in devices.iter().enumerate(){
        if pair_ok[index]{outcomes[index].connect_result=Some(connect(&device.connect));}
    }
    outcomes
}
fn manual_devices(rows:&[ManualRow])->Result<Vec<ManualDevice>,String>{
    let mut devices=Vec::new();
    for (index,row) in rows.iter().enumerate(){
        let number=index+1;
        let connect=row.connect.trim();let pair=row.pair.trim();
        if connect.is_empty()&&pair.is_empty()&&row.code.trim().is_empty(){continue}
        let Some(connect_endpoint)=endpoint_text(connect)else{return Err(format!("Hàng {number}: nhập IP:Port kết nối hợp lệ"))};
        let pair=if pair.is_empty(){
            if !row.code.trim().is_empty(){return Err(format!("Hàng {number}: nhập IP:Port ghép nối hoặc xóa mã 6 số"))}
            None
        }else{
            let Some(pair_address)=endpoint_text(pair)else{return Err(format!("Hàng {number}: nhập IP:Port ghép nối hợp lệ"))};
            if !valid_pair_code(row.code.as_str()){return Err(format!("Hàng {number}: mã ghép nối phải đủ 6 số"))}
            if connect_address(&pair_address,&connect_endpoint).is_none(){return Err(format!("Hàng {number}: cổng kết nối phải khác cổng ghép nối"))}
            Some((pair_address,row.code.clone()))
        };
        devices.push(ManualDevice{id:row.id,label:format!("Hàng {number}"),connect:connect_endpoint,pair});
    }
    if devices.is_empty(){return Err("Nhập ít nhất một PDA: IP:Port Connect, tùy chọn IP:Port Pair + mã 6 số".into())}
    Ok(devices)
}
fn sanitize_qr_log_line(line:&str)->String{
    let line=line.trim();
    if matches!(line,"[QR] Sensitive diagnostic filtered"|"[QR] Diagnostic filtered"|"[QR] Matching pairing service found; endpoint omitted"|"[QR] Pairing secret sent via stdin; secret omitted"|"[QR] Pairing command succeeded; GUID omitted"|"[QR] Pairing command failed; GUID omitted"|"[QR] ADB transport state updated; serials omitted"|"[QR] Transport online but hardware serial was not confirmed"|"[QR] ADB online; hardware serial verified locally; rescan before setup"|"[QR] Multiple matching QR services; no automatic selection"|"[QR] Multiple connect services; no automatic selection"|"[QR] Connect response received; endpoint details omitted"|"[QR] Connect reported an error; pairing continues"|"[QR] mDNS discovery updated; endpoint details omitted"|"[QR] Connect mDNS discovery updated; endpoint details omitted"|"[QR] Matching connect service found; endpoint omitted") {return line.to_owned()}
    if line.starts_with("adb mdns services (connect):"){return "[QR] Connect mDNS discovery updated; endpoint details omitted".into()}
    if line.starts_with("adb mdns services:"){return "[QR] mDNS discovery updated; endpoint details omitted".into()}
    if line.starts_with("Thấy dịch vụ pairing khớp phiên QR:"){return "[QR] Matching pairing service found; endpoint omitted".into()}
    if line.starts_with("Thấy endpoint _adb-tls-connect._tcp"){return "[QR] Matching connect service found; endpoint omitted".into()}
    if line.starts_with("Kết quả pair:"){return if line.contains("ADB báo thành công"){"[QR] Pairing command succeeded; GUID omitted".into()}else{"[QR] Pairing command failed; GUID omitted".into()}}
    if line.starts_with("adb devices -l:"){return "[QR] ADB transport state updated; serials omitted".into()}
    if line.starts_with("Transport "){return "[QR] Transport online but hardware serial was not confirmed".into()}
    if line.starts_with("Đã xác nhận ADB online:"){return "[QR] ADB online; hardware serial verified locally; rescan before setup".into()}
    if line.starts_with("Kết quả adb connect "){return "[QR] Connect response received; endpoint details omitted".into()}
    if line.starts_with("adb connect báo lỗi"){return "[QR] Connect reported an error; pairing continues".into()}
    if line.starts_with("Có nhiều dịch vụ pairing"){return "[QR] Multiple matching QR services; no automatic selection".into()}
    if line.starts_with("Có nhiều endpoint connect"){return "[QR] Multiple connect services; no automatic selection".into()}
    if line.starts_with("Đang gửi mã ghép nối TLS qua stdin"){return "[QR] Pairing secret sent via stdin; secret omitted".into()}
    "[QR] Diagnostic filtered".into()
}
fn sanitize_qr_log_line_for_secret(line:&str,secret:&str)->String{
    if !secret.is_empty()&&line.contains(secret){return "[QR] Sensitive diagnostic filtered".into();}
    sanitize_qr_log_line(line)
}
const QR_NOTICE_WAITING:&str="Chờ PDA quét QR; sau khi ghép nối hãy quét lại thiết bị trước khi chọn.";
const QR_NOTICE_SUCCESS:&str="QR đã ghép nối và ADB đã xác nhận. Quét lại danh sách PDA, chọn đúng thiết bị trước khi thiết lập.";
const QR_NOTICE_CANCELLED:&str="Đã hủy ghép nối QR; phiên có thể đã tồn tại. Quét lại danh sách PDA trước khi thử lại.";
const QR_NOTICE_TRANSPORT_UNCONFIRMED:&str="QR có thể đã ghép nối nhưng ADB chưa xác nhận đúng transport. Quét lại trước khi thiết lập.";
const QR_NOTICE_PAIRING_UNCONFIRMED:&str="Chưa xác nhận ghép nối QR. Tạo mã QR mới và quét lại danh sách thiết bị.";
const QR_NOTICE_EXPIRED:&str="Phiên QR đã hết hạn. Tạo mã QR mới và quét lại.";
const QR_NOTICE_FAILED:&str="QR chưa hoàn tất; quét lại thiết bị trước khi chọn.";
fn qr_result_notice(result:&Result<String,String>)->&'static str{
    match result{
        Ok(_)=>QR_NOTICE_SUCCESS,
        Err(error) if error.to_ascii_lowercase().contains("cancel")=>QR_NOTICE_CANCELLED,
        Err(error) if error.contains("exact ADB transport not confirmed")||error.contains("chưa xác minh được serial")=>QR_NOTICE_TRANSPORT_UNCONFIRMED,
        Err(error) if error.contains("TLS pairing not confirmed")=>QR_NOTICE_PAIRING_UNCONFIRMED,
        Err(error) if error.contains("QR expired")=>QR_NOTICE_EXPIRED,
        Err(_)=>QR_NOTICE_FAILED,
    }
}
fn qr_report_bytes(notice:&str,logs:&[String])->Vec<u8>{
    let notice=match notice{QR_NOTICE_WAITING=>QR_NOTICE_WAITING,QR_NOTICE_SUCCESS=>QR_NOTICE_SUCCESS,QR_NOTICE_CANCELLED=>QR_NOTICE_CANCELLED,QR_NOTICE_TRANSPORT_UNCONFIRMED=>QR_NOTICE_TRANSPORT_UNCONFIRMED,QR_NOTICE_PAIRING_UNCONFIRMED=>QR_NOTICE_PAIRING_UNCONFIRMED,QR_NOTICE_EXPIRED=>QR_NOTICE_EXPIRED,_=>QR_NOTICE_FAILED};
    let logs=logs.iter().map(|line|sanitize_qr_log_line(line)).collect::<Vec<_>>().join("\n");
    format!("SUPRA PDA QR pairing\n{notice}\n\n{logs}\n").into_bytes()
}
fn choose_apk_folder(current:&str)->Result<Option<String>,String>{
    use std::os::windows::process::CommandExt;
    let root=std::env::var_os("SystemRoot").ok_or("Không tìm thấy Windows")?;
    let ps=PathBuf::from(root).join("System32").join("WindowsPowerShell").join("v1.0").join("powershell.exe");
    // Fixed script. The current folder is supplied only as environment data.
    let script=r#"[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false); Add-Type -AssemblyName System.Windows.Forms; $d=New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description='Select APK folder'; if(Test-Path -LiteralPath $env:SUPRA_APK_FOLDER -PathType Container){$d.SelectedPath=$env:SUPRA_APK_FOLDER}; if($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK){[Console]::Write($d.SelectedPath)}; $d.Dispose()"#;
    let out=std::process::Command::new(ps).args(["-NoProfile","-STA","-Command",script]).env("SUPRA_APK_FOLDER",current).creation_flags(0x08000000).output().map_err(|e|e.to_string())?;
    if !out.status.success(){return Err("Không mở được cửa sổ chọn thư mục".into());}
    let path=String::from_utf8(out.stdout).map_err(|_|"Đường dẫn không hợp lệ")?;
    if path.is_empty(){return Ok(None);}
    if !Path::new(&path).is_dir(){return Err("Thư mục đã chọn không tồn tại".into());}
    Ok(Some(path))
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
enum Operation{
    #[default] Setup,Install,UpdateLauncher,Configure,Apps,Battery,RestoreApps,RestoreBattery,Maintenance,UninstallLauncher,Audit,Export,Adb,Test,Verification,QuickProfile,Profile,DeepProfile
}
impl Operation{
    fn label(self)->&'static str{match self{
        Self::Setup=>"Setup đầy đủ",Self::Install=>"Cài / cập nhật APK",Self::UpdateLauncher=>"Cập nhật Launcher",Self::Configure=>"Cấu hình Launcher",
        Self::Apps=>"Tắt app thừa",Self::Battery=>"Tối ưu pin",Self::RestoreApps=>"Khôi phục ứng dụng",
        Self::RestoreBattery=>"Khôi phục pin",Self::Maintenance=>"Bảo trì Launcher",Self::UninstallLauncher=>"Gỡ Launcher / khôi phục Home",Self::Audit=>"Kiểm tra ứng dụng",Self::Export=>"Xuất APK từ PDA",
        Self::Adb=>"Kiểm tra ADB",Self::Test=>"Self-test bộ setup",Self::Verification=>"Kiểm tra xác minh APK",Self::QuickProfile=>"Quét nhanh PDA",Self::Profile=>"Quét đầy đủ PDA",Self::DeepProfile=>"Chẩn đoán chuyên sâu"
    }}
    fn needs_plan(self)->bool{matches!(self,Self::Setup|Self::Install|Self::Apps|Self::Test)}
    fn needs_backup(self)->bool{matches!(self,Self::Setup|Self::Configure|Self::Apps|Self::Battery|Self::RestoreApps|Self::RestoreBattery)}
    fn is_basic(self)->bool{matches!(self,Self::Setup|Self::Install|Self::UpdateLauncher|Self::Adb|Self::RestoreApps|Self::RestoreBattery)}
    fn basic_fallback(self)->Self{if self.is_basic(){self}else{Self::Setup}}
    fn is_profile(self)->bool{matches!(self,Self::QuickProfile|Self::Profile|Self::DeepProfile)}
    fn has_report(self)->bool{self.is_profile()||self==Self::Setup}
    fn needs_device(self)->bool{!matches!(self,Self::Adb|Self::Test|Self::Maintenance)}
    fn mutates(self)->bool{matches!(self,Self::Setup|Self::Install|Self::UpdateLauncher|Self::Configure|Self::Apps|Self::Battery|Self::RestoreApps|Self::RestoreBattery|Self::UninstallLauncher)}
    fn tooltip(self)->&'static str{match self{
        Self::Setup=>"Chạy toàn bộ Setup: cài/cập nhật APK, cấu hình Launcher, tối ưu ứng dụng, pin/hệ thống và miễn battery cho Launcher; hậu kỳ Wi-Fi/Wireless Debugging chỉ báo CHƯA HOÀN TẤT và giữ kết nối. Cần đúng PDA đã xác minh.",
        Self::Install=>"Cài/cập nhật APK trong setup-apk theo versionCode cao nhất, ưu tiên Launcher. Không hạ cấp, không gỡ app; cần đúng PDA đã xác minh.",
        Self::UpdateLauncher=>"Tải Launcher chính thức đủ gate (ALL; OPTIONAL hoặc REQUIRED FIELD_PASS), xác minh checksum rồi cập nhật (xác minh chữ ký trước khi cài); lưu APK đã xác minh checksum vào setup-apk. Chỉ PDA đã cài Launcher.",
        Self::Configure=>"Cấu hình Launcher đã cài: quyền, Guard, accessibility, HOME, IME và chính sách. Có thể đổi HOME/IME; cần đúng PDA.",
        Self::Apps=>"Tắt app thừa theo allowlist, giữ app vận hành; tạo bản sao lưu để khôi phục. Không gỡ APK.",
        Self::Battery=>"Tối ưu pin/hệ thống, bảo vệ app vận hành, GPS và Wi-Fi; tạo bản sao lưu để khôi phục.",
        Self::RestoreApps=>"Khôi phục các app đã tắt từ file sao lưu; chỉ áp dụng đúng PDA và đúng bản ghi.",
        Self::RestoreBattery=>"Khôi phục thiết lập pin từ bản sao lưu.",
        Self::Maintenance=>"Mở hướng dẫn bảo trì Launcher; thu hồi quyền vẫn phải qua luồng xác thực ở tab Vận hành PDA.",
        Self::UninstallLauncher=>"Gỡ Launcher/khôi phục Home sau biên nhận bàn giao REVOKE_PASS; cần OTP nghiệp vụ hiện hành và đúng PDA.",
        Self::Audit=>"Kiểm tra ứng dụng, quyền và trạng thái vận hành; chỉ đọc, không sửa PDA.",
        Self::Export=>"Xuất APK đã cài từ PDA vào thư mục nhật ký; không xuất dữ liệu ứng dụng. Cần đúng PDA.",
        Self::Adb=>"Kiểm tra ADB, thiết bị và mDNS; chỉ đọc, không sửa PDA.",
        Self::Test=>"Self-test bộ cài đặt/APK tại máy; không thao tác PDA.",
        Self::Verification=>"Đối chiếu APK trong setup-apk với PDA (version, chữ ký, SHA); chỉ đọc, không sửa PDA.",
        Self::QuickProfile=>"Quét nhanh thông tin PDA làm preflight; chỉ đọc, không sửa PDA.",
        Self::Profile=>"Quét đầy đủ thông tin PDA; chỉ đọc, dùng cho biên nhận và đối chiếu.",
        Self::DeepProfile=>"Chẩn đoán chuyên sâu, có thể lâu hơn; chỉ đọc, không sửa PDA.",
    }}
}
fn operation_groups(advanced:bool)->Vec<Vec<(&'static str,Vec<Operation>)>>{
    if advanced{
        vec![
            vec![("Cài đặt PDA",vec![Operation::Setup]),("Cài APK",vec![Operation::Install]),("Launcher",vec![Operation::Configure,Operation::UpdateLauncher]),("Kết nối ADB",vec![Operation::Adb])],
            vec![("Quét PDA",vec![Operation::QuickProfile,Operation::Profile,Operation::DeepProfile]),("Kiểm tra",vec![Operation::Audit,Operation::Verification]),("Ứng dụng",vec![Operation::Apps,Operation::RestoreApps]),("Pin & hệ thống",vec![Operation::Battery,Operation::RestoreBattery])],
            vec![("Xuất APK",vec![Operation::Export]),("Self-test",vec![Operation::Test]),("Bảo trì",vec![Operation::Maintenance]),("Gỡ Launcher",vec![Operation::UninstallLauncher])],
        ]
    }else{
        vec![
            vec![("Cài đặt PDA",vec![Operation::Setup]),("Cài / cập nhật APK",vec![Operation::Install,Operation::UpdateLauncher])],
            vec![("Kết nối ADB",vec![Operation::Adb])],
            vec![("Khôi phục",vec![Operation::RestoreApps,Operation::RestoreBattery])],
        ]
    }
}
#[derive(Clone)]
struct PlannedApk{path:PathBuf,info:ApkInfo,digest:[u8;32]}
#[derive(Clone)]
struct Input{adb:PathBuf,aapt:PathBuf,apk_root:PathBuf,operation:Operation}
#[derive(Clone)]
struct Preview{input:Input,plan:Vec<PlannedApk>,devices:Vec<Device>,verified:BTreeMap<String,TargetIdentity>,plan_error:Option<String>,plan_warnings:Vec<String>,endpoints:Vec<(String,String)>}
enum Event{Scanned(Result<Preview,String>),Discovered(Result<Vec<(String,String)>,String>),Manual(Result<Vec<ManualOutcome>,String>),QrConnection(Result<String,String>),Adb(Result<PathBuf,String>),QrLog(String),Progress(String,String),Row(String,String),Done}
fn digest(path:&Path)->Result<[u8;32],String>{
    let mut f=std::fs::File::open(path).map_err(|e|e.to_string())?;
    let mut h=Sha256::new();let mut b=[0u8;65536];
    loop{let n=f.read(&mut b).map_err(|e|e.to_string())?;if n==0{break}h.update(&b[..n]);}
    Ok(h.finalize().into())
}
fn choose_versions(items:Vec<PlannedApk>)->Result<Vec<PlannedApk>,String>{
    let mut hashes=BTreeMap::<(String,u64),[u8;32]>::new();
    let mut packages=BTreeMap::<String,PlannedApk>::new();
    for item in items{
        let key=(item.info.package.clone(),item.info.version);
        if hashes.insert(key,item.digest).is_some_and(|old|old!=item.digest){return Err(format!("Trùng versionCode nhưng khác nội dung: {}",item.info.package))}
        if packages.get(&item.info.package).is_some_and(|old|old.info.version>=item.info.version){continue}
        packages.insert(item.info.package.clone(),item);
    }
    let mut plan:Vec<_>=packages.into_values().collect();
    plan.sort_by(|a,b|(a.info.package!=LAUNCHER,a.info.package.as_str()).cmp(&(b.info.package!=LAUNCHER,b.info.package.as_str())));
    Ok(plan)
}
fn build_plan(engine:&Engine,root:&Path,allow_empty:bool,allow_partial:bool)->Result<(Vec<PlannedApk>,Vec<String>),String>{
    if engine.cancellation_requested(){return Err("ADB operation cancelled; rescan before retry".into())}
    if !root.is_absolute(){return Err("Chọn đường dẫn tuyệt đối đến setup-apk hoặc APK độc lập".into())}
    let mut paths=Vec::new();
    if root.is_dir(){
        for entry in std::fs::read_dir(root).map_err(|e|e.to_string())?{
            let entry=entry.map_err(|e|e.to_string())?;
            if entry.file_type().map_err(|e|e.to_string())?.is_file()&&entry.path().extension().and_then(|s|s.to_str()).is_some_and(|s|s.eq_ignore_ascii_case("apk")){paths.push(entry.path());}
        }
    }else if root.is_file(){paths.push(root.to_owned());}
    else{return Err("Không tìm thấy thư mục / APK đã chọn".into())}
    paths.sort();
    if paths.is_empty()&&!allow_empty{return Err("Thư mục setup-apk chưa có APK".into())}
    let mut items=Vec::new();let mut warnings=Vec::new();
    for (index,path) in paths.into_iter().enumerate(){
        if engine.cancellation_requested(){return Err("ADB operation cancelled; rescan before retry".into())}
        let result=(||->Result<PlannedApk,String>{
            let hash=digest(&path)?;
            let info=engine.inspect_apk(&path)?;
            if digest(&path)?!=hash{return Err("APK đã thay đổi khi đọc manifest".into())}
            Ok(PlannedApk{path,info,digest:hash})
        })();
        match result{
            Ok(item)=>items.push(item),
            Err(error) if allow_partial=>warnings.push(format!("APK #{}: không đọc/xác minh được tệp ({error})",index+1)),
            Err(error)=>return Err(error)
        }
    }
    if allow_partial{
        let mut hashes=BTreeMap::new();let mut conflicts=BTreeSet::new();
        for item in &items{
            if hashes.insert((item.info.package.clone(),item.info.version),item.digest).is_some_and(|old|old!=item.digest){conflicts.insert(item.info.package.clone());}
        }
        for pkg in &conflicts{warnings.push(format!("{pkg}: trùng versionCode nhưng khác nội dung"));}
        items.retain(|item|!conflicts.contains(&item.info.package));
    }
    if items.is_empty()&&!allow_empty{return Err("Không có APK hợp lệ để thực thi".into())}
    Ok((choose_versions(items)?,warnings))
}
fn targets(p:&Preview,selected:&BTreeSet<String>)->Vec<String>{
    p.devices.iter().filter(|d|d.state=="device"&&selected.contains(&d.serial)&&p.verified.contains_key(&d.serial)).map(|d|d.serial.clone()).collect()
}
fn require_preview_target(engine:&Engine,serial:&str,p:&Preview)->Result<(),String>{
    let expected=p.verified.get(serial).ok_or("Thiết bị chưa được xác minh")?;
    let current=engine.target_identity(serial)?;
    if &current!=expected{return Err("PDA/model/firmware đã thay đổi sau khi kiểm tra; quét lại trước khi tiếp tục".into())}
    Ok(())
}
fn ensure_backup(path:&Path)->Result<(),String>{
    if !path.is_absolute()||path.is_dir(){return Err("Chọn đường dẫn file sao lưu tuyệt đối".into())}
    let parent=path.parent().ok_or("Thiếu thư mục nhật ký")?;
    std::fs::create_dir_all(parent).map_err(|e|e.to_string())
}
fn default_backup()->PathBuf{
    let root=std::env::var_os("LOCALAPPDATA").map(PathBuf::from).or_else(||std::env::current_exe().ok().and_then(|p|p.parent().map(Path::to_path_buf))).unwrap_or_default();
    root.join("SUPRA").join("PDA Manager").join("setup-logs").join("optimizer.tsv")
}
#[derive(Clone,Copy,PartialEq,Eq,Debug)]
enum PermissionApply{ None, SourceApk, InstalledApk }
// A newer installed APK is retained, but its permission policy is still
// applied by verifying the installed APK instead of the setup-apk file.
fn permission_apply_mode(result:&Result<(InstallResult,Option<&'static str>),String>,policy_present:bool)->PermissionApply{
    if !policy_present{return PermissionApply::None}
    match result{
        Ok((InstallResult::Installed{..},_))=>PermissionApply::SourceApk,
        Ok((InstallResult::Skipped{..},Some("IDENTICAL_APK_SHA256")))=>PermissionApply::SourceApk,
        Ok((InstallResult::Skipped{..},Some("NEWER_VERSION_NO_DOWNGRADE")))=>PermissionApply::InstalledApk,
        _=>PermissionApply::None,
    }
}
fn installation(engine:&Engine,serial:&str,p:&Preview,cancel:&AtomicBool)->Result<Vec<String>,String>{
    let full=p.input.operation==Operation::Setup;
    let policy=supra_pda_manager_core::permission_policy::builtin();
    let mut lines=p.plan_warnings.iter().map(|v|format!("FAIL_INPUT: {v}")).collect::<Vec<_>>();
    if full&&!p.plan.iter().any(|x|x.info.package==LAUNCHER)&&engine.installed(serial,LAUNCHER)?.is_none(){
        lines.push(format!("FAIL {LAUNCHER}: thiếu APK Launcher"));
    }
    for apk in &p.plan{
        if cancel.load(Ordering::Relaxed){lines.push("Đã dừng; các APK còn lại chưa xử lý".into());return Ok(lines)}
        require_preview_target(engine,serial,p)?;
        engine.emit_progress(serial,&format!("APK {} • versionCode {}",apk.info.package,apk.info.version));
        let expected=apk.digest.iter().map(|v|format!("{v:02x}")).collect::<Vec<_>>().join("");
        let result=engine.install_prepared_report(serial,&apk.path,&apk.info,&expected);
        let policy_present=policy.as_ref().is_ok_and(|set|set.app(&apk.info.package).is_some());
        let apply_mode=permission_apply_mode(&result,policy_present);
        require_preview_target(engine,serial,p)?;
        match result{
            Ok((InstallResult::Skipped{installed},reason))=>lines.push(format!("SKIP {}: versionCode {installed} | {}",apk.info.package,reason.unwrap_or("VERIFIED"))),
            Ok((InstallResult::Installed{version},notice))=>{
                lines.push(format!("PASS {}: versionCode {version}{}",apk.info.package,notice.map_or(String::new(),|n|format!(" | {n}"))));
                if notice.is_some(){lines.push("ADB có cảnh báo; kiểm tra trực tiếp trên PDA, không suy ra Play Protect đã tắt.".into());}
            }
            Ok((InstallResult::Blocked{reason}|InstallResult::Failed{reason},_))|Err(reason)=>{
                let code=install_error_code(&reason);
                // Preserve the complete ADB detail for the local operator, but
                // keep structured status on one line and mark continuations.
                let detail=reason.lines().map(|line|format!("DETAIL: {line}")).collect::<Vec<_>>().join("\n");
                lines.push(format!("FAIL {}: {code}\n{detail}",apk.info.package));
            }
        }
        if let Some(last)=lines.last(){engine.emit_progress(serial,last);}
        if apply_mode!=PermissionApply::None&&!cancel.load(Ordering::Relaxed){
            require_preview_target(engine,serial,p)?;
            let applied=if apply_mode==PermissionApply::InstalledApk{
                engine.configure_installed_apk_permissions(serial,&apk.info.package)
            }else{
                engine.configure_apk_permissions(serial,&apk.path,&expected)
            };
            match applied{
                Ok(v)=>for line in v{engine.emit_progress(serial,&line);lines.push(line);},
                Err(e)=>{
                    let safe=supra_pda_manager_core::adb_log::sanitize_record(&e);
                    let one_line=safe.lines().map(str::trim).filter(|line|!line.is_empty()).collect::<Vec<_>>().join(" | ");
                    let bounded=one_line.chars().take(240).collect::<String>();
                    lines.push(format!("FAILED • {} • permission policy • {bounded}",apk.info.package));
                    // A retained installed Launcher was not replaced by the
                    // local APK; a failed device-side signature/policy gate
                    // must stop before any further permission, Guard or Owner
                    // operation on this or any other package.
                    if apk.info.package==LAUNCHER&&apply_mode==PermissionApply::InstalledApk{
                        return Err(format!("Không xác minh được Launcher đang cài theo Permission Policy; dừng trước khi cấp quyền: {bounded}"));
                    }
                }
            }
        }
    }
    Ok(lines)
}
#[derive(Default)]
pub(super) struct Panel{
    pub open:bool,
    pub handed_over:BTreeSet<String>,uninstall_otp_ok:bool,uninstall_proof:String,uninstall_last_step:u64,uninstall_failures:u8,uninstall_blocked:Option<std::time::Instant>,
    adb:String,aapt:String,apk:String,manual_rows:Vec<ManualRow>,manual_next_id:u64,manual_target:u64,manual_results:BTreeMap<u64,String>,preview:Option<Preview>,selected:BTreeSet<String>,
    advanced:bool,operation:Operation,keyboard:String,restore:String,export_package:String,
    rescan_pending:bool,discard_worker_output:bool,progress:Vec<(String,String)>,
    discovery:Vec<(String,String)>,
    qr_texture:Option<egui::TextureHandle>,qr_log:Vec<String>,qr_notice:&'static str,
    rx:Option<mpsc::Receiver<Event>>,cancel:Option<Arc<AtomicBool>>,rows:Vec<(String,String)>,status:String,confirm:bool,initialized:bool,review:bool,
    #[cfg(all(debug_assertions,feature="ui-preview"))]
    ui_preview:bool,
}
impl Drop for Panel{fn drop(&mut self){self.stop();for row in &mut self.manual_rows{row.code.zeroize();}self.uninstall_proof.zeroize();}}
impl Panel{
    // Screenshot-only fixture: no ADB discovery, worker, real APK, credentials
    // or writable report path. Production uses the same layout.
    pub(super) fn prepare_review(&mut self){
        self.review=true;self.open=true;self.initialized=true;
        if std::env::args_os().any(|a|a=="--ui-review-diagnostic"){self.operation=Operation::DeepProfile;}
        self.adb="C:\\ADB\\platform-tools\\adb.exe".into();
        self.apk=DEFAULT_APK_DIR.into();
        self.restore="C:\\SUPRA\\setup-logs\\optimizer.tsv".into();
        self.status="Dữ liệu minh họa • Không kết nối PDA".into();
        self.preview=Some(Preview{
            input:Input{adb:PathBuf::new(),aapt:PathBuf::new(),apk_root:PathBuf::new(),operation:self.operation},
            plan:vec![
                PlannedApk{path:"PickPack.apk".into(),info:ApkInfo{package:"vn.supra.pickpack".into(),version:1},digest:[0;32]},
                PlannedApk{path:"Launcher.apk".into(),info:ApkInfo{package:LAUNCHER.into(),version:404},digest:[0;32]}
            ],
            plan_error:None,plan_warnings:Vec::new(),endpoints:Vec::new(),
            devices:vec![Device{serial:"NLS-MT90-01".into(),state:"device".into()},Device{serial:"NLS-MT90-02".into(),state:"device".into()}],
            verified:[
                ("NLS-MT90-01".into(),TargetIdentity{identity:"DEMO-MT90-01".into(),model:"NLS-MT90".into(),sdk:29,fingerprint:"synthetic".into()}),
                ("NLS-MT90-02".into(),TargetIdentity{identity:"DEMO-MT90-02".into(),model:"NLS-MT90".into(),sdk:29,fingerprint:"synthetic".into()})
            ].into_iter().collect(),
        });
        self.selected.insert("NLS-MT90-01".into());
        self.rows=vec![("NLS-MT90-01".into(),"Dữ liệu kiểm thử • Chờ xác nhận".into())];
        self.progress=vec![("NLS-MT90-01".into(),"[REVIEW] Dữ liệu giả lập, không chạy ADB".into())];
        if self.operation==Operation::DeepProfile{
            for cmd in ["am get-current-user","getprop ro.serialno","getprop ro.product.model","getprop ro.build.version.sdk","getprop ro.build.fingerprint","dumpsys meminfo vn.supra.pdalauncher","pidof vn.supra.pdalauncher"]{
                for phase in ["RUN","DONE"]{self.progress.push(("NLS-MT90-01".into(),format!("[00:14] {phase} adb shell {cmd}")));}
            }
            self.rows=vec![("NLS-MT90-01".into(),"DỮ LIỆU KIỂM THỬ — KHÔNG ĐỌC PDA\nscanner_config: NOT_VERIFIED\nandroid_users: [0]\nlauncher_version_code: 404\nlauncher_memory: SYNTHETIC\nlauncher_pid: SYNTHETIC\nlauncher_exit_counts: UNAVAILABLE\nraw_logcat: NOT_COLLECTED".into())];
        }
    }
    #[cfg(all(debug_assertions,feature="ui-preview"))]
    pub(super) fn prepare_ui_preview(&mut self){self.prepare_review();self.ui_preview=true;self.status="UI PREVIEW • dữ liệu giả • không kết nối ADB".into();}
    pub fn busy(&self)->bool{self.rx.is_some()}
    pub fn stop(&self){if let Some(flag)=&self.cancel{flag.store(true,Ordering::Relaxed);}}
    fn invalidate(&mut self){self.preview=None;self.selected.clear();self.confirm=false;}
    fn ends_worker(event:&Event)->bool{matches!(event,Event::Scanned(_)|Event::Discovered(_)|Event::Manual(_)|Event::QrConnection(_)|Event::Adb(_)|Event::Done)}
    fn poll(&mut self){
        let mut messages=Vec::new();let mut disconnected=false;
        if let Some(rx)=&self.rx{loop{match rx.try_recv(){Ok(e)=>messages.push(e),Err(mpsc::TryRecvError::Empty)=>break,Err(mpsc::TryRecvError::Disconnected)=>{disconnected=true;break}}}}
        let mut finished=false;
        for event in messages{
            // A worker started under an expired authorization must never publish
            // its queued results into a newly authorized session. Keep the receiver
            // until completion so another ADB operation cannot overlap it.
            if self.discard_worker_output{
                if Self::ends_worker(&event){finished=true;}
                continue;
            }
            match event{
            Event::Scanned(Ok(p))=>{self.preview=Some(p);self.status="Đã kiểm tra; chọn đúng PDA trước khi thực thi".into();finished=true;}
            Event::Scanned(Err(e))=>{self.status=e;finished=true;}
            Event::Discovered(result)=>{match result{Ok(endpoints)=>{self.discovery=endpoints;self.status=format!("mDNS: {} điểm kết nối phát hiện; chưa xác minh quyền",self.discovery.len());},Err(e)=>{self.discovery.clear();self.status=format!("mDNS chưa xác nhận: {e}");}}finished=true;}
            Event::Manual(result)=>{match result{
                Ok(outcomes)=>{
                    for outcome in &outcomes{if outcome.pair_result.as_ref().is_some_and(|result|result.is_ok()){if let Some(row)=self.manual_rows.iter_mut().find(|row|row.id==outcome.id){row.pair.clear();row.code.zeroize();}}}
                    self.manual_results.clear();let mut connected=0usize;for outcome in outcomes{let line=manual_outcome_line(&outcome);if matches!(outcome.connect_result,Some(Ok(()))){connected+=1;}self.progress.push((outcome.label.clone(),line.clone()));self.manual_results.insert(outcome.id,line);}self.rescan_pending=connected>0;self.status=if connected>0{format!("Đã xác nhận {connected} PDA online; kiểm tra và chọn đúng thiết bị.")}else{"Chưa xác nhận kết nối PDA nào; xem lỗi từng hàng rồi quét lại.".into()};}
                Err(e)=>self.status=e,
            }finished=true;}
            Event::QrConnection(result)=>{self.qr_notice=qr_result_notice(&result);self.rescan_pending=result.is_ok();self.status=self.qr_notice.to_owned();finished=true;}
            Event::Adb(result)=>{match result{Ok(p)=>{self.adb=p.to_string_lossy().into_owned();self.status=format!("Đã tìm thấy ADB: {}",self.adb);},Err(e)=>self.status=e}finished=true;}
            Event::QrLog(line)=>self.qr_log.push(sanitize_qr_log_line(&line)),
            Event::Progress(serial,state)=>{self.status=format!("{serial} • {state}");self.progress.push((serial,state));},
            Event::Row(serial,state)=>self.rows.push((serial,state)),
            Event::Done=>{self.status="Đã kết thúc lượt thao tác; xem kết quả từng PDA".into();finished=true;}
        }}
        if disconnected&&!finished{self.status="Luồng ADB kết thúc bất thường; kết quả chưa xác nhận".into();}
        if finished||disconnected{self.rx=None;self.cancel=None;self.confirm=false;
            if self.discard_worker_output{self.discard_worker_output=false;self.status="Lượt thao tác cũ đã kết thúc; kiểm tra lại PDA trước khi thực thi".into();}
        }
    }
    fn adb_path(&self)->PathBuf{if self.adb.trim().is_empty(){discover_adb().unwrap_or_default()}else{PathBuf::from(self.adb.trim())}}
    fn ensure_adb_or_existing(path:PathBuf,cancel:Option<&AtomicBool>)->Result<PathBuf,String>{
        if cancel.is_some_and(|flag|flag.load(Ordering::Acquire)){return Err("ADB command cancelled; rescan before retry".into())}
        if path.is_file(){Ok(path)}else{ensure_adb_with_cancel(cancel)}
    }
    fn add_manual_row(&mut self){
        if self.manual_rows.len()>=3{return}
        let id=self.manual_next_id;self.manual_next_id=self.manual_next_id.wrapping_add(1);
        self.manual_rows.push(ManualRow::new(id));
        if self.manual_rows.len()==1{self.manual_target=id;}
    }
    fn remove_manual_row(&mut self,id:u64){
        let Some(index)=self.manual_rows.iter().position(|row|row.id==id)else{return};
        self.manual_rows.remove(index);self.manual_results.remove(&id);
        if self.manual_rows.is_empty(){self.add_manual_row();}
        if !self.manual_rows.iter().any(|row|row.id==self.manual_target){self.manual_target=self.manual_rows[0].id;}
    }
    fn apply_discovered_endpoint(&mut self,kind:&str,address:&str){
        let Some(address)=endpoint_text(address)else{self.status="Địa chỉ mDNS không hợp lệ".into();return};
        let index=self.manual_rows.iter().position(|row|row.id==self.manual_target).or_else(||(!self.manual_rows.is_empty()).then_some(0));
        if let Some(row)=index.and_then(|index|self.manual_rows.get_mut(index)){
            if kind=="PAIRING"{row.pair=address}else{row.connect=address}
        }
    }
    fn manual_connect(&mut self,ctx:egui::Context){
        if self.busy(){return}
        let devices=match manual_devices(&self.manual_rows){Ok(devices)=>devices,Err(error)=>{self.status=error;return}};
        // The worker owns the only copy of a pairing code. The visible field is
        // cleared at once, just like the previous single-row pairing flow.
        for row in &mut self.manual_rows{row.code.zeroize();}
        let adb=self.adb_path();self.invalidate();self.manual_results.clear();self.status="Đang ghép nối tất cả PDA rồi kết nối…".into();
        let (tx,rx)=mpsc::channel();self.rx=Some(rx);
        let cancel=Arc::new(AtomicBool::new(false));self.cancel=Some(cancel.clone());
        thread::spawn(move||{
            let result=Self::ensure_adb_or_existing(adb,Some(&cancel)).map(|adb|run_manual_devices(devices,
                |address,code|Engine::pair_with_cancel(&adb,address,code,Some(&cancel)),
                |address|Engine::connect_with_cancel(&adb,address,Some(&cancel))));
            let _=tx.send(Event::Manual(result));ctx.request_repaint();
        });
    }
    fn wireless_qr(&mut self,ctx:egui::Context){
        if self.busy(){return}
        use rand::{Rng,distributions::Alphanumeric};
        let service=format!("studio-{}",rand::thread_rng().sample_iter(&Alphanumeric).take(10).map(char::from).collect::<String>());
        let secret=Zeroizing::new(rand::thread_rng().sample_iter(&Alphanumeric).take(24).map(char::from).collect::<String>());
        let payload=Zeroizing::new(format!("WIFI:T:ADB;S:{service};P:{};;",secret.as_str()));
        let qr=match qrcode::QrCode::new(payload.as_bytes()){Ok(qr)=>qr,Err(_)=>{self.status="Không tạo được mã QR".into();return}};
        let width=qr.width();let side=(width+8)*5;
        let mut rgba=vec![255u8;side*side*4];
        for y in 0..width{for x in 0..width{if qr[(x,y)]==qrcode::Color::Dark{
            for dy in 0..5{for dx in 0..5{let i=(((y+4)*5+dy)*side+(x+4)*5+dx)*4;rgba[i..i+3].fill(0);}}
        }}}
        self.qr_texture=Some(ctx.load_texture("adb-session-qr",egui::ColorImage::from_rgba_unmultiplied([side,side],&rgba),egui::TextureOptions::NEAREST));
        self.qr_log.clear();
        self.qr_notice=QR_NOTICE_WAITING;
        let adb=self.adb_path();self.invalidate();for row in &mut self.manual_rows{row.code.zeroize();}
        self.status="Chờ PDA quét QR • thời gian tìm thiết bị 90 giây".into();
        let (tx,rx)=mpsc::channel();self.rx=Some(rx);
        let cancel=Arc::new(AtomicBool::new(false));self.cancel=Some(cancel.clone());
        thread::spawn(move||{
            let log_tx=tx.clone();let log_ctx=ctx.clone();
            let result=Self::ensure_adb_or_existing(adb,Some(&cancel)).and_then(|adb|Engine::pair_qr(&adb,&service,secret.as_str(),&cancel,&|line|{let safe=sanitize_qr_log_line_for_secret(line,secret.as_str());let _=log_tx.send(Event::QrLog(safe));log_ctx.request_repaint();}))
                .map(|_|"QR thành công • ADB online. Kiểm tra và chọn đúng PDA trước khi setup.".into());
            let _=tx.send(Event::QrConnection(result));ctx.request_repaint();
        });
    }
    // Discovery never requires an APK plan or an authorized device. It only
    // fills address hints; setup must still pass the existing identity preview.
    fn discover_wireless(&mut self,ctx:egui::Context){
        if self.review||self.busy(){return}
        let adb=self.adb_path();self.discovery.clear();
        self.status="Đang tìm thiết bị Wireless debugging…".into();
        let (tx,rx)=mpsc::channel();self.rx=Some(rx);
        let cancel=Arc::new(AtomicBool::new(false));self.cancel=Some(cancel.clone());
        thread::spawn(move||{
            let result=Self::ensure_adb_or_existing(adb,Some(&cancel)).and_then(|adb|Engine::new(adb,PathBuf::new()).map(|e|e.with_cancel(cancel.clone())).and_then(|e|e.discovery_endpoints()));
            let _=tx.send(Event::Discovered(result));ctx.request_repaint();
        });
    }
    fn auto_adb(&mut self,ctx:egui::Context){
        if self.busy(){return}
        let (tx,rx)=mpsc::channel();self.rx=Some(rx);
        let cancel=Arc::new(AtomicBool::new(false));self.cancel=Some(cancel.clone());
        self.status="Đang tìm Platform-Tools; nếu chưa có sẽ tải bản chính thức của Google…".into();
        thread::spawn(move||{let result=ensure_adb_with_cancel(Some(&cancel));let _=tx.send(Event::Adb(result));ctx.request_repaint();});
    }
    fn scan(&mut self,ctx:egui::Context){
        #[cfg(all(debug_assertions,feature="ui-preview"))]
        if self.ui_preview{self.status="UI PREVIEW: quét giả lập; không gọi ADB".into();return;}
        if self.busy()||self.operation==Operation::Maintenance{return}
        self.invalidate();self.rows.clear();self.progress.clear();self.status="Đang kiểm tra...".into();
        let input=Input{adb:self.adb_path(),aapt:self.aapt.trim().into(),apk_root:self.apk.trim().into(),operation:self.operation};
        let (tx,rx)=mpsc::channel();self.rx=Some(rx);
        let cancel=Arc::new(AtomicBool::new(false));self.cancel=Some(cancel.clone());
        thread::spawn(move||{
            if input.operation==Operation::Adb{
                let result=Engine::new(input.adb,input.aapt).map(|e|e.with_cancel(cancel.clone())).and_then(|e|e.adb_diagnostics());
                let _=tx.send(Event::Row("ADB".into(),result.map(|v|v.join("\n")).unwrap_or_else(|e|format!("CHƯA XÁC NHẬN: {e}"))));
                let _=tx.send(Event::Done);ctx.request_repaint();return
            }
            let result=(||{
                let e=Engine::new(input.adb.clone(),input.aapt.clone())?.with_cancel(cancel.clone());
                if e.cancellation_requested(){return Err("ADB operation cancelled; rescan before retry".into())}
                let devices=if input.operation.needs_device(){e.devices()?}else{Vec::new()};
                let endpoints=if input.operation.needs_device(){e.discovery_endpoints().unwrap_or_default()}else{Vec::new()};
                let (plan,plan_warnings,plan_error)=if input.operation.needs_plan(){match build_plan(&e,&input.apk_root,matches!(input.operation,Operation::Apps|Operation::Test),matches!(input.operation,Operation::Setup|Operation::Install)){Ok((p,w))=>(p,w,None),Err(e) if input.operation==Operation::Test=>return Err(e),Err(e)=>(Vec::new(),Vec::new(),Some(e))}}else{(Vec::new(),Vec::new(),None)};
                let verified=devices.iter().filter(|d|d.state=="device").filter_map(|d|e.target_identity(&d.serial).ok().map(|id|(d.serial.clone(),id))).collect();
                Ok(Preview{input,plan,devices,verified,plan_error,plan_warnings,endpoints})
            })();
            if input_is_test(&result){
                if let Ok(p)=&result{
                    let summary=if p.plan.is_empty(){"Thư mục APK trống: hợp lệ; kiểm tra APK thật SKIP".into()}else{p.plan.iter().map(|a|format!("{} | {}",a.info.package,a.info.version)).collect::<Vec<_>>().join("\n")};
                    let _=tx.send(Event::Row("SELF-TEST (không tác động PDA)".into(),summary));
                }
            }
            let _=tx.send(Event::Scanned(result));ctx.request_repaint();
        });
    }
    fn start(&mut self,ctx:egui::Context){
        #[cfg(all(debug_assertions,feature="ui-preview"))]
        if self.ui_preview{
            self.confirm=false;
            self.progress.push(("NLS-MT90-01".into(),format!("[UI PREVIEW] Xác nhận {} • thao tác giả lập, không chạy ADB/không ghi thiết bị",self.operation.label())));
            self.rows=vec![("NLS-MT90-01".into(),format!("[UI PREVIEW] {} • Không có lệnh thực thi",self.operation.label()))];
            self.status="Đã mô phỏng xác nhận • Không kết nối PDA, không chạy ADB".into();return;
        }
        let Some(p)=self.preview.clone()else{return};
        if p.input.operation!=self.operation||p.plan_error.is_some(){return}
        let ids=targets(&p,&self.selected);
        if ids.is_empty()||self.busy()||!self.operation.needs_device(){return}
        let approved=self.handed_over.clone();
        if self.operation==Operation::UninstallLauncher{
            if !self.uninstall_otp_ok{self.status="Cần OTP nghiệp vụ PDA hiện hành".into();return;}
            let missing=ids.iter().filter(|id|!p.verified.get(*id).is_some_and(|v|approved.contains(&v.identity.to_ascii_uppercase()))).map(|id|p.verified.get(id).map(|v|v.serial_label()).unwrap_or(id.as_str()).to_owned()).collect::<Vec<_>>();
            if !missing.is_empty(){self.uninstall_otp_ok=false;self.status=format!("Chưa có biên nhận bàn giao REVOKE_PASS: {}. Về Vận hành PDA, thực hiện Bàn giao / thu hồi Launcher.",missing.join(", "));return;}
            self.uninstall_otp_ok=false;
        }
        let keyboard=self.keyboard.trim().to_owned();let restore=PathBuf::from(self.restore.trim());let export_package=self.export_package.trim().to_owned();
        self.rows.clear();self.progress.clear();self.confirm=false;self.status="Chuẩn bị xác minh thiết bị…".into();
        let (tx,rx)=mpsc::channel();self.rx=Some(rx);
        let cancel=Arc::new(AtomicBool::new(false));self.cancel=Some(cancel.clone());
        thread::spawn(move||{
            let started=std::time::Instant::now();
            let progress_tx=tx.clone();let progress_ctx=ctx.clone();
            let adb=if p.input.adb.is_absolute()&&p.input.adb.is_file(){Ok(p.input.adb.clone())}else{ensure_adb_with_cancel(Some(&cancel))};
            let engine=adb.and_then(|adb|Engine::new(adb,p.input.aapt.clone())).map(|e|e.with_cancel(cancel.clone()).with_progress(move|serial,message|{
                let seconds=started.elapsed().as_secs();
                let _=progress_tx.send(Event::Progress(serial.to_owned(),format!("[{:02}:{:02}] {message}",seconds/60,seconds%60)));
                progress_ctx.request_repaint();
            }));
            let protected:BTreeSet<_>=p.plan.iter().map(|a|a.info.package.clone()).collect();
            // A fresh private staging directory lives only for this explicit operation.
            let staging=std::env::temp_dir().join(format!("SUPRA-launcher-{}",uuid::Uuid::new_v4()));
            let mut staged_created=false;
            let official=if p.input.operation==Operation::UpdateLauncher{
                let result=(||->Result<(PathBuf,u64,String),String>{
                    if cancel.load(Ordering::Relaxed){return Err("Đã dừng".into())}
                    for serial in &ids{let _=tx.send(Event::Progress(serial.clone(),"Tải APK phát hành ALL / OPTIONAL và kiểm tra checksum…".into()));}
                    ctx.request_repaint();
                    std::fs::create_dir(&staging).map_err(|e|e.to_string())?;staged_created=true;
                    let (bytes,code,sha)=supra_pda_manager_core::manager_ota::official_launcher_apk()?;
                    let path=staging.join("Launcher.apk");
                    let mut file=std::fs::OpenOptions::new().write(true).create_new(true).open(&path).map_err(|e|e.to_string())?;
                    file.write_all(&bytes).map_err(|e|e.to_string())?;file.sync_all().map_err(|e|e.to_string())?;
                    // S7: keep the verified public Launcher in setup-apk so the
                    // next Setup/Install can reuse it without hiding the download.
                    let apk_dir=p.input.apk_root.clone();
                    if !apk_dir.is_absolute(){return Err("Chọn đường dẫn tuyệt đối đến thư mục setup-apk trước khi cập nhật Launcher".into())}
                    std::fs::create_dir_all(&apk_dir).map_err(|e|e.to_string())?;
                    let name=format!("SUPRA-PDA-Launcher-v{}.{}.{}.apk",code/10000,(code/100)%100,code%100);
                    let dest=apk_dir.join(&name);
                    if dest.exists(){
                        if std::fs::read(&dest).map_err(|e|e.to_string())?.as_slice()!=bytes.as_slice(){return Err(format!("Đã có {} khác nội dung; không ghi đè",dest.display()))}
                    }else{
                        let mut saved=std::fs::OpenOptions::new().write(true).create_new(true).open(&dest).map_err(|e|e.to_string())?;
                        saved.write_all(&bytes).map_err(|e|e.to_string())?;saved.sync_all().map_err(|e|e.to_string())?;
                    }
                    for serial in &ids{let _=tx.send(Event::Progress(serial.clone(),format!("Đã lưu Launcher vào {}",dest.display())));}
                    Ok((path,code,sha))
                })();Some(result)
            }else{None};

            let run_one=|serial:&str|->(String,String){
                let run=(||->Result<Vec<String>,String>{
                    if cancel.load(Ordering::Relaxed){return Err("Đã dừng trước khi thực thi".into())}
                    let e=engine.as_ref().map_err(|e|e.clone())?;
                    e.emit_progress(&serial,"START • xác minh đúng PDA và phiên bản Android");
                    require_preview_target(e,&serial,&p)?;
                    if p.input.operation.needs_backup(){ensure_backup(&restore)?;}
                    let ime=if keyboard.is_empty(){None}else{Some(keyboard.as_str())};
                    match p.input.operation{
                        Operation::Install=>installation(e,&serial,&p,&cancel),
                        Operation::UpdateLauncher=>{
                            let (path,code,hash)=official.as_ref().ok_or("Thiếu APK phát hành")?.as_ref().map_err(|e|e.clone())?;
                            let target=p.verified.get(serial).ok_or("Thiếu định danh PDA")?;
                            e.update_official_launcher(&serial,path,*code,hash,&staging.join(uuid::Uuid::new_v4().to_string()),target,&cancel)
                        },
                        Operation::UninstallLauncher=>{
                            let identity=e.target_identity(&serial)?;
                            if !approved.contains(&identity.identity.to_ascii_uppercase()){return Err("Không có biên nhận bàn giao đúng PDA".into());}
                            e.uninstall_handed_over_launcher(&serial,&identity.identity)
                        },
                        Operation::Setup=>{
                            e.emit_progress(&serial,"PRECHECK • thu thập thông tin thiết bị");
                            let before=e.device_profile(&serial,false)?;
                            let mut lines=vec!["=== BEFORE SETUP ===".into()];
                            let strategy=setup_strategy(&profile_fields(&before.join("\n")));
                            lines.extend(before);
                            lines.push("=== SETUP RESULT ===".into());
                            lines.push(format!("SETUP_STRATEGY: {strategy}"));
                            let work=(||->Result<&'static str,String>{
                                if cancel.load(Ordering::Relaxed){return Ok("CANCELLED")}
                                require_preview_target(e,&serial,&p)?;
                                if strategy.starts_with("BLOCKED_"){return Ok("PREFLIGHT_BLOCKED")}
                                e.emit_progress(&serial,&format!("STAGE 1 • {strategy} • cài / cập nhật APK"));
                                let installed=installation(e,&serial,&p,&cancel)?;
                                let (failed,launcher_failed)=installation_failures(&installed);
                                let stopped=installed.iter().any(|l|l.starts_with("Đã dừng"));
                                lines.extend(installed);
                                if cancel.load(Ordering::Relaxed)||stopped{return Ok("CANCELLED")}
                                if launcher_failed||e.installed(&serial,LAUNCHER)?.is_none(){
                                    lines.push("CONFIGURATION_SKIPPED • Launcher chưa được xác minh".into());
                                    return Ok("APK_FAILED")
                                }
                                require_preview_target(e,&serial,&p)?;
                                e.emit_progress(&serial,"STAGE 2 • Device Owner, Home, quyền, giờ và bàn phím");
                                let configuration=e.configure_existing_launcher(&serial,ime,true,true,&restore,&protected)?;
                                let confirmed=configuration.iter().any(|l|l.starts_with("LAUNCHER_CONFIGURATION_PASS"));
                                lines.extend(configuration);
                                if !confirmed{return Ok(configuration_failure_status(&lines))}
                                if cancel.load(Ordering::Relaxed){return Ok("CANCELLED")}
                                require_preview_target(e,&serial,&p)?;
                                e.emit_progress(&serial,"STAGE 3 • Tối ưu pin/hệ thống và kiểm tra ảnh hưởng");
                                let battery=match e.optimize_battery(&serial,&restore){
                                    Ok(battery)=>{let ok=!battery.is_empty()&&battery.iter().all(|line|line.ends_with(" PASS"));lines.extend(battery);ok},
                                    Err(error)=>{lines.push(format!("BATTERY_CHƯA_HOÀN_TẤT: {error}"));false}
                                };
                                Ok(setup_completion_status(battery,failed,permission_failure(&lines)))
                            })();
                            let status=match work{Ok(v)=>v,Err(error)=>{lines.push(format!("CHƯA HOÀN TẤT: {error}"));"EXECUTION_FAILED"}};
                            lines.push(format!("SETUP_STATUS: {status}"));
                            if status!="PASS"{
                                lines.push(format!("HẬU KỲ SETUP: Bước chưa hoàn tất ({status}). Kiểm tra chi tiết lỗi phía trên và chạy lại bước tương ứng sau khi giữ kết nối ADB ổn định."));
                            }
                            // Preserve the preflight and capture readback even after an installation
                            // failure. Never query a different or no-longer-verified PDA.
                            match require_preview_target(e,&serial,&p).and_then(|_|e.device_profile(&serial,true)){
                                Ok(after)=>{lines.push("=== AFTER SETUP ===".into());lines.extend(after);}
                                Err(error)=>{lines.push(format!("AFTER_UNCONFIRMED: {error}"));}
                            }
                            Ok(lines)
                        }
                        Operation::Configure=>e.configure_existing_launcher(&serial,ime,false,false,&restore,&protected),
                        Operation::Apps=>{
                            for a in &p.plan{if digest(&a.path)?!=a.digest{return Err("APK bảo vệ đã thay đổi; không tối ưu".into())}}
                            e.optimize_optional(&serial,&restore,&protected)
                        }
                        Operation::Battery=>e.optimize_battery(&serial,&restore),
                        Operation::RestoreApps=>e.restore_optional(&serial,&restore),
                        Operation::RestoreBattery=>e.restore_battery(&serial,&restore),
                        Operation::Audit=>e.audit(&serial),
                        Operation::Export=>{ensure_backup(&restore)?;let dir=restore.parent().ok_or("Thiếu thư mục xuất APK")?.join(format!("APK-{}",uuid::Uuid::new_v4()));e.export_apk(&serial,&export_package,&dir)},
                        Operation::Verification=>e.verification_status(&serial),
                        Operation::QuickProfile=>e.device_profile(&serial,false),
                        Operation::Profile=>e.device_profile(&serial,true),
                        Operation::DeepProfile=>e.deep_device_profile(&serial),
                        _=>Err("Không có thao tác thiết bị cho mục này".into())
                    }
                })();
                let state=run.map(|x|x.join("\n")).unwrap_or_else(|e|if p.input.operation==Operation::UpdateLauncher{format!("FAIL Launcher: {e}")}else{format!("CHƯA HOÀN TẤT: {e}")});
                (serial.to_owned(),state)
            };
            // S2: up to three selected PDAs run independently; one failure never
            // blocks the others and every row keeps its exact serial.
            let queue=std::sync::Mutex::new(std::collections::VecDeque::from(ids));
            let workers=3usize;
            std::thread::scope(|scope|{
                for _ in 0..workers{
                    let queue=&queue;let tx=&tx;let ctx=&ctx;let run_one=&run_one;
                    scope.spawn(move||loop{
                        let serial={let mut q=queue.lock().unwrap_or_else(|p|p.into_inner());match q.pop_front(){Some(s)=>s,None=>break}};
                        let (serial,state)=run_one(&serial);
                        let _=tx.send(Event::Row(serial,state));ctx.request_repaint();
                    });
                }
            });
            if staged_created{let _=std::fs::remove_dir_all(&staging);}
            let _=tx.send(Event::Done);ctx.request_repaint();
        });
    }
    fn save_report(&mut self){
        #[cfg(all(debug_assertions,feature="ui-preview"))]
        if self.ui_preview{self.status="UI PREVIEW: xuất báo cáo đã vô hiệu hóa".into();return;}
        let backup=PathBuf::from(self.restore.trim());
        let result=(||->Result<PathBuf,String>{
            ensure_backup(&backup)?;
            let root=backup.parent().ok_or("Thiếu thư mục log")?;
            let name=format!("PDA-{}{}",uuid::Uuid::new_v4(),if self.operation.has_report(){".zip"}else if self.operation==Operation::Audit{".packages.txt"}else{".log"});
            let path=root.join(name);
            if self.operation.has_report(){
                // Export only the allowlisted inspector output; omit raw failure strings.
                let entries=self.rows.iter().map(|(serial,state)|{
                    let fields=if self.operation==Operation::Setup{setup_snapshots(state).1}else{profile_fields(state)};
                    let (install_status,permission_results,cert_unpinned)=if self.operation==Operation::Setup{
                        (setup_apk_results(state),setup_permission_results(state),setup_cert_results(state))
                    }else{(Vec::new(),Vec::new(),Vec::new())};
                    let apk_results=install_status.clone();
                    serde_json::json!({"adb_transport":serial,"status":if fields.is_empty(){"UNCONFIRMED"}else{"COLLECTED"},"setup_status":if self.operation==Operation::Setup{Some(setup_report_status(state))}else{None},"install_status":install_status,"apk_results":apk_results,"permission_results":permission_results,"cert_unpinned":cert_unpinned,"fields":fields})
                }).collect::<Vec<_>>();
                let report=serde_json::json!({"schema":"supra-pda-profile-v1","operation":self.operation.label(),"captured_at_unix_s":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),"devices":entries});
                let json=serde_json::to_vec_pretty(&report).map_err(|e|e.to_string())?;
                let mut csv=String::from("\u{feff}adb_transport,field,value\r\n");
                for (serial,state) in &self.rows{
                    for (field,value) in if self.operation==Operation::Setup{setup_snapshots(state).1}else{profile_fields(state)}{
                        csv.push_str(&format!("{},{},{}\r\n",csv_cell(serial),csv_cell(&field),csv_cell(&value)));
                    }
                }
                let summary=format!("SUPRA PDA Inspector\n{}\n{} thiết bị; xem trường UNAVAILABLE để biết giới hạn.\nBáo cáo chỉ đọc, không chứa raw logcat, OTP hoặc tài khoản.\nDữ liệu kỹ thuật có thể chứa định danh PDA; chỉ chia sẻ trong phạm vi quản trị.\n",self.operation.label(),self.rows.len());
                let mut before=Vec::new();let mut after=Vec::new();let mut changes=Vec::new();
                let mut evidence=Vec::new();
                for (serial,state) in &self.rows{
                    let (b,a)=if self.operation==Operation::Setup{setup_snapshots(state)}else{(BTreeMap::new(),profile_fields(state))};
                    if self.operation==Operation::Setup{
                        before.push(serde_json::json!({"adb_transport":serial,"fields":b}));
                        after.push(serde_json::json!({"adb_transport":serial,"fields":a}));
                        let install_status=setup_apk_results(state);
                        let apk_results=install_status.clone();
                        changes.push(serde_json::json!({"adb_transport":serial,"setup_status":setup_report_status(state),"install_status":install_status,"apk_results":apk_results,"permission_results":setup_permission_results(state),"cert_unpinned":setup_cert_results(state),"comparison":profile_changes(&b,&a)}));
                    }
                    if !a.is_empty(){evidence.push(compatibility_evidence(serial,&a));}
                }
                let compatibility=serde_json::to_vec_pretty(&serde_json::json!({"schema":"supra-pda-capability-evidence-v1","note":"Observed only; not certification of silent install, scanner or all units of this firmware","observations":evidence})).map_err(|e|e.to_string())?;
                let before_json=serde_json::to_vec_pretty(&before).map_err(|e|e.to_string())?;
                let after_json=serde_json::to_vec_pretty(&after).map_err(|e|e.to_string())?;
                let changes_json=serde_json::to_vec_pretty(&changes).map_err(|e|e.to_string())?;
                let mut members=vec![("DEVICE_PROFILE.json",json.as_slice()),("PROFILE_FIELDS.csv",csv.as_bytes()),("SUMMARY.txt",summary.as_bytes()),("COMPATIBILITY.json",compatibility.as_slice())];
                if self.operation==Operation::Setup{members.extend([("BEFORE_SETUP.json",before_json.as_slice()),("AFTER_SETUP.json",after_json.as_slice()),("CHANGES.json",changes_json.as_slice())]);}
                let bytes=stored_zip(&members)?;
                let mut file=std::fs::OpenOptions::new().write(true).create_new(true).open(&path).map_err(|e|e.to_string())?;
                file.write_all(&bytes).map_err(|e|e.to_string())?;
                file.sync_all().map_err(|e|e.to_string())?;
                return Ok(path)
            }
            let mut file=std::fs::OpenOptions::new().write(true).create_new(true).open(&path).map_err(|e|e.to_string())?;
            writeln!(file,"SUPRA PDA Setup 1291 | {}",self.operation.label()).map_err(|e|e.to_string())?;
            writeln!(file,"\nLIVE COMMAND LOG").map_err(|e|e.to_string())?;
            for (serial,state) in &self.progress{writeln!(file,"{serial} | {state}").map_err(|e|e.to_string())?;}
            writeln!(file,"\nFINAL RESULTS").map_err(|e|e.to_string())?;
            for (serial,state) in &self.rows{writeln!(file,"\n{serial}\n{state}").map_err(|e|e.to_string())?;}
            file.sync_all().map_err(|e|e.to_string())?;Ok(path)
        })();
        self.status=result.map(|p|format!("Đã lưu: {} • Kiểm tra nội dung trước khi chia sẻ",p.display())).unwrap_or_else(|e|format!("Chưa lưu log: {e}"));
    }
    pub fn poll_and_authorize(&mut self,allowed:bool){
        if !allowed&&!self.review{
            self.stop();self.discard_worker_output|=self.rx.is_some();self.rescan_pending=false;
        self.confirm=false;self.selected.clear();self.preview=None;self.discovery.clear();self.rows.clear();self.progress.clear();for row in &mut self.manual_rows{row.code.zeroize();}self.uninstall_proof.zeroize();self.uninstall_otp_ok=false;self.qr_texture=None;
            self.status="Chưa có quyền thao tác ADB; cần xác minh lại".into();
        }
        self.poll();
    }
    pub fn show_embedded(&mut self,ui:&mut egui::Ui,ctx:&egui::Context,allowed:bool,fleet:&super::FleetState){
        #[cfg(all(debug_assertions,feature="ui-preview"))]
        if self.ui_preview{ui.label(egui::RichText::new("UI PREVIEW • fixture cục bộ • ADB, cài đặt và ghi log thật đã khóa").strong().color(super::amber()));}
        if !self.initialized{
            self.initialized=true;
            self.adb=discover_adb().map(|p|p.to_string_lossy().into_owned()).unwrap_or_default();
            self.apk=DEFAULT_APK_DIR.into();
            self.restore=default_backup().to_string_lossy().into_owned();
            
        }
        if self.rescan_pending&&allowed&&!self.busy(){self.rescan_pending=false;self.scan(ctx.clone());}
        if allowed {
            if let Some(texture)=self.qr_texture.clone(){
                let mut open=true;let mut cancel=false;
                egui::Window::new("Ghép nối PDA bằng QR").collapsible(false).resizable(false).open(&mut open)
                    .pivot(egui::Align2::CENTER_CENTER)
                    .default_pos(ctx.screen_rect().center())
                    .movable(true)
                    .constrain_to(ctx.screen_rect()).show(ctx,|ui|{
                        ui.label("PDA: Wireless debugging → Pair device with QR code");
                        ui.label("Quét mã một lần. Không cần nhập IP, cổng hoặc PIN.");
                        ui.vertical_centered(|ui|{ui.image((texture.id(),texture.size_vec2()));});
                        ui.label(self.qr_notice);
                        if self.status.starts_with("Đã lưu nhật ký QR:")||self.status.starts_with("Chưa lưu nhật ký QR:"){ui.small(&self.status);}
                        if !self.qr_log.is_empty(){
                            egui::ScrollArea::vertical().max_height(150.0).show(ui,|ui|{
                                for line in &self.qr_log{ui.label(egui::RichText::new(line).monospace().size(10.5));}
                            });
                        }
                        ui.horizontal(|ui|{
                            if ui.button("Lưu nhật ký").clicked(){
                                let report=qr_report_bytes(self.qr_notice,&self.qr_log);
                                self.status=match supra_pda_manager_core::adb_log::write_qr_export(&report){Ok(path)=>format!("Đã lưu nhật ký QR: {}",path.display()),Err(error)=>format!("Chưa lưu nhật ký QR: {error}")};
                            }
                            if self.busy(){if ui.button("Hủy / dùng thủ công").clicked(){cancel=true;}}
                            else if ui.button("Đóng").clicked(){cancel=true;}
                        });
                    });
                if !open||cancel{self.stop();self.qr_texture=None;}
            }
        }
        ui.scope(|ui|{
            let ready=allowed&&!self.review&&!self.busy();
            #[cfg(all(debug_assertions,feature="ui-preview"))]
            let can_execute=ready||self.ui_preview;
            #[cfg(not(all(debug_assertions,feature="ui-preview")))]
            let can_execute=ready;
            ui.spacing_mut().item_spacing=egui::vec2(8.0,6.0);ui.spacing_mut().interact_size.y=30.0;
            super::card(super::panel()).show(ui,|ui|{
                super::title(ui,"01   CHỌN NGHIỆP VỤ");
                let before=self.operation;
                ui.add_enabled_ui(ready||self.review,|ui|{
                    let groups=operation_groups(self.advanced);
                    let shades=[egui::Color32::from_rgb(69,103,167),egui::Color32::from_rgb(30,113,127),egui::Color32::from_rgb(70,123,87)];
                    ui.columns(3,|cols|{
                        for (column,groups) in groups.iter().enumerate(){
                            for (label,ops) in groups{
                                cols[column].label(egui::RichText::new(*label).size(12.0).color(super::ui_muted()));
                                let n=ops.len() as f32;
                                let gap=cols[column].spacing().item_spacing.x;
                                let width=((cols[column].available_width()-(n-1.0)*gap)/n).max(64.0);
                                cols[column].horizontal_wrapped(|ui|{
                                    for op in ops{
                                        let selected=self.operation==*op;
                                        let color=if selected{egui::Color32::WHITE}else{super::white()};
                                        let fill=if selected{super::purple()}else{super::status_background(shades[column])};
                                        if ui.add_sized([width,30.0],egui::Button::new(egui::RichText::new(op.label()).size(12.0).color(color)).fill(fill).stroke(egui::Stroke::new(1.0_f32,super::border()))).on_hover_text(op.tooltip()).clicked()&&ready{self.operation=*op;}
                                    }
                                });
                            }
                        }
                    });
                });
                if before!=self.operation{self.invalidate();self.rows.clear();self.progress.clear();self.status="".into();}
            });
            if self.operation==Operation::Maintenance{
                super::card(super::panel()).show(ui,|ui|{
                    ui.strong("BẢO TRÌ ĐƯỢC XÁC THỰC");
                    ui.label("Quay về danh sách Manager, chọn Bảo trì trên đúng PDA đã trả và xác thực theo luồng hiện hành.");
                    ui.label("Không gỡ Launcher hoặc thu hồi Owner bằng ADB khi chưa có xác nhận backend/Android. CMD độc lập chỉ dùng dự phòng; bảo trì Owner vẫn qua luồng xác thực Manager.");
                });
                return
            }
            let body_h=ui.available_height().max(360.0);
            let top_h=if self.advanced{310.0}else{240.0};
            let width=ui.available_width();
            let (rect,_)=ui.allocate_exact_size(egui::vec2(width,body_h),egui::Sense::hover());
            let left_width=(rect.width()-6.0)*2.0/3.0;
            let left_rect=egui::Rect::from_min_size(rect.min,egui::vec2(left_width,body_h));
            let right_rect=egui::Rect::from_min_max(egui::pos2(left_rect.right()+6.0,rect.top()),rect.max);
            let mut left_ui=ui.new_child(egui::UiBuilder::new().id_salt("setup-left").max_rect(left_rect).layout(egui::Layout::top_down(egui::Align::Min)));
            left_ui.set_width(left_rect.width());left_ui.set_clip_rect(left_rect.intersect(ui.clip_rect()));
            left_ui.columns(2,|cols|{
                super::card(super::panel()).show(&mut cols[0],|ui|{
                ui.set_min_width(ui.available_width());ui.set_min_height(top_h);
                ui.scope(|ui|{
                    super::title(ui,"02   CÔNG CỤ & FILE");
                    let mut changed=false;
                    ui.add_enabled_ui(ready,|ui|{
                        ui.label("ADB");
                        ui.horizontal(|ui|{
                            let w=(ui.available_width()-76.0-ui.spacing().item_spacing.x).max(60.0);
                            changed|=ui.add_sized([w,30.0],egui::TextEdit::singleline(&mut self.adb).vertical_align(egui::Align::Center).hint_text("adb.exe")).changed();
                            if ui.add_sized([76.0,30.0],egui::Button::new("Tự tìm")).clicked(){self.auto_adb(ctx.clone());changed=true;}
                        });
                        ui.hyperlink_to("Platform-Tools chính thức","https://developer.android.com/tools/releases/platform-tools");
                        if self.operation.needs_plan(){
                            ui.label("Thư mục setup-apk / APK độc lập");
                            ui.horizontal(|ui|{
                                let w=(ui.available_width()-76.0-ui.spacing().item_spacing.x).max(60.0);
                                changed|=ui.add_sized([w,30.0],egui::TextEdit::singleline(&mut self.apk).vertical_align(egui::Align::Center)).changed();
                                if ui.add_sized([76.0,30.0],egui::Button::new("Chọn…")).clicked(){match choose_apk_folder(&self.apk){Ok(Some(v))=>{self.apk=v;changed=true;},Ok(None)=>{},Err(e)=>self.status=e}}
                            });
                            
                        }
                        let was_advanced=self.advanced;changed|=ui.add_enabled(!self.busy(),egui::Checkbox::new(&mut self.advanced,"Tùy chọn nâng cao")).changed();
                        if was_advanced&&!self.advanced&&!self.operation.is_basic(){self.operation=self.operation.basic_fallback();}
                        if self.advanced{
                        ui.label("AAPT (không bắt buộc)");
                        changed|=ui.add(egui::TextEdit::singleline(&mut self.aapt).vertical_align(egui::Align::Center).hint_text("Trống = đọc AXML tích hợp").desired_width(f32::INFINITY)).changed();
                        if self.operation.needs_backup()||self.operation.has_report()||matches!(self.operation,Operation::Audit|Operation::Export){
                            ui.label("File sao lưu / thư mục nhật ký");
                            changed|=ui.add(egui::TextEdit::singleline(&mut self.restore).vertical_align(egui::Align::Center).desired_width(f32::INFINITY)).changed();
                        }
                        if self.operation==Operation::Export{
                            ui.label("Package cần xuất (chỉ mã APK, không xuất dữ liệu ứng dụng)");
                            ui.add(egui::TextEdit::singleline(&mut self.export_package).vertical_align(egui::Align::Center).hint_text(LAUNCHER).desired_width(f32::INFINITY));
                        }
                        if matches!(self.operation,Operation::Setup|Operation::Configure){
                            ui.label("IME component tùy chọn");
                            changed|=ui.add(egui::TextEdit::singleline(&mut self.keyboard).vertical_align(egui::Align::Center).desired_width(f32::INFINITY)).changed();
                        }
                        }
                    });
                    if changed{self.invalidate();self.discovery.clear();}
                });
                });
                super::card(super::panel()).show(&mut cols[1],|ui|{
                ui.set_min_width(ui.available_width());ui.set_min_height(top_h);
                ui.scope(|ui|{
                    super::title(ui,"03   KẾT NỐI THIẾT BỊ");
                    
                    if ui.add_enabled(ready&&!self.adb_path().as_os_str().is_empty(),egui::Button::new("Kết nối bằng QR (ưu tiên)")).clicked(){self.wireless_qr(ctx.clone());}
                    
                    ui.label("Kết nối thủ công (1–3 PDA)");
                    ui.small("Mỗi hàng: IP:Port Connect, rồi IP:Port Pair + mã 6 số. Ghép nối tất cả trước, kết nối tất cả sau.");
                    if self.manual_rows.is_empty(){self.add_manual_row();}
                    let mut add_row=false;let mut remove_row=None;let mut run_manual=false;let mut discover=false;
                    ui.add_enabled_ui(ready,|ui|{
                        let manual_results=self.manual_results.clone();
                        let can_remove=self.manual_rows.len()>1;
                        for (index,row) in self.manual_rows.iter_mut().enumerate(){
                            egui::Frame::new().fill(ui.visuals().faint_bg_color).corner_radius(5).inner_margin(egui::Margin::symmetric(8,5)).show(ui,|ui|{
                                ui.horizontal(|ui|{
                                    ui.strong(format!("PDA {}",index+1));
                                    if ui.add_enabled(can_remove,egui::Button::new("Xóa hàng")).clicked(){remove_row=Some(row.id);}
                                });
                                ui.horizontal(|ui|{
                                    ui.label("Connect");
                                    let width=ui.available_width().max(80.0);
                                    ui.add_sized([width,28.0],egui::TextEdit::singleline(&mut row.connect).vertical_align(egui::Align::Center).hint_text("IP:Port Connect"));
                                });
                                ui.horizontal(|ui|{
                                    ui.label("Pair");
                                    let code_width=96.0;
                                    let width=(ui.available_width()-code_width-8.0).max(80.0);
                                    ui.add_sized([width,28.0],egui::TextEdit::singleline(&mut row.pair).vertical_align(egui::Align::Center).hint_text("IP:Port Pair (tùy chọn)"));
                                    ui.add_sized([code_width,28.0],egui::TextEdit::singleline(&mut *row.code).vertical_align(egui::Align::Center).password(true).char_limit(6).hint_text("Mã 6 số"));
                                });
                                if let Some(result)=manual_results.get(&row.id){ui.small(result);}
                            });
                        }
                        if ui.add_enabled(self.manual_rows.len()<3,egui::Button::new("+ Thêm PDA (tối đa 3)")).clicked(){add_row=true;}
                    });
                    if let Some(id)=remove_row{self.remove_manual_row(id);}
                    if add_row{self.add_manual_row();}
                    let validation=manual_devices(&self.manual_rows);
                    let has_input=self.manual_rows.iter().any(|row|!row.connect.trim().is_empty()||!row.pair.trim().is_empty()||!row.code.trim().is_empty());
                    if has_input{if let Err(error)=&validation{ui.colored_label(super::amber(),error);}}
                    ui.horizontal_wrapped(|ui|{
                        if ui.add_enabled(ready&&validation.is_ok(),egui::Button::new("Ghép nối & kết nối tất cả")).clicked(){run_manual=true;}
                        if ui.add_enabled(ready&&!self.review&&!self.adb_path().as_os_str().is_empty(),egui::Button::new("Tìm PDA qua mDNS")).clicked(){discover=true;}
                    });
                    if run_manual{self.manual_connect(ctx.clone());}
                    if discover{self.discover_wireless(ctx.clone());}
                    if allowed&&!self.discovery.is_empty(){
                        ui.label("Chỉ là địa chỉ gợi ý, chưa cấp quyền ADB.");
                        let targets=self.manual_rows.iter().enumerate().map(|(index,row)|(row.id,format!("Hàng {}",index+1))).collect::<Vec<_>>();
                        let selected=self.manual_rows.iter().position(|row|row.id==self.manual_target).map(|index|format!("Hàng {}",index+1)).unwrap_or_else(||"Hàng 1".into());
                        ui.horizontal(|ui|{
                            ui.label("Điền mDNS vào:");
                            egui::ComboBox::from_id_salt("manual-mdns-target").selected_text(selected).show_ui(ui,|ui|{
                                for (id,label) in targets{ui.selectable_value(&mut self.manual_target,id,label);}
                            });
                        });
                        egui::ScrollArea::vertical().id_salt("independent-mdns").max_height(60.0).show(ui,|ui|{
                            for (kind,address) in self.discovery.clone(){
                                ui.horizontal_wrapped(|ui|{
                                    ui.label(format!("{kind} • {address}"));
                                    if ui.add_enabled(ready,egui::Button::new("Chọn")).clicked(){self.apply_discovered_endpoint(&kind,&address);}
                                });
                            }
                        });
                    }

                });
                });
            });
            super::card(super::panel()).show(&mut left_ui,|ui|{
                if let Some((err_serial, err_detail)) = self.rows.iter().find(|(_,v)| v.contains("SETUP_STATUS:") && !v.contains("SETUP_STATUS: PASS")) {
                    let summary = err_detail.lines().find(|l| l.starts_with("HẬU KỲ SETUP:") || l.starts_with("CHƯA HOÀN TẤT:") || l.starts_with("SETUP_STATUS:")).unwrap_or("Setup chưa hoàn tất");
                    egui::Frame::new().fill(super::status_background(super::amber()))
                        .stroke(egui::Stroke::new(1.0_f32,super::amber())).corner_radius(5)
                        .inner_margin(egui::Margin::symmetric(10,7)).show(ui,|ui|{
                            ui.horizontal_wrapped(|ui|{
                                ui.label(egui::RichText::new("⚠").size(16.0).color(super::amber()));
                                ui.label(egui::RichText::new(format!("Setup {err_serial} chưa hoàn tất")).strong().color(super::amber()));
                                ui.label(summary);
                            });
                        });
                }
                ui.horizontal_wrapped(|ui|{
                    super::title(ui,"05   TIẾN TRÌNH & KẾT QUẢ");
                    if self.busy(){ui.spinner();if ui.button("Dừng sau thao tác hiện tại").clicked(){self.stop();}}
                    if !self.rows.is_empty()||!self.progress.is_empty(){
                        if ui.add_enabled(allowed&&!self.review,egui::Button::new("Sao chép")).clicked(){ctx.copy_text(self.progress.iter().chain(self.rows.iter()).map(|(s,v)|format!("{s}: {v}")).collect::<Vec<_>>().join("\n"));}
                        if ui.add_enabled(ready,egui::Button::new(if self.operation.has_report(){"Xuất ZIP báo cáo"}else{"Lưu nhật ký"})).clicked(){self.save_report();}
                    }
                });
                ui.set_min_height((body_h-top_h-16.0).max(180.0));
                ui.label(if self.status.is_empty(){"Đang chờ thao tác".to_owned()}else{self.status.clone()});
                egui::ScrollArea::vertical().id_salt("adb-live").max_height((ui.available_height()-4.0).max(40.0)).auto_shrink([false,false]).stick_to_bottom(!self.review).show(ui,|ui|{
                    for (serial,state) in &self.progress{if !state.contains("adb shell"){
                        ui.label(egui::RichText::new(format!("{serial} | {state}")).monospace().size(12.0)).on_hover_text(format!("{serial} | {state}"));
                    }}
                });
            });
            let mut right_ui=ui.new_child(egui::UiBuilder::new().id_salt("setup-right").max_rect(right_rect).layout(egui::Layout::top_down(egui::Align::Min)));
            right_ui.set_width(right_rect.width());right_ui.set_clip_rect(right_rect.intersect(ui.clip_rect()));
                super::card(super::panel()).show(&mut right_ui,|ui|{
                ui.set_min_width(ui.available_width());ui.set_min_height((body_h-16.0).max(100.0));
                ui.horizontal_wrapped(|ui|{
                    super::title(ui,"04   KIỂM TRA & THỰC THI");
                    if ui.add_enabled(ready&&!self.adb_path().as_os_str().is_empty(),egui::Button::new(if self.operation==Operation::Test{"Self-test"}else if self.operation==Operation::Adb{"Kiểm tra ADB"}else{"Kiểm tra / quét thiết bị"})).clicked(){self.scan(ctx.clone());}
                });
                if let Some(p)=self.preview.clone(){
                    if let Some(err)=&p.plan_error{ui.colored_label(super::amber(),format!("Gói APK chưa hợp lệ: {err}"));}
                    for warning in &p.plan_warnings{ui.colored_label(super::amber(),format!("Bỏ qua APK lỗi • {warning}"));}
                    if !p.endpoints.is_empty(){
                        ui.collapsing("PDA phát hiện qua mDNS (chưa xác minh quyền)",|ui|{
                            egui::ScrollArea::vertical().id_salt("mdns-endpoints").max_height(72.0).show(ui,|ui|{
                                for (kind,address) in &p.endpoints{ui.horizontal(|ui|{ui.label(format!("{kind} • {address}"));if ui.add_enabled(ready,egui::Button::new("Chọn")).clicked(){self.apply_discovered_endpoint(kind,address);}});}
                            });
                        });
                    }
                    if p.input.operation.needs_plan(){
                        ui.label(format!("{} package được chọn • {}",p.plan.len(),if p.plan.is_empty(){"Không có APK"}else{"Không hạ cấp / cài lại cùng version"}));
                        ui.collapsing("Chi tiết gói APK",|ui|{egui::ScrollArea::both().id_salt("adb-plan").auto_shrink([false,true]).max_height(100.0).show(ui,|ui|{
                            egui::Grid::new("adb-apk-plan").num_columns(3).striped(true).show(ui,|ui|{
                                ui.strong("Package");ui.strong("versionCode");ui.strong("APK");ui.end_row();
                                for a in &p.plan{ui.label(&a.info.package);ui.label(a.info.version.to_string());ui.label(a.path.file_name().unwrap_or_default().to_string_lossy());ui.end_row();}
                            });
                        });});
                    }
                    if p.input.operation.needs_device(){
                        ui.add_enabled_ui(ready&&!self.confirm,|ui|{
                            ui.horizontal_wrapped(|ui|{
                                if ui.button("Chọn tất cả online").clicked(){self.selected=p.devices.iter().filter(|d|d.state=="device"&&p.verified.contains_key(&d.serial)).map(|d|d.serial.clone()).collect();}
                                if ui.button("Bỏ chọn").clicked(){self.selected.clear();}
                                ui.label(format!("Đã chọn: {}",targets(&p,&self.selected).len()));
                            });
                            egui::ScrollArea::both().id_salt("adb-targets").auto_shrink([false,true]).max_height(112.0).show(ui,|ui|{
                                // At compact widths keep all four column headings visible. Long device
                                // identifiers remain reachable via the existing horizontal scroll.
                                let compact=ui.available_width()<470.0;
                                ui.scope(|ui|{
                                if compact{
                                    ui.style_mut().text_styles.insert(egui::TextStyle::Body,egui::FontId::proportional(12.0));
                                    ui.style_mut().text_styles.insert(egui::TextStyle::Button,egui::FontId::proportional(12.0));
                                }
                                egui::Grid::new("adb-devices-grid").num_columns(4).spacing([if compact{4.0}else{10.0},6.0]).min_col_width(0.0).striped(true).show(ui,|ui|{
                                    ui.strong("Thiết bị ADB");ui.strong("Serial / ID");ui.strong("Model / SDK");ui.strong("Trạng thái");ui.end_row();
                                    for d in &p.devices{
                                        let mut checked=self.selected.contains(&d.serial);
                                        let identity=p.verified.get(&d.serial);
                                        if ui.add_enabled(d.state=="device"&&identity.is_some(),egui::Checkbox::new(&mut checked,&d.serial)).changed(){if checked{self.selected.insert(d.serial.clone());}else{self.selected.remove(&d.serial);}}
                                        ui.label(identity.map(|i|i.serial_label()).unwrap_or("—"));
                                        ui.label(identity.map(|i|format!("{} / {}",i.model,i.sdk)).unwrap_or_else(||"—".into()));
                                        ui.label(if d.state=="device"&&identity.is_none(){"Chưa xác minh user 0 / ID"}else{d.state.as_str()});ui.end_row();
                                    }
                                });
                                });
                            });
                        });
                        let n=targets(&p,&self.selected).len();
                        ui.horizontal_wrapped(|ui|{
                            if self.confirm{
                                ui.label(format!("Xác nhận {} trên {n} PDA?",self.operation.label()));
                                if self.operation==Operation::UninstallLauncher{
                                    ui.add_sized([140.0,28.0],egui::TextEdit::singleline(&mut self.uninstall_proof).password(true).hint_text("Supra OTP PDA").vertical_align(egui::Align::Center));
                                }
                                if ui.add_enabled(can_execute&&n>0&&p.plan_error.is_none(),egui::Button::new("Xác nhận thực thi")).clicked(){
                                    if self.operation==Operation::UninstallLauncher{
                                        let code=Zeroizing::new(std::mem::take(&mut self.uninstall_proof));
                                        if self.uninstall_blocked.is_some_and(|t|std::time::Instant::now()<t){self.status="OTP tạm khóa 5 phút".into();}
                                        else{
                                            let step=fleet.lock().ok().and_then(|f|f.as_ref().and_then(|f|f.verify_business_code(&code))).filter(|n|*n>self.uninstall_last_step);
                                            if let Some(step)=step{self.uninstall_last_step=step;self.uninstall_failures=0;self.uninstall_otp_ok=true;self.start(ctx.clone());}
                                            else{self.uninstall_failures+=1;if self.uninstall_failures>=3{self.uninstall_failures=0;self.uninstall_blocked=Some(std::time::Instant::now()+std::time::Duration::from_secs(300));}self.status="OTP nghiệp vụ không hợp lệ hoặc đã dùng".into();}
                                        }
                                    }else{self.start(ctx.clone());}
                                }
                                if ui.button("Hủy").clicked(){self.confirm=false;self.uninstall_proof.zeroize();self.uninstall_otp_ok=false;}
                            }else if ui.add_enabled(can_execute&&n>0&&p.plan_error.is_none()&&(self.operation!=Operation::Export||!self.export_package.trim().is_empty()),egui::Button::new(format!("{} ({n} PDA)",if self.operation==Operation::Export{"Xuất APK"}else if self.operation.mutates(){"Thực thi"}else{"Kiểm tra"}))).clicked(){
                                if self.operation.mutates(){self.confirm=true;}else{self.start(ctx.clone());}
                            }
                        });
                    }
                }else if !matches!(self.operation,Operation::Adb|Operation::Test){ui.label("Chưa quét danh sách thiết bị.");}
                if self.operation==Operation::Setup{ui.label("Quét trước → ưu tiên cài Launcher → cài từng APK độc lập → cấu hình Launcher nếu hợp lệ → xác minh. Nếu PDA hỏi xác nhận, xem và xử lý trên PDA.");}
                if self.operation==Operation::UninstallLauncher{ui.label("Chỉ OWNER, thiết bị đã bàn giao xác minh, cần OTP nghiệp vụ; không cưỡng chế thu hồi Device Owner.");}
                if self.operation==Operation::UpdateLauncher{ui.label("Cập nhật từ Release ALL / OPTIONAL hoặc REQUIRED đủ FIELD_PASS. Tự tìm Java và Android SDK apksigner; lưu APK đã xác minh checksum vào thư mục setup-apk; chỉ PDA đã cài Launcher, không hạ cấp.");}
                if self.operation==Operation::Verification{ui.label("Chỉ đọc trạng thái; không thay đổi xác minh APK hoặc Play Protect.");}
                ui.separator();
                egui::ScrollArea::vertical().id_salt("adb-results").max_height((ui.available_height()-4.0).max(40.0)).auto_shrink([false,false]).show(ui,|ui|{
                    for (serial,state) in &self.rows{
                        ui.strong(serial);
                        let mut lines=state.lines().filter(|l|l.starts_with("PASS")||l.starts_with("FAIL")||l.starts_with("CHƯA HOÀN TẤT")||l.starts_with("SKIP")).peekable();
                        if lines.peek().is_none(){ui.label(state.lines().next().unwrap_or("Chưa có kết quả"));}
                        for line in lines{ui.colored_label(if line.starts_with("PASS"){super::green()}else if line.starts_with("SKIP"){super::amber()}else{super::red()},line);}
                        ui.separator();
                    }
                });
                });
        });

    }
}
// Stored ZIP (no new dependencies or external executable). Fixed archive member names.
fn crc32(bytes:&[u8])->u32{
    let mut c=0xffff_ffffu32;
    for b in bytes{c^=u32::from(*b);for _ in 0..8{c=(c>>1)^if c&1!=0{0xedb8_8320}else{0};}}
    !c
}
fn stored_zip(entries:&[(&str,&[u8])])->Result<Vec<u8>,String>{
    fn w16(out:&mut Vec<u8>,v:u16){out.extend_from_slice(&v.to_le_bytes());}
    fn w32(out:&mut Vec<u8>,v:u32){out.extend_from_slice(&v.to_le_bytes());}
    if entries.len()>u16::MAX as usize{return Err("Too many ZIP members".into())}
    let mut out=Vec::new();let mut central=Vec::new();
    for (name,bytes) in entries{
        if !name.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'_'))||name.len()>u16::MAX as usize{return Err("Invalid ZIP member name".into())}
        let size=u32::try_from(bytes.len()).map_err(|_|"ZIP member too large")?;
        let offset=u32::try_from(out.len()).map_err(|_|"ZIP too large")?;let crc=crc32(bytes);let n=name.len() as u16;
        w32(&mut out,0x04034b50);w16(&mut out,20);w16(&mut out,0);w16(&mut out,0);w16(&mut out,0);w16(&mut out,33);w32(&mut out,crc);w32(&mut out,size);w32(&mut out,size);w16(&mut out,n);w16(&mut out,0);out.extend_from_slice(name.as_bytes());out.extend_from_slice(bytes);
        w32(&mut central,0x02014b50);w16(&mut central,20);w16(&mut central,20);w16(&mut central,0);w16(&mut central,0);w16(&mut central,0);w16(&mut central,33);w32(&mut central,crc);w32(&mut central,size);w32(&mut central,size);w16(&mut central,n);w16(&mut central,0);w16(&mut central,0);w16(&mut central,0);w16(&mut central,0);w32(&mut central,0);w32(&mut central,offset);central.extend_from_slice(name.as_bytes());
    }
    let start=u32::try_from(out.len()).map_err(|_|"ZIP too large")?;let len=u32::try_from(central.len()).map_err(|_|"ZIP directory too large")?;
    out.extend_from_slice(&central);w32(&mut out,0x06054b50);w16(&mut out,0);w16(&mut out,0);w16(&mut out,entries.len() as u16);w16(&mut out,entries.len() as u16);w32(&mut out,len);w32(&mut out,start);w16(&mut out,0);Ok(out)
}
fn csv_cell(value:&str)->String{
    // Prevent spreadsheet formula interpretation of untrusted device data.
    let guarded=if value.trim_start().starts_with(['=','+','-','@'])||value.starts_with(['\t','\r','\n']){format!("'{}",value)}else{value.to_owned()};
    format!("\"{}\"",guarded.replace('"',"\"\""))
}
// Only explicitly supported fields are allowed in structured profile exports.
// `df -k /data` emits a header row followed by the real usage row. Keep the
// usage row (normalized) instead of exporting the "Filesystem ..." header.
fn df_k_data_line(raw:&str)->Option<String>{
    raw.lines().map(str::trim).find_map(|line|{
        let columns:Vec<&str>=line.split_whitespace().collect();
        if columns.len()<6||columns.last().copied()!=Some("/data"){return None}
        let numeric=columns.get(1..4).is_some_and(|values|values.iter().all(|value|value.parse::<u64>().is_ok()));
        let percent=columns.get(4).is_some_and(|value|value.strip_suffix('%').is_some_and(|number|number.parse::<u8>().is_ok()));
        (numeric&&percent).then(||columns.join(" "))
    })
}
fn profile_fields(state:&str)->BTreeMap<String,String>{
    if state.starts_with("CHƯA HOÀN TẤT:"){return BTreeMap::new()}
    const FIELDS:&[&str]=&["model","sdk","fingerprint","physical_serial","manufacturer","android","abi","security_patch","screen_size","screen_density","storage","battery","home","board","product","ram","uptime","timezone","locale","power_saver","user_id","package_versions","third_party_packages","hardware","build","kernel","auto_time","auto_time_zone","developer_options","adb_enabled","wireless_debugging","default_ime","verifier_adb","verifier_packages","wifi_enabled","network_ipv4","network_default_route","wifi_link","launcher_package","google_services","webview_provider","ime_list","scanner_candidates","scanner_package_evidence","scanner_config","packages","disabled_packages","system_packages","owner_preflight","android_users","launcher_version_code","launcher_memory","launcher_pid","launcher_exit_counts","raw_logcat"];
    let mut out=BTreeMap::<String,String>::new();
    let mut previous=String::new();
    for line in state.lines(){
        if let Some((key,value))=line.split_once(": "){
            if FIELDS.contains(&key){
                previous=key.to_owned();
                let value=if key=="storage"{df_k_data_line(value).unwrap_or_else(||value.to_owned())}else{value.to_owned()};
                out.insert(previous.clone(),value);continue;
            }
        }
        if previous=="storage"{
            if let Some(data)=df_k_data_line(line){out.insert("storage".into(),data);continue;}
        }
        if matches!(previous.as_str(),"package_versions"|"third_party_packages"|"packages"|"disabled_packages"|"system_packages")&&line.starts_with("package:")&&line.chars().all(|c|c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|':'|' ')){
            if let Some(value)=out.get_mut(&previous){value.push('\n');value.push_str(line);}
        }
    }
    out
}
fn installation_failures(lines:&[String])->(bool,bool){
    // Only APK installation failures belong here. Permission results are
    // reported separately (GRANTED / UNSUPPORTED_BY_ADB / USER_ACTION_REQUIRED
    // / FAILED) and must never turn a successful install into APK_FAILED.
    let apk_failure=|line:&str|{
        if line.starts_with("FAIL_INPUT:"){return true}
        let Some(tail)=line.strip_prefix("FAIL ")else{return false};
        let Some((package,_))=tail.split_once(':')else{return false};
        !package.is_empty()&&package.len()<=255&&package.contains('.')&&package.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'.'||b==b'_')
    };
    let failed=lines.iter().any(|line|apk_failure(line));
    let launcher_failed=lines.iter().any(|l|l.starts_with("FAIL vn.supra.pdalauncher:"));
    (failed,launcher_failed)
}
fn setup_completion_status(battery_ok:bool,apk_failed:bool,permission_failed:bool)->&'static str{
    if permission_failed{"PERMISSION_FAILED"}
    else if !battery_ok{"BATTERY_UNCONFIRMED"}
    else if apk_failed{"PARTIAL_APK_FAILED"}
    else{"CONFIGURATION_VERIFIED"}
}
fn configuration_failure_status(lines:&[String])->&'static str{
    if permission_failure(lines){"PERMISSION_FAILED"}else{"CONFIGURATION_UNCONFIRMED"}
}
// Export only package names, audited status and bounded error codes. Raw ADB
// output/local paths/account data never enter the diagnostic ZIP.
fn install_error_code(reason:&str)->&str{
    reason.split(|c:char|!c.is_ascii_alphanumeric()&&c!='_').find(|word|word.len()<=80&&word.starts_with("INSTALL_FAILED_")&&word.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit()||b==b'_')).unwrap_or_else(||{
        let lower=reason.to_ascii_lowercase();
        if reason.contains("INSTALL_TIMEOUT"){"INSTALL_TIMEOUT"}else if reason.contains("APK_INPUT_CHANGED"){"APK_INPUT_CHANGED"}else if lower.contains("verification")||lower.contains("play protect")||lower.contains("blocked")||lower.contains("VERIFICATION_OR_POLICY"){"VERIFICATION_OR_POLICY"}else{"INSTALL_UNCONFIRMED"}
    })
}
fn setup_apk_results(state:&str)->Vec<serde_json::Value>{
    let result=state.split_once("=== SETUP RESULT ===\n").map(|(_,tail)|tail.split("\n=== AFTER SETUP ===").next().unwrap_or("")).unwrap_or("");
    let mut out=Vec::new();
    for line in result.lines(){
        if line.starts_with("FAIL_INPUT:"){out.push(serde_json::json!({"status":"FAILED_INPUT","code":"APK_INPUT_INVALID"}));continue}
        let Some((status,tail))=line.split_once(' ')else{continue};
        if !matches!(status,"PASS"|"SKIP"|"FAIL"){continue}
        let Some((package,reason))=tail.split_once(':')else{continue};
        if package.len()>255||!package.contains('.')||!package.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'.'||b==b'_'){continue}
        let code=if status=="FAIL"{install_error_code(reason)}else if status=="SKIP"{"RETAINED"}else{"INSTALLED"};
        out.push(serde_json::json!({"package":package,"status":status,"code":code}));
    }
    out
}
fn setup_permission_results(state:&str)->Vec<serde_json::Value>{
    let result=state.split_once("=== SETUP RESULT ===\n").map(|(_,tail)|tail.split("\n=== AFTER SETUP ===").next().unwrap_or("")).unwrap_or("");
    let mut out=Vec::new();
    for line in result.lines(){
        let mut parts=line.split(" • ");
        let Some(status)=parts.next()else{continue};
        if !matches!(status,"GRANTED"|"UNSUPPORTED_BY_ADB"|"USER_ACTION_REQUIRED"|"FAILED"){continue}
        let Some(package)=parts.next()else{continue};
        if package.len()>160||!package.contains('.')||!package.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'.'||b==b'_'){continue}
        let scope=parts.next().unwrap_or("").chars().filter(|c|!c.is_control()).take(120).collect::<String>();
        out.push(serde_json::json!({"package":package,"scope":scope,"status":status}));
    }
    out
}
fn setup_cert_results(state:&str)->Vec<serde_json::Value>{
    let result=state.split_once("=== SETUP RESULT ===\n").map(|(_,tail)|tail.split("\n=== AFTER SETUP ===").next().unwrap_or("")).unwrap_or("");
    let mut out=Vec::new();
    for line in result.lines(){
        let Some(tail)=line.strip_prefix("CERT_UNPINNED • ")else{continue};
        let mut parts=tail.split(" • ");
        let Some(package)=parts.next()else{continue};
        let Some(signer)=parts.next().and_then(|value|value.strip_prefix("signer="))else{continue};
        if package.len()>160||!package.contains('.')||!package.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'.'||b==b'_'){continue}
        if signer.len()!=64||!signer.bytes().all(|b|b.is_ascii_hexdigit()){continue}
        out.push(serde_json::json!({"package":package,"signer_sha256":signer,"flag":"CERT_UNPINNED"}));
    }
    out
}
fn setup_report_status(state:&str)->&'static str{
    let result=state.split_once("=== SETUP RESULT ===\n").map(|(_,tail)|tail.split("\n=== AFTER SETUP ===").next().unwrap_or("")).unwrap_or("");
    let result_lines=result.lines().map(str::to_owned).collect::<Vec<_>>();
    if permission_failure(&result_lines){return "PERMISSION_FAILED"}
    for line in result.lines(){
        match line{
            "SETUP_STATUS: CANCELLED"=>return "CANCELLED",
            "SETUP_STATUS: APK_FAILED"=>return "APK_FAILED",
            "SETUP_STATUS: PARTIAL_APK_FAILED"=>return if setup_readback_verified(&setup_snapshots(state).1){"PARTIAL_APK_FAILED"}else{"READBACK_UNCONFIRMED"},
            "SETUP_STATUS: PERMISSION_FAILED"=>return if setup_readback_verified(&setup_snapshots(state).1){"PERMISSION_FAILED"}else{"READBACK_UNCONFIRMED"},
            "SETUP_STATUS: PREFLIGHT_BLOCKED"=>return "PREFLIGHT_BLOCKED",
            "SETUP_STATUS: EXECUTION_FAILED"=>return "EXECUTION_FAILED",
            "SETUP_STATUS: CONFIGURATION_UNCONFIRMED"=>return "CONFIGURATION_UNCONFIRMED",
            "SETUP_STATUS: BATTERY_UNCONFIRMED"=>return "BATTERY_UNCONFIRMED",
            "SETUP_STATUS: CONFIGURATION_VERIFIED"=>return if setup_readback_verified(&setup_snapshots(state).1){"CONFIGURATION_VERIFIED_ENROLLMENT_SEPARATE"}else{"READBACK_UNCONFIRMED"},
            _=>{}
        }
    }
    "UNCONFIRMED"
}
// A nonempty report is not evidence that setup survived the final readback.
// Owner/enrollment remain separate outcomes; Standard fallback is not Owner PASS.
fn setup_readback_verified(after:&BTreeMap<String,String>)->bool{
    let home=after.get("home").is_some_and(|v|matches!(v.as_str(),"vn.supra.pdalauncher/.MainActivity"|"vn.supra.pdalauncher/vn.supra.pdalauncher.MainActivity"));
    let launcher=after.get("launcher_version_code").and_then(|v|v.parse::<u64>().ok()).is_some_and(|v|v>0);
    let enabled=|key:&str|after.get(key).is_some_and(|v|v=="1");
    home&&launcher&&enabled("auto_time")&&enabled("auto_time_zone")
}
fn setup_snapshots(state:&str)->(BTreeMap<String,String>,BTreeMap<String,String>){
    let before=state.split_once("=== BEFORE SETUP ===\n").and_then(|(_,tail)|tail.split_once("\n=== SETUP RESULT ===").map(|(b,_)|profile_fields(b))).unwrap_or_default();
    let after=state.split_once("\n=== AFTER SETUP ===\n").map(|(_,a)|profile_fields(a)).unwrap_or_default();
    (before,after)
}
fn profile_changes(before:&BTreeMap<String,String>,after:&BTreeMap<String,String>)->Vec<serde_json::Value>{
    let keys:BTreeSet<_>=before.keys().chain(after.keys()).collect();
    keys.into_iter().map(|key|{
        let b=before.get(key);let a=after.get(key);
        let observed=|v:Option<&String>|v.is_some_and(|x|!x.trim().is_empty()&&!x.starts_with("UNAVAILABLE")&&!x.starts_with("NOT_VERIFIED")&&!x.starts_with("NOT_COLLECTED"));
        serde_json::json!({"field":key,"before":b,"after":a,"state":if !observed(b)||!observed(a){"UNCONFIRMED"}else if a==b{"UNCHANGED"}else{"CHANGED"}})
    }).collect()
}
// Select an explicit path from actual SDK and management state, not the model label alone.
// Unknown or foreign management must stop full Setup before any APK changes.
fn setup_strategy(fields:&BTreeMap<String,String>)->&'static str{
    if !fields.get("sdk").and_then(|v|v.parse::<u32>().ok()).is_some_and(|sdk|sdk>=29){return "BLOCKED_ANDROID_VERSION"}
    match fields.get("owner_preflight").map(String::as_str){
        Some("OWNER")=>"RETAIN_DEVICE_OWNER",
        Some("ELIGIBLE_TO_TRY")=>"TRY_DEVICE_OWNER_WITH_STANDARD_FALLBACK",
        Some("MULTIPLE_USERS")=>"STANDARD_WITHOUT_OWNER_CHANGE",
        Some("OTHER_OWNER")=>"BLOCKED_OTHER_OWNER",
        _=>"BLOCKED_UNCONFIRMED_POLICY",
    }
}
fn compatibility_evidence(transport:&str,fields:&BTreeMap<String,String>)->serde_json::Value{
    let mut observed=BTreeMap::new();
    for key in ["sdk","abi","owner_preflight","home","launcher_version_code","adb_enabled","wireless_debugging","developer_options","battery","verifier_adb","verifier_packages","wifi_link","scanner_candidates","scanner_package_evidence","scanner_config","webview_provider","google_services","ime_list"]{
        if let Some(v)=fields.get(key){observed.insert(key,v);}
    }
    serde_json::json!({"adb_transport":transport,"model":fields.get("model"),"firmware":fields.get("fingerprint"),"setup_strategy":setup_strategy(fields),"observed":observed,"silent_install":"NOT_VERIFIED","scanner_api":"NOT_VERIFIED","owner_revoke":"NOT_VERIFIED"})
}
#[cfg(test)]
#[test]
fn setup_strategy_and_compatibility_follow_observed_device_policy(){
    for (owner,expected) in [("OWNER","RETAIN_DEVICE_OWNER"),("ELIGIBLE_TO_TRY","TRY_DEVICE_OWNER_WITH_STANDARD_FALLBACK"),("MULTIPLE_USERS","STANDARD_WITHOUT_OWNER_CHANGE"),("OTHER_OWNER","BLOCKED_OTHER_OWNER"),("UNKNOWN_USERS","BLOCKED_UNCONFIRMED_POLICY"),("UNAVAILABLE","BLOCKED_UNCONFIRMED_POLICY")]{
        let fields=profile_fields(&format!("model: MT90\nsdk: 29\nfingerprint: test\nowner_preflight: {owner}\nscanner_package_evidence: com.newland.scanner versionCode=42 state=ENABLED"));
        assert_eq!(setup_strategy(&fields),expected);
        let report=compatibility_evidence("test-transport",&fields);
        assert_eq!(report["setup_strategy"],expected);
        assert_eq!(report["adb_transport"],"test-transport");
        assert_eq!(report["scanner_api"],"NOT_VERIFIED");
        assert_eq!(report["observed"]["scanner_package_evidence"],"com.newland.scanner versionCode=42 state=ENABLED");
    }
    assert_eq!(setup_strategy(&profile_fields("sdk: 28\nowner_preflight: OWNER")),"BLOCKED_ANDROID_VERSION");
    assert_eq!(setup_report_status("=== SETUP RESULT ===\nSETUP_STATUS: PREFLIGHT_BLOCKED"),"PREFLIGHT_BLOCKED");
    assert_eq!(setup_report_status("=== SETUP RESULT ===\nSETUP_STATUS: BATTERY_UNCONFIRMED"),"BATTERY_UNCONFIRMED");
}
#[cfg(test)]
#[test]
fn snapshots_are_separate_and_missing_after_is_not_pass(){
    let failed="=== BEFORE SETUP ===\nmodel: MT90\nlauncher_version_code: 405\n=== SETUP RESULT ===\nFAIL: x\nSETUP_STATUS: APK_FAILED\n=== AFTER SETUP ===\nmodel: MT90\nlauncher_version_code: 406";
    let (b,a)=setup_snapshots(failed);
    assert_eq!(setup_report_status(failed),"APK_FAILED");
    assert_eq!(setup_report_status("=== SETUP RESULT ===\nSETUP_STATUS: CONFIGURATION_VERIFIED"),"READBACK_UNCONFIRMED");
    assert_eq!(b.get("launcher_version_code").unwrap(),"405");assert_eq!(a.get("launcher_version_code").unwrap(),"406");
    assert!(profile_changes(&b,&a).iter().any(|x|x["field"]=="launcher_version_code"&&x["state"]=="CHANGED"));
    assert!(profile_changes(&b,&BTreeMap::new()).iter().all(|x|x["state"]=="UNCONFIRMED"));
}
#[cfg(test)]
#[test]
fn setup_readback_requires_home_launcher_and_time_settings(){
    let start="=== SETUP RESULT ===\nSETUP_STATUS: CONFIGURATION_VERIFIED\n=== AFTER SETUP ===\n";
    let good="home: vn.supra.pdalauncher/.MainActivity\nlauncher_version_code: 406\nauto_time: 1\nauto_time_zone: 1";
    assert_eq!(setup_report_status(&format!("{start}{good}")),"CONFIGURATION_VERIFIED_ENROLLMENT_SEPARATE");
    for bad in ["model: MT90","home: UNAVAILABLE","launcher_version_code: 0","auto_time: 0","auto_time_zone: UNAVAILABLE"]{
        let key=bad.split_once(": ").unwrap().0;
        let rest=good.lines().filter(|l|!l.starts_with(&format!("{key}: "))).collect::<Vec<_>>().join("\n");
        let report=if key=="model"{format!("{start}{bad}")}else{format!("{start}{rest}\n{bad}")};
        assert_eq!(setup_report_status(&report),"READBACK_UNCONFIRMED");
    }
}
#[cfg(test)]
#[test]
fn expired_authorization_discards_late_worker_output_after_reauthorization(){
    let mut panel=Panel::default();let (tx,rx)=mpsc::channel();panel.rx=Some(rx);
    let cancel=Arc::new(AtomicBool::new(false));panel.cancel=Some(cancel.clone());
    assert!(tx.send(Event::Row("old".into(),"old profile".into())).is_ok());
    panel.poll_and_authorize(false);
    assert!(cancel.load(Ordering::Relaxed));assert!(panel.busy());assert!(panel.rows.is_empty());
    assert!(tx.send(Event::Progress("old".into(),"old progress".into())).is_ok());
    assert!(tx.send(Event::Row("old".into(),"late profile".into())).is_ok());
    panel.poll_and_authorize(true);
    assert!(panel.busy());assert!(panel.rows.is_empty());assert!(panel.progress.is_empty());
    assert!(tx.send(Event::Done).is_ok());panel.poll_and_authorize(true);
    assert!(!panel.busy());assert!(!panel.discard_worker_output);assert!(panel.rows.is_empty());
}
#[cfg(test)]
#[test]
fn unsupported_profile_values_are_never_reported_as_verified_changes(){
    let before=profile_fields("scanner_config: NOT_VERIFIED (vendor API required)\nraw_logcat: NOT_COLLECTED (privacy)");
    let after=before.clone();
    assert!(profile_changes(&before,&after).iter().all(|x|x["state"]=="UNCONFIRMED"));
}
#[cfg(test)]
#[test]
fn profile_report_excludes_errors_and_guards_csv(){
    assert_eq!(crc32(b"123456789"),0xcbf43926);
    let zip=stored_zip(&[("SUMMARY.txt",b"abc")]).unwrap();
    assert_eq!(&zip[..4],b"PK\x03\x04");
    assert_eq!(&zip[zip.len()-22..zip.len()-18],b"PK\x05\x06");
    assert!(stored_zip(&[("../secret",b"abc")]).is_err());
    assert!(csv_cell("=1+1").starts_with("\"'"));
    assert!(profile_fields("CHƯA HOÀN TẤT: token: private").is_empty());
    let f=profile_fields("model: MT90\ncredential: private\npackages: package:one\npackage:two");
    assert_eq!(f.get("packages").unwrap(),"package:one\npackage:two");
    assert!(!f.contains_key("credential"));
}
fn input_is_test(result:&Result<Preview,String>)->bool{result.as_ref().is_ok_and(|p|p.input.operation==Operation::Test)}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn basic_picker_exposes_only_setup_apk_connectivity_and_restore(){
        let groups=operation_groups(false);
        assert_eq!(groups.len(),3);assert_eq!(groups.iter().map(Vec::len).sum::<usize>(),4);
        let operations=groups.iter().flatten().flat_map(|(_,ops)|ops.iter().copied()).collect::<Vec<_>>();
        assert_eq!(operations.len(),6);assert!(operations.iter().all(|operation|operation.is_basic()));
        for expected in [Operation::Setup,Operation::Install,Operation::UpdateLauncher,Operation::Adb,Operation::RestoreApps,Operation::RestoreBattery]{assert!(operations.contains(&expected));}
        assert_eq!(Operation::Configure.basic_fallback(),Operation::Setup);assert_eq!(Operation::Install.basic_fallback(),Operation::Install);
    }
    #[test]
    fn advanced_picker_keeps_all_eighteen_operations_in_twelve_groups(){
        let groups=operation_groups(true);assert_eq!(groups.len(),3);assert_eq!(groups.iter().map(Vec::len).sum::<usize>(),12);
        let operations=groups.iter().flatten().flat_map(|(_,ops)|ops.iter().copied()).collect::<Vec<_>>();
        let mut labels=operations.iter().map(|operation|operation.label()).collect::<Vec<_>>();labels.sort_unstable();labels.dedup();
        assert_eq!(operations.len(),18);assert_eq!(labels.len(),18);
    }
    #[test]
    fn qr_log_redacts_secret_bearing_lines_before_export(){
        for line in [
            "otp=654321",
            "OTP 654321",
            "pairing_code=123456",
            "Pairing-Code: 123456",
            "token=canary-access-token",
            "Authorization: Bearer canary-token",
            "password=canary-password",
            "WIFI:T:WPA;S:canary-network;P:canary-wifi-password;;",
            "WIFI:T:ADB;S:studio-canary;P:canary-pair-secret;;",
            "QR payload: canary-qr-payload",
        ]{
            let safe=sanitize_qr_log_line(line);
            assert!(!safe.contains("654321"));assert!(!safe.contains("123456"));
            assert!(!safe.contains("canary"));
        }
        assert_eq!(sanitize_qr_log_line_for_secret("diagnostic canary-pair-secret", "canary-pair-secret"),"[QR] Sensitive diagnostic filtered");
        assert_eq!(sanitize_qr_log_line("connected at 192.0.2.4:5555"),"[QR] Diagnostic filtered");
    }
    #[test]fn qr_export_allow_list_never_emits_transport_serial_or_endpoint_canaries(){
        let raw=[
            "adb devices -l: CANARY-TRANSPORT device product:CANARY-MODEL",
            "Transport CANARY-TRANSPORT ở trạng thái device nhưng chưa đọc được getprop ro.serialno; serial CANARY-HARDWARE",
            "Đã xác nhận ADB online: transport CANARY-TRANSPORT state=device, serial thiết bị CANARY-HARDWARE",
            "Thấy dịch vụ pairing khớp phiên QR: 192.0.2.88:45678",
            "Kết quả pair: ADB báo thành công • GUID CANARY-GUID",
        ];
        let safe=raw.iter().map(|line|sanitize_qr_log_line(line)).collect::<Vec<_>>();
        let bytes=qr_report_bytes(QR_NOTICE_SUCCESS,&safe);let report=String::from_utf8(bytes).unwrap();
        for canary in ["CANARY-TRANSPORT","CANARY-HARDWARE","CANARY-MODEL","192.0.2.88","45678","CANARY-GUID"]{assert!(!report.contains(canary),"export leaked {canary}");}
        assert!(report.contains(QR_NOTICE_SUCCESS));assert!(report.contains("Quét lại danh sách PDA"));
        let cancelled=Err("QR cancelled; pairing may already exist, verify on PDA.".to_owned());
        let warning=qr_report_bytes(qr_result_notice(&cancelled),&safe);let warning=String::from_utf8(warning).unwrap();
        assert!(warning.contains("phiên có thể đã tồn tại"));assert!(warning.contains("Quét lại danh sách PDA"));
    }
    fn apk(package:&str,version:u64,hash:u8)->PlannedApk{PlannedApk{path:format!("{package}-{version}.apk").into(),info:ApkInfo{package:package.into(),version},digest:[hash;32]}}
    #[test]fn review_mode_discovery_does_not_spawn_worker(){
        let mut panel=Panel::default();panel.review=true;panel.adb="C:\\ADB\\platform-tools\\adb.exe".into();
        panel.discover_wireless(egui::Context::default());
        assert!(panel.rx.is_none());assert!(panel.discovery.is_empty());assert!(panel.status.is_empty());
    }
    #[cfg(all(debug_assertions,feature="ui-preview"))]
    #[test]fn ui_preview_execution_is_simulated(){
        let mut panel=Panel::default();panel.prepare_ui_preview();
        panel.start(egui::Context::default());
        assert!(panel.rx.is_none());assert!(panel.status.contains("Không kết nối PDA"));
        assert!(panel.rows[0].1.contains("Không có lệnh thực thi"));
    }
    #[test]fn only_explicitly_selected_online_transports(){
        let p=Preview{input:Input{adb:"a".into(),aapt:"b".into(),apk_root:"c".into(),operation:Operation::Setup},plan:vec![],plan_error:None,plan_warnings:Vec::new(),endpoints:Vec::new(),devices:vec![Device{serial:"A".into(),state:"device".into()},Device{serial:"B".into(),state:"unauthorized".into()},Device{serial:"C".into(),state:"device".into()}],verified:[("A".into(),TargetIdentity{identity:"A".into(),model:"MT90".into(),sdk:29,fingerprint:"test".into()})].into_iter().collect()};
        assert_eq!(targets(&p,&["A".into(),"B".into(),"C".into(),"missing".into()].into_iter().collect()),vec!["A".to_owned()]);
    }
    #[test]fn qr_progress_does_not_end_discarded_worker(){
        assert!(!Panel::ends_worker(&Event::QrLog("progress".into())));
        assert!(Panel::ends_worker(&Event::Manual(Ok(Vec::new()))));
        assert!(Panel::ends_worker(&Event::QrConnection(Ok("done".into()))));
        assert!(Panel::ends_worker(&Event::Done));
    }
    #[test]fn independent_apk_outcomes_and_safe_export(){
        let rows=vec!["PASS vn.supra.pdalauncher: versionCode 408".into(),"FAIL vn.supra.bao: Failure [INSTALL_FAILED_VERIFICATION_FAILURE: private account]".into(),"PASS com.sft.app: versionCode 1".into()];
        assert_eq!(installation_failures(&rows),(true,false));
        assert_eq!(installation_failures(&["FAIL vn.supra.pdalauncher: blocked".into()]),(true,true));
        assert_eq!(installation_failures(&["FAIL_INPUT: invalid path".into()]),(true,false));
        assert_eq!(installation_failures(&["UNSUPPORTED_BY_ADB • cd.cc.supra.inventory.beta • android.permission.POST_NOTIFICATIONS • Android SDK 30 < 33".into()]),(false,false));
        assert_eq!(installation_failures(&["USER_ACTION_REQUIRED • cd.cc.supra.inventory.beta • appop RUN_ANY_IN_BACKGROUND • exit 0".into()]),(false,false));
        assert_eq!(installation_failures(&["FAILED • cd.cc.supra.inventory.beta • permission policy • Chữ ký APK khác policy".into()]),(false,false));
        assert_eq!(installation_failures(&["GRANTED • cd.cc.supra.inventory.beta • Thông báo • exit 0".into()]),(false,false));
        let snapshot=format!("=== SETUP RESULT ===\n{}\nSETUP_STATUS: PARTIAL_APK_FAILED\n=== AFTER SETUP ===\nhome: vn.supra.pdalauncher/.MainActivity\nlauncher_version_code: 408\nauto_time: 1\nauto_time_zone: 1",rows.join("\n"));
        assert_eq!(setup_report_status(&snapshot),"PARTIAL_APK_FAILED");
        let results=setup_apk_results(&snapshot);
        assert_eq!(results.len(),3);
        assert_eq!(results[1]["code"],"INSTALL_FAILED_VERIFICATION_FAILURE");
        assert_eq!(install_error_code("Performing Streamed Install\nadb: Failure [INSTALL_FAILED_VERIFICATION_FAILURE: private]"),"INSTALL_FAILED_VERIFICATION_FAILURE");
        assert!(!format!("{results:?}").contains("private"));
    }
    #[test]fn sdk30_post_notifications_is_unsupported_not_apk_failure(){
        let rows=vec![
            "PASS cd.cc.supra.inventory.beta: versionCode 7".into(),
            "GRANTED • cd.cc.supra.inventory.beta • appop RUN_IN_BACKGROUND • exit 0".into(),
            "UNSUPPORTED_BY_ADB • cd.cc.supra.inventory.beta • android.permission.POST_NOTIFICATIONS • Android SDK 30 < 33".into(),
        ];
        assert_eq!(installation_failures(&rows),(false,false));
        let result=rows.join("\n");
        let snapshot=format!("=== SETUP RESULT ===\n{result}\nSETUP_STATUS: CONFIGURATION_VERIFIED\n=== AFTER SETUP ===\nhome: vn.supra.pdalauncher/.MainActivity\nlauncher_version_code: 408\nauto_time: 1\nauto_time_zone: 1");
        assert_eq!(setup_report_status(&snapshot),"CONFIGURATION_VERIFIED_ENROLLMENT_SEPARATE");
        let install=setup_apk_results(&snapshot);
        assert_eq!(install.len(),1);
        assert_eq!(install[0]["package"],"cd.cc.supra.inventory.beta");
        let permissions=setup_permission_results(&snapshot);
        assert_eq!(permissions.len(),2);
        assert_eq!(permissions[1]["status"],"UNSUPPORTED_BY_ADB");
        assert_eq!(permissions[1]["package"],"cd.cc.supra.inventory.beta");
        assert_eq!(permissions[1]["scope"],"android.permission.POST_NOTIFICATIONS");
    }
    #[test]fn certificate_unpinned_and_pinned_are_reported_without_fabrication(){
        let snapshot="=== SETUP RESULT ===\nCERT_UNPINNED • vn.supra.pdalauncher • signer=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n=== AFTER SETUP ===\n";
        let certs=setup_cert_results(snapshot);
        assert_eq!(certs.len(),1);
        assert_eq!(certs[0]["package"],"vn.supra.pdalauncher");
        assert_eq!(certs[0]["flag"],"CERT_UNPINNED");
        assert_eq!(certs[0]["signer_sha256"],"a".repeat(64));
        assert!(setup_cert_results("=== SETUP RESULT ===\nCERT_UNPINNED • vn.supra.pdalauncher • signer=short\n=== AFTER SETUP ===\n").is_empty());
    }
    #[test]fn newer_installed_apk_retains_version_and_still_applies_policy(){
        let newer:Result<(InstallResult,Option<&'static str>),String>=Ok((InstallResult::Skipped{installed:409},Some("NEWER_VERSION_NO_DOWNGRADE")));
        let identical:Result<(InstallResult,Option<&'static str>),String>=Ok((InstallResult::Skipped{installed:408},Some("IDENTICAL_APK_SHA256")));
        let installed:Result<(InstallResult,Option<&'static str>),String>=Ok((InstallResult::Installed{version:408},None));
        let blocked:Result<(InstallResult,Option<&'static str>),String>=Ok((InstallResult::Blocked{reason:"x".into()},None));
        assert_eq!(permission_apply_mode(&newer,true),PermissionApply::InstalledApk);
        assert_eq!(permission_apply_mode(&newer,false),PermissionApply::None);
        assert_eq!(permission_apply_mode(&identical,true),PermissionApply::SourceApk);
        assert_eq!(permission_apply_mode(&installed,true),PermissionApply::SourceApk);
        assert_eq!(permission_apply_mode(&blocked,true),PermissionApply::None);
    }
    #[test]fn permission_failed_is_reported_separately_from_apk_failure(){
        assert_eq!(setup_completion_status(true,false,true),"PERMISSION_FAILED");
        assert_eq!(setup_completion_status(true,true,true),"PERMISSION_FAILED");
        assert_eq!(setup_completion_status(true,true,false),"PARTIAL_APK_FAILED");
        assert_eq!(setup_completion_status(false,false,false),"BATTERY_UNCONFIRMED");
        assert_eq!(setup_completion_status(true,false,false),"CONFIGURATION_VERIFIED");
        let failed="FAILED • cd.cc.supra.inventory.beta • Thông báo • exit 1 • grant: denied";
        let unsupported="UNSUPPORTED_BY_ADB • cd.cc.supra.inventory.beta • android.permission.POST_NOTIFICATIONS • Android SDK 30 < 33";
        assert!(permission_failure(&[failed.to_owned()]));
        assert!(!permission_failure(&[unsupported.to_owned()]));
        let after="home: vn.supra.pdalauncher/.MainActivity\nlauncher_version_code: 408\nauto_time: 1\nauto_time_zone: 1";
        let snapshot=format!("=== SETUP RESULT ===\n{failed}\nSETUP_STATUS: PERMISSION_FAILED\n=== AFTER SETUP ===\n{after}");
        assert_eq!(setup_report_status(&snapshot),"PERMISSION_FAILED");
        let permissions=setup_permission_results(&snapshot);
        assert_eq!(permissions.len(),1);
        assert_eq!(permissions[0]["status"],"FAILED");
        let unsupported_snapshot=format!("=== SETUP RESULT ===\n{unsupported}\nSETUP_STATUS: CONFIGURATION_VERIFIED\n=== AFTER SETUP ===\n{after}");
        assert_eq!(setup_report_status(&unsupported_snapshot),"CONFIGURATION_VERIFIED_ENROLLMENT_SEPARATE");
    }
    #[test]fn launcher_failed_permission_forces_permission_failed_status(){
        let failed="FAILED • vn.supra.pdalauncher • appop RUN_IN_BACKGROUND • exit 1 • grant: denied".to_owned();
        assert_eq!(configuration_failure_status(&[failed.clone()]),"PERMISSION_FAILED");
        let after="home: vn.supra.pdalauncher/.MainActivity\nlauncher_version_code: 408\nauto_time: 1\nauto_time_zone: 1";
        for status in ["CONFIGURATION_UNCONFIRMED","CONFIGURATION_VERIFIED"]{
            let snapshot=format!("=== SETUP RESULT ===\n{failed}\nSETUP_STATUS: {status}\n=== AFTER SETUP ===\n{after}");
            assert_eq!(setup_report_status(&snapshot),"PERMISSION_FAILED","{status} must not mask a launcher permission failure");
        }
        let unsupported="UNSUPPORTED_BY_ADB • vn.supra.pdalauncher • android.permission.POST_NOTIFICATIONS • Android SDK 30 < 33".to_owned();
        assert_eq!(configuration_failure_status(&[unsupported]),"CONFIGURATION_UNCONFIRMED");
    }
    #[test]fn df_storage_parser_keeps_usage_row_not_header(){
        let df="Filesystem     1K-blocks     Used Available Use% Mounted on\n/dev/block/dm-5  11658712  4567890   7090822  40% /data";
        assert_eq!(df_k_data_line(df).as_deref(),Some("/dev/block/dm-5 11658712 4567890 7090822 40% /data"));
        let state="model: MT90\nstorage: Filesystem     1K-blocks     Used Available Use% Mounted on\n/dev/block/dm-5  11658712  4567890   7090822  40% /data\nbattery: level: 80\n";
        let fields=profile_fields(state);
        assert_eq!(fields.get("storage").map(String::as_str),Some("/dev/block/dm-5 11658712 4567890 7090822 40% /data"));
        assert!(!fields.get("storage").unwrap().starts_with("Filesystem"));
        assert_eq!(fields.get("battery").map(String::as_str),Some("level: 80"));
        assert!(df_k_data_line("Filesystem 1K-blocks Used Available Use% Mounted on").is_none());
    }
    #[test]fn r9_plan_highest_version_launcher_first_and_conflicting_hash(){
        let plan=choose_versions(vec![apk(LAUNCHER,2,1),apk("zzz.business",3,2),apk("aaa.business",4,3),apk("zzz.business",7,4)]).unwrap();
        assert_eq!(plan.iter().map(|a|(a.info.package.as_str(),a.info.version)).collect::<Vec<_>>(),vec![(LAUNCHER,2),("aaa.business",4),("zzz.business",7)]);
        assert!(choose_versions(vec![apk("aaa.business",2,1),apk("aaa.business",2,2)]).is_err());
        assert!(choose_versions(vec![apk("aaa.business",2,1),apk("aaa.business",2,1)]).is_ok());
    }
}

#[cfg(test)]
mod manual_endpoint_tests {
    use super::*;
    fn row(id:u64,connect:&str,pair:&str,code:&str)->ManualRow{
        ManualRow{id,connect:connect.into(),pair:pair.into(),code:Zeroizing::new(code.into())}
    }
    #[test]
    fn manual_ip_port_text_parses_and_validates() {
        assert_eq!(endpoint_text("192.168.1.20:45001").as_deref(),Some("192.168.1.20:45001"));
        assert_eq!(endpoint_text(" [2001:db8::1]:45002 ").as_deref(),Some("[2001:db8::1]:45002"));
        for value in ["phone.local:45001","192.168.1.20:0","192.168.1.20:65536","192.168.1.20","0.0.0.0:45001","192.168.1.20:45001:1"] {
            assert!(endpoint_text(value).is_none(),"{value}");
        }
        assert!(connect_address("192.168.1.20:45001","192.168.1.20:45001").is_none());
    }
    #[test]
    fn manual_rows_keep_stable_ids_and_cap_at_three(){
        let mut panel=Panel::default();
        panel.add_manual_row();panel.add_manual_row();panel.add_manual_row();panel.add_manual_row();
        assert_eq!(panel.manual_rows.iter().map(|row|row.id).collect::<Vec<_>>(),vec![0,1,2]);
        panel.manual_target=1;panel.remove_manual_row(0);
        assert_eq!(panel.manual_rows.iter().map(|row|row.id).collect::<Vec<_>>(),vec![1,2]);
        assert_eq!(panel.manual_target,1);
        panel.remove_manual_row(1);
        assert_eq!(panel.manual_rows.iter().map(|row|row.id).collect::<Vec<_>>(),vec![2]);
        assert_eq!(panel.manual_target,2);
        panel.remove_manual_row(2);
        assert_eq!(panel.manual_rows.iter().map(|row|row.id).collect::<Vec<_>>(),vec![3]);
        assert_eq!(panel.manual_target,3);
        panel.add_manual_row();
        assert_eq!(panel.manual_rows.iter().map(|row|row.id).collect::<Vec<_>>(),vec![3,4]);
    }
    #[test]
    fn manual_plan_requires_connect_valid_pair_code_and_distinct_port(){
        assert!(manual_devices(&[]).is_err());
        assert!(manual_devices(&[row(1,"192.168.1.20:45001","","")]).is_ok());
        let devices=manual_devices(&[
            row(7,"192.168.1.20:45001","192.168.1.20:37000","123456"),
            row(8,"","",""),
            row(9,"192.168.1.21:45001","",""),
        ]).unwrap();
        assert_eq!(devices.len(),2);assert_eq!(devices[0].id,7);assert_eq!(devices[1].id,9);
        assert_eq!(devices[0].pair.as_ref().unwrap().0,"192.168.1.20:37000");
        assert!(manual_devices(&[row(1,"192.168.1.20:45001","192.168.1.20:37000","12345")]).is_err());
        assert!(manual_devices(&[row(1,"192.168.1.20:37000","192.168.1.20:37000","123456")]).is_err());
        assert!(manual_devices(&[row(1,"192.168.1.20:45001","","123456")]).is_err());
        assert!(manual_devices(&[row(1,"","192.168.1.20:37000","123456")]).is_err());
    }
    fn device(id:u64,connect:&str,pair:Option<(&str,&str)>)->ManualDevice{
        ManualDevice{id,label:format!("Hàng {id}"),connect:connect.into(),pair:pair.map(|(address,code)|(address.into(),Zeroizing::new(code.into())))}
    }
    #[test]
    fn manual_run_pairs_every_row_before_connecting_and_isolates_pair_failure(){
        let devices=vec![
            device(1,"192.168.1.20:45001",Some(("192.168.1.20:37000","111111"))),
            device(2,"192.168.1.21:45001",Some(("192.168.1.21:37000","222222"))),
            device(3,"192.168.1.22:45001",None),
        ];
        let events=std::cell::RefCell::new(Vec::new());
        let outcomes=run_manual_devices(devices,
            |address,_code|{events.borrow_mut().push(format!("P:{address}"));if address=="192.168.1.21:37000"{Err("pair failed".into())}else{Ok(())}},
            |address|{events.borrow_mut().push(format!("C:{address}"));Ok(())});
        assert_eq!(events.into_inner(),vec!["P:192.168.1.20:37000","P:192.168.1.21:37000","C:192.168.1.20:45001","C:192.168.1.22:45001"]);
        assert!(outcomes[0].pair_result.as_ref().unwrap().is_ok());assert!(outcomes[0].connect_result.as_ref().unwrap().is_ok());
        assert!(outcomes[1].pair_result.as_ref().unwrap().is_err());assert!(outcomes[1].connect_result.is_none());
        assert!(outcomes[2].pair_result.is_none());assert!(outcomes[2].connect_result.as_ref().unwrap().is_ok());
        let failed=manual_outcome_line(&outcomes[1]);
        assert!(failed.contains("Ghép nối: LỖI"));assert!(failed.contains("Kết nối: BỎ QUA"));
        assert!(!failed.contains("222222"));
    }
    #[test]
    fn manual_run_connect_failure_does_not_hide_other_row_success(){
        let devices=vec![device(4,"192.168.1.30:45001",Some(("192.168.1.30:37000","333333"))),device(5,"192.168.1.31:45001",Some(("192.168.1.31:37000","444444")))];
        let outcomes=run_manual_devices(devices,
            |_,_|Ok(()),
            |address|if address=="192.168.1.30:45001"{Err("connect failed".into())}else{Ok(())});
        assert!(outcomes[0].connect_result.as_ref().unwrap().is_err());
        assert!(outcomes[1].connect_result.as_ref().unwrap().is_ok());
    }
}
