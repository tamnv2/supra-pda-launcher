//! Official public releases only. No credentials, no field-test artifacts, no downgrade.
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::{io::Read,path::{Path,PathBuf},time::Duration};
const API:&str="https://api.github.com/repos/tamnv2/supra-pda-launcher/releases?per_page=100";
const ROOT:&str="https://github.com/tamnv2/supra-pda-launcher/releases/download/";
const MAX_EXE:u64=256*1024*1024;
#[derive(Clone,Debug)]
pub struct Candidate{pub version:String,pub url:String,pub sha256:String,pub size:u64}
fn version(s:&str)->Option<[u32;3]>{
    let v:Vec<_>=s.split('.').map(|p|if p.is_empty()||(p.len()>1&&p.starts_with('0'))||!p.bytes().all(|c|c.is_ascii_digit()){None}else{p.parse::<u32>().ok()}).collect::<Option<_>>()?;
    v.try_into().ok()
}
fn valid_hash(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn client()->Result<reqwest::blocking::Client,String>{
    reqwest::blocking::Client::builder().user_agent("SUPRA-PDA-Manager-OTA")
        .connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(180))
        .redirect(reqwest::redirect::Policy::custom(|a|{
            if a.previous().len()>=5||a.url().scheme()!="https"{return a.stop()}
            match a.url().host_str(){Some("github.com"|"api.github.com"|"release-assets.githubusercontent.com"|"objects.githubusercontent.com")=>a.follow(),_=>a.stop()}
        })).build().map_err(|e|e.to_string())
}
fn read(c:&reqwest::blocking::Client,url:&str,limit:u64)->Result<Vec<u8>,String>{
    let r=c.get(url).send().and_then(|r|r.error_for_status()).map_err(|e|e.to_string())?;
    if r.status()!=reqwest::StatusCode::OK||r.content_length().is_some_and(|n|n>limit){return Err("OTA response rejected".into())}
    let mut bytes=Vec::new();r.take(limit+1).read_to_end(&mut bytes).map_err(|e|e.to_string())?;
    if bytes.len() as u64>limit{return Err("OTA response too large".into())}Ok(bytes)
}
fn official_tag(r:&Value)->Option<&str>{
    if r["draft"].as_bool()!=Some(false)||r["prerelease"].as_bool()!=Some(false){return None}
    let tag=r["tag_name"].as_str()?;version(tag.strip_prefix('v')?)?;
    Some(tag)
}
fn asset<'a>(r:&'a Value,tag:&str,name:&str)->Option<&'a Value>{
    let url=format!("{ROOT}{tag}/{name}");
    let mut a=r["assets"].as_array()?.iter().filter(|v|v["name"].as_str()==Some(name)&&v["browser_download_url"].as_str()==Some(url.as_str())&&v["state"].as_str()==Some("uploaded"));
    let first=a.next()?;if a.next().is_some(){return None}Some(first)
}
fn candidate(r:&Value,m:&Value,current:&str)->Option<Candidate>{
    let tag=official_tag(r)?;
    asset(r,tag,"launcher-rollout-receipt.json")?;
    asset(r,tag,"manager-ota.json")?;
    if m["schema"].as_str()!=Some("supra.manager.ota.v1")||m["release_tag"].as_str()!=Some(tag){return None}
    let v=m["version"].as_str()?;if version(v)?<=version(current)?{return None}
    let name=format!("SUPRA-PDA-Manager-v{v}.exe");
    if m["asset"].as_str()!=Some(name.as_str()){return None}
    let a=asset(r,tag,&name)?;
    let hash=m["sha256"].as_str()?;let size=m["size"].as_u64()?;
    if !valid_hash(hash)||size==0||size>MAX_EXE||a["size"].as_u64()!=Some(size){return None}
    if let Some(digest)=a["digest"].as_str(){if digest!=format!("sha256:{hash}"){return None}}
    Some(Candidate{version:v.into(),url:a["browser_download_url"].as_str()?.into(),sha256:hash.into(),size})
}
pub fn check()->Result<Option<Candidate>,String>{
    let c=client()?;let mut best:Option<Candidate>=None;
    // The official Launcher release intentionally uses --latest=false, so do not use /latest.
    let raw=read(&c,API,8*1024*1024)?;
    let releases:Value=serde_json::from_slice(&raw).map_err(|e|e.to_string())?;
    for r in releases.as_array().ok_or("Invalid release list")?{
        let Some(tag)=official_tag(r)else{continue};
        if asset(r,tag,"launcher-rollout-receipt.json").is_none()||asset(r,tag,"manager-ota.json").is_none(){continue}
        let receipt:Value=serde_json::from_slice(&read(&c,&format!("{ROOT}{tag}/launcher-rollout-receipt.json"),64*1024)?).map_err(|e|e.to_string())?;
        if receipt["schema"].as_str()!=Some("supra.launcher.owner_receipt.v1")||receipt["approved_by"].as_str()!=Some("tamnv2")||receipt["version"].as_str()!=tag.strip_prefix('v'){continue}
        let manifest:Value=serde_json::from_slice(&read(&c,&format!("{ROOT}{tag}/manager-ota.json"),64*1024)?).map_err(|e|e.to_string())?;
        if let Some(v)=candidate(r,&manifest,env!("CARGO_PKG_VERSION")){
            if best.as_ref().map_or(true,|b|version(&v.version)>version(&b.version)){best=Some(v)}
        }
    }Ok(best)
}
fn launcher_release_eligible(v:&[u32],required:bool,field:&str)->bool{
    if required&&(v==[0,4,9].as_slice()||v==[0,4,10].as_slice()||field!="FIELD_PASS"){return false}
    true
}
/// Explicit Setup CMD action, not a Launcher OTA channel change. Only a public
/// ALL release (OPTIONAL, or REQUIRED with FIELD_PASS) and a matching receipt/checksum is eligible.
pub fn official_launcher_apk()->Result<(Vec<u8>,u64,String),String>{
    let c=client()?;
    let releases:Value=serde_json::from_slice(&read(&c,API,8*1024*1024)?).map_err(|e|e.to_string())?;
    let mut candidates=releases.as_array().ok_or("Invalid release list")?.iter().filter_map(|r|{
        let tag=official_tag(r)?;
        let v=version(tag.strip_prefix('v')?)?;
        if v[1]>99||v[2]>99{return None}
        let code=u64::from(v[0])*10000+u64::from(v[1])*100+u64::from(v[2]);
        if code==0||code>i32::MAX as u64{return None}
        asset(r,tag,"launcher-rollout-receipt.json")?;
        Some((v,code,tag,r))
    }).collect::<Vec<_>>();
    candidates.sort_by(|a,b|b.0.cmp(&a.0));
    for (v,code,tag,r) in candidates{
        let receipt:Value=serde_json::from_slice(&read(&c,&format!("{ROOT}{tag}/launcher-rollout-receipt.json"),64*1024)?).map_err(|e|e.to_string())?;
        if receipt["schema"].as_str()!=Some("supra.launcher.owner_receipt.v1")||receipt["approved_by"].as_str()!=Some("tamnv2")||receipt["version"].as_str()!=tag.strip_prefix('v')||receipt["version_code"].as_u64()!=Some(code){return Err("Biên nhận phát hành Launcher không hợp lệ".into())}
        let required=receipt["required"].as_bool().unwrap_or(false);
        let field=receipt["field_status"].as_str().unwrap_or("");
        if receipt["scope"].as_str()!=Some("ALL")||!matches!(field,"FIELD_PASS"|"FIELD_PENDING")||!launcher_release_eligible(&v,required,field){continue}
        let name=format!("SUPRA-PDA-Launcher-{tag}.apk");
        let apk=asset(r,tag,&name).ok_or("Thiếu APK phát hành")?;
        let checksum=format!("{name}.sha256");
        asset(r,tag,&checksum).ok_or("Thiếu checksum phát hành")?;
        let hash=receipt["sha256"].as_str().filter(|h|valid_hash(h)).ok_or("SHA256 biên nhận không hợp lệ")?;
        let size=apk["size"].as_u64().filter(|n|*n>0&&*n<=128*1024*1024).ok_or("Kích thước APK không hợp lệ")?;
        if apk["digest"].as_str().is_some_and(|d|d!=format!("sha256:{hash}")){return Err("SHA256 asset khác biên nhận".into())}
        let checksum_bytes=read(&c,&format!("{ROOT}{tag}/{checksum}"),4096)?;
        let checksum_text=std::str::from_utf8(&checksum_bytes).map_err(|e|e.to_string())?;
        let mut parts=checksum_text.split_whitespace();
        if parts.next()!=Some(hash)||parts.next().map(|p|p.trim_start_matches('*').rsplit('/').next().unwrap_or(""))!=Some(name.as_str())||parts.next().is_some(){return Err("File checksum khác biên nhận".into())}
        let bytes=read(&c,&format!("{ROOT}{tag}/{name}"),size)?;
        if bytes.len() as u64!=size||format!("{:x}",Sha256::digest(&bytes))!=hash{return Err("SHA256/kích thước APK sai".into())}
        return Ok((bytes,code,hash.to_owned()))
    }
    Err("Không có phát hành Launcher ALL / OPTIONAL hoặc REQUIRED đủ FIELD_PASS có biên nhận hợp lệ".into())
}

fn hash_file(path:&Path)->Result<String,String>{
    let mut f=std::fs::File::open(path).map_err(|e|e.to_string())?;let mut h=Sha256::new();let mut buf=[0;65536];
    loop{let n=f.read(&mut buf).map_err(|e|e.to_string())?;if n==0{break}h.update(&buf[..n]);}Ok(format!("{:x}",h.finalize()))
}
#[cfg(windows)]
pub fn download(v:&Candidate)->Result<PathBuf,String>{
    use std::io::Write;
    let target=std::env::current_exe().map_err(|e|e.to_string())?;
    let staged=target.with_extension("ota-stage.exe");
    let partial=target.with_extension("ota-part");
    let result=(||{
        if staged.exists(){std::fs::remove_file(&staged).map_err(|e|e.to_string())?;}
        let mut output=std::fs::OpenOptions::new().write(true).create_new(true).open(&partial).map_err(|e|e.to_string())?;
        let c=client()?;let mut r=c.get(&v.url).send().and_then(|r|r.error_for_status()).map_err(|e|e.to_string())?;
        if r.status()!=reqwest::StatusCode::OK||r.content_length().is_some_and(|n|n!=v.size){return Err("OTA size mismatch".into())}
        let mut bytes=0u64;let mut h=Sha256::new();let mut buf=[0;65536];
        loop{let n=r.read(&mut buf).map_err(|e|e.to_string())?;if n==0{break}bytes+=n as u64;if bytes>v.size{return Err("OTA size overflow".into())}h.update(&buf[..n]);output.write_all(&buf[..n]).map_err(|e|e.to_string())?;}
        if bytes!=v.size||format!("{:x}",h.finalize())!=v.sha256{return Err("OTA SHA-256 / size mismatch".into())}
        output.sync_all().map_err(|e|e.to_string())?;drop(output);
        std::fs::rename(&partial,&staged).map_err(|e|e.to_string())?;
        let test=std::process::Command::new(&staged).arg("--self-test").status().map_err(|e|e.to_string())?;
        if !test.success(){return Err("New Manager self-test failed".into())}
        Ok(staged.clone())
    })();
    if result.is_err(){let _=std::fs::remove_file(partial);let _=std::fs::remove_file(staged);}
    result
}
#[cfg(windows)]
pub fn start_apply(staged:&Path,v:&Candidate)->Result<(),String>{
    let target=std::env::current_exe().map_err(|e|e.to_string())?;
    if staged!=target.with_extension("ota-stage.exe")||hash_file(staged)?!=v.sha256{return Err("Staged OTA identity mismatch".into())}
    use windows_sys::Win32::{Foundation::CloseHandle,System::Threading::{CreateEventW,WaitForSingleObject}};
    let name=format!("Local\\SUPRA_MANAGER_OTA_{}",uuid::Uuid::new_v4().simple());
    let wide:Vec<u16>=name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe{
        let event=CreateEventW(std::ptr::null(),1,0,wide.as_ptr());
        if event.is_null(){return Err("Cannot prepare OTA handoff".into())}
        let child=std::process::Command::new(staged).arg("--apply-manager-ota").arg(&target).arg(std::process::id().to_string()).arg(&v.sha256).arg(&name).spawn();
        let mut child=match child{Ok(c)=>c,Err(e)=>{CloseHandle(event);return Err(e.to_string())}};
        let result=WaitForSingleObject(event,5000);CloseHandle(event);
        if result!=0{let _=child.kill();let _=child.wait();return Err("OTA helper did not acknowledge; Manager remains open".into())}
    }
    Ok(())
}
#[cfg(windows)]
pub fn apply(args:&[std::ffi::OsString])->Result<(),String>{
    use windows_sys::Win32::{Foundation::CloseHandle,System::Threading::{OpenProcess,WaitForSingleObject,OpenEventW,SetEvent}};
    if args.len()!=6{return Err("Invalid OTA helper arguments".into())}
    let target=PathBuf::from(&args[2]);let pid=args[3].to_str().and_then(|s|s.parse::<u32>().ok()).filter(|p|*p>0).ok_or("Invalid old process")?;
    let expected=args[4].to_str().filter(|s|valid_hash(s)).ok_or("Invalid OTA hash")?;
    let staged=std::env::current_exe().map_err(|e|e.to_string())?;
    if !target.is_absolute()||target.extension().and_then(|s|s.to_str()).map(|s|s.to_ascii_lowercase()).as_deref()!=Some("exe")||staged!=target.with_extension("ota-stage.exe")||hash_file(&staged)?!=expected{return Err("OTA helper target rejected".into())}
    // Wait for the exact original process; never kill Manager or bypass its mutex.
    let handoff=args[5].to_str().filter(|s|s.strip_prefix("Local\\SUPRA_MANAGER_OTA_").is_some_and(|x|x.len()==32&&x.bytes().all(|b|b.is_ascii_hexdigit()))).ok_or("Invalid OTA handoff")?;
    let wide:Vec<u16>=handoff.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe{let h=OpenProcess(0x00100000,0,pid);if h.is_null(){return Err("Cannot confirm old Manager process".into())}
        let event=OpenEventW(0x0002,0,wide.as_ptr());
        if event.is_null(){CloseHandle(h);return Err("OTA handoff unavailable".into())}
        let ready=SetEvent(event);CloseHandle(event);if ready==0{CloseHandle(h);return Err("OTA handoff failed".into())}
        let result=WaitForSingleObject(h,60_000);CloseHandle(h);if result!=0{return Err("Old Manager did not exit; update cancelled".into())}}
    let backup=target.with_extension(format!("ota-backup-{pid}.exe"));
    let next=target.with_extension("ota-next.exe");
    if backup.exists()||next.exists(){return Err("Previous OTA backup/staging conflict".into())}
    std::fs::copy(&staged,&next).map_err(|e|e.to_string())?;
    if hash_file(&next)?!=expected{let _=std::fs::remove_file(&next);return Err("OTA copy hash mismatch".into())}
    std::fs::rename(&target,&backup).map_err(|e|e.to_string())?;
    if let Err(e)=std::fs::rename(&next,&target){let _=std::fs::rename(&backup,&target);return Err(format!("OTA replace failed: {e}"))}
    if let Err(e)=std::process::Command::new(&target).spawn(){
        let _=std::fs::remove_file(&target);let _=std::fs::rename(&backup,&target);let _=std::process::Command::new(&target).spawn();
        return Err(format!("OTA launch failed: {e}"))
    }
    Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    fn fixture()->(Value,Value){
        let tag="v0.4.6";let name="SUPRA-PDA-Manager-v1.0.6.exe";let hash="a".repeat(64);
        let a=|n:&str,size:u64|serde_json::json!({"name":n,"size":size,"state":"uploaded","browser_download_url":format!("{ROOT}{tag}/{n}")});
        (serde_json::json!({"tag_name":tag,"draft":false,"prerelease":false,"assets":[a(name,100),a("manager-ota.json",100),a("launcher-rollout-receipt.json",100)]}),serde_json::json!({"schema":"supra.manager.ota.v1","release_tag":tag,"version":"1.0.6","asset":name,"sha256":hash,"size":100}))
    }
    #[test]fn only_public_newer_exact_asset(){let(mut r,mut m)=fixture();assert!(candidate(&r,&m,"1.0.5").is_some());assert!(candidate(&r,&m,"1.0.6").is_none());assert!(candidate(&r,&m,"1.1.0").is_none());r["prerelease"]=Value::Bool(true);assert!(candidate(&r,&m,"1.0.5").is_none());r["prerelease"]=Value::Bool(false);r["draft"]=Value::Bool(true);assert!(candidate(&r,&m,"1.0.5").is_none());r["draft"]=Value::Bool(false);m["asset"]=Value::String("other.exe".into());assert!(candidate(&r,&m,"1.0.5").is_none());}
    #[test]fn reject_bad_size_hash_and_tag(){let(mut r,mut m)=fixture();m["sha256"]=Value::String("bad".into());assert!(candidate(&r,&m,"1.0.5").is_none());let(_,mut m)=fixture();m["size"]=Value::from(99);assert!(candidate(&r,&m,"1.0.5").is_none());let(_,m)=fixture();r["tag_name"]=Value::String("v0.4.6-field-test".into());assert!(candidate(&r,&m,"1.0.5").is_none());}
    #[test]fn required_launcher_accepts_only_field_pass_and_never_legacy(){assert!(launcher_release_eligible(&[0,4,11],true,"FIELD_PASS"));assert!(!launcher_release_eligible(&[0,4,11],true,"FIELD_PENDING"));assert!(!launcher_release_eligible(&[0,4,9],true,"FIELD_PASS"));assert!(!launcher_release_eligible(&[0,4,10],true,"FIELD_PASS"));assert!(launcher_release_eligible(&[0,4,9],false,"FIELD_PENDING"));}
}
