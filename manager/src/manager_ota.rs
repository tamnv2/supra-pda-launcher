//! Official public releases only. No credentials, no field-test artifacts, no downgrade.
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::{io::Read,path::{Path,PathBuf},time::Duration};
const API_BASE:&str="https://api.github.com/repos/tamnv2/supra-pda-launcher/releases?per_page=100";
const ROOT:&str="https://github.com/tamnv2/supra-pda-launcher/releases/download/";
const MAX_EXE:u64=256*1024*1024;
const MAX_RELEASE_PAGES:usize=10;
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
fn manager_only_tag(r:&Value)->Option<&str>{
    if r["draft"].as_bool()!=Some(false)||r["prerelease"].as_bool()!=Some(false){return None}
    let tag=r["tag_name"].as_str()?;version(tag.strip_prefix("manager-v")?)?;
    Some(tag)
}
fn parse_checksum_line(text:&str,expected_hash:&str,expected_name:&str)->bool{
    let mut parts=text.split_whitespace();
    parts.next()==Some(expected_hash)
        &&parts.next().map(|p|p.trim_start_matches('*').rsplit('/').next().unwrap_or(""))==Some(expected_name)
        &&parts.next().is_none()
}
fn asset<'a>(r:&'a Value,tag:&str,name:&str)->Option<&'a Value>{
    let url=format!("{ROOT}{tag}/{name}");
    let mut a=r["assets"].as_array()?.iter().filter(|v|v["name"].as_str()==Some(name)&&v["browser_download_url"].as_str()==Some(url.as_str())&&v["state"].as_str()==Some("uploaded"));
    let first=a.next()?;if a.next().is_some(){return None}Some(first)
}
fn candidate_for_channel(r:&Value,m:&Value,current:&str,manager_only:bool)->Option<Candidate>{
    let tag=if manager_only{manager_only_tag(r)?}else{official_tag(r)?};
    if !manager_only{
        asset(r,tag,"launcher-rollout-receipt.json")?;
    }
    asset(r,tag,"manager-ota.json")?;
    if m["schema"].as_str()!=Some("supra.manager.ota.v1")||m["release_tag"].as_str()!=Some(tag){return None}
    let v=m["version"].as_str()?;
    if manager_only&&tag!=format!("manager-v{v}"){return None}
    if version(v)?<=version(current)?{return None}
    let name=format!("SUPRA-PDA-Manager-v{v}.exe");
    if m["asset"].as_str()!=Some(name.as_str()){return None}
    if manager_only{
        asset(r,tag,&format!("{name}.sha256"))?;
    }
    let a=asset(r,tag,&name)?;
    let hash=m["sha256"].as_str()?;let size=m["size"].as_u64()?;
    if !valid_hash(hash)||size==0||size>MAX_EXE||a["size"].as_u64()!=Some(size){return None}
    if let Some(digest)=a["digest"].as_str(){if digest!=format!("sha256:{hash}"){return None}}
    Some(Candidate{version:v.into(),url:a["browser_download_url"].as_str()?.into(),sha256:hash.into(),size})
}
#[cfg(test)]
fn candidate(r:&Value,m:&Value,current:&str)->Option<Candidate>{
    candidate_for_channel(r,m,current,false)
}
fn check_with<F>(current:&str,mut fetch:F)->Result<Option<Candidate>,String>
where F:FnMut(&str,u64)->Result<Vec<u8>,String>{
    use std::collections::BTreeMap;
    // The official Launcher & Manager-only releases intentionally use --latest=false, so paginate /releases.
    let mut by_ver:BTreeMap<[u32;3],Option<Candidate>>=BTreeMap::new();
    for page in 1..=MAX_RELEASE_PAGES{
        let raw=fetch(&format!("{API_BASE}&page={page}"),8*1024*1024)?;
        let releases:Value=serde_json::from_slice(&raw).map_err(|e|e.to_string())?;
        let arr=releases.as_array().ok_or("Invalid release list")?;
        for r in arr{
            let cand=if let Some(tag)=official_tag(r){
                if asset(r,tag,"launcher-rollout-receipt.json").is_none()||asset(r,tag,"manager-ota.json").is_none(){continue}
                let Ok(receipt_bytes)=fetch(&format!("{ROOT}{tag}/launcher-rollout-receipt.json"),64*1024) else{continue};
                let Ok(receipt)=serde_json::from_slice::<Value>(&receipt_bytes) else{continue};
                if receipt["schema"].as_str()!=Some("supra.launcher.owner_receipt.v1")||receipt["approved_by"].as_str()!=Some("tamnv2")||receipt["version"].as_str()!=tag.strip_prefix('v'){continue}
                let Ok(manifest_bytes)=fetch(&format!("{ROOT}{tag}/manager-ota.json"),64*1024) else{continue};
                let Ok(manifest)=serde_json::from_slice::<Value>(&manifest_bytes) else{continue};
                candidate_for_channel(r,&manifest,current,false)
            }else if let Some(tag)=manager_only_tag(r){
                if asset(r,tag,"manager-ota.json").is_none(){continue}
                let Ok(manifest_bytes)=fetch(&format!("{ROOT}{tag}/manager-ota.json"),64*1024) else{continue};
                let Ok(manifest)=serde_json::from_slice::<Value>(&manifest_bytes) else{continue};
                let Some(c)=candidate_for_channel(r,&manifest,current,true) else{continue};
                let name=format!("SUPRA-PDA-Manager-v{}.exe",c.version);
                let Ok(chk_bytes)=fetch(&format!("{ROOT}{tag}/{name}.sha256"),4096) else{continue};
                let Ok(chk_text)=std::str::from_utf8(&chk_bytes) else{continue};
                if !parse_checksum_line(chk_text,&c.sha256,&name){continue}
                Some(c)
            }else{
                None
            };
            if let Some(c)=cand{
                if let Some(v)=version(&c.version){
                    match by_ver.get(&v){
                        None=>{by_ver.insert(v,Some(c));}
                        Some(Some(existing)) if existing.sha256==c.sha256&&existing.size==c.size=>{}
                        _=>{by_ver.insert(v,None);} // conflicting duplicate version: reject safely
                    }
                }
            }
        }
        if arr.len()<100{break}
    }
    Ok(by_ver.into_iter().rev().find_map(|(_,v)|v))
}
pub fn check()->Result<Option<Candidate>,String>{
    let c=client()?;
    check_with(env!("CARGO_PKG_VERSION"),|url,limit|read(&c,url,limit))
}
/// FIELD_PASS = Owner accepted before release. FIELD_PENDING_OWNER = Owner
/// authorized publishing and accepts on real hardware afterwards (D173-E564);
/// it is the only pending state that may carry required=true.
fn field_status_permits_required(field:&str)->bool{matches!(field,"FIELD_PASS"|"FIELD_PENDING_OWNER")}
fn launcher_release_eligible(v:&[u32],required:bool,field:&str)->bool{
    if required&&(v==[0,4,9].as_slice()||v==[0,4,10].as_slice()||!field_status_permits_required(field)){return false}
    true
}
/// Explicit Setup CMD action, not a Launcher OTA channel change. Only a public
/// ALL release (OPTIONAL, or REQUIRED with FIELD_PASS or FIELD_PENDING_OWNER) and a matching receipt/checksum is eligible.
pub fn official_launcher_apk()->Result<(Vec<u8>,u64,String),String>{
    let c=client()?;
    let releases:Value=serde_json::from_slice(&read(&c,API_BASE,8*1024*1024)?).map_err(|e|e.to_string())?;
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
        if receipt["scope"].as_str()!=Some("ALL")||!matches!(field,"FIELD_PASS"|"FIELD_PENDING"|"FIELD_PENDING_OWNER")||!launcher_release_eligible(&v,required,field){continue}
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
    Err("Không có phát hành Launcher ALL / OPTIONAL hoặc REQUIRED có biên nhận FIELD_PASS/FIELD_PENDING_OWNER hợp lệ".into())
}

fn hash_file(path:&Path)->Result<String,String>{
    let mut f=std::fs::File::open(path).map_err(|e|e.to_string())?;let mut h=Sha256::new();let mut buf=[0;65536];
    loop{let n=f.read(&mut buf).map_err(|e|e.to_string())?;if n==0{break}h.update(&buf[..n]);}Ok(format!("{:x}",h.finalize()))
}
fn stage_from_reader<R:Read>(mut reader:R,expected_size:u64,expected_hash:&str,partial:&Path,staged:&Path)->Result<(),String>{
    use std::io::Write;
    if staged.exists(){std::fs::remove_file(staged).map_err(|e|e.to_string())?;}
    if partial.exists(){let _=std::fs::remove_file(partial);}
    let mut output=std::fs::OpenOptions::new().write(true).create_new(true).open(partial).map_err(|e|e.to_string())?;
    let mut bytes=0u64;let mut h=Sha256::new();let mut buf=[0;65536];
    loop{
        let n=reader.read(&mut buf).map_err(|e|e.to_string())?;
        if n==0{break}
        bytes+=n as u64;
        if bytes>expected_size{return Err("OTA size overflow".into())}
        h.update(&buf[..n]);
        output.write_all(&buf[..n]).map_err(|e|e.to_string())?;
    }
    if bytes!=expected_size||format!("{:x}",h.finalize())!=expected_hash{return Err("OTA SHA-256 / size mismatch".into())}
    output.sync_all().map_err(|e|e.to_string())?;drop(output);
    std::fs::rename(partial,staged).map_err(|e|e.to_string())?;
    Ok(())
}
#[cfg(windows)]
pub fn download(v:&Candidate)->Result<PathBuf,String>{
    let target=std::env::current_exe().map_err(|e|e.to_string())?;
    let staged=target.with_extension("ota-stage.exe");
    let partial=target.with_extension("ota-part");
    let result=(||{
        let c=client()?;let r=c.get(&v.url).send().and_then(|r|r.error_for_status()).map_err(|e|e.to_string())?;
        if r.status()!=reqwest::StatusCode::OK||r.content_length().is_some_and(|n|n!=v.size){return Err("OTA size mismatch".into())}
        stage_from_reader(r,v.size,&v.sha256,&partial,&staged)?;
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
    #[test]fn required_launcher_accepts_only_acceptance_states_and_never_legacy(){assert!(launcher_release_eligible(&[0,4,11],true,"FIELD_PASS"));assert!(launcher_release_eligible(&[0,4,24],true,"FIELD_PENDING_OWNER"));assert!(!launcher_release_eligible(&[0,4,11],true,"FIELD_PENDING"));assert!(!launcher_release_eligible(&[0,4,11],true,""));assert!(!launcher_release_eligible(&[0,4,9],true,"FIELD_PASS"));assert!(!launcher_release_eligible(&[0,4,10],true,"FIELD_PENDING_OWNER"));assert!(launcher_release_eligible(&[0,4,9],false,"FIELD_PENDING_OWNER"));assert!(launcher_release_eligible(&[0,4,9],false,"FIELD_PENDING"));}
    #[test]fn manager_only_ota_channel_and_isolation(){
        let tag="manager-v1.0.24";
        let name="SUPRA-PDA-Manager-v1.0.24.exe";
        let exe_bytes=b"simulated-manager-1024-payload";
        let hash=format!("{:x}",Sha256::digest(exe_bytes));
        let size=exe_bytes.len() as u64;
        let a=|t:&str,n:&str,sz:u64,dg:Option<&str>|{
            let mut obj=serde_json::json!({"name":n,"size":sz,"state":"uploaded","browser_download_url":format!("{ROOT}{t}/{n}")});
            if let Some(d)=dg{obj["digest"]=Value::String(d.into());}
            obj
        };
        let rel_1024=serde_json::json!({
            "tag_name":tag,"draft":false,"prerelease":false,
            "assets":[
                a(tag,name,size,Some(&format!("sha256:{hash}"))),
                a(tag,&format!("{name}.sha256"),96,None),
                a(tag,"manager-ota.json",200,None)
            ]
        });
        let manifest_1024=serde_json::json!({
            "schema":"supra.manager.ota.v1","release_tag":tag,"version":"1.0.24","asset":name,"sha256":hash,"size":size
        });
        // Official APK tag MUST NEVER accept manager-v* tags
        assert!(official_tag(&rel_1024).is_none());
        assert_eq!(manager_only_tag(&rel_1024),Some(tag));
        // Legacy 1.0.22 combined-only candidate MUST NOT see manager-v* tag
        assert!(candidate(&rel_1024,&manifest_1024,"1.0.22").is_none());
        // 1.0.23 discovers 1.0.24 via manager-only channel without APK receipt; 1.0.24 does not reinstall itself
        assert!(candidate_for_channel(&rel_1024,&manifest_1024,"1.0.23",true).is_some());
        assert!(candidate_for_channel(&rel_1024,&manifest_1024,"1.0.24",true).is_none());
        assert!(candidate_for_channel(&rel_1024,&manifest_1024,"1.0.25",true).is_none());

        // Pagination + broken release resilience + combined channel coexistence
        let rel_1023=serde_json::json!({
            "tag_name":"manager-v1.0.23","draft":false,"prerelease":false,
            "assets":[
                a("manager-v1.0.23","SUPRA-PDA-Manager-v1.0.23.exe",size,None),
                a("manager-v1.0.23","SUPRA-PDA-Manager-v1.0.23.exe.sha256",96,None),
                a("manager-v1.0.23","manager-ota.json",200,None)
            ]
        });
        let rel_bad_json=serde_json::json!({
            "tag_name":"manager-v1.0.99","draft":false,"prerelease":false,
            "assets":[
                a("manager-v1.0.99","SUPRA-PDA-Manager-v1.0.99.exe",size,None),
                a("manager-v1.0.99","SUPRA-PDA-Manager-v1.0.99.exe.sha256",96,None),
                a("manager-v1.0.99","manager-ota.json",200,None)
            ]
        });
        let mut page1=vec![rel_1023,rel_bad_json];
        for i in 0..98{page1.push(serde_json::json!({"tag_name":format!("junk-{i}"),"draft":false,"prerelease":false,"assets":[]}));}
        let page2=vec![rel_1024.clone()];
        let fetch=|url:&str,_limit:u64|->Result<Vec<u8>,String>{
            if url.ends_with("&page=1"){return Ok(serde_json::to_vec(&page1).unwrap());}
            if url.ends_with("&page=2"){return Ok(serde_json::to_vec(&page2).unwrap());}
            if url.ends_with("manager-v1.0.99/manager-ota.json"){return Ok(b"{broken-json".to_vec());}
            if url.ends_with("manager-v1.0.23/manager-ota.json"){
                return Ok(serde_json::to_vec(&serde_json::json!({"schema":"supra.manager.ota.v1","release_tag":"manager-v1.0.23","version":"1.0.23","asset":"SUPRA-PDA-Manager-v1.0.23.exe","sha256":hash,"size":size})).unwrap());
            }
            if url.ends_with("manager-v1.0.23/SUPRA-PDA-Manager-v1.0.23.exe.sha256"){
                return Ok(format!("{hash}  SUPRA-PDA-Manager-v1.0.23.exe\n").into_bytes());
            }
            if url.ends_with("manager-v1.0.24/manager-ota.json"){return Ok(serde_json::to_vec(&manifest_1024).unwrap());}
            if url.ends_with(&format!("{tag}/{name}.sha256")){return Ok(format!("{hash}  {name}\n").into_bytes());}
            Err(format!("unexpected url: {url}"))
        };
        // Current 1.0.23 finds simulated 1.0.24 across page 2 despite broken 1.0.99 on page 1
        let found=check_with("1.0.23",fetch).unwrap().expect("expected 1.0.24");
        assert_eq!(found.version,"1.0.24");
        assert_eq!(found.sha256,hash);
        // Current 1.0.24 does NOT reinstall
        assert!(check_with("1.0.24",fetch).unwrap().is_none());

        // Stage via production stage_from_reader: valid payload succeeds, truncated payload fails and cleans up
        let tmp=std::env::temp_dir().join(format!("spm_ota_test_{}",std::process::id()));
        let _=std::fs::create_dir_all(&tmp);
        let partial=tmp.join("test.ota-part");
        let staged=tmp.join("test.ota-stage.exe");
        stage_from_reader(&exe_bytes[..],size,&hash,&partial,&staged).expect("staging valid payload");
        assert_eq!(hash_file(&staged).unwrap(),hash);
        assert!(!partial.exists());
        // Partial / truncated download must fail
        let err=stage_from_reader(&exe_bytes[..5],size,&hash,&partial,&staged);
        assert!(err.is_err());
        let _=std::fs::remove_dir_all(&tmp);
    }
    #[test]fn reject_wrong_checksum_repo_and_conflicting_duplicates(){
        let tag="manager-v1.0.24";
        let name="SUPRA-PDA-Manager-v1.0.24.exe";
        let h1="1".repeat(64);
        let h2="2".repeat(64);
        let a=|t:&str,n:&str,sz:u64|serde_json::json!({"name":n,"size":sz,"state":"uploaded","browser_download_url":format!("{ROOT}{t}/{n}")});
        // Wrong .sha256 content rejects release
        let rel=serde_json::json!({"tag_name":tag,"draft":false,"prerelease":false,"assets":[a(tag,name,100),a(tag,&format!("{name}.sha256"),96),a(tag,"manager-ota.json",200)]});
        let res=check_with("1.0.23",|url,_|{
            if url.ends_with("&page=1"){return Ok(serde_json::to_vec(&vec![rel.clone()]).unwrap());}
            if url.ends_with("manager-ota.json"){return Ok(serde_json::to_vec(&serde_json::json!({"schema":"supra.manager.ota.v1","release_tag":tag,"version":"1.0.24","asset":name,"sha256":h1,"size":100})).unwrap());}
            if url.ends_with(".sha256"){return Ok(format!("{h2}  {name}\n").into_bytes());}
            Err("404".into())
        }).unwrap();
        assert!(res.is_none());
        // Wrong repo URL rejects release
        let bad_repo=serde_json::json!({"tag_name":tag,"draft":false,"prerelease":false,"assets":[
            {"name":name,"size":100,"state":"uploaded","browser_download_url":format!("https://github.com/evil/repo/releases/download/{tag}/{name}")},
            a(tag,&format!("{name}.sha256"),96),a(tag,"manager-ota.json",200)
        ]});
        let m=serde_json::json!({"schema":"supra.manager.ota.v1","release_tag":tag,"version":"1.0.24","asset":name,"sha256":h1,"size":100});
        assert!(candidate_for_channel(&bad_repo,&m,"1.0.23",true).is_none());
        // Conflicting duplicate version across combined & manager-only rejects that version
        let combined_tag="v0.4.19";
        let rel_combined=serde_json::json!({"tag_name":combined_tag,"draft":false,"prerelease":false,"assets":[a(combined_tag,name,100),a(combined_tag,"manager-ota.json",200),a(combined_tag,"launcher-rollout-receipt.json",200)]});
        let conflict=check_with("1.0.23",|url,_|{
            if url.ends_with("&page=1"){return Ok(serde_json::to_vec(&vec![rel.clone(),rel_combined.clone()]).unwrap());}
            if url.ends_with("v0.4.19/launcher-rollout-receipt.json"){return Ok(serde_json::to_vec(&serde_json::json!({"schema":"supra.launcher.owner_receipt.v1","approved_by":"tamnv2","version":"0.4.19"})).unwrap());}
            if url.ends_with("v0.4.19/manager-ota.json"){return Ok(serde_json::to_vec(&serde_json::json!({"schema":"supra.manager.ota.v1","release_tag":combined_tag,"version":"1.0.24","asset":name,"sha256":h2,"size":100})).unwrap());}
            if url.ends_with("manager-v1.0.24/manager-ota.json"){return Ok(serde_json::to_vec(&m).unwrap());}
            if url.ends_with(".sha256"){return Ok(format!("{h1}  {name}\n").into_bytes());}
            Err("404".into())
        }).unwrap();
        assert!(conflict.is_none());
    }
}
