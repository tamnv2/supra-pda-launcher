//! Immutable business APK upload through the scoped relay contract.
use crate::{adb_engine::Engine,relay::{RelayClient,RelayError}};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{path::Path,io::Read,sync::atomic::{AtomicBool,Ordering}};
pub const CHUNK:usize=96*1024;
pub const MAX:usize=64*1024*1024;
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct Manifest{pub package:String,pub version:u64,pub hash:String,pub cert:String,pub bytes:usize}
fn hex(b:&[u8])->String{b.iter().map(|v|format!("{v:02x}")).collect()}
fn load(path:&Path)->Result<Vec<u8>,String>{load_with_cancel(path,None)}
fn load_with_cancel(path:&Path,cancel:Option<&AtomicBool>)->Result<Vec<u8>,String>{
    let mut file=std::fs::File::open(path).map_err(|e|e.to_string())?;let mut b=Vec::new();let mut chunk=[0;16*1024];
    loop{
        if cancel.is_some_and(|flag|flag.load(Ordering::Acquire)){return Err("APK inspection cancelled".into())}
        match file.read(&mut chunk){Ok(0)=>break,Ok(n)=>b.extend_from_slice(&chunk[..n]),Err(e)=>return Err(e.to_string())}
        if b.len()>MAX{return Err("APK must be between 1 byte and 64 MiB".into())}
    }
    if b.is_empty()||b.len()>MAX{return Err("APK must be between 1 byte and 64 MiB".into())}Ok(b)
}
pub fn inspect(aapt:&Path,java:&Path,jar:&Path,path:&Path)->Result<Manifest,String>{
    inspect_with_cancel(aapt,java,jar,path,None)
}
pub fn inspect_with_cancel(aapt:&Path,java:&Path,jar:&Path,path:&Path,cancel:Option<&AtomicBool>)->Result<Manifest,String>{
    let b=load_with_cancel(path,cancel)?;let hash=hex(&Sha256::digest(&b));let info=Engine::inspect_apk_with_cancel(aapt,path,cancel)?;
    if info.package=="vn.supra.pdalauncher"{return Err("Launcher upgrade uses the separate release gate".into())}
    let cert=Engine::inspect_signer_with_cancel(java,jar,path,cancel)?;
    if hex(&Sha256::digest(load_with_cancel(path,cancel)?))!=hash{return Err("APK changed during verification".into())}
    Ok(Manifest{package:info.package,version:info.version,hash,cert,bytes:b.len()})
}
pub fn encode(data:&[u8])->String{
    const ABC:&[u8]=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out=String::with_capacity(data.len().div_ceil(3)*4);
    for c in data.chunks(3){
        let n=((c[0] as usize)<<16)|((c.get(1).copied().unwrap_or(0) as usize)<<8)|(c.get(2).copied().unwrap_or(0) as usize);
        out.push(ABC[(n>>18)&63] as char);out.push(ABC[(n>>12)&63] as char);
        out.push(if c.len()>1{ABC[(n>>6)&63] as char}else{'='});out.push(if c.len()>2{ABC[n&63] as char}else{'='});
    }out
}
pub fn upload(client:&RelayClient,id:&str,keys:&[String],ttl:u32,m:&Manifest,path:&Path)->Result<Value,String>{
    let b=load(path)?;
    upload_with(id,keys,ttl,m,&b,|op,body| {
        let r=match op {
            "apk-create"=>client.apk_create(body),
            "apk-status"=>client.apk_status(id),
            "apk-upload"=>client.apk_upload(id,body["chunk_index"].as_u64().ok_or("Chunk index missing")? as usize,body["data"].as_str().ok_or("Chunk data missing")?),
            "apk-dispatch"=>client.apk_dispatch(id),
            _=>return Err("Invalid APK operation".into()),
        };
        r.map_err(|e:RelayError|format!("APK relay: {e:?}"))
    })
}
fn manifest_matches(v:&Value,id:&str,m:&Manifest)->bool{
    v["job_id"]==id&&v["package_name"]==m.package.as_str()&&v["version_code"].as_u64()==Some(m.version)&&
    v["sha256"]==m.hash.as_str()&&v["cert_hash"]==m.cert.as_str()&&v["byte_size"].as_u64()==Some(m.bytes as u64)&&
    v["chunk_bytes"].as_u64()==Some(CHUNK as u64)&&v["chunk_count"].as_u64()==Some(m.bytes.div_ceil(CHUNK) as u64)
}
fn status_matches(v:&Value,id:&str,m:&Manifest,keys:&[String])->bool{
    if !manifest_matches(v,id,m)||v["dispatched"].as_bool().is_none(){return false;}
    let Some(rows)=v["targets"].as_array()else{return false;};
    let Some(mut actual)=rows.iter().map(|r|r["device_key"].as_str()).collect::<Option<Vec<_>>>()else{return false;};
    let mut expected:Vec<_>=keys.iter().map(String::as_str).collect();
    actual.sort_unstable();expected.sort_unstable();
    actual==expected&&rows.iter().all(|r|matches!(r["status"].as_str(),Some("pending"|"downloading"|"installing"|"awaiting_confirmation"|"installed"|"skipped"|"failed"|"declined"|"expired"|"cancelled")))
}
fn upload_with<F>(id:&str,keys:&[String],ttl:u32,m:&Manifest,b:&[u8],mut call:F)->Result<Value,String>
where F:FnMut(&str,Value)->Result<Value,String>{
    if b.is_empty()||b.len()>MAX||b.len()!=m.bytes||hex(&Sha256::digest(b))!=m.hash{return Err("APK changed after preview".into())}
    let v=call("apk-create",json!({"job_id":id,"device_keys":keys,"ttl_minutes":ttl,"package_name":m.package,"version_code":m.version,"byte_size":m.bytes,"sha256":m.hash,"cert_hash":m.cert}))?;
    if !manifest_matches(&v,id,m){return Err("Manifest mismatch".into())}
    let status=call("apk-status",json!({"job_id":id}))?;
    if !status_matches(&status,id,m,keys){return Err("APK target or status mismatch".into())}
    if status["dispatched"]!=true{
        for (i,chunk) in b.chunks(CHUNK).enumerate(){
            let ack=call("apk-upload",json!({"job_id":id,"chunk_index":i,"data":encode(chunk)}))?;
            if ack["chunk_index"].as_u64()!=Some(i as u64){return Err("Chunk acknowledgement mismatch".into())}
        }
        let ack=call("apk-dispatch",json!({"job_id":id}))?;
        if ack["job_id"]!=id||ack["dispatched"]!=true{return Err("Dispatch not confirmed".into())}
    }
    let final_status=call("apk-status",json!({"job_id":id}))?;
    if !status_matches(&final_status,id,m,keys)||final_status["dispatched"]!=true{return Err("Dispatch status not confirmed".into())}
    Ok(final_status)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn canonical_base64_and_chunk_boundary(){
        for (s,v) in [(b"".as_slice(),""),(b"f","Zg=="),(b"fo","Zm8="),(b"foo","Zm9v"),(b"foobar","Zm9vYmFy")]{assert_eq!(encode(s),v)}
        assert_eq!(encode(&vec![0;CHUNK]).len(),131072);
    }
    #[test]fn upload_contract_chunk_retry_and_target_fence(){
        let mut data=vec![7;CHUNK];data.push(9);
        let m=Manifest{package:"test.business".into(),version:2,hash:hex(&Sha256::digest(&data)),cert:"e".repeat(64),bytes:data.len()};
        let id="12345678-1234-4321-abcd-123456789012";
        let keys=vec!["a".repeat(64),"b".repeat(64)];
        let manifest=json!({"job_id":id,"package_name":m.package,"version_code":m.version,"sha256":m.hash,"cert_hash":m.cert,"byte_size":m.bytes,"chunk_bytes":CHUNK,"chunk_count":2});
        for (retry,bad_target) in [(false,false),(true,false),(false,true)]{
            let mut dispatched=retry;let mut chunks=0;let mut calls=Vec::new();
            let result=upload_with(id,&keys,10,&m,&data,|op,body|{
                calls.push(op.to_owned());
                match op {
                    "apk-create"=>{assert_eq!(body["device_keys"],json!(keys));Ok(manifest.clone())},
                    "apk-status"=>{let mut v=manifest.clone();v["dispatched"]=json!(dispatched);v["targets"]=json!([{"device_key":keys[1],"status":"pending"},{"device_key":if bad_target{"wrong"}else{keys[0].as_str()},"status":"pending"}]);Ok(v)},
                    "apk-upload"=>{assert_eq!(body["chunk_index"],json!(chunks));assert_eq!(body["data"],json!(encode(&data[chunks*CHUNK..((chunks+1)*CHUNK).min(data.len())])));chunks+=1;Ok(json!({"chunk_index":chunks-1}))},
                    "apk-dispatch"=>{assert_eq!(chunks,2);dispatched=true;Ok(json!({"job_id":id,"dispatched":true}))},
                    _=>panic!("unexpected operation"),
                }
            });
            assert_eq!(result.is_ok(),!bad_target);
            assert_eq!(chunks,if retry||bad_target{0}else{2});
            if bad_target{assert_eq!(calls,vec!["apk-create","apk-status"]);}
        }
    }
    #[test]fn signer_is_exact_and_ambiguous_rejected(){
        let h="a".repeat(64);let line=format!("Signer #1 certificate SHA-256 digest: {h}");
        assert_eq!(crate::adb_engine::parse_signer(&line).unwrap(),h);
        assert!(crate::adb_engine::parse_signer(&format!("{line}\n{line}")).is_err());
        assert!(crate::adb_engine::parse_signer("Signer #1 certificate SHA-256 digest: invalid").is_err());
    }
}
