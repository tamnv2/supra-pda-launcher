//! Immutable business APK upload through the scoped relay contract.
use crate::{adb_engine::Engine,relay::{RelayClient,RelayError}};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{path::Path,io::Read};
pub const CHUNK:usize=96*1024;
pub const MAX:usize=64*1024*1024;
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct Manifest{pub package:String,pub version:u64,pub hash:String,pub cert:String,pub bytes:usize}
fn hex(b:&[u8])->String{b.iter().map(|v|format!("{v:02x}")).collect()}
fn load(path:&Path)->Result<Vec<u8>,String>{
    let mut b=Vec::new();std::fs::File::open(path).map_err(|e|e.to_string())?.take((MAX+1) as u64).read_to_end(&mut b).map_err(|e|e.to_string())?;
    if b.is_empty()||b.len()>MAX{return Err("APK must be between 1 byte and 64 MiB".into())}Ok(b)
}
pub fn inspect(aapt:&Path,java:&Path,jar:&Path,path:&Path)->Result<Manifest,String>{
    let b=load(path)?;let hash=hex(&Sha256::digest(&b));let info=Engine::inspect_apk_with(aapt,path)?;
    if info.package=="vn.supra.pdalauncher"{return Err("Launcher upgrade uses the separate release gate".into())}
    let cert=Engine::inspect_signer(java,jar,path)?;
    if hex(&Sha256::digest(load(path)?))!=hash{return Err("APK changed during verification".into())}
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
    if b.len()!=m.bytes||hex(&Sha256::digest(&b))!=m.hash{return Err("APK changed after preview".into())}
    let fail=|e:RelayError|format!("APK relay: {e:?}");
    let v=client.apk_create(json!({"job_id":id,"device_keys":keys,"ttl_minutes":ttl,"package_name":m.package,"version_code":m.version,"byte_size":m.bytes,"sha256":m.hash,"cert_hash":m.cert})).map_err(fail)?;
    if v["job_id"]!=id||v["sha256"]!=m.hash||v["cert_hash"]!=m.cert||v["byte_size"].as_u64()!=Some(m.bytes as u64)||v["chunk_bytes"].as_u64()!=Some(CHUNK as u64)||v["chunk_count"].as_u64()!=Some(b.len().div_ceil(CHUNK) as u64){return Err("Manifest mismatch".into())}
    let status=client.apk_status(id).map_err(fail)?;
    if status["dispatched"]!=true{
        for (i,chunk) in b.chunks(CHUNK).enumerate(){
            let ack=client.apk_upload(id,i,&encode(chunk)).map_err(fail)?;
            if ack["chunk_index"].as_u64()!=Some(i as u64){return Err("Chunk acknowledgement mismatch".into())}
        }
        let ack=client.apk_dispatch(id).map_err(fail)?;
        if ack["job_id"]!=id||ack["dispatched"]!=true{return Err("Dispatch not confirmed".into())}
    }
    client.apk_status(id).map_err(fail)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn canonical_base64_and_chunk_boundary(){
        for (s,v) in [(b"".as_slice(),""),(b"f","Zg=="),(b"fo","Zm8="),(b"foo","Zm9v"),(b"foobar","Zm9vYmFy")]{assert_eq!(encode(s),v)}
        assert_eq!(encode(&vec![0;CHUNK]).len(),131072);
    }
    #[test]fn signer_is_exact_and_ambiguous_rejected(){
        let h="a".repeat(64);let line=format!("Signer #1 certificate SHA-256 digest: {h}");
        assert_eq!(crate::adb_engine::parse_signer(&line).unwrap(),h);
        assert!(crate::adb_engine::parse_signer(&format!("{line}\n{line}")).is_err());
        assert!(crate::adb_engine::parse_signer("Signer #1 certificate SHA-256 digest: invalid").is_err());
    }
}
