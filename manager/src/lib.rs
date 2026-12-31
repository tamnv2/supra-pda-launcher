//! Clock-independent response generator; not a complete management application.
//! Callers must authorize operators and protect device secrets before use.
pub mod store;
pub mod directory;
pub mod relay;
pub mod adb_engine;
pub mod permission_policy;
pub mod adb_log;
pub mod remote_apk;
pub mod manager_ota;
pub mod session_gate;
pub mod fleet_cache;
pub mod offline_otp;
pub mod v2_contract;
pub mod realtime;
pub mod manual_assets;
pub mod ui_prefs;
pub mod diagnostics;
pub mod manager_log_sender;
pub mod command_queue;
#[cfg(windows)]
pub mod hello;

use hmac::{Hmac, Mac};
use sha2::Sha256;

pub fn offline_response(
    device_secret: &[u8; 32],
    device_key: &str,
    challenge: &str,
    employee_code: &str,
) -> Result<String, &'static str> {
    if device_key.len() != 64
        || !device_key.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || challenge.len() != 16
        || !challenge.bytes().all(|b| b.is_ascii_digit())
        || employee_code.is_empty()
        || employee_code.len() > 64
        || !employee_code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err("invalid unlock input");
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(device_secret).map_err(|_| "invalid key")?;
    mac.update(format!("SUPRA-PDA-UNLOCK-V1\n{device_key}\n{challenge}\n{employee_code}").as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut value = 0u64;
    for b in &digest[..8] {
        value = (value * 256 + u64::from(*b)) % 100_000_000;
    }
    Ok(format!("{value:08}"))
}

pub fn fleet_totp(key:&[u8;32],step:u64)->String {
    let mut mac=Hmac::<Sha256>::new_from_slice(key).expect("fixed HMAC key");
    mac.update(&step.to_be_bytes());
    let h=mac.finalize().into_bytes();let o=(h[31]&15) as usize;
    let n=u32::from_be_bytes([h[o]&127,h[o+1],h[o+2],h[o+3]]);
    format!("{:06}",n%1_000_000)
}
// The Authenticator seed is deliberately domain-separated from the
// legacy fleet key and challenge-response recovery mechanism.
pub fn authenticator_fleet_seed(key:&[u8;32])->[u8;32]{
    let mut mac=Hmac::<Sha256>::new_from_slice(key).expect("fixed HMAC key");
    mac.update(b"SUPRA-PDA-AUTHENTICATOR-FLEET-V1");
    mac.finalize().into_bytes().into()
}
pub fn authenticator_totp(key:&[u8],step:u64)->String{
    let mut mac=Hmac::<sha1::Sha1>::new_from_slice(key).expect("HMAC key");
    mac.update(&step.to_be_bytes());let h=mac.finalize().into_bytes();let o=(h[19]&15) as usize;
    format!("{:06}",u32::from_be_bytes([h[o]&127,h[o+1],h[o+2],h[o+3]])%1_000_000)
}
pub fn authenticator_step(key:&[u8],code:&str,step:u64)->Option<u64>{
    if code.len()!=6||!code.bytes().all(|b|b.is_ascii_digit()){return None;}
    [step.saturating_sub(1),step,step.saturating_add(1)].into_iter().find(|n|{
        authenticator_totp(key,*n).bytes().zip(code.bytes()).fold(0u8,|d,(a,b)|d|(a^b))==0
    })
}
pub fn authenticator_uri(label:&str,key:&[u8])->String{
    const ALPHABET:&[u8]=b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out=String::new();let mut acc=0u32;let mut bits=0;
    for b in key{acc=(acc<<8)|u32::from(*b);bits+=8;while bits>=5{bits-=5;out.push(ALPHABET[((acc>>bits)&31) as usize] as char);}}
    if bits>0{out.push(ALPHABET[((acc<<(5-bits))&31) as usize] as char);}
    let label=label.replace(' ',"%20");
    format!("otpauth://totp/{label}?secret={out}&algorithm=SHA1&digits=6&period=30")
}
pub fn admin_recovery(key:&[u8;32],device:&str,challenge:&str)->Result<String,&'static str>{
    if device.len()!=64||!device.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
        ||!matches!(challenge.len(),4|16)||!challenge.bytes().all(|b|b.is_ascii_digit()){return Err("invalid challenge");}
    let mut mac=Hmac::<Sha256>::new_from_slice(key).map_err(|_|"invalid key")?;
    let short=challenge.len()==4;
    let domain=if short{"SUPRA-PDA-ADMIN-RECOVERY-V2"}else{"SUPRA-PDA-ADMIN-RECOVERY-V1"};
    mac.update(format!("{domain}\n{device}\n{challenge}").as_bytes());
    let h=mac.finalize().into_bytes();let mut n=0u64;
    let modulus=if short{1_000_000}else{100_000_000};
    for b in &h[..8]{n=(n*256+u64::from(*b))%modulus;}
    Ok(if short{format!("{n:06}")}else{format!("{n:08}")})
}
pub fn default_business_app(pkg:&str,cert:&str)->bool{
    // The launcher inventory excludes non-system impostors of the Settings package.
    (pkg=="com.android.settings"&&cert.len()==64&&cert.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')))
        ||matches!((pkg,cert),("com.supra.fulfillment.prod","91dc66cfe45d1bd8713a29601ccd72c37a089a009505783c42ea8f90ed8dd03c")|("com.ov.sft_rural.prod","0c0fba12123f6f1b4974336050c6820902cd7dd61fc358ae825b16a4c023a509")|("cd.cc.supra.inventory.beta","cd428e9a816eb5ba2f10d4ef4d1d415a3d04cdc2f88362be7a316290c3a3992b"))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticator_rfc6238_sha1_vector(){
        assert_eq!(authenticator_totp(b"12345678901234567890",1),"287082");
        assert_eq!(authenticator_step(b"12345678901234567890","287082",1),Some(1));
        assert_ne!(authenticator_fleet_seed(&[7;32]),[7;32]);
    }
    #[test]
    fn rfc6238_sha256_vector(){assert_eq!(fleet_totp(b"12345678901234567890123456789012",1),"119246");}
    #[test]
    fn short_admin_recovery_and_defaults(){
        let key=[7;32];let device="a".repeat(64);
        let code=admin_recovery(&key,&device,"0123").unwrap();
        assert_eq!(code.len(),6);assert_ne!(code,admin_recovery(&key,&"b".repeat(64),"0123").unwrap());
        assert_eq!(admin_recovery(&key,&device,"0123456789012345").unwrap().len(),8);
        assert!(admin_recovery(&key,&device,"12345").is_err());
        assert!(default_business_app("com.supra.fulfillment.prod","91dc66cfe45d1bd8713a29601ccd72c37a089a009505783c42ea8f90ed8dd03c"));
        assert!(!default_business_app("com.supra.fulfillment.prod",&"0".repeat(64)));
        assert!(default_business_app("cd.cc.supra.inventory.beta","cd428e9a816eb5ba2f10d4ef4d1d415a3d04cdc2f88362be7a316290c3a3992b"));
        assert!(!default_business_app("cd.cc.supra.inventory.beta",&"0".repeat(64)));
        assert!(default_business_app("com.android.settings",&"a".repeat(64)));
        assert!(!default_business_app("com.android.settings","invalid"));
    }
    #[test]
    fn java_compatible_vector() {
        let key = core::array::from_fn(|i| i as u8);
        let device = "a".repeat(64);
        let challenge = "0123456789012345";
        assert_eq!(offline_response(&key, &device, challenge, "NV001").unwrap(), "00370867");
        assert_ne!(offline_response(&key, &device, challenge, "NV002").unwrap(), "00370867");
        assert_ne!(offline_response(&key, &"b".repeat(64), challenge, "NV001").unwrap(), "00370867");
        assert!(offline_response(&key, &device, "123", "NV001").is_err());
        assert!(offline_response(&key, &device, challenge, "nv.001").is_ok(), "employee_code with dot must be accepted");
        assert!(offline_response(&key, &device, challenge, "nv 001").is_err());
    }
}
