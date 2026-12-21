//! Password-encrypted per-operator vault additionally bound to the Windows user
//! using DPAPI. Secrets are not written as plaintext to SQLite or logs.
use aes_gcm::{aead::{Aead,Payload},Aes256Gcm,KeyInit,Nonce};
use argon2::Argon2;
use rand::{rngs::OsRng,RngCore};
use zeroize::Zeroizing;
use windows_sys::Win32::{Foundation::LocalFree,Security::Cryptography::{
    CryptProtectData,CryptUnprotectData,CRYPT_INTEGER_BLOB,CRYPTPROTECT_UI_FORBIDDEN}};
use supra_pda_manager_core::store::Store;
use std::ptr::{null,null_mut};

fn dpapi(data:&[u8],protect:bool)->Result<Vec<u8>,String>{
    if data.is_empty()||data.len()>1_048_576{return Err("Dữ liệu vault không hợp lệ".into());}
    unsafe{
        let input=CRYPT_INTEGER_BLOB{cbData:data.len() as u32,pbData:data.as_ptr() as *mut u8};
        let mut output=CRYPT_INTEGER_BLOB{cbData:0,pbData:null_mut()};
        let ok=if protect{
            CryptProtectData(&input,null(),null(),null(),null(),CRYPTPROTECT_UI_FORBIDDEN,&mut output)
        }else{
            CryptUnprotectData(&input,null_mut(),null(),null(),null(),CRYPTPROTECT_UI_FORBIDDEN,&mut output)
        };
        if ok==0||output.pbData.is_null(){return Err("Windows không mở được vault của tài khoản này".into());}
        let out=std::slice::from_raw_parts(output.pbData,output.cbData as usize).to_vec();
        std::ptr::write_bytes(output.pbData,0,output.cbData as usize);
        LocalFree(output.pbData as _);
        Ok(out)
    }
}
pub fn remember_session(store:&Store,username:&str,session:&serde_json::Value)->Result<(),String>{
    let plain=Zeroizing::new(serde_json::to_vec(&serde_json::json!({"username":username,"session":session})).map_err(|_|"Lỗi lưu phiên")?);
    store.save_setting("remembered_session_v1",&dpapi(&plain,true)?).map_err(|_|"Lỗi lưu phiên".into())
}
pub fn remembered_session(store:&Store)->Result<Option<serde_json::Value>,String>{
    let Some(raw)=store.setting("remembered_session_v1").map_err(|_|"Lỗi SQLite")? else{return Ok(None);};
    if raw.is_empty(){return Ok(None);}
    let plain=Zeroizing::new(dpapi(&raw,false)?);serde_json::from_slice(&plain).map(Some).map_err(|_|"Phiên đã lưu không hợp lệ".into())
}
pub fn forget_session(store:&Store)->Result<(),String>{store.save_setting("remembered_session_v1",b"").map_err(|_|"Không xóa được phiên".into())}
pub fn random32()->[u8;32]{let mut a=[0;32];OsRng.fill_bytes(&mut a);a}
/// Protect small local-management metadata for the current Windows user. The
/// blob is DPAPI-encrypted and can only be unwrapped by the same user profile;
/// it must never hold a raw password or OTP secret.
pub fn protect_local(plain:&[u8])->Result<Vec<u8>,String>{dpapi(plain,true)}
pub fn unprotect_local(blob:&[u8])->Result<Vec<u8>,String>{dpapi(blob,false)}
pub fn hex(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect()}
pub fn unhex32(s:&str)->Result<[u8;32],String>{
    if s.len()!=64||!s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err("Khóa không hợp lệ".into());}
    let mut a=[0;32];for i in 0..32{a[i]=u8::from_str_radix(&s[i*2..i*2+2],16).map_err(|_|"Khóa không hợp lệ")?;}Ok(a)
}
pub struct Vault{key:Zeroizing<[u8;32]>}
impl Vault{
    fn derive(pass:&str,salt:&[u8])->Result<Self,String>{
        if pass.chars().count()<12||pass.len()>1024{return Err("Mật khẩu vault phải có ít nhất 12 ký tự".into());}
        let mut key=Zeroizing::new([0u8;32]);
        Argon2::default().hash_password_into(pass.as_bytes(),salt,key.as_mut()).map_err(|_|"Không tạo được khóa vault".to_string())?;
        Ok(Self{key})
    }
    fn seal(&self,aad:&str,plain:&[u8])->Result<Vec<u8>,String>{
        let cipher=Aes256Gcm::new_from_slice(self.key.as_ref()).map_err(|_|"Khóa vault lỗi")?;
        let mut nonce=[0u8;12];OsRng.fill_bytes(&mut nonce);
        let ciphertext=cipher.encrypt(Nonce::from_slice(&nonce),Payload{msg:plain,aad:aad.as_bytes()}).map_err(|_|"Không mã hóa được vault")?;
        let mut out=nonce.to_vec();out.extend(ciphertext);dpapi(&out,true)
    }
    fn open(&self,aad:&str,wrapped:&[u8])->Result<Zeroizing<Vec<u8>>,String>{
        let bytes=dpapi(wrapped,false)?;
        if bytes.len()<28{return Err("Vault bị lỗi".into());}
        let cipher=Aes256Gcm::new_from_slice(self.key.as_ref()).map_err(|_|"Khóa vault lỗi")?;
        cipher.decrypt(Nonce::from_slice(&bytes[..12]),Payload{msg:&bytes[12..],aad:aad.as_bytes()})
            .map(Zeroizing::new).map_err(|_|"Sai mật khẩu vault hoặc dữ liệu đã thay đổi".into())
    }
    pub fn create(store:&Store,pass:&str)->Result<Self,String>{
        if store.setting("vault_check").map_err(|_|"Lỗi SQLite")?.is_some(){return Err("Vault đã tồn tại".into());}
        let salt=random32();let vault=Self::derive(pass,&salt)?;
        let check=vault.seal("SUPRA-PDA-V1:CHECK",b"SUPRA-PDA-VAULT-1")?;
        store.save_setting("vault_salt",&salt).map_err(|_|"Lỗi SQLite")?;
        store.save_setting("vault_check",&check).map_err(|_|"Lỗi SQLite")?;
        Ok(vault)
    }
    pub fn unlock(store:&Store,pass:&str)->Result<Self,String>{
        let salt=store.setting("vault_salt").map_err(|_|"Lỗi SQLite")?.ok_or("Chưa khởi tạo vault")?;
        let check=store.setting("vault_check").map_err(|_|"Lỗi SQLite")?.ok_or("Chưa khởi tạo vault")?;
        let vault=Self::derive(pass,&salt)?;
        if vault.open("SUPRA-PDA-V1:CHECK",&check)?.as_slice()!=b"SUPRA-PDA-VAULT-1"{return Err("Vault lỗi".into());}
        Ok(vault)
    }
    pub fn save_device(&self,store:&Store,device:&str,keys:&[u8;64])->Result<(),String>{
        unhex32(device)?;
        let id=format!("vault_device:{device}");
        if store.setting(&id).map_err(|_|"Lỗi SQLite")?.is_some(){return Err("PDA đã có khóa trên máy quản lý".into());}
        store.save_setting(&id,&self.seal(&id,keys)?).map_err(|_|"Lỗi SQLite".into())
    }
    pub fn device(&self,store:&Store,device:&str)->Result<Zeroizing<[u8;64]>,String>{
        unhex32(device)?;let id=format!("vault_device:{device}");
        let wrapped=store.setting(&id).map_err(|_|"Lỗi SQLite")?.ok_or("PDA chưa có khóa trên EXE này")?;
        let plain=self.open(&id,&wrapped)?;
        let keys:[u8;64]=plain.as_slice().try_into().map_err(|_|"Vault PDA lỗi")?;
        Ok(Zeroizing::new(keys))
    }
}
const BACKUP_LIMIT:u64=64*1024*1024;
const BACKUP_MAGIC:&[u8]=b"SUPRA-PDA-HISTORY-V1";
pub fn export_history(store:&Store,path:&std::path::Path,pass:&str)->Result<(),String>{
    use std::io::Write;
    let value=store.export_history().map_err(|_|"Lịch sử chưa đồng bộ hoàn chỉnh")?;
    let data=Zeroizing::new(serde_json::to_vec(&value).map_err(|_|"Không tạo được bản sao lưu")?);
    if data.len() as u64>BACKUP_LIMIT{return Err("Bản sao lưu vượt 64 MiB; không cắt bớt lịch sử".into());}
    let salt=random32();let v=Vault::derive(pass,&salt)?;
    let cipher=Aes256Gcm::new_from_slice(v.key.as_ref()).map_err(|_|"Khóa lỗi")?;
    let mut nonce=[0u8;12];OsRng.fill_bytes(&mut nonce);
    let encrypted=cipher.encrypt(Nonce::from_slice(&nonce),Payload{msg:&data,aad:BACKUP_MAGIC}).map_err(|_|"Mã hóa sao lưu lỗi")?;
    let mut file=std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|_|"Không tạo được file mới; không ghi đè bản sao lưu")?;
    let result=(||->std::io::Result<()>{
        file.write_all(BACKUP_MAGIC)?;file.write_all(&salt)?;file.write_all(&nonce)?;file.write_all(&encrypted)?;file.sync_all()
    })();
    drop(file);
    if result.is_err(){let _=std::fs::remove_file(path);return Err("Ghi bản sao lưu thất bại".into());}
    Ok(())
}
pub fn import_history(store:&mut Store,path:&std::path::Path,pass:&str)->Result<(),String>{
    use std::io::Read;
    let mut bytes=Vec::new();
    std::fs::File::open(path).map_err(|_|"Không mở được bản sao lưu")?
        .take(BACKUP_LIMIT+1024).read_to_end(&mut bytes).map_err(|_|"Không đọc được bản sao lưu")?;
    let h=BACKUP_MAGIC.len();
    if bytes.len()<h+60||bytes.len() as u64>=BACKUP_LIMIT+1024||!bytes.starts_with(BACKUP_MAGIC){return Err("Định dạng bản sao lưu không hợp lệ".into());}
    let v=Vault::derive(pass,&bytes[h..h+32])?;
    let cipher=Aes256Gcm::new_from_slice(v.key.as_ref()).map_err(|_|"Khóa lỗi")?;
    let data=Zeroizing::new(cipher.decrypt(Nonce::from_slice(&bytes[h+32..h+44]),Payload{msg:&bytes[h+44..],aad:BACKUP_MAGIC}).map_err(|_|"Sai mật khẩu hoặc bản sao lưu bị sửa")?);
    let value=serde_json::from_slice(&data).map_err(|_|"Dữ liệu sao lưu lỗi")?;
    store.import_history(&value).map_err(|_|"Chỉ khôi phục vào EXE mới chưa đăng ký; kiểm tra tính toàn vẹn lịch sử".into())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn remembered_session_is_dpapi_wrapped_and_forgettable(){
        let s=Store::open(":memory:").unwrap();let token="a".repeat(64);let value=serde_json::json!({"token":token,"expires_at":1});
        remember_session(&s,"admin",&value).unwrap();
        let bytes=s.setting("remembered_session_v1").unwrap().unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains(&token));
        assert_eq!(remembered_session(&s).unwrap().unwrap()["username"],"admin");
        forget_session(&s).unwrap();assert!(remembered_session(&s).unwrap().is_none());
    }
    #[test]fn encrypted_history_roundtrip(){
        let s=Store::open(":memory:").unwrap();
        let dir=std::env::current_dir().expect("test working directory").join(".tmp");
        std::fs::create_dir_all(&dir).expect("create test fallback directory");
        let path=dir.join(format!("supra-history-test-{}.backup",uuid::Uuid::new_v4()));
        export_history(&s,&path,"synthetic-backup-password").unwrap();
        let mut t=Store::open(":memory:").unwrap();
        assert!(import_history(&mut t,&path,"wrong-backup-password").is_err());
        import_history(&mut t,&path,"synthetic-backup-password").unwrap();
        assert!(export_history(&s,&path,"synthetic-backup-password").is_err());
        std::fs::remove_file(path).unwrap();
    }
    #[test]fn vault_roundtrip(){
        let s=Store::open(":memory:").unwrap();
        let v=Vault::create(&s,"synthetic-test-password").unwrap();
        let key="a".repeat(64);let material=[17u8;64];
        v.save_device(&s,&key,&material).unwrap();
        assert!(Vault::unlock(&s,"incorrect-test-password").is_err());
        assert!(v.save_device(&s,&key,&material).is_err());
        let v=Vault::unlock(&s,"synthetic-test-password").unwrap();
        assert_eq!(*v.device(&s,&key).unwrap(),material);
    }
}
