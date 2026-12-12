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
pub fn random32()->[u8;32]{let mut a=[0;32];OsRng.fill_bytes(&mut a);a}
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
#[cfg(test)]
mod tests{
    use super::*;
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
