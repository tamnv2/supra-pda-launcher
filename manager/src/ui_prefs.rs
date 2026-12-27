//! Bố cục giao diện lưu bền (tỷ lệ chia cụm + độ rộng cột) và vài quy tắc nhỏ của thanh công cụ.
//! Lưu trong thư mục dữ liệu người dùng, không cạnh `.exe`.
use serde_json::{json,Value};
use std::path::{Path,PathBuf};

pub const SCHEMA_VERSION:u32=1;
pub const PDA_COLS:usize=12;
pub const APP_COLS:usize=3;
pub const DEFAULT_FRACTION:f32=0.71;
// Col order: Serial | Tài sản | Ngoại quan | Tình trạng | Version | Kết nối | Pin | Ca | Mã NV | NCC | Họ và tên | Nghiệp vụ (6 icons)
pub const DEFAULT_PDA:[f32;PDA_COLS]=[0.118,0.090,0.086,0.086,0.062,0.066,0.044,0.064,0.078,0.048,0.098,0.160];
pub const DEFAULT_APP:[f32;APP_COLS]=[0.33,0.41,0.26];
const MIN_COL:f32=0.04;
/// Biên độ phút của `timed-lock` mà worker chấp nhận (0 = mở khóa, nên khóa từ 1).
pub const LOCK_MIN_MINUTES:u32=1;
pub const LOCK_MAX_MINUTES:u32=60;
pub const LOCK_PRESETS:[u32;4]=[5,10,15,30];

#[derive(Clone,Debug,PartialEq)]
pub struct Layout{pub panel_fraction:f32,pub pda_cols:Vec<f32>,pub app_cols:Vec<f32>,pub auto_size_pda:bool}
impl Default for Layout{
    fn default()->Self{Self{panel_fraction:DEFAULT_FRACTION,pda_cols:DEFAULT_PDA.to_vec(),app_cols:DEFAULT_APP.to_vec(),auto_size_pda:false}}
}
/// Chuẩn hóa về tổng 1, mỗi cột tối thiểu `MIN_COL`; sai độ dài hoặc số lạ -> mặc định.
pub fn normalize(cols:&[f32],default:&[f32])->Vec<f32>{
    if cols.len()!=default.len()||cols.iter().any(|v|!v.is_finite()||*v<=0.0){return default.to_vec();}
    let mut v:Vec<f32>=cols.iter().map(|c|c.max(MIN_COL)).collect();
    let sum:f32=v.iter().sum();
    for c in &mut v{*c/=sum;}
    v
}
impl Layout{
    pub fn sanitized(mut self)->Self{
        self.panel_fraction=if self.panel_fraction.is_finite(){self.panel_fraction.clamp(0.3,0.85)}else{DEFAULT_FRACTION};
        if self.pda_cols.len()==11 && self.pda_cols.iter().all(|v|v.is_finite()&&*v>0.0){
            let mut migrated=Vec::with_capacity(PDA_COLS);
            migrated.extend_from_slice(&self.pda_cols[..7]);
            migrated.push(DEFAULT_PDA[7]); // insert Ca between Pin (6) and Mã nhân viên (old 7 -> new 8)
            migrated.extend_from_slice(&self.pda_cols[7..]);
            self.pda_cols=normalize(&migrated,&DEFAULT_PDA);
        }else{
            self.pda_cols=normalize(&self.pda_cols,&DEFAULT_PDA);
        }
        self.app_cols=normalize(&self.app_cols,&DEFAULT_APP);
        self
    }
    pub fn to_json(&self)->String{
        json!({"schema_version":SCHEMA_VERSION,"panel_fraction":self.panel_fraction,"pda_cols":self.pda_cols,"app_cols":self.app_cols,"auto_size_pda":self.auto_size_pda}).to_string()
    }
    /// Sai JSON hoặc khác `schema_version` -> bố cục mặc định (không lỗi).
    pub fn from_json(text:&str)->Self{
        let Ok(v)=serde_json::from_str::<Value>(text) else{return Self::default();};
        if v.get("schema_version").and_then(Value::as_u64)!=Some(SCHEMA_VERSION as u64){return Self::default();}
        let list=|k:&str|v.get(k).and_then(Value::as_array).map(|a|a.iter().filter_map(|x|x.as_f64().map(|n|n as f32)).collect::<Vec<_>>()).unwrap_or_default();
        let auto_size_pda=v.get("auto_size_pda").and_then(Value::as_bool).unwrap_or(false);
        Self{panel_fraction:v.get("panel_fraction").and_then(Value::as_f64).map_or(DEFAULT_FRACTION,|n|n as f32),pda_cols:list("pda_cols"),app_cols:list("app_cols"),auto_size_pda}.sanitized()
    }
}
pub fn layout_path()->Option<PathBuf>{
    std::env::var_os("LOCALAPPDATA").or_else(||std::env::var_os("APPDATA")).map(|d|PathBuf::from(d).join("SUPRA-PDA-Manager").join("layout.json"))
}
pub fn load_from(path:&Path)->Layout{std::fs::read_to_string(path).map(|t|Layout::from_json(&t)).unwrap_or_default()}
pub fn save_to(path:&Path,layout:&Layout)->std::io::Result<()>{
    if let Some(dir)=path.parent(){std::fs::create_dir_all(dir)?;}
    let tmp=path.with_extension(format!("{}.tmp",std::process::id()));
    std::fs::write(&tmp,layout.to_json())?;
    for attempt in 0..4{
        #[cfg(windows)]
        let result={use std::os::windows::ffi::OsStrExt;use windows_sys::Win32::Storage::FileSystem::{MoveFileExW,MOVEFILE_REPLACE_EXISTING,MOVEFILE_WRITE_THROUGH};let from:Vec<u16>=tmp.as_os_str().encode_wide().chain(Some(0)).collect();let to:Vec<u16>=path.as_os_str().encode_wide().chain(Some(0)).collect();if unsafe{MoveFileExW(from.as_ptr(),to.as_ptr(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)}!=0{Ok(())}else{Err(std::io::Error::last_os_error())}};
        #[cfg(not(windows))]
        let result=std::fs::rename(&tmp,path);
        match result{Ok(())=>return Ok(()),Err(_) if attempt<3=>std::thread::sleep(std::time::Duration::from_millis(40*(attempt+1))),Err(e)=>return Err(e)}
    }
    unreachable!()
}
pub fn load()->Layout{layout_path().map_or_else(Layout::default,|p|load_from(&p))}
pub fn save(layout:&Layout)->std::io::Result<()>{
    let p=layout_path().ok_or_else(||std::io::Error::new(std::io::ErrorKind::NotFound,"APPDATA"))?;
    save_to(&p,layout)
}
/// Kéo ranh giới giữa cột `i` và `i+1` một đoạn `delta` (tỷ lệ); tổng giữ nguyên, mỗi cột ≥ `MIN_COL`.
pub fn drag_boundary(cols:&mut [f32],i:usize,delta:f32){
    if i+1>=cols.len(){return;}
    let d=delta.clamp(MIN_COL-cols[i],cols[i+1]-MIN_COL);
    cols[i]+=d;cols[i+1]-=d;
}
/// Nhãn nút ngoài thanh công cụ theo các PDA đã enroll đang chọn.
pub fn lock_button_label(enrolled:usize,locked:usize)->&'static str{
    if enrolled==0||locked>enrolled{"Khóa / Mở khóa"}else if locked==0{"Khóa"}else if locked==enrolled{"Mở khóa"}else{"Khóa / Mở khóa"}
}
/// Ô "Tự điền": chỉ nhận số phút nguyên trong biên độ của `timed-lock`.
pub fn parse_lock_minutes(text:&str)->Result<u32,&'static str>{
    let t=text.trim();
    if t.is_empty()||!t.bytes().all(|b|b.is_ascii_digit()){return Err("Nhập số phút bằng chữ số");}
    match t.parse::<u32>(){
        Ok(n) if (LOCK_MIN_MINUTES..=LOCK_MAX_MINUTES).contains(&n)=>Ok(n),
        _=>Err("Số phút phải từ 1 đến 60"),
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn lock_label_follows_selection(){
        assert_eq!(lock_button_label(0,0),"Khóa / Mở khóa");
        assert_eq!(lock_button_label(3,0),"Khóa");
        assert_eq!(lock_button_label(3,3),"Mở khóa");
        assert_eq!(lock_button_label(3,1),"Khóa / Mở khóa");
    }
    #[test]fn custom_minutes_are_bounded(){
        assert_eq!(parse_lock_minutes(" 45 "),Ok(45));
        assert_eq!(parse_lock_minutes("1"),Ok(1));
        assert_eq!(parse_lock_minutes("60"),Ok(60));
        for bad in ["","0","61","-5","1.5","abc","99999999999"]{assert!(parse_lock_minutes(bad).is_err(),"{bad}");}
    }
    struct TestTempDir{path:PathBuf,cleanup_parent:bool}
    impl TestTempDir{
        fn new(prefix:&str)->Self{
            let name=format!("{prefix}-{}",uuid::Uuid::new_v4());
            let primary=std::env::temp_dir().join(&name);
            if std::fs::create_dir_all(&primary).is_ok(){return Self{path:primary,cleanup_parent:false}}
            let fallback=std::env::current_dir().expect("test working directory").join(".tmp").join(&name);
            std::fs::create_dir_all(&fallback).expect("create test fallback directory");
            Self{path:fallback,cleanup_parent:true}
        }
        fn path(&self)->&Path{&self.path}
    }
    impl Drop for TestTempDir{
        fn drop(&mut self){
            let _=std::fs::remove_dir_all(&self.path);
            if self.cleanup_parent{
                if let Some(parent)=self.path.parent(){let _=std::fs::remove_dir(parent);}
            }
        }
    }
    #[test]fn layout_roundtrips_and_survives_bad_input(){
        let dir=TestTempDir::new("supra-layout");
        let path=dir.path().join("layout.json");
        let mut l=Layout::default();l.panel_fraction=0.6;drag_boundary(&mut l.pda_cols,0,0.03);drag_boundary(&mut l.app_cols,1,-0.05);
        save_to(&path,&l).unwrap();
        let mut overwritten=Layout::default();overwritten.panel_fraction=0.66;
        save_to(&path,&overwritten).unwrap();assert!((load_from(&path).panel_fraction-0.66).abs()<1e-6);
        save_to(&path,&l).unwrap();
        let back=load_from(&path);
        assert!((back.panel_fraction-0.6).abs()<1e-6);
        assert_eq!(back.pda_cols.len(),PDA_COLS);
        assert!((back.pda_cols.iter().sum::<f32>()-1.0).abs()<1e-4);
        assert!((back.pda_cols[0]-(DEFAULT_PDA[0]+0.03)).abs()<1e-4);
        assert!(back.to_json().contains("\"schema_version\":1"));
        std::fs::write(&path,"{broken").unwrap();assert_eq!(load_from(&path),Layout::default());
        std::fs::write(&path,"{\"schema_version\":99,\"panel_fraction\":0.5}").unwrap();assert_eq!(load_from(&path),Layout::default());
        assert_eq!(load_from(&dir.path().join("missing.json")),Layout::default());
    }
    #[test]fn drag_keeps_minimum_and_total(){
        let mut c=DEFAULT_APP.to_vec();drag_boundary(&mut c,0,5.0);
        assert!(c[1]>=MIN_COL-1e-6&&(c.iter().sum::<f32>()-1.0).abs()<1e-5);
        assert_eq!(normalize(&[0.5,0.5],&DEFAULT_APP),DEFAULT_APP.to_vec());
    }
    #[test]fn legacy_10_col_layout_migrates_safely_to_12_cols(){
        let legacy=r#"{"schema_version":1,"panel_fraction":0.68,"pda_cols":[0.135,0.085,0.085,0.105,0.115,0.095,0.075,0.080,0.070,0.155],"app_cols":[0.33,0.41,0.26],"auto_size_pda":true}"#;
        let loaded=Layout::from_json(legacy);
        assert!((loaded.panel_fraction-0.68).abs()<1e-6);
        assert!(loaded.auto_size_pda);
        assert_eq!(loaded.pda_cols.len(),PDA_COLS);
        assert_eq!(loaded.pda_cols,DEFAULT_PDA.to_vec());
        assert!((loaded.pda_cols.iter().sum::<f32>()-1.0).abs()<1e-5);
    }
    #[test]fn legacy_11_col_layout_inserts_shift_col_without_shifting_other_cols(){
        let legacy=r#"{"schema_version":1,"panel_fraction":0.70,"pda_cols":[0.130,0.102,0.096,0.096,0.070,0.072,0.048,0.088,0.052,0.104,0.142],"app_cols":[0.33,0.41,0.26],"auto_size_pda":false}"#;
        let loaded=Layout::from_json(legacy);
        assert_eq!(loaded.pda_cols.len(),PDA_COLS);
        assert!((loaded.pda_cols.iter().sum::<f32>()-1.0).abs()<1e-5);
        // Pin stays smaller than Serial; employee stays at index 8 (> index 6 Pin)
        assert!(loaded.pda_cols[6]<loaded.pda_cols[0]);
        assert!(loaded.pda_cols[8]>loaded.pda_cols[6]);
        assert!(loaded.pda_cols[11]>loaded.pda_cols[10]);
    }
}
