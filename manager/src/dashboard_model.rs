//! Shared dashboard selection model. No network calls and no presentation-layer state
//! can become a permission change until an explicit revision-bound Save.
use serde_json::Value;
use std::collections::{BTreeMap,BTreeSet};

pub type RuleKey=(String,String,String);
pub type AppKey=(String,String);
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct Edit{pub key:RuleKey,pub allow:bool}
pub fn text<'a>(v:&'a Value,k:&str)->&'a str{v.get(k).and_then(Value::as_str).unwrap_or("")}
pub fn pending(v:&Value)->bool{v.get("pending").and_then(Value::as_bool)==Some(true)}
pub fn condition_state(v:&Value)->Option<&'static str>{
    match v.get("condition_state").and_then(Value::as_str){
        Some("INTACT")=>Some("INTACT"),Some("SCREEN_BROKEN")=>Some("SCREEN_BROKEN"),Some("DAMAGED")=>Some("DAMAGED"),_=>None,
    }
}
pub fn damaged(v:&Value)->bool{
    match condition_state(v){Some("DAMAGED")=>true,Some(_)=>false,None=>v.get("damaged").and_then(Value::as_bool)==Some(true)}
}
pub fn broken(v:&Value)->bool{
    match condition_state(v){Some("SCREEN_BROKEN")=>true,Some("DAMAGED")=>v.get("broken").and_then(Value::as_bool)==Some(true),Some(_)=>false,None=>v.get("broken").and_then(Value::as_bool)==Some(true)}
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct BackendStats{pub damaged:Option<usize>,pub available:Option<usize>,pub pending_repair:Option<usize>,
    pub total:Option<usize>,pub borrowed:Option<usize>,pub broken:Option<usize>,pub locked:Option<usize>,pub pending_approval:Option<usize>}
const KPI_KEYS:[&str;8]=["available","borrowed","broken","damaged","locked","pending_approval","pending_repair","total"];
fn kpi_values(v:&Value)->Option<[usize;8]>{
    let values=v.pointer("/kpi_snapshot/values")?;
    if v.pointer("/kpi_snapshot/as_of").and_then(Value::as_u64).is_none(){return None;}
    let mut out=[0usize;8];
    for (i,k) in KPI_KEYS.iter().enumerate(){
        let n=values.get(*k)?.as_u64()?;
        out[i]=usize::try_from(n).ok()?;
    }
    Some(out)
}
pub fn backend_stats(v:Option<&Value>)->BackendStats{
    let n=|x:Option<&Value>|x.and_then(Value::as_u64).and_then(|n|usize::try_from(n).ok());
    let v=v.unwrap_or(&Value::Null);
    if let Some(k)=kpi_values(v){
        return BackendStats{available:Some(k[0]),borrowed:Some(k[1]),broken:Some(k[2]),damaged:Some(k[3]),locked:Some(k[4]),pending_approval:Some(k[5]),pending_repair:Some(k[6]),total:Some(k[7])}
    }
    BackendStats{
        damaged:n(v.pointer("/stats/damaged")),
        available:n(v.pointer("/stats/available")),
        pending_repair:n(v.get("pending_repair")).or_else(||n(v.pointer("/stats/pending_repair"))),
        ..BackendStats::default()
    }
}
pub fn condition_known(v:&Value)->bool{condition_state(v).is_some()||v.get("broken").and_then(Value::as_bool).is_some()||v.get("damaged").and_then(Value::as_bool).is_some()}
pub fn condition_text(v:&Value)->&'static str{
    if let Some(state)=condition_state(v){
        return match state{
            "INTACT"=>"Không vỡ / không hư hỏng",
            "SCREEN_BROKEN"=>"Vỡ",
            _=>if v.get("broken").and_then(Value::as_bool)==Some(true){"Vỡ + hư hỏng"}else{"Hư hỏng"},
        };
    }
    match (v.get("broken").and_then(Value::as_bool),v.get("damaged").and_then(Value::as_bool)){
        (Some(true),Some(true))=>"Vỡ + hư hỏng",
        (_,Some(true))=>"Hư hỏng",
        (Some(true),_)=>"Vỡ",
        (Some(false),_)=>"Không vỡ / không hư hỏng",
        _=>"Chưa xác nhận",
    }
}
pub fn lifecycle_text(v:&Value)->Option<&'static str>{
    match v.get("lifecycle").and_then(Value::as_str)?{
        "AVAILABLE"=>Some("Khả dụng"),"BORROWED"=>Some("Đang mượn"),"PENDING_RETURN"=>Some("Chờ trả"),
        "PENDING_REPAIR"=>Some("Chờ sửa"),"PENDING_APPROVAL"=>Some("Chờ duyệt"),"LOCKED"=>Some("Đã khóa ứng dụng"),
        "RETIRED"=>Some("Đã ngừng sử dụng"),_=>None,
    }
}
pub fn connectivity_text(v:&Value,now_ms:i64)->Option<&'static str>{
    let online=match v.get("online").and_then(Value::as_bool){
        Some(b)=>b,
        None=>match v.get("connectivity").and_then(Value::as_str){
            Some("ONLINE")=>true,Some("OFFLINE")=>false,
            _=>{
                let last=v.get("last_sync_at").and_then(Value::as_i64).filter(|n|*n>0)?;
                let threshold=v.get("offline_after_ms").and_then(Value::as_i64).filter(|n|*n>0).unwrap_or(1_800_000);
                now_ms.saturating_sub(last)<=threshold
            }
        },
    };
    Some(if online{"Trực tuyến"}else{"Ngoại tuyến"})
}
pub fn identity(v:&Value)->String{format!("{}:{}",text(v,"device_key"),text(v,"credential_hash"))}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct AppRow{pub key:AppKey,pub label:String,pub devices:BTreeMap<String,Option<bool>>,pub total:usize}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum AppState{On,Off,Mixed,Unknown,Missing}
impl AppRow{
    pub fn state(&self,drafts:&BTreeMap<RuleKey,bool>)->AppState{
        if self.devices.len()!=self.total{return AppState::Missing;}
        let mut on=0;let mut off=0;
        for (d,old) in &self.devices{
            match drafts.get(&(d.clone(),self.key.0.clone(),self.key.1.clone())).copied().or(*old){
                Some(true)=>on+=1,Some(false)=>off+=1,None=>return AppState::Unknown,
            }
        }
        if on==self.total{AppState::On}else if off==self.total{AppState::Off}else{AppState::Mixed}
    }
    pub fn editable(&self)->bool{self.total>0&&self.devices.len()==self.total&&self.devices.values().all(Option::is_some)}
}
pub fn apps_for(rows:&[Value],selected:&BTreeSet<String>,common_only:bool)->Vec<AppRow>{
    let devices:Vec<_>=rows.iter().filter(|r|!pending(r)&&selected.contains(&identity(r))).collect();
    let total=devices.len();let mut groups:BTreeMap<AppKey,AppRow>=BTreeMap::new();
    for r in devices{
        let d=text(r,"device_key");
        if d.is_empty(){continue;}
        if let Some(apps)=r.get("apps").and_then(Value::as_array){
            for a in apps{
                let p=text(a,"package_name");let c=text(a,"cert_hash");
                if p.is_empty()||c.len()!=64||!c.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){continue;}
                let key=(p.to_owned(),c.to_owned());
                groups.entry(key.clone()).or_insert_with(||AppRow{key,label:text(a,"label").to_owned(),devices:BTreeMap::new(),total})
                    .devices.insert(d.to_owned(),a.get("effective_allowed").and_then(Value::as_bool));
            }
        }
    }
    let mut result:Vec<_>=groups.into_values().filter(|a|!common_only||a.devices.len()==total).collect();
    result.sort_by(|a,b|a.label.to_lowercase().cmp(&b.label.to_lowercase()).then(a.key.cmp(&b.key)));result
}
pub fn stage(row:&AppRow,allow:bool,drafts:&mut BTreeMap<RuleKey,bool>){
    if !row.editable(){return;}
    for (d,old) in &row.devices{
        let k=(d.clone(),row.key.0.clone(),row.key.1.clone());
        if *old==Some(allow){drafts.remove(&k);}else{drafts.insert(k,allow);}
    }
}
#[cfg(test)]
mod tests{
    use super::*;use serde_json::json;
    fn app(p:&str,c:char,on:bool)->Value{json!({"package_name":p,"cert_hash":c.to_string().repeat(64),"label":p,"effective_allowed":on})}
    fn row(d:&str,apps:Vec<Value>)->Value{json!({"device_key":d,"apps":apps})}
    #[test]fn common_and_missing_and_signer_mismatch(){
        let rows=vec![row("A",vec![app("shared",'a',true),app("only",'a',true),app("signed",'a',true)]),row("B",vec![app("shared",'a',false),app("signed",'b',true)])];
        let selected=rows.iter().map(identity).collect();
        let common=apps_for(&rows,&selected,true);assert_eq!(common.len(),1);assert_eq!(common[0].state(&BTreeMap::new()),AppState::Mixed);
        let all=apps_for(&rows,&selected,false);assert_eq!(all.len(),4);assert_eq!(all.iter().filter(|r|r.state(&BTreeMap::new())==AppState::Missing).count(),3);
        let mut draft=BTreeMap::new();stage(&common[0],true,&mut draft);assert_eq!(draft.len(),1);assert_eq!(common[0].state(&draft),AppState::On);
        stage(&common[0],false,&mut draft);assert_eq!(draft.len(),1);assert_eq!(common[0].state(&draft),AppState::Off);
        for r in all.iter().filter(|r|!r.editable()){stage(r,true,&mut draft);}
        assert_eq!(draft.len(),1);
    }
    #[test]fn draft_reverts_and_never_targets_unselected(){
        let rows=vec![row("A",vec![app("same",'a',false)]),row("B",vec![app("same",'a',false)])];
        let selected=BTreeSet::from([identity(&rows[0])]);let apps=apps_for(&rows,&selected,true);
        let mut draft=BTreeMap::new();stage(&apps[0],true,&mut draft);assert_eq!(draft.len(),1);assert!(draft.keys().all(|k|k.0=="A"));
        stage(&apps[0],false,&mut draft);assert!(draft.is_empty());
    }
    #[test]fn unknown_policy_is_read_only(){
        let mut a=app("shared",'a',true);a["effective_allowed"]=Value::Null;
        let rows=vec![row("A",vec![a])];let selected=rows.iter().map(identity).collect();let apps=apps_for(&rows,&selected,true);
        assert_eq!(apps[0].state(&BTreeMap::new()),AppState::Unknown);let mut draft=BTreeMap::new();stage(&apps[0],true,&mut draft);assert!(draft.is_empty());
    }
    #[test]fn damaged_is_independent_and_legacy_defaults_to_false(){
        let mut broken=json!({"broken":true,"damaged":false});
        assert!(condition_known(&broken));assert!(!damaged(&broken));assert_eq!(condition_text(&broken),"Vỡ");
        broken["damaged"]=json!(true);
        assert_eq!(condition_text(&broken),"Vỡ + hư hỏng");
        let legacy=json!({"broken":false});
        assert!(!damaged(&legacy));assert_eq!(condition_text(&legacy),"Không vỡ / không hư hỏng");
        let damaged_only=json!({"broken":false,"damaged":true});
        assert!(damaged(&damaged_only));assert_eq!(condition_text(&damaged_only),"Hư hỏng");
    }
    #[test]fn backend_stats_reads_sync_counts_and_ignores_malformed_numbers(){
        let s=backend_stats(Some(&json!({"stats":{"damaged":2,"available":5},"pending_repair":3})));
        assert_eq!((s.damaged,s.available,s.pending_repair),(Some(2),Some(5),Some(3)));
        let s=backend_stats(Some(&json!({"stats":{"damaged":"2","available":-1},"pending_repair":"3"})));
        assert_eq!((s.damaged,s.available,s.pending_repair),(None,None,None));
        assert_eq!(backend_stats(None),BackendStats::default());
    }
    #[test]fn condition_state_precedes_legacy_flags(){
        let v=json!({"condition_state":"SCREEN_BROKEN","broken":false,"damaged":true});
        assert!(!damaged(&v));assert!(broken(&v));assert_eq!(condition_text(&v),"Vỡ");
        let v=json!({"condition_state":"DAMAGED","broken":true,"damaged":true});
        assert!(damaged(&v));assert_eq!(condition_text(&v),"Vỡ + hư hỏng");
        assert_eq!(condition_text(&json!({"condition_state":"INTACT","broken":true})),"Không vỡ / không hư hỏng");
        assert_eq!(condition_text(&json!({"broken":false})),"Không vỡ / không hư hỏng");
    }
    #[test]fn lifecycle_and_connectivity_are_typed_with_fallbacks(){
        for (raw,label) in [("AVAILABLE","Khả dụng"),("BORROWED","Đang mượn"),("PENDING_RETURN","Chờ trả"),("PENDING_REPAIR","Chờ sửa"),("PENDING_APPROVAL","Chờ duyệt"),("LOCKED","Đã khóa ứng dụng"),("RETIRED","Đã ngừng sử dụng")]{
            assert_eq!(lifecycle_text(&json!({"lifecycle":raw})),Some(label));
        }
        assert_eq!(lifecycle_text(&json!({"lifecycle":"MADE_UP"})),None);
        assert_eq!(lifecycle_text(&json!({})),None);
        assert_eq!(connectivity_text(&json!({"online":true}),0),Some("Trực tuyến"));
        assert_eq!(connectivity_text(&json!({"connectivity":"OFFLINE"}),0),Some("Ngoại tuyến"));
        assert_eq!(connectivity_text(&json!({"last_sync_at":1_000}),1_000+1_800_000),Some("Trực tuyến"));
        assert_eq!(connectivity_text(&json!({"last_sync_at":1_000}),1_001+1_800_000),Some("Ngoại tuyến"));
        assert_eq!(connectivity_text(&json!({"offline_after_ms":60_000,"last_sync_at":1_000}),61_001),Some("Ngoại tuyến"));
        assert_eq!(connectivity_text(&json!({}),0),None);
    }
    #[test]fn kpi_snapshot_requires_all_eight_numeric_values(){
        let kpi=json!({"kpi_snapshot":{"as_of":10,"revision":5,"values":{"available":1,"borrowed":2,"broken":3,"damaged":4,"locked":5,"pending_approval":6,"pending_repair":7,"total":8}}});
        let s=backend_stats(Some(&kpi));
        assert_eq!((s.available,s.borrowed,s.broken,s.damaged,s.locked,s.pending_approval,s.pending_repair,s.total),(Some(1),Some(2),Some(3),Some(4),Some(5),Some(6),Some(7),Some(8)));
        let mut broken=kpi.clone();broken["kpi_snapshot"]["values"]["locked"]=json!("5");
        let s=backend_stats(Some(&broken));
        assert_eq!((s.available,s.locked,s.total),(None,None,None));
        let legacy=json!({"kpi_snapshot":{"as_of":10,"values":{"available":9}},"stats":{"damaged":2,"available":5},"pending_repair":3});
        let s=backend_stats(Some(&legacy));
        assert_eq!((s.damaged,s.available,s.pending_repair),(Some(2),Some(5),Some(3)));
    }
}
