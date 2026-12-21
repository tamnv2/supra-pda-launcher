//! Versioned ADB permission policy for the five managed business APKs.
//! The policy is embedded at compile time so a Manager build cannot run
//! without a matching, validated policy file.
use serde::Deserialize;
use std::collections::{BTreeMap,BTreeSet};
use std::sync::OnceLock;

pub const POLICY_JSON:&str=include_str!("../permission_policy.json");
pub const SUPPORTED_SCHEMA_VERSION:u32=1;
pub const EXPECTED_PACKAGES:[&str;5]=[
    "vn.supra.pdalauncher",
    "cd.cc.supra.inventory.beta",
    "com.ov.ov_sunday_wms_flow_through.prod",
    "com.ov.sft_rural.prod",
    "com.supra.fulfillment.prod",
];
pub const OEM_STRATEGY_WHITELIST_PREFERRED:&str="WHITELIST_PREFERRED";

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct OemProfile{
    pub strategy:String,
    pub vendor_packages:Vec<String>,
    pub disable_vendor_packages:bool,
}

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct AppPermissionPolicy{
    pub schema_version:u32,
    pub package_name:String,
    pub signing_cert_sha256:Option<String>,
    pub min_sdk:u32,
    pub permissions:Vec<String>,
    pub appops:Vec<String>,
    pub battery_exemption:bool,
    pub oem_profiles:BTreeMap<String,OemProfile>,
}

#[derive(Clone,Debug)]
pub struct PolicySet{
    schema_version:u32,
    apps:BTreeMap<String,AppPermissionPolicy>,
}

impl PolicySet{
    pub fn schema_version(&self)->u32{self.schema_version}
    pub fn app(&self,package:&str)->Option<&AppPermissionPolicy>{self.apps.get(package)}
    pub fn packages(&self)->impl Iterator<Item=&str>{self.apps.keys().map(String::as_str)}
    pub fn len(&self)->usize{self.apps.len()}
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyFile{schema_version:u32,apps:Vec<RawAppPolicy>}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAppPolicy{
    schema_version:u32,
    package_name:String,
    #[serde(default)]
    signing_cert_sha256:Option<String>,
    min_sdk:u32,
    permissions:Vec<String>,
    appops:Vec<String>,
    battery_exemption:bool,
    oem_profiles:BTreeMap<String,RawOemProfile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOemProfile{
    strategy:String,
    vendor_packages:Vec<String>,
    disable_vendor_packages:bool,
}

fn valid_package(s:&str)->bool{
    !s.is_empty()&&s.len()<=160&&s.contains('.')&&s.split('.').all(|p|!p.is_empty()&&p.bytes().next().is_some_and(|b|b.is_ascii_alphabetic())&&p.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'))
}

fn valid_permission(s:&str)->bool{
    s.len()<=128&&s.starts_with("android.permission.")&&s.split('.').all(|p|!p.is_empty())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'.'||b==b'_')
}

fn valid_appop(s:&str)->bool{
    !s.is_empty()&&s.len()<=64&&s.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit()||b==b'_')
}

fn unique_valid(values:Vec<String>,label:&str,valid:fn(&str)->bool)->Result<Vec<String>,String>{
    let mut seen=BTreeSet::new();
    for value in &values{
        if !valid(value){return Err(format!("{label} không hợp lệ: {value}"))}
        if !seen.insert(value.clone()){return Err(format!("{label} bị trùng: {value}"))}
    }
    if values.len()>64{return Err(format!("{label}: quá nhiều mục"))}
    Ok(values)
}

fn validate_app(raw:RawAppPolicy)->Result<AppPermissionPolicy,String>{
    if raw.schema_version!=SUPPORTED_SCHEMA_VERSION{return Err(format!("Package {} dùng schema_version {} không được hỗ trợ",raw.package_name,raw.schema_version))}
    if !valid_package(&raw.package_name){return Err(format!("Tên package không hợp lệ: {}",raw.package_name))}
    let signing_cert_sha256=match raw.signing_cert_sha256.as_deref().map(str::trim){
        None|Some("")=>None,
        Some(value) if value.len()==64&&value.bytes().all(|b|b.is_ascii_hexdigit())=>Some(value.to_ascii_lowercase()),
        Some(_)=>return Err(format!("signing_cert_sha256 không hợp lệ cho {}",raw.package_name)),
    };
    if raw.min_sdk==0||raw.min_sdk>99{return Err(format!("min_sdk không hợp lệ cho {}",raw.package_name))}
    let permissions=unique_valid(raw.permissions,"permission",valid_permission)?;
    let appops=unique_valid(raw.appops,"appop",valid_appop)?;
    let mut oem_profiles=BTreeMap::new();
    for (name,profile) in raw.oem_profiles{
        if name.is_empty()||name.len()>32||!name.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'){return Err(format!("oem_profile không hợp lệ: {name}"))}
        if profile.strategy!=OEM_STRATEGY_WHITELIST_PREFERRED{return Err(format!("oem_profile {name} phải dùng chiến lược {OEM_STRATEGY_WHITELIST_PREFERRED}"))}
        if profile.disable_vendor_packages{return Err(format!("oem_profile {name} không được phép disable package OEM"))}
        let vendor_packages=unique_valid(profile.vendor_packages,"vendor_package",valid_package)?;
        if vendor_packages.is_empty(){return Err(format!("oem_profile {name} thiếu vendor_packages"))}
        oem_profiles.insert(name,OemProfile{strategy:profile.strategy,vendor_packages,disable_vendor_packages:profile.disable_vendor_packages});
    }
    Ok(AppPermissionPolicy{schema_version:raw.schema_version,package_name:raw.package_name,signing_cert_sha256,min_sdk:raw.min_sdk,permissions,appops,battery_exemption:raw.battery_exemption,oem_profiles})
}

pub fn parse(json:&str)->Result<PolicySet,String>{
    let raw:RawPolicyFile=serde_json::from_str(json).map_err(|e|format!("Permission Policy JSON không hợp lệ: {e}"))?;
    if raw.schema_version!=SUPPORTED_SCHEMA_VERSION{return Err(format!("schema_version {} không được hỗ trợ",raw.schema_version))}
    if raw.apps.len()!=EXPECTED_PACKAGES.len(){return Err(format!("Permission Policy phải có đúng {} APK",EXPECTED_PACKAGES.len()))}
    let mut apps=BTreeMap::new();
    for app in raw.apps{
        let policy=validate_app(app)?;
        if !EXPECTED_PACKAGES.contains(&policy.package_name.as_str()){return Err(format!("APK ngoài phạm vi Permission Policy: {}",policy.package_name))}
        if apps.insert(policy.package_name.clone(),policy).is_some(){return Err("Permission Policy có package bị trùng".into())}
    }
    for package in EXPECTED_PACKAGES{
        if !apps.contains_key(package){return Err(format!("Thiếu Permission Policy cho {package}"))}
    }
    Ok(PolicySet{schema_version:raw.schema_version,apps})
}

static BUILTIN:OnceLock<Result<PolicySet,String>>=OnceLock::new();

pub fn builtin()->Result<&'static PolicySet,String>{
    BUILTIN.get_or_init(||parse(POLICY_JSON)).as_ref().map_err(|error|error.clone())
}

pub fn protected_oem_packages()->BTreeSet<String>{
    let mut packages=BTreeSet::new();
    if let Ok(set)=builtin(){
        for policy in set.apps.values(){
            for profile in policy.oem_profiles.values(){
                packages.extend(profile.vendor_packages.iter().cloned());
            }
        }
    }
    packages
}

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::json;

    #[test]
    fn builtin_policy_has_version_and_exactly_five_packages(){
        let set=builtin().expect("embedded policy must parse");
        assert_eq!(set.schema_version(),SUPPORTED_SCHEMA_VERSION);
        assert_eq!(set.len(),5);
        let packages=set.packages().collect::<Vec<_>>();
        for expected in EXPECTED_PACKAGES{assert!(packages.contains(&expected),"missing {expected}")}
        for package in &packages{assert!(EXPECTED_PACKAGES.contains(package),"unexpected {package}")}
        let pinned=set.app("cd.cc.supra.inventory.beta").unwrap();
        assert!(pinned.signing_cert_sha256.as_deref().is_some_and(|v|v.len()==64&&v.bytes().all(|b|b.is_ascii_hexdigit())));
        for policy in ["vn.supra.pdalauncher","com.ov.ov_sunday_wms_flow_through.prod","com.ov.sft_rural.prod","com.supra.fulfillment.prod"]{
            assert_eq!(set.app(policy).unwrap().signing_cert_sha256,None,"unverified cert must stay unpinned, never fabricated");
        }
        for package in EXPECTED_PACKAGES{
            let mes=set.app(package).unwrap().oem_profiles.get("MT90").expect("MT90 profile required");
            assert_eq!(mes.strategy,OEM_STRATEGY_WHITELIST_PREFERRED);
            assert!(!mes.disable_vendor_packages);
            for vendor in ["com.mediatek.duraspeed","com.nlscan.mt90powersave","com.nlscan.android.whitelist"]{
                assert!(mes.vendor_packages.iter().any(|p|p==vendor),"{package} missing {vendor}");
            }
        }
        let launcher=set.app("vn.supra.pdalauncher").unwrap();
        assert!(launcher.appops.iter().any(|op|op=="RUN_ANY_IN_BACKGROUND"));
        assert!(launcher.appops.iter().any(|op|op=="RUN_IN_BACKGROUND"));
        assert!(launcher.battery_exemption);
        assert!(protected_oem_packages().contains("com.mediatek.duraspeed"));
        assert!(protected_oem_packages().contains("com.nlscan.android.whitelist"));
    }

    #[test]
    fn parser_rejects_wrong_schema_duplicate_and_invalid_cert(){
        let mut value:serde_json::Value=serde_json::from_str(POLICY_JSON).unwrap();
        value["schema_version"]=json!(2);
        assert!(parse(&value.to_string()).is_err());
        let mut value:serde_json::Value=serde_json::from_str(POLICY_JSON).unwrap();
        value["apps"][0]["signing_cert_sha256"]=json!("not-a-hash");
        assert!(parse(&value.to_string()).is_err());
        let mut value:serde_json::Value=serde_json::from_str(POLICY_JSON).unwrap();
        value["apps"][1]["package_name"]=value["apps"][0]["package_name"].clone();
        assert!(parse(&value.to_string()).is_err());
        let mut value:serde_json::Value=serde_json::from_str(POLICY_JSON).unwrap();
        value["apps"][0]["oem_profiles"]["MT90"]["disable_vendor_packages"]=json!(true);
        assert!(parse(&value.to_string()).is_err());
        let mut value:serde_json::Value=serde_json::from_str(POLICY_JSON).unwrap();
        value["apps"].as_array_mut().unwrap().pop();
        assert!(parse(&value.to_string()).is_err());
    }

    #[test]
    fn empty_cert_is_unpinned(){
        let mut value:serde_json::Value=serde_json::from_str(POLICY_JSON).unwrap();
        value["apps"][0]["signing_cert_sha256"]=json!("");
        let set=parse(&value.to_string()).unwrap();
        let app=set.app("vn.supra.pdalauncher").unwrap();
        assert_eq!(app.signing_cert_sha256,None);
    }
}
