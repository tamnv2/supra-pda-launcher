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
pub fn manual_asset_only(v:&Value)->bool{v.get("manual_asset_only").and_then(Value::as_bool)==Some(true)}
/// Spec §02: 3 independent condition levels for display (`Nguyên vẹn` / `Vỡ màn hình` / `Hư hỏng`).
pub fn condition_v2_label(v:&Value)->&'static str{
    if let Some(c)=condition_state(v).and_then(supra_pda_manager_core::v2_contract::Condition::parse){
        return c.label();
    }
    if damaged(v){"Hư hỏng"}else if broken(v){"Vỡ màn hình"}else if condition_known(v){"Nguyên vẹn"}else{"Chưa xác nhận"}
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct V2Kpi{
    pub total:usize,
    pub available:usize,
    pub borrowed:usize,
    pub pending_approval:usize,
    pub online:usize,
    pub offline:usize,
    pub locked:usize,
    pub screen_broken:usize,
    pub damaged_or_repair:usize,
    pub damaged_at_dc:usize,
    pub sent_for_repair:usize,
    pub idle:usize,
    pub ota_outdated:usize,
    pub has_v21:bool,
    pub low_battery:usize,
}
/// Canonical `asset_state` display label in natural Vietnamese (falls back to `None` on legacy rows).
pub fn asset_state_v21(v:&Value)->Option<(supra_pda_manager_core::v2_contract::AssetState,&'static str)>{
    let st=v.get("asset_state").and_then(Value::as_str).and_then(supra_pda_manager_core::v2_contract::AssetState::parse)?;
    Some((st,st.label()))
}
/// Canonical `exterior` display label in natural Vietnamese, falling back to legacy condition fields.
pub fn exterior_v21_label(v:&Value)->&'static str{
    if let Some(ext)=v.get("exterior").and_then(Value::as_str).and_then(supra_pda_manager_core::v2_contract::Exterior::parse){
        return ext.label();
    }
    condition_v2_label(v)
}
/// Canonical `recall_state` badge label when a recall is active/acknowledged/completed (`None` when idle or absent).
pub fn recall_state_v21(v:&Value)->Option<(supra_pda_manager_core::v2_contract::RecallState,&'static str)>{
    use supra_pda_manager_core::v2_contract::RecallState;
    let st=v.get("recall_state").and_then(Value::as_str).and_then(RecallState::parse)?;
    match st{
        RecallState::Idle=>None,
        other=>Some((other,other.label())),
    }
}
/// Vietnamese display label for `OtpKeyState` (never leaks raw enum names to UI).
pub fn otp_key_state_label(state:supra_pda_manager_core::v2_contract::OtpKeyState)->&'static str{
    use supra_pda_manager_core::v2_contract::OtpKeyState;
    match state{
        OtpKeyState::Pending=>"Đang chờ cấp xuống thiết bị",
        OtpKeyState::Provisioned=>"Đã cấp xuống thiết bị, chờ kích hoạt",
        OtpKeyState::Active=>"Đang hoạt động",
        OtpKeyState::Retiring=>"Đang chuyển sang khóa mới",
        OtpKeyState::Revoked=>"Đã thu hồi",
        OtpKeyState::None=>"Chưa kích hoạt khóa riêng",
    }
}
/// Vietnamese display label for `PolicyBatchItemStatus` (never leaks raw enum names to UI).
pub fn policy_batch_status_label(status:supra_pda_manager_core::v2_contract::PolicyBatchItemStatus)->&'static str{
    use supra_pda_manager_core::v2_contract::PolicyBatchItemStatus;
    match status{
        PolicyBatchItemStatus::Ready=>"Sẵn sàng áp dụng",
        PolicyBatchItemStatus::Applied|PolicyBatchItemStatus::Updated=>"Đã lưu trên hệ thống",
        PolicyBatchItemStatus::Unchanged=>"Không có thay đổi",
        PolicyBatchItemStatus::Unsupported=>"Phiên bản Launcher cũ chưa hỗ trợ",
        PolicyBatchItemStatus::SkippedScopeChanged=>"Bỏ qua do phạm vi đã thay đổi",
        PolicyBatchItemStatus::Conflict=>"Xung đột cấu hình",
        PolicyBatchItemStatus::NotFound=>"Không tìm thấy thiết bị",
        PolicyBatchItemStatus::Failed=>"Chưa thể áp dụng",
    }
}

/// Canonical selection key based on `asset_id`, with safe fallback to `device_key` / `manual:<serial>`.
pub fn asset_selection_id(v:&Value)->String{
    let aid=text(v,"asset_id").trim();
    if !aid.is_empty(){return aid.to_owned();}
    if pending(v){
        return format!("pending:{}:{}",text(v,"device_key"),text(v,"credential_hash"));
    }
    if manual_asset_only(v){
        let s=text(v,"serial").trim();
        if !s.is_empty(){return format!("manual:{}",s.to_ascii_uppercase());}
    }
    let dk=text(v,"device_key").trim();
    if !dk.is_empty(){return dk.to_owned();}
    format!("serial:{}",text(v,"serial").trim().to_ascii_uppercase())
}

pub fn is_unenrolled_asset(v:&Value)->bool{
    manual_asset_only(v)
        || text(v,"asset_id").starts_with("manual:")
        || (text(v,"device_key").len()!=64 && !pending(v))
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum OperationalStatus{
    Idle,          // Đang rảnh (Khả dụng)
    InUse,         // Đang dùng (Khả dụng)
    LentOut,       // Bộ phận khác mượn (Không khả dụng)
    DamagedAtDc,   // Hư hỏng tại DC (Không khả dụng)
    SentForRepair, // Hư hỏng gửi sửa (Không khả dụng)
}
impl OperationalStatus{
    pub fn table_label(self)->&'static str{
        match self{
            Self::Idle=>"Đang rảnh",
            Self::InUse=>"Đang dùng",
            Self::LentOut=>"Bộ phận khác mượn",
            Self::DamagedAtDc=>"Hư hỏng tại DC",
            Self::SentForRepair=>"Hư hỏng gửi sửa",
        }
    }
    pub fn is_available(self)->bool{
        matches!(self,Self::Idle|Self::InUse)
    }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ExteriorState{Intact,Broken,Unknown}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ExteriorTone{Intact,Broken,Unknown}

/// `review_required` là cờ đối soát độc lập với ngoại quan.
/// Nếu có `canonical_review_required` (từ `pdam_asset`), luôn ưu tiên cờ canonical,
/// tuyệt đối không để cờ legacy `pdam_condition` ghi đè `false`.
pub fn review_flag(v:&Value)->bool{
    if let Some(canon)=v.get("canonical_review_required").and_then(Value::as_bool){
        return canon;
    }
    v.get("review_required").and_then(Value::as_bool)==Some(true)
        &&(v.get("asset_state").is_some()||v.get("asset_revision").is_some()||v.get("exterior").is_some())
}

pub fn review_source_mismatch(v:&Value)->bool{
    if v.get("review_source_mismatch").and_then(Value::as_bool)==Some(true){return true;}
    match (v.get("canonical_review_required").and_then(Value::as_bool),v.get("legacy_review_required").and_then(Value::as_bool)){
        (Some(c),Some(l))=>c!=l,
        _=>false,
    }
}

pub fn exterior_tooltip(v:&Value)->Option<String>{
    let (lbl,_)=exterior_column_display(v);
    let rev=review_flag(v);
    let mismatch=review_source_mismatch(v);
    if rev{
        if mismatch{
            Some(format!("Ngoại quan: {lbl} • Cần đối soát (cờ tài sản và cờ cũ khác nhau — không tự gộp)"))
        }else{
            Some(format!("Ngoại quan: {lbl} • Cần đối soát"))
        }
    }else if mismatch{
        Some(format!("Ngoại quan: {lbl} • Đã đối soát (giữ dấu vết cờ cũ khác biệt, không tự gộp)"))
    }else if row_exterior_state(v)==ExteriorState::Unknown{
        Some("Ngoại quan: Chưa xác định (thiếu dữ liệu ngoại quan; tình trạng hư hỏng không tự suy ra nguyên vẹn hay vỡ)".into())
    }else{
        None
    }
}

pub fn row_exterior_state(v:&Value)->ExteriorState{
    if let Some(raw)=v.get("exterior").and_then(Value::as_str).map(str::trim).filter(|s|!s.is_empty()){
        if let Some(ext)=supra_pda_manager_core::v2_contract::Exterior::parse(raw){
            return match ext{
                supra_pda_manager_core::v2_contract::Exterior::ScreenBroken=>ExteriorState::Broken,
                supra_pda_manager_core::v2_contract::Exterior::Good=>ExteriorState::Intact,
            };
        }
        if raw.eq_ignore_ascii_case("UNKNOWN"){
            return ExteriorState::Unknown;
        }
    }
    match condition_state(v){
        Some("SCREEN_BROKEN")=>ExteriorState::Broken,
        Some("DAMAGED")=>{
            if v.get("broken").and_then(Value::as_bool)==Some(true){
                ExteriorState::Broken
            }else{
                ExteriorState::Unknown
            }
        }
        Some("INTACT")=>if damaged(v)&&v.get("broken").and_then(Value::as_bool)!=Some(true){ExteriorState::Unknown}else{ExteriorState::Intact},
        _=>{
            if broken(v){
                ExteriorState::Broken
            }else if damaged(v){
                ExteriorState::Unknown
            }else{
                ExteriorState::Intact
            }
        }
    }
}

/// Column 4 (`Ngoại quan`): NEVER prints "Hư hỏng" and NEVER replaces the exterior label
/// with "Cần đối soát". `review_required` is rendered independently as a warning icon + tooltip.
pub fn exterior_column_display(v:&Value)->(&'static str,ExteriorTone){
    match row_exterior_state(v){
        ExteriorState::Intact=>("Nguyên vẹn",ExteriorTone::Intact),
        ExteriorState::Broken=>("Vỡ màn hình",ExteriorTone::Broken),
        ExteriorState::Unknown=>("Chưa xác định",ExteriorTone::Unknown),
    }
}

pub fn is_row_screen_broken(v:&Value)->bool{
    row_exterior_state(v)==ExteriorState::Broken
}

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct OtaTarget{
    pub version:String,
    pub semver:(u32,u32,u32),
    pub stale:bool,
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum OtaRowStatus{
    NotApplicable,
    Unverified,
    UpToDate,
    Outdated,
    HigherThanTarget,
}
impl OtaRowStatus{
    pub fn is_outdated(self)->bool{
        matches!(self,Self::Outdated|Self::HigherThanTarget)
    }
}

pub fn parse_strict_semver3(raw:&str)->Option<(u32,u32,u32)>{
    let s=raw.trim();
    let s=s.strip_prefix('v').or_else(||s.strip_prefix('V')).unwrap_or(s);
    let mut parts=s.split('.');
    let p1=parts.next()?;
    let p2=parts.next()?;
    let p3=parts.next()?;
    if parts.next().is_some(){return None;}
    let parse_part=|p:&str|->Option<u32>{
        if p.is_empty()||(p.len()>1&&p.starts_with('0'))||!p.bytes().all(|b|b.is_ascii_digit()){
            return None;
        }
        p.parse::<u32>().ok()
    };
    Some((parse_part(p1)?,parse_part(p2)?,parse_part(p3)?))
}

pub fn extract_ota_target(stats:Option<&Value>)->Option<OtaTarget>{
    let t=stats?.get("ota_target")?;
    if t.get("status").and_then(Value::as_str)!=Some("verified"){return None;}
    if t.get("release_tag").and_then(Value::as_str).is_some_and(|tag|tag.trim().starts_with("manager-v")){return None;}
    let ver=t.get("version").and_then(Value::as_str)?.trim();
    let semver=parse_strict_semver3(ver)?;
    let stale=t.get("stale").and_then(Value::as_bool).unwrap_or(false);
    Some(OtaTarget{version:format!("{}.{}.{}",semver.0,semver.1,semver.2),semver,stale})
}

pub fn row_launcher_version(v:&Value)->String{
    let direct=text(v,"launcher_version").trim();
    if !direct.is_empty(){return direct.to_owned();}
    let nested=v.pointer("/device_info/launcher_version").and_then(Value::as_str).unwrap_or("").trim();
    nested.to_owned()
}

pub fn evaluate_row_ota(v:&Value,target:Option<&OtaTarget>)->OtaRowStatus{
    if pending(v)||is_unenrolled_asset(v){return OtaRowStatus::NotApplicable;}
    let Some(t)=target else{return OtaRowStatus::Unverified;};
    let ver=row_launcher_version(v);
    match parse_strict_semver3(&ver){
        Some(cur) if cur==t.semver=>OtaRowStatus::UpToDate,
        Some(cur) if cur>t.semver=>OtaRowStatus::HigherThanTarget,
        _=>OtaRowStatus::Outdated,
    }
}

pub fn is_row_ota_outdated(v:&Value,target:Option<&OtaTarget>)->bool{
    evaluate_row_ota(v,target).is_outdated()
}

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct LauncherCellInfo{
    pub label:String,
    pub version_label:String,
    pub mode_label:&'static str,
    pub ota_status:OtaRowStatus,
    pub ota_outdated:bool,
    pub locked:bool,
    pub health_warning:bool,
    pub capabilities:supra_pda_manager_core::v2_contract::LauncherCapabilities,
}

pub fn launcher_column_display(v:&Value,at_ms:i64,live_locked:bool,target:Option<&OtaTarget>)->LauncherCellInfo{
    let capabilities=supra_pda_manager_core::v2_contract::LauncherCapabilities::from_row(v);
    if is_unenrolled_asset(v){
        return LauncherCellInfo{
            label:"Chưa cài".into(),
            version_label:"Chưa cài".into(),
            mode_label:"Chưa cài",
            ota_status:OtaRowStatus::NotApplicable,
            ota_outdated:false,
            locked:false,
            health_warning:false,
            capabilities,
        };
    }
    let mode_prefix=if capabilities.is_owner_mode(v){"Owner"}else{"Thường"};
    let ver=row_launcher_version(v);
    let clean_ver=ver.trim().trim_start_matches(['v','V']);
    let version_label=if clean_ver.is_empty(){
        "—".into()
    }else{
        format!("v{clean_ver}")
    };
    let label=if clean_ver.is_empty(){
        mode_prefix.to_owned()
    }else{
        format!("{mode_prefix}_v{clean_ver}")
    };
    let locked=live_locked||row_locked_from_snapshot(v,at_ms);
    let ota_status=evaluate_row_ota(v,target);
    let ota_outdated=ota_status.is_outdated();
    let health_warning=capabilities.has_health_warning();
    LauncherCellInfo{label,version_label,mode_label:mode_prefix,ota_status,ota_outdated,locked,health_warning,capabilities}
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum VersionTone{
    CurrentFresh,
    Outdated,
    Neutral,
}

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct VersionCellDisplay{
    pub text:String,
    pub tone:VersionTone,
    pub owner_tooltip:Option<&'static str>,
}

/// PACK8 G4 §5: Minimal Version cell (actual version text only, no bullet/exclamation/lock icon).
/// - Current verified fresh OTA target (!stale && cur == target) => CurrentFresh (green)
/// - Older than verified fresh OTA target (!stale && cur < target) => Outdated (orange)
/// - Unknown, uninstalled ("Chưa cài"), stale target, or ahead of target => Neutral
/// - Hover tooltip ONLY shows verified "Launcher Owner" / "Launcher thường", or "Chưa xác minh" when unknown (None if Chưa cài).
pub fn version_cell_display(v:&Value,target:Option<&OtaTarget>)->VersionCellDisplay{
    if is_unenrolled_asset(v){
        return VersionCellDisplay{
            text:"Chưa cài".into(),
            tone:VersionTone::Neutral,
            owner_tooltip:None,
        };
    }
    let ver=row_launcher_version(v);
    let clean_ver=ver.trim().trim_start_matches(['v','V']);
    let text=if clean_ver.is_empty(){"—".into()}else{format!("v{clean_ver}")};
    let tone=match (parse_strict_semver3(&ver),target){
        (Some(cur),Some(t)) if !t.stale&&!pending(v)=>{
            if cur==t.semver{VersionTone::CurrentFresh}
            else if cur<t.semver{VersionTone::Outdated}
            else{VersionTone::Neutral}
        }
        _=>VersionTone::Neutral,
    };
    let caps=supra_pda_manager_core::v2_contract::LauncherCapabilities::from_row(v);
    let owner_tooltip=match caps.verified_owner_mode(v){
        Some(true)=>Some("Launcher Owner"),
        Some(false)=>Some("Launcher thường"),
        None=>Some("Chưa xác minh"),
    };
    VersionCellDisplay{text,tone,owner_tooltip}
}

pub fn version_sort_key(v:&Value)->String{
    if is_unenrolled_asset(v){return "0:00000.00000.00000:chua cai".into();}
    let ver=row_launcher_version(v);
    if let Some((a,b,c))=parse_strict_semver3(&ver){
        format!("2:{a:05}.{b:05}.{c:05}")
    }else{
        let clean=ver.trim().trim_start_matches(['v','V']).to_lowercase();
        if clean.is_empty(){"1:00000.00000.00000".into()}else{format!("1:{clean}")}
    }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum TimedLockActiveKind{
    None,
    Timed{until_ms:i64,remaining_ms:i64},
    Indefinite,
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum TimedLockCommandStatus{
    Idle,
    PendingDelivery,
    Received,
    Locked,
    UnlockQueued,
    Unlocked,
    Rejected,
    Expired,
    Cancelled,
    Unverified,
}

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct TimedLockView{
    pub active:TimedLockActiveKind,
    pub command_status:TimedLockCommandStatus,
    pub command_reason:String,
    pub revision:i64,
    pub received_revision:i64,
    pub applied_revision:i64,
}

pub fn safe_lock_reason_vi(reason:&str)->&'static str{
    match reason.trim(){
        "NO_ACTIVE_RECOVERY_KEY"=>"chưa có mã khôi phục khả dụng",
        "RECOVERY_CHALLENGE_UNAVAILABLE"=>"chưa tạo được mã thử thách khôi phục",
        "PENDING_TTL_EXPIRED"=>"hết thời gian chờ (24 giờ)",
        "MANAGER_UNLOCK"=>"quản trị đã hủy/mở khóa",
        "LOCAL_OTP_UNLOCK"=>"đã mở khóa bằng OTP trên PDA",
        "CREDENTIAL_ROTATED"=>"đã đổi phiên đăng ký",
        ""=>"",
        _=>"thiết bị từ chối",
    }
}

impl TimedLockView{
    pub fn is_active(&self)->bool{!matches!(self.active,TimedLockActiveKind::None)}
    pub fn is_indefinite(&self)->bool{matches!(self.active,TimedLockActiveKind::Indefinite)}
    pub fn is_pending_lock(&self)->bool{
        matches!(self.command_status,TimedLockCommandStatus::PendingDelivery|TimedLockCommandStatus::Received)
    }
    pub fn is_unlock_pending(&self)->bool{self.command_status==TimedLockCommandStatus::UnlockQueued}
    pub fn can_unlock_or_cancel(&self)->bool{self.is_active()||self.is_pending_lock()}
    pub fn active_summary(&self)->Option<String>{
        match self.active{
            TimedLockActiveKind::None=>None,
            TimedLockActiveKind::Indefinite=>Some("Đang khóa · vô thời hạn".into()),
            TimedLockActiveKind::Timed{remaining_ms,..}=>{
                let mins=((remaining_ms.saturating_add(59_999))/60_000).max(1);
                Some(format!("Đang khóa · còn {mins} phút"))
            }
        }
    }
    pub fn command_summary(&self)->Option<String>{
        let active=self.is_active();
        let why=safe_lock_reason_vi(&self.command_reason);
        match self.command_status{
            TimedLockCommandStatus::Rejected=>{
                let prefix=if active{"Lệnh mới bị từ chối"}else{"Bị từ chối"};
                if why.is_empty(){Some(prefix.into())}else{Some(format!("{prefix} · {why}"))}
            }
            TimedLockCommandStatus::Expired=>{
                Some(if active{"Lệnh mới hết thời gian chờ"}else{"Hết thời gian chờ"}.into())
            }
            TimedLockCommandStatus::Cancelled=>{
                Some(if active{"Lệnh mới đã hủy"}else{"Đã hủy"}.into())
            }
            TimedLockCommandStatus::PendingDelivery=>{
                Some(if active{"Đang chờ PDA nhận lệnh mới"}else{"Chờ PDA nhận"}.into())
            }
            TimedLockCommandStatus::Received=>{
                Some(if active{"PDA đã nhận lệnh mới (chờ áp dụng)"}else{"Đã nhận · chờ áp dụng"}.into())
            }
            TimedLockCommandStatus::UnlockQueued=>Some("Chờ PDA xác nhận mở khóa".into()),
            TimedLockCommandStatus::Unverified=>Some("Chưa xác minh trạng thái khóa".into()),
            TimedLockCommandStatus::Idle|TimedLockCommandStatus::Locked|TimedLockCommandStatus::Unlocked=>None,
        }
    }
    pub fn combined_summary(&self)->String{
        match (self.active_summary(),self.command_summary()){
            (Some(a),Some(c))=>format!("{a} • {c}"),
            (Some(a),None)=>a,
            (None,Some(c))=>c,
            (None,None)=>"Không khóa".into(),
        }
    }
}

/// Single authoritative TimedLock classifier used across table rows, filters, KPI,
/// action buttons, tooltips, detail modal, dialogs, and worker idle checks.
/// Separates currently effective active lock from latest command outcome, evaluates
/// terminal statuses BEFORE revision diffs, and preserves legacy #1070 fallback.
pub fn classify_timed_lock(v:&Value,at_ms:i64)->TimedLockView{
    let rev=v.get("lock_revision").and_then(Value::as_i64).unwrap_or(0);
    let rec=v.get("lock_received_revision").and_then(Value::as_i64).unwrap_or(0);
    let app=v.get("lock_applied_revision").and_then(Value::as_i64).unwrap_or(0);
    let raw_cmd=v.get("lock_command_status").and_then(Value::as_str)
        .or_else(||v.get("lock_status").and_then(Value::as_str))
        .unwrap_or("")
        .trim();
    let raw_eff=v.get("lock_status").and_then(Value::as_str).unwrap_or("").trim();
    let reason=v.get("lock_command_reason").and_then(Value::as_str)
        .filter(|s|!s.is_empty())
        .or_else(||v.get("lock_reason").and_then(Value::as_str))
        .unwrap_or("")
        .to_owned();

    // 1. Determine currently effective active lock
    let active=if let Some(explicit_active)=v.get("lock_active").and_then(Value::as_bool){
        if !explicit_active{
            TimedLockActiveKind::None
        }else if v.get("lock_active_mode").and_then(Value::as_str)==Some("INDEFINITE")
            ||v.get("lock_indefinite_active").and_then(Value::as_bool)==Some(true)
        {
            TimedLockActiveKind::Indefinite
        }else{
            let until=v.get("lock_active_until_ms").and_then(Value::as_i64)
                .filter(|&u|u>0)
                .or_else(||v.get("lock_until_ms").and_then(Value::as_i64))
                .unwrap_or(0);
            if until>at_ms{
                TimedLockActiveKind::Timed{until_ms:until,remaining_ms:until.saturating_sub(at_ms)}
            }else{
                TimedLockActiveKind::None
            }
        }
    }else{
        // Legacy / pre-1A rows without explicit lock_active
        let non_active_explicit=matches!(raw_eff,"PENDING_DELIVERY"|"UNLOCK_QUEUED"|"UNLOCKED"|"REJECTED"|"EXPIRED"|"CANCELLED");
        if non_active_explicit{
            TimedLockActiveKind::None
        }else if v.get("lock_indefinite_active").and_then(Value::as_bool)==Some(true){
            TimedLockActiveKind::Indefinite
        }else{
            let until=v.get("lock_until_ms").and_then(Value::as_i64).unwrap_or(0);
            if until>at_ms{
                TimedLockActiveKind::Timed{until_ms:until,remaining_ms:until.saturating_sub(at_ms)}
            }else{
                TimedLockActiveKind::None
            }
        }
    };

    // 2. Determine latest command status (explicit terminal states FIRST, then consistency, then legacy revisions)
    let inconsistent=rev<0||rec<0||app<0||(rev>0&&(rec>rev||app>rev||app>rec));
    let command_status=if inconsistent{
        TimedLockCommandStatus::Unverified
    }else if !raw_cmd.is_empty(){
        match raw_cmd{
            "REJECTED"=>TimedLockCommandStatus::Rejected,
            "EXPIRED"=>TimedLockCommandStatus::Expired,
            "CANCELLED"=>TimedLockCommandStatus::Cancelled,
            "UNLOCK_QUEUED"=>TimedLockCommandStatus::UnlockQueued,
            "UNLOCKED"=>TimedLockCommandStatus::Unlocked,
            "PENDING_DELIVERY"=>TimedLockCommandStatus::PendingDelivery,
            "RECEIVED"=>TimedLockCommandStatus::Received,
            "LOCKED"=>if matches!(active,TimedLockActiveKind::None){TimedLockCommandStatus::Unlocked}else{TimedLockCommandStatus::Locked},
            "IDLE"=>TimedLockCommandStatus::Idle,
            _=>TimedLockCommandStatus::Unverified,
        }
    }else if rev==0{
        TimedLockCommandStatus::Idle
    }else if rec<rev{
        TimedLockCommandStatus::PendingDelivery
    }else if app<rev{
        TimedLockCommandStatus::Received
    }else if !matches!(active,TimedLockActiveKind::None){
        TimedLockCommandStatus::Locked
    }else{
        TimedLockCommandStatus::Unlocked
    };

    TimedLockView{active,command_status,command_reason:reason,revision:rev,received_revision:rec,applied_revision:app}
}

pub fn row_timed_lock_active(v:&Value,at_ms:i64)->bool{
    classify_timed_lock(v,at_ms).is_active()
}
pub fn row_locked_from_snapshot(v:&Value,at_ms:i64)->bool{
    if pending(v)||is_unenrolled_asset(v){return false;}
    if row_timed_lock_active(v,at_ms){return true;}
    if matches!(v.get("lifecycle").and_then(Value::as_str),Some("LOCKED")){return true;}
    matches!(
        v.get("lock_level").and_then(Value::as_str).and_then(supra_pda_manager_core::v2_contract::LockLevel::parse),
        Some(supra_pda_manager_core::v2_contract::LockLevel::FullDo|supra_pda_manager_core::v2_contract::LockLevel::LimitedOverlay)
    )
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct RowClassification{
    pub is_manual:bool,
    pub status:OperationalStatus,
    pub asset_available:bool,
    pub exterior_state:ExteriorState,
    pub screen_broken:bool,
    pub review_required:bool,
    pub launcher_locked:bool,
    pub ota_status:OtaRowStatus,
    pub ota_outdated:bool,
}

/// Classifies one non-pending PDA row into the 5 mutually exclusive operational statuses
/// and orthogonal exterior / lock / OTA flags.
pub fn classify_row(r:&Value,at_ms:i64,live_locked:bool,target:Option<&OtaTarget>)->Option<RowClassification>{
    use supra_pda_manager_core::v2_contract::{AssetState,DeviceStatus};
    if pending(r){return None;}
    let is_manual=is_unenrolled_asset(r);
    let has_session=!text(r,"session").is_empty();
    let status_v2=r.get("status").and_then(Value::as_str).and_then(DeviceStatus::parse);
    let asset_st=r.get("asset_state").and_then(Value::as_str).and_then(AssetState::parse);
    let repair_active=r.get("repair_v2").is_some_and(|m|!matches!(m.get("status").and_then(Value::as_str),Some("CANCELLED"|"EXPIRED"|"REENROLLED")));
    let is_damaged=damaged(r)||status_v2==Some(DeviceStatus::Damaged);
    let life=text(r,"lifecycle");

    let status=if asset_st==Some(AssetState::SentForRepair)
        || status_v2==Some(DeviceStatus::InRepair)
        || repair_active
        || (asset_st.is_none() && matches!(life,"PENDING_REPAIR"|"IN_REPAIR") && !is_damaged)
    {
        OperationalStatus::SentForRepair
    }else if asset_st==Some(AssetState::DamagedAtDc) || is_damaged{
        OperationalStatus::DamagedAtDc
    }else if asset_st==Some(AssetState::LentOut) && !has_session{
        OperationalStatus::LentOut
    }else if has_session || status_v2==Some(DeviceStatus::InUse) || matches!(life,"BORROWED"|"IN_USE"){
        OperationalStatus::InUse
    }else{
        OperationalStatus::Idle
    };

    let exterior_state=row_exterior_state(r);
    let screen_broken=exterior_state==ExteriorState::Broken;
    let review_required=review_flag(r);
    let launcher_locked=!is_manual&&(live_locked||row_locked_from_snapshot(r,at_ms));
    let ota_status=if is_manual{OtaRowStatus::NotApplicable}else{evaluate_row_ota(r,target)};
    let ota_outdated=!is_manual&&ota_status.is_outdated();
    Some(RowClassification{
        is_manual,
        status,
        asset_available:status.is_available(),
        exterior_state,
        screen_broken,
        review_required,
        launcher_locked,
        ota_status,
        ota_outdated,
    })
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum KpiFilter{
    All,
    Available,
    Unavailable,
    LentOut,
    DamagedAtDc,
    SentForRepair,
    ExteriorIntact,
    ExteriorBroken,
    Idle,
    InUse,
    LauncherLocked,
    OtaOutdated,
}
impl KpiFilter{
    pub fn label(self)->&'static str{
        match self{
            Self::All=>"Tổng PDA",
            Self::Available=>"Khả dụng",
            Self::Unavailable=>"Không khả dụng",
            Self::LentOut=>"Bộ phận khác mượn",
            Self::DamagedAtDc=>"Hư hỏng tại DC",
            Self::SentForRepair=>"Hư hỏng gửi đi sửa chữa",
            Self::ExteriorIntact=>"Nguyên vẹn",
            Self::ExteriorBroken=>"Vỡ màn hình",
            Self::Idle=>"Đang rảnh",
            Self::InUse=>"Đang sử dụng",
            Self::LauncherLocked=>"Khóa Launcher",
            Self::OtaOutdated=>"Chưa cập nhật OTA",
        }
    }
    pub fn cluster(self)->u8{
        match self{
            Self::All|Self::Available|Self::Unavailable=>1,
            Self::LentOut|Self::DamagedAtDc|Self::SentForRepair=>2,
            Self::ExteriorIntact|Self::ExteriorBroken=>3,
            Self::Idle|Self::InUse=>4,
            Self::LauncherLocked=>5,
            Self::OtaOutdated=>6,
        }
    }
}

#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Kpi12{
    pub total:usize,
    pub available:usize,
    pub unavailable:usize,
    pub lent_out:usize,
    pub damaged_at_dc:usize,
    pub sent_for_repair:usize,
    pub intact:usize,
    pub screen_broken:usize,
    pub exterior_unknown:usize,
    pub idle:usize,
    pub in_use:usize,
    pub launcher_locked:usize,
    pub ota_outdated:usize,
    pub ota_target_verified:bool,
    pub ota_target_stale:bool,
    pub pending_approval:usize,
}
impl Kpi12{
    pub fn count_for(self,f:KpiFilter)->usize{
        match f{
            KpiFilter::All=>self.total,
            KpiFilter::Available=>self.available,
            KpiFilter::Unavailable=>self.unavailable,
            KpiFilter::LentOut=>self.lent_out,
            KpiFilter::DamagedAtDc=>self.damaged_at_dc,
            KpiFilter::SentForRepair=>self.sent_for_repair,
            KpiFilter::ExteriorIntact=>self.intact,
            KpiFilter::ExteriorBroken=>self.screen_broken,
            KpiFilter::Idle=>self.idle,
            KpiFilter::InUse=>self.in_use,
            KpiFilter::LauncherLocked=>self.launcher_locked,
            KpiFilter::OtaOutdated=>self.ota_outdated,
        }
    }
}

pub fn row_matches_kpi_filter(r:&Value,filter:KpiFilter,at_ms:i64,live_locked:bool,target:Option<&OtaTarget>)->bool{
    if filter==KpiFilter::All{return true;}
    let Some(c)=classify_row(r,at_ms,live_locked,target) else{return false;};
    match filter{
        KpiFilter::All=>true,
        KpiFilter::Available=>c.asset_available,
        KpiFilter::Unavailable=>!c.asset_available,
        KpiFilter::LentOut=>c.status==OperationalStatus::LentOut,
        KpiFilter::DamagedAtDc=>c.status==OperationalStatus::DamagedAtDc,
        KpiFilter::SentForRepair=>c.status==OperationalStatus::SentForRepair,
        KpiFilter::ExteriorIntact=>c.exterior_state==ExteriorState::Intact,
        KpiFilter::ExteriorBroken=>c.exterior_state==ExteriorState::Broken,
        KpiFilter::Idle=>c.status==OperationalStatus::Idle,
        KpiFilter::InUse=>c.status==OperationalStatus::InUse,
        KpiFilter::LauncherLocked=>c.launcher_locked,
        KpiFilter::OtaOutdated=>c.ota_outdated,
    }
}

/// Computes the 12-tile KPI block obeying all 5 M2 hard identities:
/// 1) `available = idle + in_use`
/// 2) `unavailable = lent_out + damaged_at_dc + sent_for_repair`
/// 3) `total = available + unavailable`
/// 4) `intact + screen_broken = total`
/// 5) manual (unenrolled) assets never count toward `launcher_locked` or `ota_outdated`.
fn normalized_serial_key(v:&Value)->String{
    text(v,"serial").chars().filter(|c|c.is_ascii_alphanumeric()).map(|c|c.to_ascii_uppercase()).collect()
}

pub fn compute_kpi_12(
    rows:&[Value],
    stats:Option<&Value>,
    live_locked_keys:&BTreeSet<String>,
    at_ms:i64,
)->Kpi12{
    let mut kpi=Kpi12::default();
    let target=extract_ota_target(stats);
    kpi.ota_target_verified=target.is_some();
    kpi.ota_target_stale=target.as_ref().is_some_and(|t|t.stale);
    if !rows.is_empty(){
        let enrolled_serials:BTreeSet<String>=rows.iter()
            .filter(|r|!pending(r)&&!is_unenrolled_asset(r))
            .map(normalized_serial_key)
            .filter(|s|!s.is_empty())
            .collect();
        let mut seen:BTreeSet<String>=BTreeSet::new();
        for r in rows{
            let id=asset_selection_id(r);
            if !seen.insert(id){continue;}
            if pending(r){
                kpi.pending_approval+=1;
                continue;
            }
            if is_unenrolled_asset(r){
                let serial=normalized_serial_key(r);
                if !serial.is_empty()&&enrolled_serials.contains(&serial){continue;}
            }
            let dk=text(r,"device_key");
            let live_locked=!dk.is_empty()&&live_locked_keys.contains(dk);
            let Some(c)=classify_row(r,at_ms,live_locked,target.as_ref()) else{continue;};
            match c.status{
                OperationalStatus::Idle=>kpi.idle+=1,
                OperationalStatus::InUse=>kpi.in_use+=1,
                OperationalStatus::LentOut=>kpi.lent_out+=1,
                OperationalStatus::DamagedAtDc=>kpi.damaged_at_dc+=1,
                OperationalStatus::SentForRepair=>kpi.sent_for_repair+=1,
            }
            match c.exterior_state{
                ExteriorState::Intact=>kpi.intact+=1,
                ExteriorState::Broken=>kpi.screen_broken+=1,
                ExteriorState::Unknown=>kpi.exterior_unknown+=1,
            }
            if c.launcher_locked{kpi.launcher_locked+=1;}
            if c.ota_outdated{kpi.ota_outdated+=1;}
        }
        kpi.available=kpi.idle+kpi.in_use;
        kpi.unavailable=kpi.lent_out+kpi.damaged_at_dc+kpi.sent_for_repair;
        kpi.total=kpi.available+kpi.unavailable;
        return kpi;
    }
    if let Some(k)=supra_pda_manager_core::v2_contract::KpiV21::from_stats(stats){
        kpi.idle=k.idle.min(k.available);
        kpi.in_use=k.in_use;
        kpi.available=kpi.idle+kpi.in_use;
        kpi.damaged_at_dc=k.damaged_at_dc;
        kpi.sent_for_repair=k.sent_for_repair;
        kpi.unavailable=kpi.lent_out+kpi.damaged_at_dc+kpi.sent_for_repair;
        kpi.total=kpi.available+kpi.unavailable;
        kpi.intact=kpi.total;
        kpi.screen_broken=0;
        kpi.launcher_locked=k.launcher_locked;
        kpi.ota_outdated=k.ota_outdated;
    }
    kpi
}

#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct SelectionCapabilities{
    pub total_selected:usize,
    pub enrolled_count:usize,
    pub manual_count:usize,
    pub active_loan_count:usize,
    pub server_loan_count:usize,
    pub reapproval_eligible_count:usize,
    pub can_lock_unlock:bool,
    pub can_notice:bool,
    pub can_exit_mnv:bool,
    pub can_offline_otp:bool,
    pub can_shift_change:bool,
    pub can_timed_lock:bool,
    pub can_update_asset:bool,
    pub can_sync_now:bool,
    pub can_remote_uninstall:bool,
    pub can_reset_approval:bool,
    pub can_view_detail_log:bool,
    pub can_delete_device:bool,
}

/// M4 capability gating: unenrolled manual assets enable ONLY
/// `Cập nhật tài sản`, `Xem chi tiết & Nhật ký`, `Xóa thiết bị`.
/// `Cập nhật tài sản` supports single and multi-select (manual, enrolled, or mixed).
/// `Cấp Offline OTP` is enabled ONLY when exactly 1 enrolled PDA is selected.
pub fn compute_selection_capabilities(
    targets:&[&Value],
    online:bool,
    authenticated:bool,
    busy:bool,
    is_owner:bool,
    at_ms:i64,
)->SelectionCapabilities{
    let mut cap=SelectionCapabilities{total_selected:targets.len(),..Default::default()};
    for r in targets{
        if pending(r){continue;}
        if is_unenrolled_asset(r){
            cap.manual_count+=1;
        }else{
            cap.enrolled_count+=1;
            let has_session=!text(r,"session").is_empty();
            let return_pending=r.get("return_pending").and_then(Value::as_i64).unwrap_or(0)!=0;
            if has_session{cap.server_loan_count+=1;}
            if has_session&&!return_pending{cap.active_loan_count+=1;}
            if !has_session&&!return_pending&&text(r,"conflict_session").is_empty()&&!row_timed_lock_active(r,at_ms)
                &&r.get("reapproval_supported").and_then(Value::as_bool)==Some(true)
            {
                cap.reapproval_eligible_count+=1;
            }
        }
    }
    let active=online&&!busy;
    let only_enrolled=cap.enrolled_count>0&&cap.manual_count==0;
    cap.can_lock_unlock=active&&only_enrolled&&cap.enrolled_count<=100;
    cap.can_notice=active&&only_enrolled&&cap.enrolled_count<=100;
    cap.can_exit_mnv=active&&cap.manual_count==0&&cap.server_loan_count>0&&cap.server_loan_count<=100;
    cap.can_offline_otp=(online||authenticated)&&!busy&&cap.total_selected==1&&cap.enrolled_count==1&&cap.manual_count==0;
    cap.can_shift_change=active&&only_enrolled&&cap.enrolled_count<=200&&cap.server_loan_count>0;
    cap.can_timed_lock=active&&only_enrolled&&cap.enrolled_count<=100;
    cap.can_update_asset=active&&(cap.enrolled_count+cap.manual_count)>=1;
    cap.can_sync_now=active&&only_enrolled;
    cap.can_remote_uninstall=active&&is_owner&&only_enrolled;
    cap.can_reset_approval=active&&cap.manual_count==0&&cap.reapproval_eligible_count>0;
    cap.can_view_detail_log=cap.total_selected==1&&(cap.enrolled_count==1||cap.manual_count==1);
    cap.can_delete_device=active&&is_owner&&cap.total_selected>0&&(cap.enrolled_count>0||cap.manual_count>0);
    cap
}

// =============================================================================
// PACK 6 G4: Shift, Permission Report & Notice Display helpers
// =============================================================================

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ShiftTone{
    Assigned,
    PendingSelection,
    PendingVerification,
    Unassigned,
    Empty,
    Unsupported,
}

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct ShiftCellInfo{
    pub label:String,
    pub tooltip:String,
    pub sort_key:String,
    pub tone:ShiftTone,
}

pub fn shift_label(code:&str)->&'static str{
    match code{
        "CA_1"=>"Ca 1",
        "CA_2"=>"Ca 2",
        "CA_HC"=>"Ca HC",
        _=>"",
    }
}

pub fn vn_today_from_utc(now_utc:chrono::DateTime<chrono::Utc>)->chrono::NaiveDate{
    let vn_offset=chrono::FixedOffset::east_opt(7*3600).expect("UTC+7 offset valid");
    now_utc.with_timezone(&vn_offset).date_naive()
}

pub fn vn_today()->chrono::NaiveDate{
    vn_today_from_utc(chrono::Utc::now())
}

pub fn format_iso_date(d:chrono::NaiveDate)->String{
    d.format("%Y-%m-%d").to_string()
}

pub fn format_vn_date(d:chrono::NaiveDate)->String{
    d.format("%d/%m/%Y").to_string()
}

pub fn parse_iso_date(s:&str)->Option<chrono::NaiveDate>{
    let trimmed=s.trim();
    let b=trimmed.as_bytes();
    if b.len()!=10||b[4]!=b'-'||b[7]!=b'-'{return None;}
    if !b.iter().enumerate().all(|(i,c)|i==4||i==7||c.is_ascii_digit()){return None;}
    let y:i32=trimmed[0..4].parse().ok()?;
    let m:u32=trimmed[5..7].parse().ok()?;
    let d:u32=trimmed[8..10].parse().ok()?;
    chrono::NaiveDate::from_ymd_opt(y,m,d)
}

pub fn format_iso_as_vn_date(s:&str)->String{
    parse_iso_date(s).map(format_vn_date).unwrap_or_else(||s.trim().to_owned())
}

pub fn is_iso_business_date(s:&str)->bool{
    parse_iso_date(s).is_some()
}

pub fn days_in_month(year:i32,month:u32)->u32{
    if !(1..=12).contains(&month){return 0;}
    let (ny,nm)=if month==12{(year+1,1)}else{(year,month+1)};
    let Some(first)=chrono::NaiveDate::from_ymd_opt(year,month,1) else {return 0;};
    let Some(next)=chrono::NaiveDate::from_ymd_opt(ny,nm,1) else {return 0;};
    (next-first).num_days().max(0) as u32
}

pub fn shift_calendar_month(year:i32,month:u32,delta_months:i32)->(i32,u32){
    let clamped_m=month.clamp(1,12) as i32;
    let total=(year*12+(clamped_m-1)).saturating_add(delta_months);
    let min_total=2000*12;
    let max_total=2100*12+11;
    let bounded=total.clamp(min_total,max_total);
    (bounded.div_euclid(12),(bounded.rem_euclid(12)+1) as u32)
}

pub fn shift_calendar_year(year:i32,month:u32,delta_years:i32)->(i32,u32){
    ((year.saturating_add(delta_years)).clamp(2000,2100),month.clamp(1,12))
}

/// Returns a Monday-first (T2..CN) calendar grid for `(year, month)`, padded to full 7-day weeks.
pub fn calendar_month_grid(year:i32,month:u32)->Vec<Option<chrono::NaiveDate>>{
    use chrono::Datelike;
    let Some(first)=chrono::NaiveDate::from_ymd_opt(year,month,1) else {return Vec::new();};
    let lead=first.weekday().num_days_from_monday() as usize;
    let dim=days_in_month(year,month);
    let mut cells=Vec::with_capacity(((lead+dim as usize+6)/7)*7);
    cells.resize(lead,None);
    for day in 1..=dim{
        cells.push(chrono::NaiveDate::from_ymd_opt(year,month,day));
    }
    while cells.len()%7!=0{
        cells.push(None);
    }
    cells
}

pub fn shift_column_display(row:&Value,server_shift_v1:bool)->ShiftCellInfo{
    if is_unenrolled_asset(row)||pending(row){
        return ShiftCellInfo{label:"—".into(),tooltip:"Chưa áp dụng Ca làm việc".into(),sort_key:"9".into(),tone:ShiftTone::Empty};
    }
    if !server_shift_v1{
        return ShiftCellInfo{label:"—".into(),tooltip:"Máy chủ chưa hỗ trợ Ca làm việc".into(),sort_key:"8".into(),tone:ShiftTone::Unsupported};
    }
    let has_session=!text(row,"session").is_empty();
    let st=text(row,"shift_status");
    let code=text(row,"shift_code");
    let lbl=text(row,"shift_label");
    let bd=text(row,"shift_business_date");
    let rev=row.get("shift_revision").and_then(Value::as_i64).unwrap_or(0);
    let src=text(row,"shift_business_date_source");
    let verified=row.get("shift_time_verified").and_then(Value::as_bool).unwrap_or(false);
    let cont=row.get("shift_continued_from_previous_day").and_then(Value::as_bool).unwrap_or(false);
    if !has_session||st=="IDLE"{
        return ShiftCellInfo{label:"—".into(),tooltip:"Không có phiên mượn".into(),sort_key:"7".into(),tone:ShiftTone::Empty};
    }
    match st{
        "ASSIGNED"=>{
            let shown=if !lbl.is_empty(){lbl.to_owned()}else{shift_label(code).to_owned()};
            let shown=if shown.is_empty(){code.to_owned()}else{shown};
            let mut tip=format!("Ca: {shown}");
            if !bd.is_empty(){tip.push_str(&format!("\nNgày nghiệp vụ: {bd}"));}
            if rev>0{tip.push_str(&format!("\nRevision Ca: {rev}"));}
            if cont{tip.push_str("\nNối từ ngày trước (D-1)");}
            if !src.is_empty(){tip.push_str(&format!("\nNguồn ngày: {src}"));}
            tip.push_str(if verified{"\nGiờ sự kiện: Đã xác minh"}else{"\nGiờ sự kiện: Chưa xác minh độc lập"});
            let sort=match code{"CA_1"=>"1_CA_1","CA_2"=>"2_CA_2","CA_HC"=>"3_CA_HC",_=>"3_OTHER"}.to_owned();
            ShiftCellInfo{label:shown,tooltip:tip,sort_key:sort,tone:ShiftTone::Assigned}
        }
        "PENDING_SHIFT_VERIFICATION"=>{
            ShiftCellInfo{
                label:"Chờ xác minh".into(),
                tooltip:"Chờ xác minh Ca — cần quản trị viên xác nhận ngày nghiệp vụ trong hộp thoại Đổi ca.".into(),
                sort_key:"4_VERIFY".into(),
                tone:ShiftTone::PendingVerification,
            }
        }
        "PENDING_SELECTION"=>{
            let mut tip="Chờ nhân viên chọn Ca lần đầu".to_owned();
            if !bd.is_empty(){tip.push_str(&format!(" (ngày {bd})"));}
            ShiftCellInfo{label:"Chờ chọn".into(),tooltip:tip,sort_key:"5_SELECT".into(),tone:ShiftTone::PendingSelection}
        }
        "UNASSIGNED"=>{
            ShiftCellInfo{
                label:"Chưa gán".into(),
                tooltip:"Phiên cũ hoặc thiếu dữ liệu Ca — quản trị viên có thể gán qua Đổi ca.".into(),
                sort_key:"6_UNASSIGNED".into(),
                tone:ShiftTone::Unassigned,
            }
        }
        _=>{
            ShiftCellInfo{label:"—".into(),tooltip:"Chưa có dữ liệu Ca từ máy chủ".into(),sort_key:"8".into(),tone:ShiftTone::Empty}
        }
    }
}

/// Builds strict preview-pinned `groups[]` for POST /shift-change.
/// Never reconstructs expectations from the refreshed device table.
pub fn build_shift_change_groups(preview_groups:&[Value])->Result<Vec<Value>,&'static str>{
    if preview_groups.is_empty(){return Err("Không có nhóm hợp lệ để đổi Ca.");}
    let mut out=Vec::with_capacity(preview_groups.len());
    for g in preview_groups{
        let emp=text(g,"employee_code");
        let bd=text(g,"business_date");
        if emp.is_empty()||!is_iso_business_date(&bd){return Err("Dữ liệu nhóm thiếu MNV hoặc ngày nghiệp vụ hợp lệ.");}
        let rev=g.get("current_shift_revision").and_then(Value::as_i64).ok_or("Thiếu current_shift_revision từ preview.")?;
        if rev<0{return Err("Revision Ca không hợp lệ.");}
        let all_keys=g.get("all_device_keys").and_then(Value::as_array).ok_or("Thiếu all_device_keys từ preview.")?;
        let mut expected_keys=Vec::with_capacity(all_keys.len());
        for k in all_keys{
            let s=k.as_str().ok_or("device_key không hợp lệ.")?;
            if s.len()!=64{return Err("device_key không hợp lệ.");}
            expected_keys.push(Value::String(s.to_owned()));
        }
        if expected_keys.is_empty(){return Err("Nhóm không có thiết bị nào.");}
        let all_sessions=g.get("all_sessions").and_then(Value::as_object).ok_or("Thiếu all_sessions từ preview.")?;
        if all_sessions.len()!=expected_keys.len(){return Err("expected_sessions không khớp số lượng all_device_keys.");}
        let mut item=serde_json::json!({
            "employee_code":emp,
            "business_date":bd,
            "expected_shift_revision":rev,
            "expected_device_keys":expected_keys,
            "expected_sessions":Value::Object(all_sessions.clone()),
        });
        if let Some(unres)=g.get("unresolved_device_keys").and_then(Value::as_array).filter(|a|!a.is_empty()){
            item["resolve_device_keys"]=Value::Array(unres.clone());
        }
        out.push(item);
    }
    Ok(out)
}

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct PermissionReportSummary{
    pub reported:bool,
    pub mode_label:String,
    pub headline:String,
    pub missing_badge_count:i64,
    pub grantable_missing:Vec<String>,
    pub os_or_hw_limits:Vec<String>,
    pub policy_items:Vec<String>,
    pub exceptions_summary:String,
}

pub fn permission_report_summary(row:&Value)->PermissionReportSummary{
    let Some(pr)=row.get("permission_report").and_then(Value::as_object) else {
        return PermissionReportSummary{
            reported:false,mode_label:"—".into(),headline:"Chưa báo cáo quyền (chưa có dữ liệu từ PDA)".into(),
            missing_badge_count:0,grantable_missing:Vec::new(),os_or_hw_limits:Vec::new(),policy_items:Vec::new(),exceptions_summary:"—".into(),
        };
    };
    if pr.get("reported").and_then(Value::as_bool)!=Some(true){
        return PermissionReportSummary{
            reported:false,mode_label:"—".into(),headline:"Chưa báo cáo quyền (không suy ra đủ quyền)".into(),
            missing_badge_count:0,grantable_missing:Vec::new(),os_or_hw_limits:Vec::new(),policy_items:Vec::new(),exceptions_summary:"—".into(),
        };
    }
    let mode=pr.get("mode").and_then(Value::as_str).unwrap_or("");
    let mode_label=match mode{
        "DEVICE_OWNER"=>"Device Owner".into(),
        "STANDARD"=>"Launcher thường".into(),
        _=>"Không rõ".into(),
    };
    let missing=pr.get("missing_badge_count").and_then(Value::as_i64).unwrap_or(0);
    let mut grantable_missing=Vec::new();
    let mut os_or_hw_limits=Vec::new();
    let mut policy_items=Vec::new();
    if let Some(items)=pr.get("items").and_then(Value::as_array){
        for it in items{
            let key=it.get("key").and_then(Value::as_str).unwrap_or("");
            let cat=it.get("category").and_then(Value::as_str).unwrap_or("");
            let granted=it.get("granted").and_then(Value::as_bool).unwrap_or(false);
            let badge=it.get("badge").and_then(Value::as_bool).unwrap_or(false);
            let reason=it.get("reason").and_then(Value::as_str).unwrap_or("");
            let entry=if reason.is_empty(){key.to_owned()}else{format!("{key} ({reason})")};
            match cat{
                "OS_OR_ROM_LIMITED"|"HARDWARE_ABSENT"=>os_or_hw_limits.push(entry),
                "POLICY_MANAGED"=>policy_items.push(entry),
                _ if !granted||badge=>grantable_missing.push(entry),
                _=>{}
            }
        }
    }
    let headline=if missing>0||!grantable_missing.is_empty(){
        format!("Thiếu {missing} quyền cấp được ({mode_label})")
    }else{
        format!("Đủ quyền bắt buộc ({mode_label})")
    };
    let exceptions_summary=match pr.get("exceptions").and_then(Value::as_object){
        None=>"Không có ngoại lệ".into(),
        Some(ex)=>{
            let mut parts=Vec::new();
            if let Some(r)=ex.get("ringer").and_then(Value::as_str).filter(|r|*r!="NORMAL"){
                parts.push(format!("Chuông: {r}"));
            }
            if let Some(vols)=ex.get("volumes").and_then(Value::as_object){
                for (k,v) in vols{
                    if let Some(n)=v.as_i64(){parts.push(format!("{k}:{n}"));}
                }
            }
            if let Some(togs)=ex.get("toggles").and_then(Value::as_object){
                for (k,v) in togs{
                    if v.as_bool()==Some(true){parts.push(format!("{k}=BẬT"));}
                }
            }
            if parts.is_empty(){"Không có ngoại lệ".into()}else{parts.join(", ")}
        }
    };
    PermissionReportSummary{reported:true,mode_label,headline,missing_badge_count:missing,grantable_missing,os_or_hw_limits,policy_items,exceptions_summary}
}

pub fn notice_display_status_label(display_status:&str)->&'static str{
    match display_status{
        "QUEUED_UNSENT"=>"Chờ gửi tới PDA",
        "DELIVERED_UNREPORTED"=>"Đã chuyển tới PDA — chưa báo hiển thị",
        "DEFERRED_BLOCKED"=>"Chưa thể hiện (bị chặn/thiếu quyền)",
        "FALLBACK_NOTIFIED"=>"Thông báo dự phòng (client cũ)",
        "DISPLAYED"=>"Đã hiển thị trên PDA",
        "DISMISSED"=>"Đã đọc (ACK)",
        "REVOKED_PENDING"=>"Đã thu hồi — chờ PDA xác nhận đóng",
        "REVOKED_CONFIRMED"=>"Đã thu hồi — PDA đã đóng",
        "EXPIRED"=>"Hết hạn",
        _=>"Chưa rõ trạng thái",
    }
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub enum DeleteEligibility{
    EligibleNormal,
    RequiresEmergency(&'static str),
    Denied(&'static str),
}

/// Shared eligibility check for menu, single-delete modal, and batch-delete preview.
/// Never infers offline-session safety from missing/offline state.
pub fn classify_delete_eligibility(row:&Value,is_owner:bool,at_ms:i64)->DeleteEligibility{
    if !is_owner{
        return DeleteEligibility::Denied("Chỉ OWNER (tamnv2) có quyền xóa thiết bị.");
    }
    if pending(row){
        return DeleteEligibility::Denied("PDA đang ở trạng thái chờ duyệt.");
    }
    if is_unenrolled_asset(row){
        return DeleteEligibility::EligibleNormal;
    }
    if !text(row,"session").is_empty(){
        return DeleteEligibility::RequiresEmergency("PDA đang có phiên mượn — cần Thu hồi khẩn cấp.");
    }
    if row.get("return_pending").and_then(Value::as_i64).unwrap_or(0)!=0{
        return DeleteEligibility::RequiresEmergency("PDA đang chờ xác nhận trả máy — cần Thu hồi khẩn cấp.");
    }
    if !text(row,"conflict_session").is_empty(){
        return DeleteEligibility::RequiresEmergency("PDA đang có xung đột phiên ngoại tuyến — cần Thu hồi khẩn cấp.");
    }
    if row_timed_lock_active(row,at_ms){
        return DeleteEligibility::RequiresEmergency("PDA đang bị khóa nghiệp vụ — cần Thu hồi khẩn cấp.");
    }
    let online=row.get("online").and_then(Value::as_bool).unwrap_or(false);
    if !online{
        return DeleteEligibility::RequiresEmergency("PDA đang mất kết nối (không chứng minh được an toàn phiên offline) — cần Thu hồi khẩn cấp.");
    }
    if row.get("delete_supported").and_then(Value::as_bool)!=Some(true){
        return DeleteEligibility::RequiresEmergency("Launcher chưa hỗ trợ xóa an toàn — cần Thu hồi khẩn cấp.");
    }
    DeleteEligibility::EligibleNormal
}

pub fn delete_batch_item_idempotency_key(batch_id:&str,device_key:&str)->String{
    let raw=format!("delbatch:{batch_id}:{device_key}");
    if raw.len()<=128{raw}else{raw[..128].to_owned()}
}

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct ForceReturnTarget{
    pub device_key:String,
    pub serial:String,
    pub employee:String,
    pub session:String,
    pub loan_rev:i64,
    pub state_rev:i64,
    pub return_pending:bool,
    pub online:bool,
}

/// Captures exact server-recorded loan target for Thoát MNV preview & execution.
/// Allows active loans even when return_pending=1, offline, recall already sent, or legacy launcher.
/// Rejects pending-approval rows, manual assets, idle devices, or missing revisions.
pub fn collect_force_return_target(row:&Value,_at_ms:i64)->Option<ForceReturnTarget>{
    if pending(row)||is_unenrolled_asset(row){return None;}
    let key=text(row,"device_key");
    let session=text(row,"session");
    let loan_rev=row.get("loan_rev")?.as_i64()?;
    let state_rev=row.get("state_rev")?.as_i64()?;
    if key.len()!=64||session.is_empty()||loan_rev<0||state_rev<0{return None;}
    let serial=text(row,"serial");
    let employee=text(row,"employee");
    let return_pending=row.get("return_pending").and_then(Value::as_i64).unwrap_or(0)!=0;
    let online=row.get("online").and_then(Value::as_bool).unwrap_or(false);
    Some(ForceReturnTarget{
        device_key:key.to_owned(),
        serial:if serial.is_empty(){key.to_owned()}else{serial.to_owned()},
        employee:employee.to_owned(),
        session:session.to_owned(),
        loan_rev,
        state_rev,
        return_pending,
        online,
    })
}

pub fn force_return_batch_item_idempotency_key(batch_id:&str,device_key:&str)->String{
    let raw=format!("fr:{batch_id}:{device_key}");
    if raw.len()<=128{raw}else{raw[..128].to_owned()}
}

// ============================================================================
// PACK8 G4 §1: B2 Immediate Server Close Status (3 independent outcomes)
// ============================================================================

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct B2TrackedClosure{
    pub device_key:String,
    pub serial:String,
    pub closed_session:String,
    pub closed_employee:String,
    pub session_revision:i64,
    pub server_closed:bool,
    pub initial_device_synced:bool,
    pub initial_picker_status:String,
    pub initial_picker_error:String,
}

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct B2ClosureStatusView{
    pub closed_session:String,
    pub closed_employee:String,
    pub service_label:&'static str,
    pub launcher_label:&'static str,
    pub picker_label:&'static str,
    pub launcher_synced:bool,
    pub picker_is_error:bool,
    pub superseded_by_new_loan:bool,
}

pub fn picker_revoke_status_label(status:&str)->(&'static str,bool){
    match status.trim().to_ascii_uppercase().as_str(){
        "COMPLETED"=>("Báo hàng: Đã gửi yêu cầu",false),
        "PENDING"|"FENCE_PENDING"=>("Báo hàng: Đang chờ gửi",false),
        "FAILED_RETRYABLE"=>("Báo hàng: Đang thử lại",true),
        "FAILED_PERMANENT"=>("Báo hàng: Lỗi gửi yêu cầu",true),
        "SKIPPED_NEWER_SESSION"=>("Báo hàng: Đã bỏ qua (phiên mới)",false),
        "SKIPPED_NO_BINDING"=>("Báo hàng: Không gắn phiên",false),
        "DISABLED"=>("Báo hàng: Đã tắt",false),
        _=>("Báo hàng: Chưa rõ",false),
    }
}

/// Reconciles a tracked B2 closure against the latest live device row from sync/WS delta.
/// Strictly tied to exact `closed_session`; never labels a newer loan as closed.
pub fn reconcile_b2_closure(tracked:&B2TrackedClosure,row:Option<&Value>)->B2ClosureStatusView{
    let service_label=if tracked.server_closed{"Service đã đóng"}else{"Đang chờ đóng trên Service"};
    let mut launcher_synced=tracked.initial_device_synced;
    let mut online=false;
    let mut picker_status=tracked.initial_picker_status.clone();
    let mut superseded_by_new_loan=false;

    if let Some(r)=row{
        online=r.get("online").and_then(Value::as_bool).unwrap_or(false)
            ||text(r,"connectivity").eq_ignore_ascii_case("ONLINE");
        let current_sess=text(r,"session");
        let last_ret=text(r,"last_returned_session");
        let sess_rev=r.get("session_revision").and_then(Value::as_i64).unwrap_or(0);
        let synced_rev=r.get("session_synced_revision").and_then(Value::as_i64).unwrap_or(0);

        if !current_sess.is_empty()&&current_sess!=tracked.closed_session{
            superseded_by_new_loan=true;
        }
        if last_ret==tracked.closed_session{
            if r.get("device_synced").and_then(Value::as_bool)==Some(true)
                ||(tracked.session_revision>0&&synced_rev>=tracked.session_revision)
                ||(sess_rev>0&&synced_rev>=sess_rev)
            {
                launcher_synced=true;
            }
            let row_picker_st=text(r,"picker_revoke_status");
            let nested_picker_st=r.pointer("/picker_revoke/status").and_then(Value::as_str).unwrap_or("");
            let live_st=if !row_picker_st.is_empty(){row_picker_st}else{nested_picker_st};
            if !live_st.is_empty(){
                picker_status=live_st.to_owned();
            }
        }
    }

    let launcher_label=if launcher_synced{
        "Launcher đã đồng bộ"
    }else if row.is_none(){
        "Launcher chưa rõ"
    }else if online{
        "Launcher đang chờ đồng bộ"
    }else{
        "Launcher ngoại tuyến"
    };
    let (picker_label,picker_is_error)=picker_revoke_status_label(&picker_status);

    B2ClosureStatusView{
        closed_session:tracked.closed_session.clone(),
        closed_employee:tracked.closed_employee.clone(),
        service_label,
        launcher_label,
        picker_label,
        launcher_synced,
        picker_is_error,
        superseded_by_new_loan,
    }
}

// ============================================================================
// PACK8 G4 §2: PDA-Specific Notice Blink & Local Double-Click Mute State
// ============================================================================

#[derive(Clone,Debug,Default,PartialEq,Eq)]
pub struct NoticeSummary{
    pub backend_supported:bool,
    pub unread_count:u64,
    pub latest_unread_message_id:String,
    pub latest_unread_created_at:i64,
    pub latest_unread_expires_at:i64,
    pub latest_unread_status:String,
    pub unread_message_ids:Vec<String>,
}

pub fn extract_notice_summary(row:&Value)->NoticeSummary{
    let Some(obj)=row.get("notice_summary").and_then(Value::as_object) else {
        return NoticeSummary::default();
    };
    let unread_count=obj.get("unread_count").and_then(Value::as_u64).unwrap_or(0);
    let latest_unread_message_id=obj.get("latest_unread_message_id").and_then(Value::as_str).unwrap_or("").trim().to_owned();
    let latest_unread_created_at=obj.get("latest_unread_created_at").and_then(Value::as_i64).unwrap_or(0);
    let latest_unread_expires_at=obj.get("latest_unread_expires_at").and_then(Value::as_i64).unwrap_or(0);
    let latest_unread_status=obj.get("latest_unread_status").and_then(Value::as_str).unwrap_or("").trim().to_owned();
    let unread_message_ids=obj.get("unread_message_ids").and_then(Value::as_array)
        .map(|arr|arr.iter().filter_map(Value::as_str).map(|s|s.trim().to_owned()).filter(|s|!s.is_empty()).collect())
        .unwrap_or_default();
    NoticeSummary{
        backend_supported:true,
        unread_count,
        latest_unread_message_id,
        latest_unread_created_at,
        latest_unread_expires_at,
        latest_unread_status,
        unread_message_ids,
    }
}

#[derive(Clone,Debug,Default,PartialEq,Eq)]
struct DeviceNoticeMuteState{
    muted_ids:std::collections::BTreeSet<String>,
    muted_latest_id:String,
    /// Known per-message expiry timestamps (ms) from accepted sends or latest_unread_expires_at.
    known_expires:std::collections::BTreeMap<String,i64>,
    /// Optimistic unread entries from accepted sends before next sync or on legacy backends.
    optimistic_unread:std::collections::BTreeMap<String,i64>,
}

/// Tracks per-actor, per-device, per-message local mute state & optimistic accepted sends.
/// Local mute NEVER sends READ/ACK/revoke; new unread IDs immediately re-enable blink.
#[derive(Clone,Debug,Default)]
pub struct NoticeBlinkTracker{
    actor:String,
    devices:std::collections::BTreeMap<String,DeviceNoticeMuteState>,
}

impl NoticeBlinkTracker{
    pub const MAX_MUTED_PER_DEVICE:usize=64;

    pub fn set_actor(&mut self,actor:&str){
        let norm=actor.trim().to_ascii_lowercase();
        if self.actor!=norm{
            self.actor=norm;
            self.devices.clear();
        }
    }

    pub fn clear(&mut self){
        self.devices.clear();
    }

    pub fn record_accepted_send(&mut self,device_keys:&[String],message_id:&str,expires_at_ms:i64){
        let mid=message_id.trim();
        if mid.is_empty(){return;}
        for dk in device_keys{
            if dk.is_empty(){continue;}
            let st=self.devices.entry(dk.clone()).or_default();
            st.muted_ids.remove(mid);
            st.optimistic_unread.insert(mid.to_owned(),expires_at_ms);
            if expires_at_ms>0{
                st.known_expires.insert(mid.to_owned(),expires_at_ms);
            }
        }
    }

    pub fn prune_devices(&mut self,valid_device_keys:&std::collections::BTreeSet<String>,now_ms:i64){
        self.devices.retain(|dk,st|{
            if !valid_device_keys.contains(dk){return false;}
            st.optimistic_unread.retain(|_,exp|*exp<=0||now_ms<*exp);
            st.known_expires.retain(|_,exp|*exp<=0||now_ms<*exp);
            !st.muted_ids.is_empty()||!st.optimistic_unread.is_empty()
        });
    }

    /// Observe projection summary to retire optimistic sends once server reports them
    /// or once unread_count reaches 0, and record exact expiry for latest_unread_message_id ONLY.
    pub fn observe_projection(&mut self,device_key:&str,summary:&NoticeSummary,now_ms:i64){
        if !summary.backend_supported{return;}
        let Some(st)=self.devices.get_mut(device_key) else {return;};
        if !summary.latest_unread_message_id.is_empty()&&summary.latest_unread_expires_at>0{
            st.known_expires.insert(summary.latest_unread_message_id.clone(),summary.latest_unread_expires_at);
        }
        st.optimistic_unread.retain(|id,exp|{
            if *exp>0&&now_ms>=*exp{return false;}
            if summary.unread_count==0{return false;}
            // Keep optimistic entry only if server hasn't caught up yet; if already in server list, server owns it
            !summary.unread_message_ids.iter().any(|s|s==id)&&summary.latest_unread_message_id!=*id
        });
        if summary.unread_count==0{
            st.muted_ids.clear();
            st.muted_latest_id.clear();
        }
    }

    pub fn is_blinking(&self,device_key:&str,summary:&NoticeSummary,now_ms:i64)->bool{
        let st=self.devices.get(device_key);
        let is_known_expired=|id:&str|->bool{
            if !summary.latest_unread_message_id.is_empty()
                &&id==summary.latest_unread_message_id
                &&summary.latest_unread_expires_at>0
                &&now_ms>=summary.latest_unread_expires_at
            {
                return true;
            }
            st.and_then(|s|s.known_expires.get(id)).is_some_and(|exp|*exp>0&&now_ms>=*exp)
        };
        let is_muted=|id:&str|->bool{
            st.is_some_and(|s|s.muted_ids.contains(id))
        };

        if summary.backend_supported{
            if summary.unread_count>0{
                if !summary.latest_unread_message_id.is_empty()
                    &&!is_known_expired(&summary.latest_unread_message_id)
                    &&!is_muted(&summary.latest_unread_message_id)
                {
                    return true;
                }
                for id in &summary.unread_message_ids{
                    if !is_known_expired(id)&&!is_muted(id){
                        return true;
                    }
                }
                // If API capped unread_message_ids at 20 and unread_count > listed IDs,
                // only treat as muted if latest_unread_message_id matches muted_latest_id.
                if (summary.unread_count as usize)>summary.unread_message_ids.len(){
                    let latest_muted=!summary.latest_unread_message_id.is_empty()
                        &&st.is_some_and(|s|s.muted_latest_id==summary.latest_unread_message_id);
                    if !latest_muted{
                        return true;
                    }
                }
            }
        }
        // Fallback / pre-sync optimistic accepted sends (never fake READ)
        if let Some(s)=st{
            for (id,exp) in &s.optimistic_unread{
                if (*exp<=0||now_ms<*exp)&&!s.muted_ids.contains(id){
                    return true;
                }
            }
        }
        false
    }

    /// Double-click on blinking icon: locally mutes ONLY the currently live unread set.
    /// Does NOT send READ/ACK or revoke; any future new message ID re-enables blink.
    pub fn mute_current_unread(&mut self,device_key:&str,summary:&NoticeSummary,now_ms:i64)->bool{
        if !self.is_blinking(device_key,summary,now_ms){return false;}
        let st=self.devices.entry(device_key.to_owned()).or_default();
        if !summary.latest_unread_message_id.is_empty(){
            st.muted_ids.insert(summary.latest_unread_message_id.clone());
            st.muted_latest_id=summary.latest_unread_message_id.clone();
            if summary.latest_unread_expires_at>0{
                st.known_expires.insert(summary.latest_unread_message_id.clone(),summary.latest_unread_expires_at);
            }
        }
        for id in &summary.unread_message_ids{
            st.muted_ids.insert(id.clone());
        }
        for id in st.optimistic_unread.keys().cloned().collect::<Vec<_>>(){
            st.muted_ids.insert(id);
        }
        while st.muted_ids.len()>Self::MAX_MUTED_PER_DEVICE{
            if let Some(first)=st.muted_ids.iter().next().cloned(){
                st.muted_ids.remove(&first);
            }else{break;}
        }
        true
    }
}
/// Client-side UI guard before staging a package into `package_deny`.
pub fn can_deny_package_ui(package_name:&str)->Result<String,String>{
    let pkg=package_name.trim();
    if pkg.is_empty(){
        return Err("Vui lòng nhập tên gói ứng dụng cần chặn.".into());
    }
    if supra_pda_manager_core::v2_contract::is_protected_package(pkg){
        return Err(format!("Ứng dụng hệ thống được bảo vệ ({pkg}) — không được phép chặn."));
    }
    supra_pda_manager_core::v2_contract::validate_package_deny(&[pkg.to_owned()])
        .map(|_|pkg.to_owned())
        .map_err(|_|"Tên gói ứng dụng không hợp lệ (chỉ gồm chữ, số, dấu chấm hoặc gạch dưới).".into())
}
fn parse_kpi_v21(stats:Option<&Value>,fallback:&V2Kpi)->Option<V2Kpi>{
    let k=supra_pda_manager_core::v2_contract::KpiV21::from_stats(stats)?;
    let damaged_or_repair=k.damaged_at_dc.saturating_add(k.sent_for_repair);
    let total=k.available.saturating_add(k.in_use).saturating_add(damaged_or_repair);
    Some(V2Kpi{
        total,
        available:k.available,
        borrowed:k.in_use,
        pending_approval:fallback.pending_approval,
        online:fallback.online,
        offline:fallback.offline,
        locked:k.launcher_locked.max(fallback.locked),
        screen_broken:fallback.screen_broken,
        damaged_or_repair,
        damaged_at_dc:k.damaged_at_dc,
        sent_for_repair:k.sent_for_repair,
        idle:k.idle,
        ota_outdated:k.ota_outdated,
        has_v21:true,
        low_battery:fallback.low_battery,
    })
}
fn parse_kpi_v2(stats:Option<&Value>,fallback:&V2Kpi)->Option<V2Kpi>{
    let v=stats?.get("kpi_v2")?.as_object()?;
    let u=|k:&str|v.get(k).and_then(Value::as_u64).and_then(|n|usize::try_from(n).ok());
    let available=u("available")?;
    let borrowed=u("borrowed").or_else(||u("in_use"))?;
    let damaged_or_repair=u("damaged_or_repair")
        .or_else(||match (u("damaged"),u("in_repair").or_else(||u("pending_repair"))){
            (Some(d),Some(r))=>Some(d+r),
            (Some(d),None)=>Some(d),
            (None,Some(r))=>Some(r),
            (None,None)=>None,
        })?;
    let total=u("total").unwrap_or(available+borrowed+damaged_or_repair);
    Some(V2Kpi{
        total,
        available,
        borrowed,
        pending_approval:u("pending_approval").unwrap_or(fallback.pending_approval),
        online:u("online").unwrap_or(fallback.online),
        offline:u("offline").unwrap_or(fallback.offline),
        locked:u("locked").unwrap_or(fallback.locked),
        screen_broken:u("screen_broken").or_else(||u("broken")).unwrap_or(fallback.screen_broken),
        damaged_or_repair,
        damaged_at_dc:u("damaged").unwrap_or(fallback.damaged_at_dc),
        sent_for_repair:u("in_repair").or_else(||u("pending_repair")).unwrap_or(fallback.sent_for_repair),
        idle:available,
        ota_outdated:fallback.ota_outdated,
        has_v21:false,
        low_battery:u("low_battery").unwrap_or(fallback.low_battery),
    })
}
/// Computes V2 KPI strip counts. Strictly excludes 0% placeholder and `manual_asset_only`
/// rows from `low_battery` (only real `measured_battery` or live `BatteryTracker` samples <= 20% count).
pub fn compute_v2_kpi(
    rows:&[Value],
    stats:Option<&Value>,
    live_presence:&BTreeMap<String,supra_pda_manager_core::realtime::Presence>,
    live_battery:&BTreeMap<String,supra_pda_manager_core::v2_contract::Battery>,
    at_ms:i64,
)->V2Kpi{
    use supra_pda_manager_core::{realtime::Presence,v2_contract::{measured_battery,DeviceStatus}};
    let backend=backend_stats(stats);
    let mut unique:BTreeMap<&str,&Value>=BTreeMap::new();
    for r in rows{unique.entry(text(r,"device_key")).or_insert(r);}
    let mut kpi=V2Kpi::default();
    let mut avail=0usize;
    let mut borrowed=0usize;
    let mut pending_app=0usize;
    let mut locked=0usize;
    let mut broken_n=0usize;
    let mut damaged_repair=0usize;
    let mut damaged_dc=0usize;
    let mut repair_n=0usize;
    let mut ota_outdated_n=0usize;
    let mut manual_avail=0usize;
    let mut manual_borrowed=0usize;
    let mut manual_pending=0usize;
    let mut manual_locked=0usize;
    let mut manual_broken=0usize;
    let mut manual_damaged_repair=0usize;
    let mut manual_damaged_dc=0usize;
    let mut manual_repair_n=0usize;
    let manual=manual_asset_only;
    for (&key,r) in &unique{
        let status_v2=r.get("status").and_then(Value::as_str).and_then(DeviceStatus::parse);
        if pending(r)||status_v2==Some(DeviceStatus::PendingApproval){
            pending_app+=1;
            if manual(r){manual_pending+=1;}
            continue;
        }
        let has_session=!text(r,"session").is_empty();
        let is_locked=row_timed_lock_active(r,at_ms)
            ||matches!(r.get("lifecycle").and_then(Value::as_str),Some("LOCKED"));
        if is_locked{locked+=1;if manual(r){manual_locked+=1;}}
        let is_damaged=damaged(r)||status_v2==Some(DeviceStatus::Damaged);
        let is_screen_broken=condition_state(r)==Some("SCREEN_BROKEN")||(condition_state(r).is_none()&&broken(r)&&!is_damaged);
        if is_screen_broken{broken_n+=1;if manual(r){manual_broken+=1;}}
        let life=supra_pda_manager_core::manual_assets::effective_lifecycle(
            text(r,"lifecycle"),
            condition_state(r).unwrap_or(""),
            is_damaged,
            has_session,
        );
        let is_repair=status_v2==Some(DeviceStatus::InRepair)
            ||matches!(life.as_str(),"PENDING_REPAIR"|"IN_REPAIR")
            ||r.get("repair_v2").is_some_and(|m|!matches!(m.get("status").and_then(Value::as_str),Some("CANCELLED"|"EXPIRED"|"REENROLLED")));
        if has_session||status_v2==Some(DeviceStatus::InUse)||life=="BORROWED"||life=="IN_USE"{
            borrowed+=1;if manual(r){manual_borrowed+=1;}
        }else if is_damaged||is_repair{
            damaged_repair+=1;if manual(r){manual_damaged_repair+=1;}
            if is_repair{repair_n+=1;if manual(r){manual_repair_n+=1;}}else{damaged_dc+=1;if manual(r){manual_damaged_dc+=1;}}
        }else if life!="RETIRED"{
            avail+=1;if manual(r){manual_avail+=1;}
        }
        if !manual(r)&&r.get("ota_outdated").and_then(Value::as_bool)==Some(true){ota_outdated_n+=1;}

        if !manual_asset_only(r){
            let is_online=match live_presence.get(key){
                Some(Presence::Online|Presence::Grace)=>true,
                Some(Presence::Offline)=>false,
                None=>connectivity_text(r,at_ms)==Some("Trực tuyến"),
            };
            if is_online{kpi.online+=1;}else{kpi.offline+=1;}

            let pct=live_battery.get(key).map(|b|b.pct).or_else(||measured_battery(r));
            if let Some(p)=pct{
                if p<=20{kpi.low_battery+=1;}
            }
        }
    }
    let backend_damaged_repair=match (backend.damaged,backend.pending_repair){
        (Some(d),Some(r))=>Some(d+r),
        (Some(d),None)=>Some(d),
        (None,Some(r))=>Some(r),
        (None,None)=>None,
    };
    kpi.available=backend.available.unwrap_or(avail);
    kpi.borrowed=backend.borrowed.unwrap_or(borrowed);
    kpi.damaged_or_repair=backend_damaged_repair.unwrap_or(damaged_repair);
    kpi.damaged_at_dc=backend.damaged.unwrap_or(damaged_dc);
    kpi.sent_for_repair=backend.pending_repair.unwrap_or(repair_n);
    kpi.idle=kpi.available;
    kpi.ota_outdated=ota_outdated_n;
    kpi.has_v21=false;
    kpi.total=backend.total.unwrap_or(kpi.available+kpi.borrowed+kpi.damaged_or_repair);
    kpi.pending_approval=backend.pending_approval.unwrap_or(pending_app);
    kpi.locked=backend.locked.unwrap_or(locked);
    kpi.screen_broken=backend.broken.unwrap_or(broken_n);
    if let Some(v21)=parse_kpi_v21(stats,&kpi){
        // Canonical `kpi_v21` already aggregates both enrolled devices and manual assets from `pdam_asset`.
        return v21;
    }
    if let Some(mut v2)=parse_kpi_v2(stats,&kpi){
        // Backend `kpi_v2` counts only enrolled `pdam_device` rows. Manual
        // assets are Manager-only and must remain visible in the KPI strip.
        v2.available=v2.available.saturating_add(manual_avail);
        v2.borrowed=v2.borrowed.saturating_add(manual_borrowed);
        v2.damaged_or_repair=v2.damaged_or_repair.saturating_add(manual_damaged_repair);
        v2.damaged_at_dc=v2.damaged_at_dc.saturating_add(manual_damaged_dc);
        v2.sent_for_repair=v2.sent_for_repair.saturating_add(manual_repair_n);
        v2.idle=v2.available;
        v2.total=v2.available+v2.borrowed+v2.damaged_or_repair;
        v2.pending_approval=v2.pending_approval.saturating_add(manual_pending);
        v2.locked=v2.locked.saturating_add(manual_locked);
        v2.screen_broken=v2.screen_broken.saturating_add(manual_broken);
        return v2;
    }
    kpi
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
    let devices:Vec<_>=rows.iter().filter(|r|!pending(r)&&(selected.contains(&asset_selection_id(r))||selected.contains(&identity(r)))).collect();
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
    #[test]fn v2_kpi_excludes_zero_placeholder_and_manual_assets_from_low_battery(){
        let k1="a".repeat(64);let k2="b".repeat(64);let k3="c".repeat(64);let k4="d".repeat(64);
        let rows=vec![
            json!({"device_key":k1,"serial":"MAN-1","manual_asset_only":true,"lifecycle":"AVAILABLE","condition_state":"DAMAGED","damaged":true,"session":"","telemetry_v1":{"battery_pct":0,"battery_at":0,"contact_at":0}}),
            json!({"device_key":k2,"serial":"PDA-2","lifecycle":"AVAILABLE","condition_state":"INTACT","session":"","telemetry_v1":{"battery_pct":0,"battery_at":0,"contact_at":0}}),
            json!({"device_key":k3,"serial":"PDA-3","lifecycle":"BORROWED","condition_state":"SCREEN_BROKEN","session":"sess-3","online":true,"telemetry_v1":{"battery_pct":15,"battery_at":1700,"contact_at":1700}}),
            json!({"device_key":k4,"serial":"PDA-4","lifecycle":"AVAILABLE","condition_state":"INTACT","session":"","lock_until_ms":9999999999999i64,"online":false,"telemetry_v1":{"battery_pct":80,"battery_at":1700,"contact_at":1700}}),
        ];
        let kpi=compute_v2_kpi(&rows,None,&BTreeMap::new(),&BTreeMap::new(),1_000_000);
        assert_eq!(kpi.total,4);
        assert_eq!(kpi.borrowed,1);
        assert_eq!(kpi.locked,1);
        assert_eq!(kpi.screen_broken,1);
        assert_eq!(kpi.damaged_or_repair,1);
        assert_eq!(kpi.online,1);
        assert_eq!(kpi.offline,2);
        assert_eq!(kpi.low_battery,1,"only real 15% counts; 0% placeholders excluded");
        assert_eq!(kpi.available,2,"locked idle PDA still counts as available so total = avail + borrowed + damaged_or_repair");
        assert_eq!(kpi.total,kpi.available+kpi.borrowed+kpi.damaged_or_repair);
    }
    #[test]fn kpi_v2_from_backend_and_fallback_sum_formula(){
        let stats_v2=json!({"kpi_v2":{"total":10,"available":5,"borrowed":3,"damaged":1,"in_repair":1,"pending_approval":2,"online":6,"offline":4,"locked":2,"screen_broken":1,"low_battery":1}});
        let kpi=compute_v2_kpi(&[],Some(&stats_v2),&BTreeMap::new(),&BTreeMap::new(),1_000_000);
        assert_eq!((kpi.total,kpi.available,kpi.borrowed,kpi.damaged_or_repair,kpi.pending_approval,kpi.online,kpi.offline,kpi.locked,kpi.screen_broken,kpi.low_battery),(10,5,3,2,2,6,4,2,1,1));
        assert_eq!(kpi.total,kpi.available+kpi.borrowed+kpi.damaged_or_repair);
        // Legacy fallback sums damaged + pending_repair instead of .max()
        let stats_legacy=json!({"stats":{"available":4,"damaged":2},"pending_repair":3});
        let kpi2=compute_v2_kpi(&[],Some(&stats_legacy),&BTreeMap::new(),&BTreeMap::new(),1_000_000);
        assert_eq!(kpi2.damaged_or_repair,5,"fallback must sum damaged + pending_repair");
        assert_eq!(kpi2.total,kpi2.available+kpi2.borrowed+kpi2.damaged_or_repair);
    }
    #[test]fn kpi_v2_keeps_manual_assets_and_total_formula(){
        let stats=json!({"kpi_v2":{"total":6,"available":2,"borrowed":1,"damaged":1,"in_repair":1,"pending_approval":1,"online":3,"offline":2,"locked":1,"screen_broken":1,"low_battery":1}});
        let rows=vec![
            json!({"device_key":"a".repeat(64),"manual_asset_only":true,"lifecycle":"AVAILABLE","condition_state":"INTACT","session":""}),
            json!({"device_key":"b".repeat(64),"manual_asset_only":true,"lifecycle":"AVAILABLE","condition_state":"DAMAGED","damaged":true,"session":""}),
            json!({"device_key":"c".repeat(64),"manual_asset_only":true,"lifecycle":"IN_USE","condition_state":"INTACT","session":"manual-loan"}),
            json!({"device_key":"d".repeat(64),"manual_asset_only":true,"pending":true,"lifecycle":"AVAILABLE","session":""}),
            json!({"device_key":"e".repeat(64),"manual_asset_only":true,"lifecycle":"AVAILABLE","condition_state":"SCREEN_BROKEN","session":"","telemetry_v1":{"battery_pct":0,"battery_at":0,"contact_at":0}}),
            json!({"device_key":"f".repeat(64),"manual_asset_only":true,"lifecycle":"LOCKED","condition_state":"INTACT","session":"","lock_until_ms":9_999_999_999_999i64}),
        ];
        let kpi=compute_v2_kpi(&rows,Some(&stats),&BTreeMap::new(),&BTreeMap::new(),1_000_000);
        assert_eq!((kpi.available,kpi.borrowed,kpi.damaged_or_repair),(5,2,3),"backend counts + manual available/borrowed/pending-repair");
        assert_eq!(kpi.total,10,"total is recomputed as available + borrowed + damaged_or_repair");
        assert_eq!(kpi.pending_approval,2,"manual pending asset is preserved but not in total");
        assert_eq!(kpi.locked,2);
        assert_eq!(kpi.screen_broken,2);
        assert_eq!((kpi.online,kpi.offline,kpi.low_battery),(3,2,1),"manual assets never affect connectivity or low-battery samples");
        assert_eq!(kpi.total,kpi.available+kpi.borrowed+kpi.damaged_or_repair);
    }
    #[test]fn kpi_v21_preferred_over_kpi_v2_and_falls_back_cleanly(){
        let stats=json!({
            "kpi_v21":{"total":9,"available":4,"in_use":2,"damaged_at_dc":1,"sent_for_repair":2,"idle":3,"launcher_locked":2,"ota_outdated":1},
            "kpi_v2":{"total":1,"available":1,"borrowed":0,"damaged":0,"in_repair":0}
        });
        let kpi=compute_v2_kpi(&[],Some(&stats),&BTreeMap::new(),&BTreeMap::new(),1_000_000);
        assert_eq!((kpi.total,kpi.available,kpi.borrowed,kpi.damaged_or_repair,kpi.locked),(9,4,2,3,2));
        // Legacy backend without kpi_v21 falls back to kpi_v2 cleanly
        let legacy=json!({"kpi_v2":{"total":3,"available":2,"borrowed":1,"damaged":0,"in_repair":0}});
        let kpi_legacy=compute_v2_kpi(&[],Some(&legacy),&BTreeMap::new(),&BTreeMap::new(),1_000_000);
        assert_eq!((kpi_legacy.total,kpi_legacy.available,kpi_legacy.borrowed,kpi_legacy.has_v21),(3,2,1,false));
        assert_eq!((kpi.damaged_at_dc,kpi.sent_for_repair,kpi.idle,kpi.ota_outdated,kpi.has_v21),(1,2,3,1,true));
    }
    #[test]fn v21_vietnamese_ui_labels_have_no_raw_enums(){
        use supra_pda_manager_core::v2_contract::{AssetState,OtpKeyState,PolicyBatchItemStatus,RecallState};
        let raw_tokens=["ACTIVE","READY","UNSUPPORTED","CONFLICT","RECALL_PENDING","DAMAGED_AT_DC","SCREEN_BROKEN","PENDING","REVOKED","V2.1","CAS","RevisionConflict","PROTECTED_PACKAGES"];
        let check=|lbl:&str|{
            assert!(!lbl.is_empty());
            for tok in raw_tokens{assert!(!lbl.contains(tok),"raw enum/dev token {tok} leaked into UI label: {lbl}");}
        };
        for st in [AssetState::Available,AssetState::LentOut,AssetState::SentForRepair,AssetState::DamagedAtDc]{check(st.label());}
        for st in [RecallState::Idle,RecallState::RecallPending,RecallState::RecallAck,RecallState::Recalled]{check(st.label());}
        for st in [OtpKeyState::Pending,OtpKeyState::Provisioned,OtpKeyState::Active,OtpKeyState::Retiring,OtpKeyState::Revoked,OtpKeyState::None]{check(otp_key_state_label(st));}
        for st in [PolicyBatchItemStatus::Ready,PolicyBatchItemStatus::Applied,PolicyBatchItemStatus::Unsupported,PolicyBatchItemStatus::Conflict,PolicyBatchItemStatus::NotFound,PolicyBatchItemStatus::Failed]{check(policy_batch_status_label(st));}
        // Row helpers with canonical V2.1 fields + legacy fallback
        let row_v21=json!({"asset_state":"DAMAGED_AT_DC","exterior":"SCREEN_BROKEN","recall_state":"RECALL_PENDING"});
        assert_eq!(asset_state_v21(&row_v21),Some((AssetState::DamagedAtDc,"Hư hỏng tại DC")));
        assert_eq!(exterior_v21_label(&row_v21),"Vỡ màn hình");
        assert_eq!(recall_state_v21(&row_v21),Some((RecallState::RecallPending,"Đang thu hồi")));
        let row_idle=json!({"recall_state":"IDLE"});
        assert_eq!(recall_state_v21(&row_idle),None);
        let row_legacy=json!({"condition_state":"INTACT"});
        assert_eq!(asset_state_v21(&row_legacy),None);
        assert_eq!(exterior_v21_label(&row_legacy),"Nguyên vẹn");
    }
    #[test]fn protected_package_ui_guard_blocks_all_protected_and_allows_normal(){
        for pkg in supra_pda_manager_core::v2_contract::PROTECTED_PACKAGES{
            let err=can_deny_package_ui(pkg).expect_err("protected package must be blocked in UI");
            assert!(err.contains("bảo vệ"),"expected Vietnamese warning, got: {err}");
        }
        assert_eq!(can_deny_package_ui("  com.example.game  ").unwrap(),"com.example.game");
        assert!(can_deny_package_ui("").is_err());
        assert!(can_deny_package_ui("bad package!").is_err());
    }
    #[test]fn manual_add_damaged_at_dc_increments_total_and_damaged_at_dc_without_double_count(){
        let enrolled=json!({
            "device_key":"a".repeat(64),
            "serial":"SYNTHETIC-A",
            "lifecycle":"AVAILABLE",
            "condition_state":"INTACT",
            "broken":false,
            "damaged":false,
            "session":""
        });
        let before=compute_kpi_12(&[enrolled.clone()],None,&BTreeSet::new(),1_000_000);
        assert_eq!((before.total,before.available,before.idle,before.damaged_at_dc,before.sent_for_repair),(1,1,1,0,0));

        // Exact projected row shape from backend after adding manual serial with DAMAGED_AT_DC + GOOD exterior:
        // condition_state="INTACT", damaged=false, lifecycle="PENDING_REPAIR", asset_state="DAMAGED_AT_DC".
        let manual_damaged=json!({
            "device_key":"b".repeat(64),
            "asset_id":"manual:MANUALDMG01",
            "serial":"MANUALDMG01",
            "manual_asset_only":true,
            "asset_state":"DAMAGED_AT_DC",
            "exterior":"GOOD",
            "condition_state":"INTACT",
            "broken":false,
            "damaged":false,
            "lifecycle":"PENDING_REPAIR",
            "session":"",
            "lock_until_ms":9_999_999_999_999i64,
            "ota_outdated":true
        });
        let after=compute_kpi_12(&[enrolled.clone(),manual_damaged.clone()],None,&BTreeSet::new(),1_000_000);
        assert_eq!(after.total,before.total+1,"Tổng PDA must increment by 1");
        assert_eq!(after.damaged_at_dc,before.damaged_at_dc+1,"Hư hỏng tại DC must increment by 1");
        assert_eq!(after.sent_for_repair,0,"DAMAGED_AT_DC must not be misclassified as SentForRepair");
        // Verify all 5 M2 hard identities:
        assert_eq!(after.available,after.idle+after.in_use);
        assert_eq!(after.unavailable,after.lent_out+after.damaged_at_dc+after.sent_for_repair);
        assert_eq!(after.total,after.available+after.unavailable);
        assert_eq!(after.intact+after.screen_broken,after.total);
        assert_eq!((after.launcher_locked,after.ota_outdated),(0,0),"manual asset must never count toward launcher_locked or ota_outdated");

        // No double-counting if an enrolled device with the same normalized serial is already in rows:
        let enrolled_same_serial=json!({
            "device_key":"c".repeat(64),
            "serial":"MANUAL-DMG-01",
            "lifecycle":"AVAILABLE",
            "condition_state":"INTACT",
            "broken":false,
            "damaged":false,
            "session":""
        });
        let deduped=compute_kpi_12(&[enrolled,enrolled_same_serial,manual_damaged],None,&BTreeSet::new(),1_000_000);
        assert_eq!(deduped.total,2,"manual placeholder must not double-count an already-enrolled serial");
        assert_eq!(deduped.available,2);
        assert_eq!(deduped.damaged_at_dc,0);
    }

    #[test]
    fn force_return_capabilities_and_target_collection(){
        let at=1_000_000i64;
        let offline_return_pending=json!({
            "device_key":"a".repeat(64),
            "serial":"PDA-OFF-1",
            "employee":"NV001",
            "session":"sess-x",
            "loan_rev":4,
            "state_rev":10,
            "return_pending":1,
            "online":false
        });
        let manual=json!({
            "device_key":"manual:SER-1",
            "serial":"SER-1",
            "manual_asset_only":true,
            "session":"fake",
            "loan_rev":1,
            "state_rev":2
        });
        let idle=json!({
            "device_key":"b".repeat(64),
            "serial":"PDA-IDLE",
            "session":"",
            "loan_rev":2,
            "state_rev":5
        });

        let caps=compute_selection_capabilities(&[&offline_return_pending],true,true,false,false,at);
        assert_eq!(caps.active_loan_count,0,"return_pending excluded from Launcher recall count");
        assert_eq!(caps.server_loan_count,1,"return_pending still eligible for server immediate");
        assert!(caps.can_exit_mnv,"Thoát MNV enabled for non-OWNER operator on offline return_pending loan");
        assert!(caps.can_update_asset,"Cập nhật tài sản enabled for single enrolled");

        let mixed_caps=compute_selection_capabilities(&[&offline_return_pending,&manual],true,true,false,false,at);
        assert!(mixed_caps.can_update_asset,"Cập nhật tài sản enabled for mixed multi-select");

        let manual_caps=compute_selection_capabilities(&[&manual],true,true,false,true,at);
        assert!(!manual_caps.can_exit_mnv);
        assert!(collect_force_return_target(&manual,at).is_none());
        assert!(collect_force_return_target(&idle,at).is_none());

        let target=collect_force_return_target(&offline_return_pending,at).expect("valid server loan target");
        assert_eq!(target.serial,"PDA-OFF-1");
        assert_eq!(target.employee,"NV001");
        assert_eq!(target.session,"sess-x");
        assert_eq!(target.loan_rev,4);
        assert_eq!(target.state_rev,10);
        assert!(target.return_pending);
        assert!(!target.online);

        let key=force_return_batch_item_idempotency_key("batch-01",&target.device_key);
        assert!(key.len()<=128&&key.starts_with("fr:batch-01:"));
    }

    #[test]
    fn hotfix_1023_1b_ota_63_row_synthetic_fleet_and_edge_cases(){
        let mut rows=Vec::new();
        let mut idx=0usize;
        let mut push_ver=|ver:Option<&str>,stale_flag:Option<bool>,nested:bool|{
            idx+=1;
            let dk=format!("{:064x}",idx);
            let mut obj=json!({
                "asset_id":format!("a-{idx}"),
                "device_key":dk,
                "serial":format!("SYN-OTA-{idx:02}"),
                "asset_state":"AVAILABLE",
                "exterior":"GOOD"
            });
            if let Some(v)=ver{
                if nested{
                    obj["device_info"]=json!({"launcher_version":v});
                }else{
                    obj["launcher_version"]=json!(v);
                }
            }
            if let Some(f)=stale_flag{
                obj["ota_outdated"]=json!(f);
            }
            rows.push(obj);
        };
        // 410x1, 412x1, 413x8, 414x21, 415x8, 416x11, 417x1, 418x1, missing x11 => total 63 enrolled
        push_ver(Some("0.4.10"),Some(false),false);
        push_ver(Some("0.4.12"),Some(false),false);
        for _ in 0..8{push_ver(Some("0.4.13"),Some(false),false);}
        for i in 0..21{push_ver(Some("0.4.14"),Some(false),i%3==0);}
        for _ in 0..8{push_ver(Some("0.4.15"),Some(false),false);}
        for _ in 0..11{push_ver(Some("0.4.16"),Some(false),false);}
        push_ver(Some("0.4.17"),Some(false),false);
        push_ver(Some("v0.4.18"),Some(true),false); // stale true flag MUST NOT fool 0.4.18
        for _ in 0..11{push_ver(None,Some(false),false);}
        assert_eq!(rows.len(),63);

        let stats_418=json!({"ota_target":{"status":"verified","version":"0.4.18","stale":false}});
        let target_418=extract_ota_target(Some(&stats_418)).unwrap();
        let kpi=compute_kpi_12(&rows,Some(&stats_418),&BTreeSet::new(),1_000_000);
        assert!(kpi.ota_target_verified);
        assert!(!kpi.ota_target_stale);
        assert_eq!(kpi.total,63);
        assert_eq!(kpi.ota_outdated,62);

        // Set of IDs with OTA dot == KPI filter set == kpi.ota_outdated
        let dot_ids:BTreeSet<String>=rows.iter()
            .filter(|r|launcher_column_display(r,1_000_000,false,Some(&target_418)).ota_outdated)
            .map(asset_selection_id)
            .collect();
        let filter_ids:BTreeSet<String>=rows.iter()
            .filter(|r|row_matches_kpi_filter(r,KpiFilter::OtaOutdated,1_000_000,false,Some(&target_418)))
            .map(asset_selection_id)
            .collect();
        assert_eq!(dot_ids,filter_ids);
        assert_eq!(dot_ids.len(),62);

        // Edge cases: 0.4.19 higher than 0.4.18 => HigherThanTarget (counted outdated, warning only), test suffix & bad format => Outdated
        let higher=json!({"device_key":"9".repeat(64),"serial":"SYN-HI","launcher_version":"0.4.19"});
        let test_ver=json!({"device_key":"8".repeat(64),"serial":"SYN-TST","launcher_version":"0.4.18-field-test"});
        let bad_ver=json!({"device_key":"7".repeat(64),"serial":"SYN-BAD","launcher_version":"0.04.18"});
        let manual=json!({"device_key":"6".repeat(64),"serial":"SYN-MAN","manual_asset_only":true,"asset_state":"AVAILABLE","exterior":"GOOD"});
        assert_eq!(evaluate_row_ota(&higher,Some(&target_418)),OtaRowStatus::HigherThanTarget);
        assert!(is_row_ota_outdated(&higher,Some(&target_418)));
        assert_eq!(evaluate_row_ota(&test_ver,Some(&target_418)),OtaRowStatus::Outdated);
        assert_eq!(evaluate_row_ota(&bad_ver,Some(&target_418)),OtaRowStatus::Outdated);
        assert_eq!(evaluate_row_ota(&manual,Some(&target_418)),OtaRowStatus::NotApplicable);
        assert!(!is_row_ota_outdated(&manual,Some(&target_418)));

        // Unverified target -> never claims up-to-date or fabricates outdated count
        let kpi_unverified=compute_kpi_12(&rows,None,&BTreeSet::new(),1_000_000);
        assert!(!kpi_unverified.ota_target_verified);
        assert_eq!(kpi_unverified.ota_outdated,0);
        assert_eq!(evaluate_row_ota(&rows[0],None),OtaRowStatus::Unverified);

        // Target updates to 0.4.19 with zero device changes => all 63 rows now outdated
        let stats_419=json!({"ota_target":{"status":"verified","version":"0.4.19","stale":false}});
        let kpi_419=compute_kpi_12(&rows,Some(&stats_419),&BTreeSet::new(),1_000_000);
        assert_eq!(kpi_419.ota_outdated,63);
    }

    #[test]
    fn hotfix_1023_2a_exterior_independent_from_review_flag_and_damaged_unknown(){
        let mut rows=Vec::new();
        let mut idx=0usize;
        // 25 SCREEN_BROKEN + review_required=true => label MUST stay "Vỡ màn hình", review_flag=true
        for _ in 0..25{
            idx+=1;
            rows.push(json!({"device_key":format!("{:064x}",idx),"serial":format!("BRK-R-{idx}"),"asset_state":"AVAILABLE","exterior":"SCREEN_BROKEN","review_required":true,"canonical_review_required":true,"asset_revision":1}));
        }
        // 8 SCREEN_BROKEN + review_required=false
        for _ in 0..8{
            idx+=1;
            rows.push(json!({"device_key":format!("{:064x}",idx),"serial":format!("BRK-{idx}"),"asset_state":"AVAILABLE","exterior":"SCREEN_BROKEN","review_required":false,"canonical_review_required":false,"legacy_review_required":true,"asset_revision":2}));
        }
        // 19 GOOD + review_required=false
        for _ in 0..19{
            idx+=1;
            rows.push(json!({"device_key":format!("{:064x}",idx),"serial":format!("INT-{idx}"),"asset_state":"AVAILABLE","exterior":"GOOD","review_required":false,"asset_revision":1}));
        }
        // 11 DAMAGED missing exterior (no broken=true) => "Chưa xác định", not counted in Intact or Broken
        for _ in 0..11{
            idx+=1;
            rows.push(json!({"device_key":format!("{:064x}",idx),"serial":format!("DMG-U-{idx}"),"condition_state":"DAMAGED","damaged":true,"broken":false}));
        }
        assert_eq!(rows.len(),63);

        for r in &rows[0..25]{
            assert_eq!(exterior_column_display(r),("Vỡ màn hình",ExteriorTone::Broken));
            assert!(review_flag(r));
        }
        for r in &rows[25..33]{
            assert_eq!(exterior_column_display(r),("Vỡ màn hình",ExteriorTone::Broken));
            assert!(!review_flag(r),"canonical false must not be overridden by legacy true");
            assert!(review_source_mismatch(r));
        }
        for r in &rows[33..52]{
            assert_eq!(exterior_column_display(r),("Nguyên vẹn",ExteriorTone::Intact));
            assert!(!review_flag(r));
        }
        for r in &rows[52..63]{
            assert_eq!(exterior_column_display(r),("Chưa xác định",ExteriorTone::Unknown));
        }

        let kpi=compute_kpi_12(&rows,None,&BTreeSet::new(),1_000_000);
        assert_eq!(kpi.total,63);
        assert_eq!(kpi.screen_broken,33);
        assert_eq!(kpi.intact,19);
        assert_eq!(kpi.exterior_unknown,11);
        assert_eq!(kpi.intact+kpi.screen_broken+kpi.exterior_unknown,kpi.total);

        // GOOD + review_required=true => label "Nguyên vẹn" + review_flag=true
        let good_review=json!({"device_key":"f".repeat(64),"serial":"GOOD-R","asset_state":"AVAILABLE","exterior":"GOOD","review_required":true,"asset_revision":1});
        assert_eq!(exterior_column_display(&good_review),("Nguyên vẹn",ExteriorTone::Intact));
        assert!(review_flag(&good_review));
    }

    #[test]
    fn manager_1024_1a_version_column_labels_no_vv_and_manager_release_excluded(){
        let target_419=extract_ota_target(Some(&json!({"ota_target":{"status":"verified","version":"0.4.19","release_tag":"v0.4.19","stale":false}}))).unwrap();
        // Release manager-v* MUST NOT be treated as an APK OTA target
        let mgr_release_stats=json!({"ota_target":{"status":"verified","version":"1.0.24","release_tag":"manager-v1.0.24","stale":false}});
        assert!(extract_ota_target(Some(&mgr_release_stats)).is_none(),"manager-v* release must never count as APK target");

        let r_owner_419=json!({"device_key":"1".repeat(64),"serial":"P1","launcher_version":"0.4.19","launcher_mode":"OWNER"});
        let r_norm_v418=json!({"device_key":"2".repeat(64),"serial":"P2","launcher_version":"v0.4.18","launcher_mode":"STANDARD"});
        let r_vv_417=json!({"device_key":"3".repeat(64),"serial":"P3","launcher_version":"vv0.4.17","launcher_mode":"OWNER"});
        let r_missing_ver=json!({"device_key":"4".repeat(64),"serial":"P4","launcher_version":"","launcher_mode":"OWNER"});
        let r_manual=json!({"device_key":"5".repeat(64),"serial":"P5","manual_asset_only":true});
        let r_locked=json!({"device_key":"6".repeat(64),"serial":"P6","launcher_version":"0.4.19","lifecycle":"LOCKED"});

        let c1=launcher_column_display(&r_owner_419,1_000_000,false,Some(&target_419));
        assert_eq!(c1.version_label,"v0.4.19");
        assert_eq!(c1.label,"Owner_v0.4.19");
        assert_eq!(c1.mode_label,"Owner");
        assert!(!c1.ota_outdated);

        let c2=launcher_column_display(&r_norm_v418,1_000_000,false,Some(&target_419));
        assert_eq!(c2.version_label,"v0.4.18");
        assert_eq!(c2.label,"Thường_v0.4.18");
        assert_eq!(c2.mode_label,"Thường");
        assert!(c2.ota_outdated);

        let c3=launcher_column_display(&r_vv_417,1_000_000,false,Some(&target_419));
        assert_eq!(c3.version_label,"v0.4.17");
        assert!(!c3.version_label.starts_with("vv"));
        assert!(c3.ota_outdated);

        let c4=launcher_column_display(&r_missing_ver,1_000_000,false,Some(&target_419));
        assert_eq!(c4.version_label,"—");
        assert!(c4.ota_outdated,"missing version must NOT be treated as up-to-date");

        let c5=launcher_column_display(&r_manual,1_000_000,false,Some(&target_419));
        assert_eq!(c5.version_label,"Chưa cài");
        assert_eq!(c5.label,"Chưa cài");
        assert!(!c5.ota_outdated);

        let c6=launcher_column_display(&r_locked,1_000_000,false,Some(&target_419));
        assert_eq!(c6.version_label,"v0.4.19");
        assert!(c6.locked);

        // Version sort keeps semver order (0.4.9 < 0.4.10 < 0.4.18 < 0.4.19)
        let r_409=json!({"device_key":"7".repeat(64),"serial":"P7","launcher_version":"0.4.9"});
        let r_410=json!({"device_key":"8".repeat(64),"serial":"P8","launcher_version":"0.4.10"});
        assert!(version_sort_key(&r_manual)<version_sort_key(&r_missing_ver));
        assert!(version_sort_key(&r_missing_ver)<version_sort_key(&r_409));
        assert!(version_sort_key(&r_409)<version_sort_key(&r_410));
        assert!(version_sort_key(&r_410)<version_sort_key(&r_norm_v418));
        assert!(version_sort_key(&r_norm_v418)<version_sort_key(&r_owner_419));

        // KPI with manager-v1.0.24 release does NOT mark 0.4.19 rows outdated
        let kpi_mgr=compute_kpi_12(&[r_owner_419,r_norm_v418],Some(&mgr_release_stats),&BTreeSet::new(),1_000_000);
        assert!(!kpi_mgr.ota_target_verified);
        assert_eq!(kpi_mgr.ota_outdated,0);
    }

    #[test]
    fn pack5_2a_unified_timed_lock_classifier_handles_1a_rejection_pending_unlock_and_legacy(){
        let at=1_700_000_000_000i64;
        let t1=at+8*60_000;
        let dk1="a".repeat(64);
        let dk2="b".repeat(64);
        let dk3="c".repeat(64);
        let dk4="d".repeat(64);
        let dk5="e".repeat(64);

        // 1) Exact 1A payload: r1 TIMED active (~8m left), r2 INDEFINITE REJECTED (rev=2, rec=2, app=1)
        let row_r1_active_r2_rejected=json!({
            "device_key": dk1, "serial": "PDA-R1", "lifecycle": "LOCKED", "session": "",
            "lock_revision": 2, "lock_received_revision": 2, "lock_applied_revision": 1,
            "lock_status": "LOCKED", "lock_command_status": "REJECTED",
            "lock_reason": "NO_ACTIVE_RECOVERY_KEY", "lock_command_reason": "NO_ACTIVE_RECOVERY_KEY",
            "lock_active": true, "lock_active_revision": 1, "lock_active_mode": "TIMED",
            "lock_active_until_ms": t1, "lock_until_ms": t1, "lock_indefinite_active": false
        });
        let lv1=classify_timed_lock(&row_r1_active_r2_rejected,at);
        assert!(lv1.is_active());
        assert!(!lv1.is_indefinite());
        assert_eq!(lv1.command_status,TimedLockCommandStatus::Rejected);
        assert!(lv1.can_unlock_or_cancel());
        let sum1=lv1.combined_summary();
        assert!(sum1.contains("Đang khóa · còn 8 phút"),"got: {sum1}");
        assert!(sum1.contains("Lệnh mới bị từ chối · chưa có mã khôi phục khả dụng"),"got: {sum1}");
        assert!(row_timed_lock_active(&row_r1_active_r2_rejected,at));

        // 2) No r1 + r2 REJECTED (rev=2, rec=2, app=1): NEVER stuck on Chờ áp dụng, NOT locked!
        let row_no_r1_rejected=json!({
            "device_key": dk2, "serial": "PDA-R2", "lifecycle": "AVAILABLE", "session": "",
            "lock_revision": 2, "lock_received_revision": 2, "lock_applied_revision": 1,
            "lock_status": "REJECTED", "lock_command_status": "REJECTED",
            "lock_reason": "NO_ACTIVE_RECOVERY_KEY", "lock_active": false, "lock_until_ms": 0
        });
        let lv2=classify_timed_lock(&row_no_r1_rejected,at);
        assert!(!lv2.is_active());
        assert_eq!(lv2.command_status,TimedLockCommandStatus::Rejected);
        assert!(!row_timed_lock_active(&row_no_r1_rejected,at));
        assert!(lv2.combined_summary().contains("Bị từ chối · chưa có mã khôi phục khả dụng"));

        // 3) Pending lock (no r1): NOT counted as locked in KPI, but cancel/unlock IS available
        let row_pending=json!({
            "device_key": dk3, "serial": "PDA-P", "lifecycle": "AVAILABLE", "session": "",
            "lock_revision": 1, "lock_received_revision": 0, "lock_applied_revision": 0,
            "lock_status": "PENDING_DELIVERY", "lock_command_status": "PENDING_DELIVERY",
            "lock_active": false, "lock_until_ms": 0
        });
        let lv3=classify_timed_lock(&row_pending,at);
        assert!(!lv3.is_active());
        assert!(lv3.is_pending_lock());
        assert!(lv3.can_unlock_or_cancel());
        assert!(!row_timed_lock_active(&row_pending,at));

        // 4) UNLOCK_QUEUED: never reported as unlocked yet
        let row_unlocking=json!({
            "device_key": dk4, "serial": "PDA-U", "lifecycle": "AVAILABLE", "session": "",
            "lock_revision": 3, "lock_received_revision": 1, "lock_applied_revision": 1,
            "lock_status": "UNLOCK_QUEUED", "lock_command_status": "UNLOCK_QUEUED",
            "lock_active": false, "lock_until_ms": 0
        });
        let lv4=classify_timed_lock(&row_unlocking,at);
        assert!(!lv4.is_active());
        assert!(lv4.is_unlock_pending());
        assert_eq!(lv4.combined_summary(),"Chờ PDA xác nhận mở khóa");

        // 5) Inconsistent metadata (received > revision) -> Unverified
        let row_bad=json!({
            "device_key": dk5, "serial": "PDA-BAD", "lifecycle": "AVAILABLE", "session": "",
            "lock_revision": 1, "lock_received_revision": 3, "lock_applied_revision": 1,
            "lock_active": false, "lock_until_ms": 0
        });
        let lv5=classify_timed_lock(&row_bad,at);
        assert_eq!(lv5.command_status,TimedLockCommandStatus::Unverified);
        assert_eq!(lv5.combined_summary(),"Chưa xác minh trạng thái khóa");

        // KPI counts ONLY row 1 (r1 active), NOT row 2 (rejected), NOT row 3 (pending), NOT row 4 (unlocking)
        let kpi=compute_v2_kpi(
            &[row_r1_active_r2_rejected.clone(),row_no_r1_rejected,row_pending,row_unlocking,row_bad],
            None,
            &BTreeMap::new(),
            &BTreeMap::new(),
            at,
        );
        assert_eq!(kpi.locked,1,"KPI must count exactly 1 locked PDA (r1 active, pending/rejected excluded)");

        // Legacy Backend #1070 row without lock_status/lock_active still works seamlessly
        let row_legacy=json!({
            "device_key": dk1, "serial": "PDA-LEG",
            "lock_revision": 2, "lock_received_revision": 2, "lock_applied_revision": 1,
            "lock_until_ms": 0
        });
        let lv_leg=classify_timed_lock(&row_legacy,at);
        assert!(!lv_leg.is_active());
        assert_eq!(lv_leg.command_status,TimedLockCommandStatus::Received);
    }

    #[test]
    fn pack7_3a_vn_today_utc_boundary_and_calendar_math(){
        use chrono::{Datelike,TimeZone,Utc};
        // 16:59:59 UTC -> 23:59:59 UTC+7 (same day)
        let before_midnight_vn=Utc.with_ymd_and_hms(2026,12,28,16,59,59).unwrap();
        assert_eq!(vn_today_from_utc(before_midnight_vn),chrono::NaiveDate::from_ymd_opt(2026,12,28).unwrap());
        // 17:00:00 UTC -> 00:00:00 UTC+7 (next day)
        let at_midnight_vn=Utc.with_ymd_and_hms(2026,12,28,17,0,0).unwrap();
        assert_eq!(vn_today_from_utc(at_midnight_vn),chrono::NaiveDate::from_ymd_opt(2026,12,29).unwrap());
        // Year rollover at 17:00 UTC on Dec 31 -> Jan 1 next year in VN
        let new_year_vn=Utc.with_ymd_and_hms(2026,12,31,17,0,0).unwrap();
        assert_eq!(vn_today_from_utc(new_year_vn),chrono::NaiveDate::from_ymd_opt(2027,1,1).unwrap());

        // Short months & leap years
        assert_eq!(days_in_month(2025,2),28);
        assert_eq!(days_in_month(2026,2),28);
        assert_eq!(days_in_month(2024,2),29);
        assert_eq!(days_in_month(2028,2),29);
        assert_eq!(days_in_month(2100,2),28);
        assert_eq!(days_in_month(2000,2),29);
        assert_eq!(days_in_month(2026,4),30);
        assert_eq!(days_in_month(2026,12),31);

        // ISO validation rejects impossible calendar dates
        assert!(is_iso_business_date("2024-02-29"));
        assert!(!is_iso_business_date("2026-02-29"));
        assert!(!is_iso_business_date("2026-04-31"));
        assert_eq!(format_iso_as_vn_date("2026-12-28"),"28/12/2026");

        // Month & year rollover
        assert_eq!(shift_calendar_month(2026,1,-1),(2025,12));
        assert_eq!(shift_calendar_month(2026,12,1),(2027,1));
        assert_eq!(shift_calendar_year(2026,2,-1),(2025,2));
        assert_eq!(shift_calendar_year(2026,2,1),(2027,2));

        // Monday-first grid alignment (2026-02-01 is Sunday -> index 6)
        let grid_feb26=calendar_month_grid(2026,2);
        assert_eq!(grid_feb26.len()%7,0);
        assert!(grid_feb26[0..6].iter().all(Option::is_none));
        assert_eq!(grid_feb26[6],chrono::NaiveDate::from_ymd_opt(2026,2,1));
        assert_eq!(grid_feb26[6].unwrap().weekday(),chrono::Weekday::Sun);
        let non_empty:Vec<_>=grid_feb26.iter().flatten().collect();
        assert_eq!(non_empty.len(),28);

        // Leap Feb 2024 has 29 days
        let grid_feb24=calendar_month_grid(2024,2);
        assert_eq!(grid_feb24.iter().flatten().count(),29);
        assert_eq!(grid_feb24.iter().flatten().last().copied(),chrono::NaiveDate::from_ymd_opt(2024,2,29));
    }

    #[test]
    fn g4_version_cell_colors_stale_ahead_and_verified_owner_tooltip(){
        let fresh_target=OtaTarget{version:"0.4.22".into(),semver:(0,4,22),stale:false};
        let stale_target=OtaTarget{version:"0.4.22".into(),semver:(0,4,22),stale:true};

        let r_cur_owner=json!({"device_key":"a".repeat(64),"launcher_version":"0.4.22","launcher_mode":"DEVICE_OWNER"});
        let v_cur=version_cell_display(&r_cur_owner,Some(&fresh_target));
        assert_eq!(v_cur.text,"v0.4.22");
        assert_eq!(v_cur.tone,VersionTone::CurrentFresh);
        assert_eq!(v_cur.owner_tooltip,Some("Launcher Owner"));

        let r_old_normal=json!({"device_key":"b".repeat(64),"launcher_version":"0.4.21","launcher_mode":"NORMAL","lock_until_ms":9999999999999i64});
        let v_old=version_cell_display(&r_old_normal,Some(&fresh_target));
        assert_eq!(v_old.text,"v0.4.21");
        assert_eq!(v_old.tone,VersionTone::Outdated);
        assert_eq!(v_old.owner_tooltip,Some("Launcher thường"));

        // Stale target => Neutral (never green/orange from stale target)
        assert_eq!(version_cell_display(&r_cur_owner,Some(&stale_target)).tone,VersionTone::Neutral);
        assert_eq!(version_cell_display(&r_old_normal,Some(&stale_target)).tone,VersionTone::Neutral);

        // Ahead of target => Neutral
        let r_ahead=json!({"device_key":"c".repeat(64),"launcher_version":"0.4.23"});
        let v_ahead=version_cell_display(&r_ahead,Some(&fresh_target));
        assert_eq!(v_ahead.tone,VersionTone::Neutral);
        assert_eq!(v_ahead.owner_tooltip,Some("Chưa xác minh"));

        // Unenrolled / manual asset => Chưa cài, Neutral, no tooltip
        let r_manual=json!({"manual_asset":true,"serial":"PDA-M1"});
        let v_man=version_cell_display(&r_manual,Some(&fresh_target));
        assert_eq!(v_man.text,"Chưa cài");
        assert_eq!(v_man.tone,VersionTone::Neutral);
        assert_eq!(v_man.owner_tooltip,None);
    }

    #[test]
    fn g4_b2_closure_reconciles_independently_and_never_labels_newer_loan_closed(){
        let dk="a".repeat(64);
        let tracked=B2TrackedClosure{
            device_key:dk.clone(),
            serial:"PDA-01".into(),
            closed_session:"sess-old".into(),
            closed_employee:"NV101".into(),
            session_revision:2,
            server_closed:true,
            initial_device_synced:false,
            initial_picker_status:"PENDING".into(),
            initial_picker_error:String::new(),
        };
        // 1. Offline device before sync ACK, picker still PENDING
        let row_offline=json!({
            "device_key":dk,"online":false,"session":"","last_returned_session":"sess-old",
            "session_revision":2,"session_synced_revision":1,"picker_revoke_status":"PENDING"
        });
        let st1=reconcile_b2_closure(&tracked,Some(&row_offline));
        assert_eq!(st1.service_label,"Service đã đóng");
        assert_eq!(st1.launcher_label,"Launcher ngoại tuyến");
        assert_eq!(st1.picker_label,"Báo hàng: Đang chờ gửi");
        assert!(!st1.superseded_by_new_loan);

        // 2. WS delta updates picker_revoke_status to COMPLETED independently while device still offline
        let row_picker_done=json!({
            "device_key":dk,"online":false,"session":"","last_returned_session":"sess-old",
            "session_revision":2,"session_synced_revision":1,"picker_revoke_status":"COMPLETED"
        });
        let st2=reconcile_b2_closure(&tracked,Some(&row_picker_done));
        assert_eq!(st2.picker_label,"Báo hàng: Đã gửi yêu cầu");
        assert!(!st2.launcher_synced);

        // 3. Same MNV reborrows newer session sess-new -> prior closure stays tied to sess-old, marks superseded_by_new_loan
        let row_reborrow=json!({
            "device_key":dk,"online":true,"session":"sess-new","employee":"NV101",
            "last_returned_session":"sess-old","session_revision":3,"session_synced_revision":2,
            "picker_revoke_status":"COMPLETED"
        });
        let st3=reconcile_b2_closure(&tracked,Some(&row_reborrow));
        assert!(st3.superseded_by_new_loan);
        assert!(st3.launcher_synced);
        assert_eq!(st3.closed_session,"sess-old");
    }

    #[test]
    fn g4_notice_blink_mute_expiry_auth_switch_and_capped_list(){
        let dk1="1".repeat(64);
        let dk2="2".repeat(64);
        let mut tracker=NoticeBlinkTracker::default();
        tracker.set_actor("op1");

        // DISPLAYED is NOT READ -> still blinks on target PDA only
        let row1=json!({
            "device_key":dk1,
            "notice_summary":{
                "unread_count":2,
                "latest_unread_message_id":"msg-b",
                "latest_unread_created_at":1000,
                "latest_unread_expires_at":5000,
                "latest_unread_status":"DISPLAYED",
                "unread_message_ids":["msg-b","msg-a"]
            }
        });
        let s1=extract_notice_summary(&row1);
        let s_empty=NoticeSummary::default();
        assert!(tracker.is_blinking(&dk1,&s1,2000));
        assert!(!tracker.is_blinking(&dk2,&s_empty,2000));

        // Double-click mutes A+B locally
        assert!(tracker.mute_current_unread(&dk1,&s1,2000));
        assert!(!tracker.is_blinking(&dk1,&s1,2000));

        // New message C reactivates blink immediately!
        let row1_c=json!({
            "device_key":dk1,
            "notice_summary":{
                "unread_count":3,
                "latest_unread_message_id":"msg-c",
                "latest_unread_created_at":2500,
                "latest_unread_expires_at":8000,
                "latest_unread_status":"DELIVERED_UNREPORTED",
                "unread_message_ids":["msg-c","msg-b","msg-a"]
            }
        });
        let s1_c=extract_notice_summary(&row1_c);
        assert!(tracker.is_blinking(&dk1,&s1_c,3000));

        // Latest expiry (5000) only retires msg-b, NOT msg-a when unmuted
        let mut t2=NoticeBlinkTracker::default();
        t2.set_actor("op1");
        assert!(t2.is_blinking(&dk1,&s1,6000),"msg-a still live even if latest msg-b expired at 5000");

        // Auth switch clears actor-scoped mutes
        tracker.set_actor("op2");
        assert!(tracker.is_blinking(&dk1,&s1,2000));

        // Old backend without notice_summary: accepted send blinks until expiry or mute
        let mut t_old=NoticeBlinkTracker::default();
        t_old.set_actor("op1");
        t_old.record_accepted_send(&[dk2.clone()],"legacy-1",10_000);
        assert!(t_old.is_blinking(&dk2,&s_empty,5_000));
        assert!(!t_old.is_blinking(&dk2,&s_empty,10_001));
    }
}
