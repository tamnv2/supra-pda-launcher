//! PDA V2 Contract (Backend B2): command lifecycle, condition/status models, battery revisions,
//! manager WebSocket events and the V2 command client. Pure data + an `Api` seam, no I/O.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

// ---------- Tình trạng máy / Trạng thái (độc lập nhau) ----------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Condition { Intact, ScreenBroken, Damaged }
impl Condition {
    pub fn wire(self) -> &'static str { match self { Self::Intact => "INTACT", Self::ScreenBroken => "SCREEN_BROKEN", Self::Damaged => "DAMAGED" } }
    pub fn label(self) -> &'static str { match self { Self::Intact => "Nguyên vẹn", Self::ScreenBroken => "Vỡ màn hình", Self::Damaged => "Hư hỏng" } }
    pub fn parse(s: &str) -> Option<Self> { match s { "INTACT" => Some(Self::Intact), "SCREEN_BROKEN" => Some(Self::ScreenBroken), "DAMAGED" => Some(Self::Damaged), _ => None } }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceStatus { PendingApproval, Available, InUse, Damaged, InRepair }
impl DeviceStatus {
    pub fn parse(s: &str) -> Option<Self> {
        match s { "PENDING_APPROVAL" => Some(Self::PendingApproval), "AVAILABLE" => Some(Self::Available), "IN_USE" => Some(Self::InUse), "DAMAGED" => Some(Self::Damaged), "IN_REPAIR" => Some(Self::InRepair), _ => None }
    }
    pub fn label(self) -> &'static str { match self { Self::PendingApproval => "Chờ duyệt", Self::Available => "Khả dụng", Self::InUse => "Đang mượn", Self::Damaged => "Hư hỏng", Self::InRepair => "Gửi sửa chữa" } }
}

// ---------- V2.1 M2: Tài sản canonical `pdam_asset` & `kpi_v21` ----------
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AssetState { Available, LentOut, SentForRepair, DamagedAtDc }
impl AssetState {
    pub fn wire(self) -> &'static str {
        match self {
            Self::Available => "AVAILABLE",
            Self::LentOut => "LENT_OUT",
            Self::SentForRepair => "SENT_FOR_REPAIR",
            Self::DamagedAtDc => "DAMAGED_AT_DC",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Available => "Khả dụng",
            Self::LentOut => "Bộ phận khác mượn",
            Self::SentForRepair => "Gửi sửa chữa",
            Self::DamagedAtDc => "Hư hỏng tại DC",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "AVAILABLE" => Some(Self::Available),
            "LENT_OUT" => Some(Self::LentOut),
            "SENT_FOR_REPAIR" => Some(Self::SentForRepair),
            "DAMAGED_AT_DC" => Some(Self::DamagedAtDc),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Exterior {
    #[serde(alias = "INTACT")]
    Good,
    ScreenBroken,
}
impl Exterior {
    pub fn wire(self) -> &'static str {
        match self { Self::Good => "GOOD", Self::ScreenBroken => "SCREEN_BROKEN" }
    }
    pub fn label(self) -> &'static str {
        match self { Self::Good => "Nguyên vẹn", Self::ScreenBroken => "Vỡ màn hình" }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "GOOD" | "INTACT" => Some(Self::Good),
            "SCREEN_BROKEN" => Some(Self::ScreenBroken),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RecallState {
    #[default]
    Idle,
    RecallPending,
    RecallAck,
    Recalled,
}
impl RecallState {
    pub fn wire(self) -> &'static str {
        match self {
            Self::Idle => "IDLE",
            Self::RecallPending => "RECALL_PENDING",
            Self::RecallAck => "RECALL_ACK",
            Self::Recalled => "RECALLED",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "Bình thường",
            Self::RecallPending => "Đang thu hồi",
            Self::RecallAck => "Đã nhận lệnh thu hồi",
            Self::Recalled => "Đã thu hồi",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "IDLE" => Some(Self::Idle),
            "RECALL_PENDING" => Some(Self::RecallPending),
            "RECALL_ACK" => Some(Self::RecallAck),
            "RECALLED" => Some(Self::Recalled),
            _ => None,
        }
    }
}

/// Canonical `launcher_capabilities` reported by Backend `d94766825` (safe fallback on older backends).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LauncherCapabilities {
    #[serde(default)]
    pub reported: bool,
    #[serde(default)]
    pub launcher_mode: Option<String>,
    #[serde(default)]
    pub enforcement_health: Option<String>,
    #[serde(default)]
    pub lock_level: Option<String>,
    #[serde(default)]
    pub home_verified: Option<bool>,
    #[serde(default)]
    pub guard_connected: Option<bool>,
    #[serde(default)]
    pub updated_at: i64,
}
impl LauncherCapabilities {
    pub fn from_row(v: &Value) -> Self {
        let mut cap = v
            .get("launcher_capabilities")
            .and_then(|c| serde_json::from_value::<Self>(c.clone()).ok())
            .unwrap_or_default();
        let top_str = |k: &str| v.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
        if cap.launcher_mode.is_none() { cap.launcher_mode = top_str("launcher_mode"); }
        if cap.enforcement_health.is_none() { cap.enforcement_health = top_str("enforcement_health"); }
        if cap.lock_level.is_none() { cap.lock_level = top_str("lock_level"); }
        if cap.home_verified.is_none() { cap.home_verified = v.get("home_verified").and_then(Value::as_bool); }
        if cap.guard_connected.is_none() { cap.guard_connected = v.get("guard_connected").and_then(Value::as_bool); }
        let explicit_reported = v.pointer("/launcher_capabilities/reported").and_then(Value::as_bool);
        if explicit_reported.is_none()
            && !cap.reported
            && (cap.launcher_mode.is_some()
                || cap.enforcement_health.is_some()
                || cap.home_verified.is_some()
                || cap.guard_connected.is_some())
        {
            cap.reported = true;
        }
        cap
    }
    pub fn has_full_system_enforcement(&self) -> bool {
        if !self.reported {
            return false;
        }
        let owner = self.launcher_mode.as_deref().is_some_and(|m| {
            let up = m.trim().to_ascii_uppercase();
            up == "DEVICE_OWNER" || up == "OWNER" || up == "DO" || up == "FULL_DO"
        });
        let healthy = self.enforcement_health.as_deref().is_some_and(|h| {
            let up = h.trim().to_ascii_uppercase();
            up == "HEALTHY" || up == "FULL"
        });
        owner && healthy && self.home_verified == Some(true) && self.guard_connected == Some(true)
    }
    pub fn verified_owner_mode(&self, row: &Value) -> Option<bool> {
        if let Some(mode) = self.launcher_mode.as_deref() {
            let up = mode.trim().to_ascii_uppercase();
            if up.contains("OWNER") || up == "DO" || up == "FULL_DO" {
                return Some(true);
            }
            if up.contains("STANDARD") || up.contains("NORMAL") || up.contains("USER") || up.contains("OVERLAY") {
                return Some(false);
            }
        }
        if let Some(val) = row.pointer("/device_info/owner") {
            if let Some(b) = val.as_bool() {
                return Some(b);
            }
            if let Some(s) = val.as_str() {
                let low = s.trim().to_ascii_lowercase();
                if matches!(low.as_str(), "có" | "co" | "true" | "yes" | "1") {
                    return Some(true);
                }
                if matches!(low.as_str(), "không" | "khong" | "false" | "no" | "0") {
                    return Some(false);
                }
            }
        }
        None
    }
    pub fn is_owner_mode(&self, row: &Value) -> bool {
        self.verified_owner_mode(row).unwrap_or(false)
    }
    pub fn has_health_warning(&self) -> bool {
        if self.home_verified == Some(false) || self.guard_connected == Some(false) {
            return true;
        }
        self.enforcement_health.as_deref().is_some_and(|h| {
            let up = h.to_ascii_uppercase();
            up.contains("DEGRADED") || up.contains("BROKEN") || up.contains("FAIL") || up.contains("WARN") || up.contains("UNHEALTHY")
        })
    }
}

/// Canonical `pdam_asset` + V2.1 policy fields on a device/asset row.
/// All V2.1 fields default safely when deserializing legacy backend payloads.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalAsset {
    #[serde(default)]
    pub asset_id: String,
    #[serde(default)]
    pub device_key: String,
    #[serde(default)]
    pub serial: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub asset_state: Option<AssetState>,
    #[serde(default)]
    pub exterior: Option<Exterior>,
    #[serde(default)]
    pub physical_state: Option<String>,
    #[serde(default)]
    pub employee_code: Option<String>,
    #[serde(default)]
    pub loan_session_id: Option<String>,
    #[serde(default)]
    pub recall_state: RecallState,
    #[serde(default)]
    pub review_required: bool,
    #[serde(default)]
    pub asset_revision: i64,
    #[serde(default)]
    pub device_policy_revision: i64,
    #[serde(default)]
    pub package_deny: Vec<String>,
    #[serde(default)]
    pub app_results: Vec<PolicyBatchAppResult>,
}
impl CanonicalAsset {
    pub fn from_row(v: &Value) -> Self {
        serde_json::from_value(v.clone()).unwrap_or_default()
    }
    pub fn is_manual(&self) -> bool {
        self.device_key.is_empty() || self.asset_id.starts_with("manual:")
    }
}

/// V2.1 canonical KPI block (`total = available + in_use + damaged_at_dc + sent_for_repair`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KpiV21 {
    #[serde(default)]
    pub as_of: Option<i64>,
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub available: usize,
    #[serde(default)]
    pub in_use: usize,
    #[serde(default)]
    pub damaged_at_dc: usize,
    #[serde(default)]
    pub sent_for_repair: usize,
    #[serde(default)]
    pub idle: usize,
    #[serde(default)]
    pub launcher_locked: usize,
    #[serde(default)]
    pub ota_outdated: usize,
    #[serde(default)]
    pub formula: Option<String>,
    #[serde(default)]
    pub revision: Option<i64>,
}
impl KpiV21 {
    /// Parses `kpi_v21` from a sync/stats object, returning `None` for legacy backends
    /// that do not include `kpi_v21` or when required core buckets are missing.
    pub fn from_stats(stats: Option<&Value>) -> Option<Self> {
        let obj = stats?.get("kpi_v21")?.as_object()?;
        if !obj.contains_key("available") || !obj.contains_key("in_use") {
            return None;
        }
        let mut parsed: Self = serde_json::from_value(Value::Object(obj.clone())).ok()?;
        let computed_total = parsed
            .available
            .saturating_add(parsed.in_use)
            .saturating_add(parsed.damaged_at_dc)
            .saturating_add(parsed.sent_for_repair);
        if parsed.total == 0 && computed_total > 0 {
            parsed.total = computed_total;
        }
        Some(parsed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetUpdateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    pub request_id: String,
    pub expected_asset_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_state: Option<AssetState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exterior: Option<Exterior>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub employee_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_loan_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_manual_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_loan_recall: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetUpdateResponse {
    pub ok: bool,
    pub request_id: String,
    #[serde(default)]
    pub applied_rule: Option<String>,
    pub asset_state: AssetState,
    pub exterior: Exterior,
    #[serde(default)]
    pub recall_state: RecallState,
    #[serde(default)]
    pub review_required: bool,
    pub asset_revision: i64,
    #[serde(default)]
    pub loan_session_revoked: bool,
    #[serde(default)]
    pub tombstone_id: Option<String>,
    #[serde(default)]
    pub idempotent_replay: bool,
    #[serde(default)]
    pub server_now_ms: Option<i64>,
}

// ---------- V2.1 L6: Zero-touch Offline OTP Provisioning ----------
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OtpProvisionAction { Prepare, Rotate, Revoke }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OtpKeyState { Pending, Provisioned, Active, Retiring, Revoked, None }
impl OtpKeyState {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "PENDING" => Some(Self::Pending),
            "PROVISIONED" => Some(Self::Provisioned),
            "ACTIVE" => Some(Self::Active),
            "RETIRING" => Some(Self::Retiring),
            "REVOKED" => Some(Self::Revoked),
            "NONE" => Some(Self::None),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpProvisionRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<OtpProvisionAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp_key_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// In-memory V2.1 per-device OTP key returned by `POST /api/agent/pda-manager/v1/otp/provision`.
/// Key bytes live exclusively in a `Zeroizing<[u8; 32]>` buffer and are redacted in `Debug`.
pub struct ProvisionedDeviceOtpKey {
    pub device_key: String,
    pub serial: String,
    pub otp_key_version: u64,
    pub state: OtpKeyState,
    pub acked_at: i64,
    pub server_now_ms: i64,
    key: Zeroizing<[u8; 32]>,
}
impl ProvisionedDeviceOtpKey {
    pub fn key_bytes(&self) -> &[u8; 32] {
        &self.key
    }
}
impl std::fmt::Debug for ProvisionedDeviceOtpKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvisionedDeviceOtpKey")
            .field("device_key", &self.device_key)
            .field("serial", &self.serial)
            .field("otp_key_version", &self.otp_key_version)
            .field("state", &self.state)
            .field("acked_at", &self.acked_at)
            .field("server_now_ms", &self.server_now_ms)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug)]
pub enum OtpProvisionResult {
    ActiveKey(ProvisionedDeviceOtpKey),
    Pending {
        device_key: String,
        serial: String,
        otp_key_version: u64,
        state: OtpKeyState,
        server_now_ms: i64,
    },
    Revoked {
        device_key: String,
        serial: String,
        server_now_ms: i64,
    },
}

// ---------- V2.1 M5: Batch Policy 2 pha & Package-level Deny ----------
/// Protected packages that MUST NEVER be placed into `package_deny` or denied via policy rules.
/// Matches `AppAccessDecision.PROTECTED_PACKAGES` (Launcher) and `PROTECTED_PACKAGES` (Backend).
pub const PROTECTED_PACKAGES: &[&str] = &[
    "vn.supra.pdalauncher",
    "vn.supra.inventory",
    "com.supra.inventory",
    "cd.cc.supra.inventory.beta",
    "com.android.systemui",
    "com.android.settings",
    "com.android.providers.settings",
    "com.android.phone",
    "com.android.packageinstaller",
    "com.google.android.packageinstaller",
    "android",
];

pub fn is_protected_package(pkg: &str) -> bool {
    let trimmed = pkg.trim();
    PROTECTED_PACKAGES.iter().any(|p| *p == trimmed)
}

fn is_valid_package_name(pkg: &str) -> bool {
    let p = pkg.trim();
    !p.is_empty()
        && p.len() <= 200
        && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
}

/// Client-side guard rejecting any protected package or invalid package name in `package_deny`.
pub fn validate_package_deny(packages: &[String]) -> Result<(), ApiError> {
    if packages.len() > 200 {
        return Err(ApiError::Invalid("package_deny_limit"));
    }
    for raw in packages {
        let pkg = raw.trim();
        if is_protected_package(pkg) {
            return Err(ApiError::ProtectedPackageForbidden(pkg.to_owned()));
        }
        if !is_valid_package_name(pkg) {
            return Err(ApiError::Invalid("package_name"));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyBatchPhase { Preview, Apply }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRuleInput {
    pub package_name: String,
    pub cert_hash: String,
    pub allowed: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBatchTarget {
    pub device_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_device_policy_revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<PolicyRuleInput>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_deny: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_deny_remove: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBatchRequest {
    pub phase: PolicyBatchPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub targets: Vec<PolicyBatchTarget>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyBatchItemStatus {
    Ready,
    Applied,
    Updated,
    Unchanged,
    Unsupported,
    SkippedScopeChanged,
    Conflict,
    NotFound,
    Failed,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDeliveryState {
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub sent_rev: i64,
    #[serde(default)]
    pub received_rev: i64,
    #[serde(default)]
    pub applied_rev: i64,
    #[serde(default)]
    pub target_policy_rev: i64,
    #[serde(default)]
    pub device_policy_revision: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBatchAppResult {
    pub package_name: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub will_change: bool,
    #[serde(default)]
    pub effective_before: Option<bool>,
    #[serde(default)]
    pub effective_after: Option<bool>,
    #[serde(default)]
    pub effective_changed: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBatchItemResult {
    pub device_key: String,
    #[serde(default)]
    pub serial: Option<String>,
    pub status: PolicyBatchItemStatus,
    #[serde(default)]
    pub applied: bool,
    #[serde(default)]
    pub changed: Option<bool>,
    #[serde(default)]
    pub will_change: Option<bool>,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub launcher_version: Option<String>,
    #[serde(default)]
    pub current_device_policy_revision: Option<i64>,
    #[serde(default)]
    pub expected_device_policy_revision: Option<i64>,
    #[serde(default)]
    pub next_device_policy_revision: Option<i64>,
    #[serde(default)]
    pub device_policy_revision: Option<i64>,
    #[serde(default)]
    pub policy_rev: Option<i64>,
    #[serde(default)]
    pub policy_applied_rev: Option<i64>,
    #[serde(default)]
    pub policy_delivery: Option<PolicyDeliveryState>,
    #[serde(default)]
    pub package_deny: Vec<String>,
    #[serde(default)]
    pub app_results: Vec<PolicyBatchAppResult>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBatchSummary {
    #[serde(default)]
    pub selected: usize,
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub applied: usize,
    #[serde(default)]
    pub updated: usize,
    #[serde(default)]
    pub unchanged: usize,
    #[serde(default)]
    pub skipped: usize,
    #[serde(default)]
    pub ready: usize,
    #[serde(default)]
    pub unsupported: usize,
    #[serde(default)]
    pub scope_changed: usize,
    #[serde(default)]
    pub conflict: usize,
    #[serde(default)]
    pub failed: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBatchResponse {
    pub phase: PolicyBatchPhase,
    #[serde(default)]
    pub preview_id: Option<String>,
    #[serde(default)]
    pub preview_digest: Option<String>,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub policy_rev: i64,
    #[serde(default)]
    pub global_policy_revision: i64,
    #[serde(default)]
    pub idempotent_replay: bool,
    #[serde(default)]
    pub summary: PolicyBatchSummary,
    #[serde(default)]
    pub results: Vec<PolicyBatchItemResult>,
}
impl PolicyBatchResponse {
    pub fn saved_count(&self) -> usize {
        if self.summary.applied > 0 {
            self.summary.applied
        } else {
            self.summary.updated.saturating_add(self.summary.unchanged)
        }
    }
    pub fn applied_on_device_count(&self) -> usize {
        self.results.iter().filter(|r| {
            if let Some(del) = &r.policy_delivery {
                del.state == "APPLIED_ON_DEVICE" || (del.target_policy_rev > 0 && del.applied_rev >= del.target_policy_rev)
            } else {
                matches!(r.policy_applied_rev, Some(app) if app >= self.policy_rev && self.policy_rev > 0)
            }
        }).count()
    }
    pub fn is_partial_success(&self) -> bool {
        self.saved_count() > 0
            && (self.summary.conflict > 0
                || self.summary.unsupported > 0
                || self.summary.scope_changed > 0
                || self.summary.failed > 0)
    }
    pub fn unsupported_devices(&self) -> Vec<&PolicyBatchItemResult> {
        self.results.iter().filter(|r| r.status == PolicyBatchItemStatus::Unsupported).collect()
    }
    pub fn scope_changed_devices(&self) -> Vec<&PolicyBatchItemResult> {
        self.results.iter().filter(|r| r.status == PolicyBatchItemStatus::SkippedScopeChanged).collect()
    }
    pub fn conflicted_devices(&self) -> Vec<&PolicyBatchItemResult> {
        self.results.iter().filter(|r| r.status == PolicyBatchItemStatus::Conflict).collect()
    }
    pub fn applied_devices(&self) -> Vec<&PolicyBatchItemResult> {
        self.results.iter().filter(|r| matches!(r.status, PolicyBatchItemStatus::Applied | PolicyBatchItemStatus::Updated | PolicyBatchItemStatus::Unchanged)).collect()
    }
    /// Evaluate live delivery/receipt state against the latest `admin/sync` device rows.
    /// Separates the immutable APPLY mutation result from live PDA acknowledgement,
    /// detects superseding policies, distinguishes Normal-mode limited enforcement,
    /// and computes both PDA-level and package-level totals from the exact same pass.
    pub fn evaluate_live(&self, live_devices: &[Value], global_package_deny: &[String]) -> PolicyBatchLiveReport {
        let mut by_key: std::collections::HashMap<&str, &Value> = std::collections::HashMap::with_capacity(live_devices.len());
        for d in live_devices {
            if let Some(dk) = d.get("device_key").and_then(Value::as_str) {
                by_key.insert(dk, d);
            }
        }
        let global_deny: HashSet<&str> = global_package_deny.iter().map(String::as_str).collect();
        let mut summary = PolicyBatchLiveSummary::default();
        summary.total_pdas = self.results.len();
        let mut rows = Vec::with_capacity(self.results.len());

        for item in &self.results {
            let live = by_key.get(item.device_key.as_str()).copied();
            let serial = live
                .and_then(|d| d.get("serial").and_then(Value::as_str))
                .or(item.serial.as_deref())
                .unwrap_or("Thiết bị")
                .to_owned();
            let launcher_version = item.launcher_version.clone().or_else(|| {
                live.and_then(|d| {
                    d.get("launcher_version")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            d.get("device_info")
                                .and_then(|i| i.get("launcher_version"))
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                        })
                        .map(str::to_owned)
                })
            });

            // Count package-level outcomes from app_results without letting device status mask them.
            for ar in &item.app_results {
                summary.total_packages += 1;
                match ar.status.as_str() {
                    "WILL_CHANGE" => summary.pkg_changed += 1,
                    "ALREADY_MATCHED" => summary.pkg_already_matched += 1,
                    "MISSING_APP" => summary.pkg_missing_apk += 1,
                    "CONFLICT" => summary.pkg_conflict += 1,
                    "PROTECTED" => summary.pkg_protected += 1,
                    _ => {}
                }
            }

            let status = match item.status {
                PolicyBatchItemStatus::Unsupported => {
                    summary.unsupported += 1;
                    PolicyBatchLiveStatus::Unsupported
                }
                PolicyBatchItemStatus::SkippedScopeChanged => {
                    summary.scope_changed += 1;
                    PolicyBatchLiveStatus::SkippedScopeChanged
                }
                PolicyBatchItemStatus::Conflict => {
                    summary.conflict += 1;
                    PolicyBatchLiveStatus::Conflict
                }
                PolicyBatchItemStatus::NotFound | PolicyBatchItemStatus::Failed => {
                    summary.failed += 1;
                    PolicyBatchLiveStatus::Failed
                }
                PolicyBatchItemStatus::Ready => {
                    PolicyBatchLiveStatus::SavedPendingSync
                }
                PolicyBatchItemStatus::Applied | PolicyBatchItemStatus::Updated | PolicyBatchItemStatus::Unchanged => {
                    summary.saved_on_server += 1;
                    let target_policy_rev = item
                        .policy_delivery
                        .as_ref()
                        .map(|d| d.target_policy_rev)
                        .filter(|&r| r > 0)
                        .or(item.policy_rev)
                        .unwrap_or(self.policy_rev);
                    let target_dev_rev = item
                        .device_policy_revision
                        .or_else(|| item.policy_delivery.as_ref().map(|d| d.device_policy_revision))
                        .unwrap_or(-1);

                    if let Some(d) = live {
                        let live_dev_rev = d.get("device_policy_revision").and_then(Value::as_i64).unwrap_or(-1);
                        let live_received = d.get("policy_received_rev").and_then(Value::as_i64).unwrap_or(-1);
                        let live_applied = d.get("policy_applied_rev").and_then(Value::as_i64).unwrap_or(-1);
                        let connectivity = d.get("connectivity").and_then(Value::as_str).unwrap_or("");
                        let cap = LauncherCapabilities::from_row(d);
                        let live_pkg_deny: HashSet<&str> = d
                            .get("package_deny")
                            .and_then(Value::as_array)
                            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                            .unwrap_or_default();

                        // Detect superseding policy: either device_policy_revision advanced past this batch's target
                        // OR the effective package_deny / global_deny state now contradicts what this batch requested.
                        let rev_superseded = target_dev_rev >= 0 && live_dev_rev > target_dev_rev;
                        let effective_reversed = item.app_results.iter().any(|ar| {
                            if ar.status == "MISSING_APP" || ar.status == "CONFLICT" || ar.status == "PROTECTED" {
                                return false;
                            }
                            let want_allow = match ar.effective_after {
                                Some(v) => v,
                                None => ar.action.eq_ignore_ascii_case("ALLOW"),
                            };
                            let now_denied = live_pkg_deny.contains(ar.package_name.as_str())
                                || global_deny.contains(ar.package_name.as_str());
                            if want_allow && now_denied {
                                return true;
                            }
                            if !want_allow && ar.action.eq_ignore_ascii_case("DENY") && !now_denied {
                                // Only treat as reversed if this batch explicitly added package_deny for it
                                return item.package_deny.iter().any(|p| p == &ar.package_name);
                            }
                            false
                        });

                        if rev_superseded || effective_reversed {
                            summary.superseded += 1;
                            PolicyBatchLiveStatus::Superseded
                        } else if target_policy_rev > 0 && live_applied >= target_policy_rev {
                            let limited = !cap.has_full_system_enforcement();
                            if item.status == PolicyBatchItemStatus::Unchanged
                                && item.changed == Some(false)
                                && !item.app_results.is_empty()
                                && item.app_results.iter().all(|a| a.status == "ALREADY_MATCHED")
                            {
                                summary.already_matched += 1;
                                PolicyBatchLiveStatus::AlreadyMatched
                            } else if limited {
                                summary.applied_limited += 1;
                                PolicyBatchLiveStatus::AppliedLimited
                            } else {
                                summary.applied_on_device += 1;
                                PolicyBatchLiveStatus::AppliedOnDevice
                            }
                        } else if target_policy_rev > 0 && live_received >= target_policy_rev {
                            summary.received_pending_apply += 1;
                            PolicyBatchLiveStatus::ReceivedPendingApply
                        } else if !connectivity.is_empty() && !connectivity.eq_ignore_ascii_case("ONLINE") {
                            summary.waiting_connection += 1;
                            PolicyBatchLiveStatus::WaitingConnection
                        } else {
                            summary.saved_pending_sync += 1;
                            PolicyBatchLiveStatus::SavedPendingSync
                        }
                    } else {
                        // Device not in current live snapshot; fall back to immutable delivery snapshot.
                        let fallback_applied = item
                            .policy_delivery
                            .as_ref()
                            .is_some_and(|del| del.state == "APPLIED_ON_DEVICE" || (del.target_policy_rev > 0 && del.applied_rev >= del.target_policy_rev))
                            || matches!(item.policy_applied_rev, Some(app) if target_policy_rev > 0 && app >= target_policy_rev);
                        if item.status == PolicyBatchItemStatus::Unchanged
                            && item.changed == Some(false)
                            && !item.app_results.is_empty()
                            && item.app_results.iter().all(|a| a.status == "ALREADY_MATCHED")
                        {
                            summary.already_matched += 1;
                            PolicyBatchLiveStatus::AlreadyMatched
                        } else if fallback_applied {
                            // No live capability metadata available: never overclaim full system enforcement from ACK alone.
                            summary.applied_limited += 1;
                            PolicyBatchLiveStatus::AppliedLimited
                        } else {
                            summary.saved_pending_sync += 1;
                            PolicyBatchLiveStatus::SavedPendingSync
                        }
                    }
                }
            };

            rows.push(PolicyBatchLiveDevice {
                device_key: item.device_key.clone(),
                serial,
                launcher_version,
                status,
            });
        }

        PolicyBatchLiveReport { summary, rows }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyBatchLiveStatus {
    AppliedOnDevice,
    AppliedLimited,
    AlreadyMatched,
    ReceivedPendingApply,
    WaitingConnection,
    SavedPendingSync,
    Superseded,
    Unsupported,
    SkippedScopeChanged,
    Conflict,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyBatchLiveDevice {
    pub device_key: String,
    pub serial: String,
    pub launcher_version: Option<String>,
    pub status: PolicyBatchLiveStatus,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyBatchLiveSummary {
    pub total_pdas: usize,
    pub saved_on_server: usize,
    pub applied_on_device: usize,
    pub applied_limited: usize,
    pub already_matched: usize,
    pub received_pending_apply: usize,
    pub waiting_connection: usize,
    pub saved_pending_sync: usize,
    pub superseded: usize,
    pub unsupported: usize,
    pub scope_changed: usize,
    pub conflict: usize,
    pub failed: usize,
    // Separate package-level counters
    pub total_packages: usize,
    pub pkg_changed: usize,
    pub pkg_already_matched: usize,
    pub pkg_missing_apk: usize,
    pub pkg_conflict: usize,
    pub pkg_protected: usize,
}
impl PolicyBatchLiveSummary {
    pub fn has_pending(&self) -> bool {
        self.received_pending_apply > 0 || self.waiting_connection > 0 || self.saved_pending_sync > 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyBatchLiveReport {
    pub summary: PolicyBatchLiveSummary,
    pub rows: Vec<PolicyBatchLiveDevice>,
}

static BATCH_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_policy_batch_request_id() -> String {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = BATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("pb-{ms}-{seq}")
}

/// Stateful 2-phase batch policy coordinator (`PREVIEW` -> `APPLY`).
/// Generates one idempotent `request_id` per batch and preserves it across retries.
#[derive(Clone, Debug)]
pub struct PolicyBatchSession {
    request_id: String,
    preview_id: Option<String>,
    reason: String,
    targets: Vec<PolicyBatchTarget>,
    preview: Option<PolicyBatchResponse>,
    applied: Option<PolicyBatchResponse>,
}
impl PolicyBatchSession {
    pub fn new(targets: Vec<PolicyBatchTarget>, reason: impl Into<String>) -> Result<Self, ApiError> {
        validate_policy_batch_targets(&targets)?;
        Ok(Self {
            request_id: next_policy_batch_request_id(),
            preview_id: None,
            reason: reason.into(),
            targets,
            preview: None,
            applied: None,
        })
    }
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Result<Self, ApiError> {
        let id = request_id.into();
        if !is_request_id(&id) {
            return Err(ApiError::Invalid("request_id"));
        }
        self.request_id = id;
        Ok(self)
    }
    pub fn request_id(&self) -> &str { &self.request_id }
    pub fn preview_id(&self) -> Option<&str> { self.preview_id.as_deref() }
    pub fn preview_result(&self) -> Option<&PolicyBatchResponse> { self.preview.as_ref() }
    pub fn apply_result(&self) -> Option<&PolicyBatchResponse> { self.applied.as_ref() }

    pub fn run_preview<A: Api>(&mut self, client: &V2Client<'_, A>) -> Result<&PolicyBatchResponse, ApiError> {
        let req = PolicyBatchRequest {
            phase: PolicyBatchPhase::Preview,
            preview_id: None,
            request_id: Some(self.request_id.clone()),
            reason: if self.reason.trim().is_empty() { None } else { Some(self.reason.trim().to_owned()) },
            targets: self.targets.clone(),
        };
        let resp = client.policy_batch(&req)?;
        self.preview_id = resp.preview_id.clone();
        self.preview = Some(resp);
        Ok(self.preview.as_ref().expect("preview stored"))
    }

    /// Executes `APPLY` after `PREVIEW`, sending `preview_id` and preserving the exact same `request_id` on every retry.
    pub fn run_apply<A: Api>(&mut self, client: &V2Client<'_, A>) -> Result<&PolicyBatchResponse, ApiError> {
        if self.preview.is_none() {
            return Err(ApiError::Invalid("preview_required_before_apply"));
        }
        let req = PolicyBatchRequest {
            phase: PolicyBatchPhase::Apply,
            preview_id: self.preview_id.clone(),
            request_id: Some(self.request_id.clone()),
            reason: if self.reason.trim().is_empty() { None } else { Some(self.reason.trim().to_owned()) },
            targets: self.targets.clone(),
        };
        let resp = client.policy_batch(&req)?;
        self.applied = Some(resp);
        Ok(self.applied.as_ref().expect("apply stored"))
    }
}

fn validate_policy_batch_targets(targets: &[PolicyBatchTarget]) -> Result<(), ApiError> {
    if targets.is_empty() || targets.len() > 200 {
        return Err(ApiError::Invalid("policy_batch_targets"));
    }
    let mut seen = HashSet::with_capacity(targets.len());
    for t in targets {
        if !is_key(&t.device_key) || !seen.insert(t.device_key.as_str()) {
            return Err(ApiError::Invalid("device_key"));
        }
        if t.expected_device_policy_revision.is_some_and(|r| r < 0) {
            return Err(ApiError::Invalid("expected_device_policy_revision"));
        }
        if t.rules.len() > 200 || t.package_deny_remove.len() > 200 {
            return Err(ApiError::Invalid("policy_rules_limit"));
        }
        for r in &t.rules {
            let pkg = r.package_name.trim();
            if !r.allowed && is_protected_package(pkg) {
                return Err(ApiError::ProtectedPackageForbidden(pkg.to_owned()));
            }
            let cert_lower = r.cert_hash.trim().to_ascii_lowercase();
            if !is_valid_package_name(pkg) || !is_key(&cert_lower) {
                return Err(ApiError::Invalid("policy_rule"));
            }
        }
        validate_package_deny(&t.package_deny)?;
        for raw in &t.package_deny_remove {
            if !is_valid_package_name(raw) {
                return Err(ApiError::Invalid("package_name"));
            }
        }
    }
    Ok(())
}

// ---------- Lệnh & vòng đời 3 bước ----------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandType { LockDevice, SecurityLock, RecallLoan, ReassignRevokeLock }
impl CommandType {
    pub fn wire(self) -> &'static str { match self { Self::LockDevice => "LOCK_DEVICE", Self::SecurityLock => "SECURITY_LOCK", Self::RecallLoan => "RECALL_LOAN", Self::ReassignRevokeLock => "REASSIGN_REVOKE_LOCK" } }
    pub fn parse(s: &str) -> Option<Self> {
        match s { "LOCK_DEVICE" => Some(Self::LockDevice), "SECURITY_LOCK" => Some(Self::SecurityLock), "RECALL_LOAN" => Some(Self::RecallLoan), "REASSIGN_REVOKE_LOCK" => Some(Self::ReassignRevokeLock), _ => None }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CommandState { Queued, Sent, Acked, Executed, Failed, Expired, Superseded }
impl CommandState {
    pub fn parse(s: &str) -> Option<Self> {
        match s { "QUEUED" => Some(Self::Queued), "SENT" => Some(Self::Sent), "ACKED" => Some(Self::Acked), "EXECUTED" => Some(Self::Executed), "FAILED" => Some(Self::Failed), "EXPIRED" => Some(Self::Expired), "SUPERSEDED" => Some(Self::Superseded), _ => None }
    }
    pub fn is_terminal(self) -> bool { matches!(self, Self::Executed | Self::Failed | Self::Expired | Self::Superseded) }
    pub fn label(self) -> &'static str { match self { Self::Queued => "Chờ gửi", Self::Sent => "Đã gửi", Self::Acked => "Đã nhận", Self::Executed => "Đã thực thi", Self::Failed => "Thất bại", Self::Expired => "Hết hạn", Self::Superseded => "Bị thay thế" } }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockLevel { FullDo, LimitedOverlay, Failed }
impl LockLevel {
    pub fn parse(s: &str) -> Option<Self> { match s { "FULL_DO" => Some(Self::FullDo), "LIMITED_OVERLAY" => Some(Self::LimitedOverlay), "FAILED" => Some(Self::Failed), _ => None } }
    pub fn label(self) -> &'static str { match self { Self::FullDo => "Khóa toàn phần", Self::LimitedOverlay => "Khóa hạn chế", Self::Failed => "Thất bại" } }
}
/// Backend rule: `EXECUTED` with lock level `FAILED` is rejected (`LOCK_LEVEL_REQUIRES_FAILED_OUTCOME`).
pub fn valid_result(outcome: CommandState, level: Option<LockLevel>) -> bool {
    match (outcome, level) {
        (CommandState::Executed, Some(LockLevel::Failed)) => false,
        (CommandState::Failed, Some(LockLevel::FullDo | LockLevel::LimitedOverlay)) => true,
        (CommandState::Executed | CommandState::Failed, _) => true,
        _ => false,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandView { pub command_id: String, pub device_key: String, pub command_type: CommandType, pub state: CommandState, pub lock_level: Option<LockLevel>, pub error_code: String }
impl CommandView {
    pub fn parse(v: &Value) -> Option<Self> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        let id = s("command_id"); if id.is_empty() { return None; }
        Some(Self {
            command_id: id.into(), device_key: s("device_key").into(),
            command_type: CommandType::parse(s("command_type"))?,
            state: CommandState::parse(s("state").trim()).or_else(|| CommandState::parse(s("status")))?,
            lock_level: LockLevel::parse(s("lock_level")).or_else(|| v.get("result").and_then(|r| r.get("lock_level")).and_then(Value::as_str).and_then(LockLevel::parse)),
            error_code: s("error_code").into(),
        })
    }
}

/// Monotone tracker: Queued → Sent → Acked → Executed|Failed. Terminal states are final and a stale poll can never regress.
#[derive(Default)]
pub struct CommandTracker { map: HashMap<String, CommandView> }
#[derive(Debug, PartialEq, Eq)]
pub enum Track { New, Advanced, Ignored }
impl CommandTracker {
    pub fn get(&self, id: &str) -> Option<&CommandView> { self.map.get(id) }
    pub fn apply(&mut self, v: CommandView) -> Track {
        if v.state.is_terminal() && !valid_result(v.state, v.lock_level) && matches!(v.state, CommandState::Executed | CommandState::Failed) { return Track::Ignored; }
        match self.map.get(&v.command_id) {
            None => { self.map.insert(v.command_id.clone(), v); Track::New }
            Some(cur) if cur.state.is_terminal() => Track::Ignored,
            Some(cur) if v.state > cur.state => { self.map.insert(v.command_id.clone(), v); Track::Advanced }
            _ => Track::Ignored,
        }
    }
    /// Commands still waiting on the device (candidates for command-status polling).
    pub fn open_ids(&self) -> Vec<String> { let mut v: Vec<_> = self.map.values().filter(|c| !c.state.is_terminal()).map(|c| c.command_id.clone()).collect(); v.sort(); v }
}

// ---------- Pin: revision đơn điệu, placeholder 0% không phải số đo ----------
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Battery { pub pct: u8, pub charging: bool, pub revision: u64, pub generation: u64 }
#[derive(Default)]
pub struct BatteryTracker { map: HashMap<String, Battery> }
impl BatteryTracker {
    pub fn get(&self, key: &str) -> Option<&Battery> { self.map.get(key) }
    /// Rejects older generations and non-increasing revisions (stale or replayed snapshots).
    pub fn apply(&mut self, key: &str, b: Battery) -> bool {
        if b.pct > 100 { return false; }
        if let Some(cur) = self.map.get(key) { if b.generation < cur.generation || b.revision <= cur.revision { return false; } }
        self.map.insert(key.to_owned(), b); true
    }
}
/// `telemetry_v1` is only a real measurement when the device ever reported. Manual / never-paired assets
/// carry a 0% display placeholder (`battery_at == 0 && contact_at == 0`) that must never be treated as data.
pub fn measured_battery(device: &Value) -> Option<u8> {
    if device.get("manual_asset_only").and_then(Value::as_bool) == Some(true) { return None; }
    let t = device.get("telemetry_v1")?;
    let at = t.get("battery_at").and_then(Value::as_i64).unwrap_or(0);
    let contact = t.get("contact_at").and_then(Value::as_i64).unwrap_or(0);
    if at <= 0 && contact <= 0 { return None; }
    t.get("battery_pct").and_then(Value::as_u64).filter(|p| *p <= 100).map(|p| p as u8)
}

// ---------- Sự kiện WebSocket phía Manager ----------
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManagerEvent {
    Changed,
    DeviceBattery { device_key: String, battery: Battery },
    DeviceDisconnecting { device_key: String, generation: u64, at_ms: i64 },
    DeviceScreen { device_key: String, screen: Value },
    Unknown,
}
pub fn parse_event(text: &str) -> ManagerEvent {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return ManagerEvent::Unknown };
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    let u = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
    match v.get("type").and_then(Value::as_str) {
        Some("changed") => ManagerEvent::Changed,
        Some("device_battery") => {
            let pct = v.get("battery_pct").and_then(Value::as_u64).filter(|p| *p <= 100);
            let key = s("device_key");
            match (pct, key.len() == 64) {
                (Some(p), true) => ManagerEvent::DeviceBattery { device_key: key, battery: Battery { pct: p as u8, charging: v.get("charging").and_then(Value::as_bool).unwrap_or(false), revision: u("battery_revision"), generation: u("connection_generation") } },
                _ => ManagerEvent::Unknown,
            }
        }
        Some("device_disconnecting") if s("device_key").len() == 64 => ManagerEvent::DeviceDisconnecting { device_key: s("device_key"), generation: u("connection_generation"), at_ms: v.get("disconnected_at").and_then(Value::as_i64).unwrap_or(0) },
        Some("device_screen") if s("device_key").len() == 64 && v.get("screen").is_some_and(Value::is_object) => ManagerEvent::DeviceScreen { device_key: s("device_key"), screen: v.get("screen").cloned().unwrap_or(Value::Null) },
        _ => ManagerEvent::Unknown,
    }
}

// ---------- Client lệnh V2 ----------
pub const REVISION_CONFLICT_PROMPT: &str = "Dữ liệu đã thay đổi trên hệ thống (xung đột phiên bản). Vui lòng tải lại trạng thái mới nhất trước khi thao tác lại.";

#[derive(Debug, PartialEq, Eq)]
pub enum ApiError {
    Transport,
    TransientServer(u16),
    Auth,
    NotSupported,
    Malformed,
    Rejected(String),
    Invalid(&'static str),
    Locked,
    RevisionConflict(String),
    ProtectedPackageForbidden(String),
    PreviewExpired,
    PreviewPayloadMismatch,
}
pub trait Api {
    fn call(&self, op: &str, body: Value) -> Result<Value, ApiError>;
    fn auth_call(&self, op: &str, body: Value) -> Result<Value, ApiError> {
        self.call(op, body)
    }
}
fn map_relay_error(e: crate::relay::RelayError) -> ApiError {
    match e {
        crate::relay::RelayError::Transport => ApiError::Transport,
        crate::relay::RelayError::Auth
        | crate::relay::RelayError::AuthDetail(
            "AUTH_DENIED"
            | "AUTH_REQUIRED"
            | "PDA_MANAGER_AUTH_REQUIRED"
            | "PDA_MANAGER_OPERATOR_REQUIRED"
            | "OWNER_REQUIRED",
            _,
            _,
        ) => ApiError::Auth,
        crate::relay::RelayError::Http(status) if (500..=599).contains(&status) => {
            ApiError::TransientServer(status)
        }
        crate::relay::RelayError::Http(404)
        | crate::relay::RelayError::AuthDetail("UNSUPPORTED" | "NOT_FOUND", _, _) => {
            ApiError::NotSupported
        }
        crate::relay::RelayError::Malformed => ApiError::Malformed,
        crate::relay::RelayError::AuthDetail("CAS_CONFLICT" | "PDA_STATE_CHANGED" | "POLICY_REVISION_CONFLICT", _, _) => {
            ApiError::RevisionConflict(REVISION_CONFLICT_PROMPT.into())
        }
        crate::relay::RelayError::AuthDetail("PREVIEW_EXPIRED" | "PREVIEW_NOT_FOUND", _, _) => {
            ApiError::PreviewExpired
        }
        crate::relay::RelayError::AuthDetail("PREVIEW_PAYLOAD_MISMATCH" | "PREVIEW_ACTOR_OR_SITE_MISMATCH", _, _) => {
            ApiError::PreviewPayloadMismatch
        }
        other => ApiError::Rejected(format!("{other:?}")),
    }
}
impl Api for crate::relay::RelayClient {
    fn call(&self, op: &str, body: Value) -> Result<Value, ApiError> {
        crate::relay::RelayClient::call(self, op, body).map_err(map_relay_error)
    }
    fn auth_call(&self, op: &str, body: Value) -> Result<Value, ApiError> {
        crate::relay::RelayClient::auth_action(self, op, body).map_err(map_relay_error)
    }
}
fn is_key(k: &str) -> bool { k.len() == 64 && k.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }
/// Build the strict per-target recall metadata. The backend enforces
/// `expected_revisions[key] == device.state_rev`; sessions and loan revisions
/// are carried alongside so stale batch targets can never silently fall back
/// to a fresher live session.
pub fn recall_batch_extra(targets: &[(String, String, i64, i64)], reason: &str) -> Result<Value, ApiError> {
    let reason = reason.trim();
    if reason.is_empty() { return Err(ApiError::Invalid("reason")); }
    let mut revisions = serde_json::Map::new();
    let mut sessions = serde_json::Map::new();
    let mut loans = serde_json::Map::new();
    for (key, session, loan_rev, state_rev) in targets {
        if !is_key(key) || session.is_empty() || *loan_rev < 0 || *state_rev < 0 {
            return Err(ApiError::Invalid("recall metadata"));
        }
        revisions.insert(key.clone(), json!(*state_rev));
        sessions.insert(key.clone(), json!(session));
        loans.insert(key.clone(), json!(*loan_rev));
    }
    if revisions.is_empty() { return Err(ApiError::Invalid("recall targets")); }
    Ok(json!({
        "reason": reason,
        "expected_revisions": revisions,
        "expected_sessions": sessions,
        "expected_loan_revisions": loans,
    }))
}
fn is_request_id(k: &str) -> bool { (1..=128).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b)) }
fn is_idem(k: &str) -> bool { (8..=128).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b)) }
fn is_uuid(k: &str) -> bool {
    k.len() == 36 && k.bytes().enumerate().all(|(i, b)| if [8, 13, 18, 23].contains(&i) { b == b'-' } else { b.is_ascii_digit() || (b'a'..=b'f').contains(&b) })
}

pub struct V2Client<'a, A: Api> { api: &'a A }
impl<'a, A: Api> V2Client<'a, A> {
    pub fn new(api: &'a A) -> Self { Self { api } }
    fn send(&self, kind: CommandType, key: &str, reason: &str, cond: Option<(&str, i64)>, idem: &str) -> Result<CommandView, ApiError> {
        if !is_key(key) { return Err(ApiError::Invalid("device_key")); }
        if !is_idem(idem) { return Err(ApiError::Invalid("idempotency_key")); }
        if kind == CommandType::ReassignRevokeLock { return Err(ApiError::Invalid("use reassign")); }
        let mut body = json!({"device_key": key, "command_type": kind.wire(), "reason": reason.trim().chars().take(500).collect::<String>(), "idempotency_key": idem});
        if kind != CommandType::SecurityLock { if let Some((session, rev)) = cond { body["expected_loan_session_id"] = json!(session); body["expected_revision"] = json!(rev); } }
        let reply = self.api.call("command-send", body)?;
        reply.get("command").and_then(CommandView::parse).ok_or(ApiError::Invalid("command reply"))
    }
    /// SECURITY_LOCK is unconditional (no loan session/revision).
    pub fn security_lock(&self, key: &str, reason: &str, idem: &str) -> Result<CommandView, ApiError> { self.send(CommandType::SecurityLock, key, reason, None, idem) }
    pub fn lock_device(&self, key: &str, reason: &str, session: &str, revision: i64, idem: &str) -> Result<CommandView, ApiError> { self.send(CommandType::LockDevice, key, reason, Some((session, revision)), idem) }
    pub fn recall_loan(&self, key: &str, reason: &str, session: &str, revision: i64, idem: &str) -> Result<CommandView, ApiError> {
        if session.is_empty() { return Err(ApiError::Invalid("no active loan")); }
        self.send(CommandType::RecallLoan, key, reason, Some((session, revision)), idem)
    }
    /// "Mở khóa" = timed-lock with 0 minutes (backend has no UNLOCK command type).
    pub fn unlock(&self, keys: &[String]) -> Result<Value, ApiError> {
        if keys.is_empty() || keys.len() > 1000 || keys.iter().any(|k| !is_key(k)) { return Err(ApiError::Invalid("device_keys")); }
        self.api.call("timed-lock", json!({"device_keys": keys, "minutes": 0}))
    }
    /// Forced reassign: backend creates the single conditional REASSIGN_REVOKE_LOCK atomically.
    pub fn reassign_revoke_lock(&self, from: &str, to: &str, reason: &str, idem: &str, from_rev: Option<i64>, to_rev: Option<i64>) -> Result<Value, ApiError> {
        if !is_key(from) || !is_key(to) || from == to { return Err(ApiError::Invalid("device_key")); }
        if !is_idem(idem) || reason.trim().is_empty() { return Err(ApiError::Invalid("idempotency/reason")); }
        let mut b = json!({"from_device_key": from, "to_device_key": to, "reason": reason.trim(), "idempotency_key": idem});
        if let Some(r) = from_rev { b["expected_revision"] = json!(r); }
        if let Some(r) = to_rev { b["to_expected_revision"] = json!(r); }
        self.api.call("reassign", b)
    }
    pub fn send_notice(&self, message_id: &str, keys: &[String], text: &str, ttl_minutes: u32) -> Result<Value, ApiError> {
        let text = text.trim();
        if !is_uuid(message_id) || text.is_empty() || text.chars().count() > 500 || keys.is_empty() || keys.len() > 100 || keys.iter().any(|k| !is_key(k)) { return Err(ApiError::Invalid("notice")); }
        self.api.call("notice-send", json!({"message_id": message_id, "device_keys": keys, "text": text, "ttl_minutes": ttl_minutes.clamp(1, 1440)}))
    }
    pub fn batch(&self, op: &str, keys: &[String], extra: Value) -> Result<Value, ApiError> {
        if !["notice", "recall", "lock"].contains(&op) || keys.is_empty() || keys.len() > 100 || keys.iter().any(|k| !is_key(k)) { return Err(ApiError::Invalid("batch")); }
        if op == "recall" {
            if extra.get("reason").and_then(Value::as_str).map(str::trim).unwrap_or("").is_empty() {
                return Err(ApiError::Invalid("recall reason"));
            }
            let revisions = extra.get("expected_revisions").and_then(Value::as_object).ok_or(ApiError::Invalid("expected_revisions"))?;
            let sessions = extra.get("expected_sessions").and_then(Value::as_object).ok_or(ApiError::Invalid("expected_sessions"))?;
            let loans = extra.get("expected_loan_revisions").and_then(Value::as_object).ok_or(ApiError::Invalid("expected_loan_revisions"))?;
            for key in keys {
                if revisions.get(key).and_then(Value::as_i64).filter(|r| *r >= 0).is_none()
                    || sessions.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).is_none()
                    || loans.get(key).and_then(Value::as_i64).filter(|r| *r >= 0).is_none()
                {
                    return Err(ApiError::Invalid("recall target metadata"));
                }
            }
        }
        let mut b = json!({"operation": op, "device_keys": keys});
        if let (Some(o), Some(e)) = (b.as_object_mut(), extra.as_object()) { for (k, v) in e { o.insert(k.clone(), v.clone()); } }
        self.api.call("batch", b)
    }
    /// Tình trạng máy is independent of loan/lock state; the backend decides on recalls.
    pub fn update_condition(&self, key: &str, serial: &str, revision: i64, condition: Condition, code: &str) -> Result<Value, ApiError> {
        if !is_key(key) || code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) { return Err(ApiError::Invalid("condition")); }
        self.api.auth_call("condition-update", json!({"device_key": key, "serial": serial, "expected_revision": revision, "condition_state": condition.wire(), "code": code}))
    }
    /// Reads command-status for one command and folds it into the tracker.
    pub fn poll_command(&self, tracker: &mut CommandTracker, command_id: &str) -> Result<Track, ApiError> {
        let reply = self.api.call("command-status", json!({"command_id": command_id}))?;
        let view = reply.get("command").or(Some(&reply)).and_then(CommandView::parse).ok_or(ApiError::Invalid("command-status reply"))?;
        Ok(tracker.apply(view))
    }
    /// V2.1 M2 canonical asset update (`POST /api/agent/pda-manager/v1/asset/update`).
    /// Supports both enrolled devices (via `device_key`) and manual assets (via `serial`)
    /// with strict CAS `expected_asset_revision` and returns `recall_state`.
    pub fn asset_update(&self, req: &AssetUpdateRequest) -> Result<AssetUpdateResponse, ApiError> {
        if !is_request_id(&req.request_id) {
            return Err(ApiError::Invalid("request_id"));
        }
        if req.expected_asset_revision < 0 {
            return Err(ApiError::Invalid("expected_asset_revision"));
        }
        let has_key = match req.device_key.as_deref() {
            Some(k) if !k.is_empty() => {
                if !is_key(k) { return Err(ApiError::Invalid("device_key")); }
                true
            }
            _ => false,
        };
        let has_serial = req.serial.as_deref().is_some_and(|s| !s.trim().is_empty());
        if !has_key && !has_serial {
            return Err(ApiError::Invalid("device_key_or_serial"));
        }
        if let Some(p) = req.physical_state.as_deref() {
            if Condition::parse(p).is_none() {
                return Err(ApiError::Invalid("physical_state"));
            }
        }
        if req.expected_revision.is_some_and(|r| r < 0) {
            return Err(ApiError::Invalid("expected_revision"));
        }
        let body = serde_json::to_value(req).map_err(|_| ApiError::Invalid("asset_update_body"))?;
        let reply = match self.api.call("asset/update", body) {
            Ok(v) => v,
            Err(ApiError::RevisionConflict(msg)) => return Err(ApiError::RevisionConflict(msg)),
            Err(ApiError::Rejected(msg)) if msg.contains("CAS_CONFLICT") || msg.contains("PDA_STATE_CHANGED") => {
                return Err(ApiError::RevisionConflict(REVISION_CONFLICT_PROMPT.into()));
            }
            Err(e) => return Err(e),
        };
        if reply.get("ok").and_then(Value::as_bool) == Some(false) {
            let code = reply.get("error_code").or_else(|| reply.get("error")).and_then(Value::as_str).unwrap_or("");
            let reason = reply.get("reason").and_then(Value::as_str).unwrap_or("");
            if reason == "LOAN_ACTIVE" {
                return Err(ApiError::RevisionConflict("Thiết bị đang cho mượn — dùng Thu hồi/Trả máy trước khi đổi trạng thái.".into()));
            }
            if matches!(code, "CAS_CONFLICT" | "PDA_STATE_CHANGED") {
                return Err(ApiError::RevisionConflict(REVISION_CONFLICT_PROMPT.into()));
            }
            return Err(ApiError::Rejected(code.to_owned()));
        }
        let parsed: AssetUpdateResponse = serde_json::from_value(reply).map_err(|_| ApiError::Invalid("asset_update_reply"))?;
        if !parsed.ok || parsed.asset_revision < 1 {
            return Err(ApiError::Invalid("asset_update_reply"));
        }
        Ok(parsed)
    }
    /// V2.1 L6 zero-touch OTP provisioning (`POST /api/agent/pda-manager/v1/otp/provision`).
    /// Never logs or persists plaintext key material; active keys are returned solely in a
    /// `Zeroizing<[u8; 32]>` wrapper with redacted `Debug`.
    pub fn otp_provision(&self, req: &OtpProvisionRequest) -> Result<OtpProvisionResult, ApiError> {
        let has_key = match req.device_key.as_deref() {
            Some(k) if !k.is_empty() => {
                if !is_key(k) { return Err(ApiError::Invalid("device_key")); }
                true
            }
            _ => false,
        };
        let has_serial = req.serial.as_deref().is_some_and(|s| !s.trim().is_empty());
        if !has_key && !has_serial {
            return Err(ApiError::Invalid("device_key_or_serial"));
        }
        if let Some(id) = req.request_id.as_deref() {
            if !is_request_id(id) { return Err(ApiError::Invalid("request_id")); }
        }
        let body = serde_json::to_value(req).map_err(|_| ApiError::Invalid("otp_provision_body"))?;
        let mut reply = self.api.call("otp/provision", body)?;
        if reply.get("ok").and_then(Value::as_bool) == Some(false) {
            let code = reply.get("error_code").or_else(|| reply.get("error")).and_then(Value::as_str).unwrap_or("OTP_PROVISION_FAILED");
            return Err(ApiError::Rejected(code.to_owned()));
        }
        let device_key = reply.get("device_key").and_then(Value::as_str).filter(|k| is_key(k)).ok_or(ApiError::Invalid("otp_provision_device_key"))?.to_owned();
        let serial = reply.get("serial").and_then(Value::as_str).unwrap_or("").to_owned();
        let server_now_ms = reply.get("server_now_ms").and_then(Value::as_i64).unwrap_or(0);
        if reply.get("revoked").and_then(Value::as_bool) == Some(true) {
            return Ok(OtpProvisionResult::Revoked { device_key, serial, server_now_ms });
        }
        let otp_key_version = reply.get("otp_key_version").and_then(Value::as_u64).filter(|v| *v >= 1).ok_or(ApiError::Invalid("otp_key_version"))?;
        let state = reply.get("state").and_then(Value::as_str).and_then(OtpKeyState::parse).ok_or(ApiError::Invalid("otp_key_state"))?;
        if let Some(hex_val) = reply.as_object_mut().and_then(|m| m.remove("device_otp_key_hex")) {
            let hex = Zeroizing::new(hex_val.as_str().unwrap_or("").to_owned());
            let key = crate::offline_otp::decode_hex_32(&hex).map_err(|_| ApiError::Invalid("device_otp_key_hex"))?;
            let acked_at = reply.get("acked_at").and_then(Value::as_i64).unwrap_or(0);
            if state == OtpKeyState::Revoked {
                return Ok(OtpProvisionResult::Revoked { device_key, serial, server_now_ms });
            }
            if state != OtpKeyState::Active || acked_at <= 0 {
                return Ok(OtpProvisionResult::Pending {
                    device_key,
                    serial,
                    otp_key_version,
                    state,
                    server_now_ms,
                });
            }
            return Ok(OtpProvisionResult::ActiveKey(ProvisionedDeviceOtpKey {
                device_key,
                serial,
                otp_key_version,
                state,
                acked_at,
                server_now_ms,
                key,
            }));
        }
        Ok(OtpProvisionResult::Pending {
            device_key,
            serial,
            otp_key_version,
            state,
            server_now_ms,
        })
    }
    /// V2.1 M5 two-phase batch policy (`POST /api/agent/pda-manager/v1/policy/batch`).
    /// Enforces client-side protected-package guard before touching the network.
    pub fn policy_batch(&self, req: &PolicyBatchRequest) -> Result<PolicyBatchResponse, ApiError> {
        validate_policy_batch_targets(&req.targets)?;
        if req.phase == PolicyBatchPhase::Apply {
            let id = req.request_id.as_deref().unwrap_or("");
            if !is_request_id(id) {
                return Err(ApiError::Invalid("request_id"));
            }
        } else if let Some(id) = req.request_id.as_deref() {
            if !is_request_id(id) {
                return Err(ApiError::Invalid("request_id"));
            }
        }
        let body = serde_json::to_value(req).map_err(|_| ApiError::Invalid("policy_batch_body"))?;
        let reply = self.api.call("policy/batch", body)?;
        if reply.get("ok").and_then(Value::as_bool) == Some(false) || reply.get("error_code").is_some() || reply.get("error").is_some() {
            let code = reply.get("error_code").or_else(|| reply.get("error")).and_then(Value::as_str).unwrap_or("POLICY_BATCH_REJECTED");
            if code == "PROTECTED_PACKAGE_DENY_FORBIDDEN" {
                let pkg = reply.get("package_name").and_then(Value::as_str).unwrap_or("protected").to_owned();
                return Err(ApiError::ProtectedPackageForbidden(pkg));
            }
            if matches!(code, "CAS_CONFLICT" | "POLICY_REVISION_CONFLICT") {
                return Err(ApiError::RevisionConflict(REVISION_CONFLICT_PROMPT.into()));
            }
            if matches!(code, "PREVIEW_EXPIRED" | "PREVIEW_NOT_FOUND") {
                return Err(ApiError::PreviewExpired);
            }
            if matches!(code, "PREVIEW_PAYLOAD_MISMATCH" | "PREVIEW_ACTOR_OR_SITE_MISMATCH") {
                return Err(ApiError::PreviewPayloadMismatch);
            }
            if reply.get("phase").is_none() {
                return Err(ApiError::Rejected(code.to_owned()));
            }
        }
        serde_json::from_value(reply).map_err(|_| ApiError::Invalid("policy_batch_reply"))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;
    pub struct Fake { pub calls: RefCell<Vec<(String, Value)>>, pub reply: RefCell<Vec<Result<Value, ApiError>>> }
    impl Fake { pub fn new(r: Vec<Result<Value, ApiError>>) -> Self { Self { calls: RefCell::new(vec![]), reply: RefCell::new(r) } } }
    impl Api for Fake {
        fn call(&self, op: &str, body: Value) -> Result<Value, ApiError> { self.calls.borrow_mut().push((op.into(), body)); self.reply.borrow_mut().remove(0) }
        fn auth_call(&self, op: &str, body: Value) -> Result<Value, ApiError> { self.calls.borrow_mut().push((format!("auth/{op}"), body)); self.reply.borrow_mut().remove(0) }
    }
    fn k(c: char) -> String { c.to_string().repeat(64) }
    fn cmd(state: &str, level: Option<&str>) -> Value { json!({"command":{"command_id":"c1","device_key":k('a'),"command_type":"SECURITY_LOCK","state":state,"lock_level":level}}) }

    #[test] fn conditions_and_statuses_have_spec_labels() {
        assert_eq!([Condition::Intact, Condition::ScreenBroken, Condition::Damaged].map(Condition::label), ["Nguyên vẹn", "Vỡ màn hình", "Hư hỏng"]);
        assert_eq!(Condition::parse("SCREEN_BROKEN"), Some(Condition::ScreenBroken)); assert_eq!(Condition::parse("broken"), None);
        assert_eq!(DeviceStatus::parse("IN_REPAIR").unwrap().label(), "Gửi sửa chữa");
    }
    #[test] fn three_step_lifecycle_is_monotone_and_terminal_is_final() {
        let mut t = CommandTracker::default();
        let v = |s, l| CommandView { command_id: "c1".into(), device_key: k('a'), command_type: CommandType::SecurityLock, state: s, lock_level: l, error_code: String::new() };
        assert_eq!(t.apply(v(CommandState::Sent, None)), Track::New);
        assert_eq!(t.apply(v(CommandState::Acked, None)), Track::Advanced);
        assert_eq!(t.apply(v(CommandState::Sent, None)), Track::Ignored, "stale poll cannot regress");
        assert_eq!(t.apply(v(CommandState::Executed, Some(LockLevel::LimitedOverlay))), Track::Advanced);
        assert_eq!(t.apply(v(CommandState::Failed, Some(LockLevel::Failed))), Track::Ignored);
        assert_eq!(t.get("c1").unwrap().lock_level, Some(LockLevel::LimitedOverlay)); assert!(t.open_ids().is_empty());
    }
    #[test] fn executed_with_failed_lock_level_is_invalid() {
        assert!(!valid_result(CommandState::Executed, Some(LockLevel::Failed)));
        assert!(valid_result(CommandState::Executed, Some(LockLevel::FullDo))); assert!(valid_result(CommandState::Failed, Some(LockLevel::Failed)));
        assert!(!valid_result(CommandState::Acked, None));
        let mut t = CommandTracker::default();
        let bad = CommandView::parse(&cmd("EXECUTED", Some("FAILED"))["command"]).unwrap();
        assert_eq!(t.apply(bad), Track::Ignored); assert!(t.get("c1").is_none());
    }
    #[test] fn battery_revision_is_monotone_and_generation_guarded() {
        let mut t = BatteryTracker::default(); let b = |pct, rev, gen| Battery { pct, charging: false, revision: rev, generation: gen };
        assert!(t.apply("d", b(80, 5, 2))); assert!(!t.apply("d", b(70, 5, 2))); assert!(!t.apply("d", b(70, 4, 2)));
        assert!(!t.apply("d", b(60, 9, 1)), "older generation cannot overwrite"); assert!(t.apply("d", b(60, 6, 3)));
        assert!(!t.apply("d", b(101, 7, 3))); assert_eq!(t.get("d").unwrap().pct, 60);
    }
    #[test] fn zero_percent_placeholder_is_not_a_measurement() {
        let manual = json!({"manual_asset_only": true, "telemetry_v1": {"battery_pct": 0, "battery_at": 0, "contact_at": 0}});
        let unpaired = json!({"telemetry_v1": {"battery_pct": 0, "charging": false, "battery_at": 0, "contact_at": 0}});
        let real_zero = json!({"telemetry_v1": {"battery_pct": 0, "battery_at": 1700, "contact_at": 1700}});
        let real = json!({"telemetry_v1": {"battery_pct": 42, "battery_at": 1700, "contact_at": 1701}});
        assert_eq!(measured_battery(&manual), None); assert_eq!(measured_battery(&unpaired), None);
        assert_eq!(measured_battery(&real_zero), Some(0)); assert_eq!(measured_battery(&real), Some(42));
        assert_eq!(measured_battery(&json!({"manual_asset_only": true, "telemetry_v1": {"battery_pct": 55, "battery_at": 9, "contact_at": 9}})), None);
    }
    #[test] fn websocket_events_parse_and_reject_malformed() {
        assert_eq!(parse_event(r#"{"type":"changed"}"#), ManagerEvent::Changed);
        let e = parse_event(&json!({"type":"device_battery","device_key":k('b'),"battery_pct":15,"charging":true,"battery_revision":7,"connection_generation":3}).to_string());
        assert_eq!(e, ManagerEvent::DeviceBattery { device_key: k('b'), battery: Battery { pct: 15, charging: true, revision: 7, generation: 3 } });
        assert!(matches!(parse_event(&json!({"type":"device_disconnecting","device_key":k('b'),"connection_generation":3,"disconnected_at":99}).to_string()), ManagerEvent::DeviceDisconnecting { generation: 3, at_ms: 99, .. }));
        for bad in ["not json", r#"{"type":"device_battery","device_key":"x","battery_pct":5}"#, r#"{"type":"device_battery","device_key":"b","battery_pct":500}"#, r#"{"type":"zzz"}"#] { assert_eq!(parse_event(bad), ManagerEvent::Unknown); }
    }
    #[test] fn security_lock_is_unconditional_and_conditional_commands_carry_expectations() {
        let f = Fake::new(vec![Ok(cmd("QUEUED", None)), Ok(cmd("QUEUED", None)), Ok(cmd("QUEUED", None))]); let c = V2Client::new(&f);
        c.security_lock(&k('a'), "lost", "idem-0001").unwrap();
        c.lock_device(&k('a'), "r", "sess-1", 7, "idem-0002").unwrap();
        c.recall_loan(&k('a'), "r", "sess-1", 7, "idem-0003").unwrap();
        let calls = f.calls.borrow();
        assert_eq!(calls[0].1["command_type"], "SECURITY_LOCK"); assert!(calls[0].1.get("expected_revision").is_none() && calls[0].1.get("expected_loan_session_id").is_none());
        assert_eq!((calls[1].1["command_type"].as_str(), calls[1].1["expected_revision"].as_i64()), (Some("LOCK_DEVICE"), Some(7)));
        assert_eq!(calls[2].1["command_type"], "RECALL_LOAN"); assert_eq!(calls[2].1["expected_loan_session_id"], "sess-1");
    }
    #[test] fn invalid_inputs_never_reach_the_network() {
        let f = Fake::new(vec![]); let c = V2Client::new(&f);
        assert!(c.security_lock("short", "r", "idem-0001").is_err()); assert!(c.security_lock(&k('a'), "r", "bad key").is_err());
        assert!(c.recall_loan(&k('a'), "r", "", 1, "idem-0001").is_err());
        assert!(c.reassign_revoke_lock(&k('a'), &k('a'), "r", "idem-0001", None, None).is_err());
        assert!(c.send_notice("not-uuid", &[k('a')], "x", 5).is_err());
        assert!(c.batch("delete", &[k('a')], json!({})).is_err()); assert!(c.batch("lock", &[], json!({})).is_err());
        assert!(c.update_condition(&k('a'), "S1", 1, Condition::Damaged, "12ab56").is_err()); assert!(c.unlock(&[]).is_err());
        assert!(f.calls.borrow().is_empty());
    }
    #[test] fn recall_batch_carries_and_requires_every_targets_metadata(){
        let key=k('a');
        let extra=recall_batch_extra(&[(key.clone(),"sess-a".into(),7,11)],"  reason  ").unwrap();
        assert_eq!(extra["reason"],"reason");
        assert_eq!(extra["expected_revisions"][key.as_str()],11);
        assert_eq!(extra["expected_sessions"][key.as_str()],"sess-a");
        assert_eq!(extra["expected_loan_revisions"][key.as_str()],7);
        let f=Fake::new(vec![Ok(json!({"ok":true}))]);
        let c=V2Client::new(&f);
        c.batch("recall",&[key.clone()],extra.clone()).unwrap();
        let calls=f.calls.borrow();
        assert_eq!(calls[0].0,"batch");
        assert_eq!(calls[0].1["expected_revisions"][key.as_str()],11);
        assert_eq!(calls[0].1["expected_sessions"][key.as_str()],"sess-a");
        assert_eq!(calls[0].1["expected_loan_revisions"][key.as_str()],7);
        drop(calls);
        // Missing or malformed per-device metadata must be rejected locally.
        let no_calls=Fake::new(vec![]);
        let c=V2Client::new(&no_calls);
        for bad in [
            json!({"reason":"r"}),
            json!({"reason":"r","expected_revisions":{},"expected_sessions":{key.as_str():"s"},"expected_loan_revisions":{key.as_str():7}}),
            json!({"reason":"r","expected_revisions":{key.as_str():11},"expected_sessions":{},"expected_loan_revisions":{key.as_str():7}}),
            json!({"reason":"r","expected_revisions":{key.as_str():11},"expected_sessions":{key.as_str():"s"},"expected_loan_revisions":{}}),
            json!({"reason":"r","expected_revisions":{key.as_str():-1},"expected_sessions":{key.as_str():"s"},"expected_loan_revisions":{key.as_str():7}}),
            json!({"reason":"r","expected_revisions":{key.as_str():11},"expected_sessions":{key.as_str():""},"expected_loan_revisions":{key.as_str():7}}),
        ] { assert!(c.batch("recall",&[key.clone()],bad).is_err(),"incomplete recall batch must be rejected"); }
        assert!(no_calls.calls.borrow().is_empty());
        assert!(recall_batch_extra(&[],"r").is_err());
        assert!(recall_batch_extra(&[(key,"s".into(),-1,0)],"r").is_err());
    }
    #[test] fn unlock_notice_reassign_condition_and_batch_use_backend_operations() {
        let f = Fake::new(vec![Ok(json!({})), Ok(json!({})), Ok(json!({})), Ok(json!({})), Ok(json!({}))]); let c = V2Client::new(&f);
        c.unlock(&[k('a')]).unwrap();
        c.send_notice("123e4567-e89b-12d3-a456-426614174000", &[k('a')], " hello ", 10).unwrap();
        c.reassign_revoke_lock(&k('a'), &k('b'), "swap", "idem-0009", Some(3), Some(4)).unwrap();
        c.update_condition(&k('a'), "S1", 2, Condition::ScreenBroken, "123456").unwrap();
        c.batch("lock", &[k('a')], json!({"lock_mode": "SECURITY_LOCK"})).unwrap();
        let ops: Vec<String> = f.calls.borrow().iter().map(|c| c.0.clone()).collect();
        assert_eq!(ops, ["timed-lock", "notice-send", "reassign", "auth/condition-update", "batch"]);
        let calls = f.calls.borrow();
        assert_eq!(calls[0].1["minutes"], 0); assert_eq!(calls[1].1["text"], "hello");
        assert_eq!(calls[2].1["to_expected_revision"], 4); assert_eq!(calls[3].1["condition_state"], "SCREEN_BROKEN");
        assert_eq!(calls[4].1["operation"], "lock"); assert_eq!(calls[4].1["lock_mode"], "SECURITY_LOCK");
    }
    #[test] fn poll_command_tracks_ack_then_result() {
        let f = Fake::new(vec![Ok(cmd("ACKED", None)), Ok(cmd("EXECUTED", Some("FULL_DO"))), Err(ApiError::Transport)]); let c = V2Client::new(&f); let mut t = CommandTracker::default();
        assert_eq!(c.poll_command(&mut t, "c1"), Ok(Track::New)); assert_eq!(t.open_ids(), ["c1"]);
        assert_eq!(c.poll_command(&mut t, "c1"), Ok(Track::Advanced)); assert_eq!(t.get("c1").unwrap().lock_level, Some(LockLevel::FullDo));
        assert_eq!(c.poll_command(&mut t, "c1"), Err(ApiError::Transport)); assert_eq!(t.get("c1").unwrap().state, CommandState::Executed);
    }
    #[test] fn canonical_asset_and_kpi_v21_fallback_safely_on_legacy_rows() {
        let legacy_row = json!({"device_key": k('a'), "serial": "SN-01"});
        let asset = CanonicalAsset::from_row(&legacy_row);
        assert_eq!(asset.device_key, k('a'));
        assert_eq!(asset.serial, "SN-01");
        assert_eq!(asset.asset_state, None);
        assert_eq!(asset.exterior, None);
        assert_eq!(asset.recall_state, RecallState::Idle);
        assert_eq!(asset.asset_revision, 0);
        assert_eq!(asset.device_policy_revision, 0);
        assert!(asset.package_deny.is_empty());
        assert!(!asset.is_manual());

        let v21_row = json!({
            "asset_id": "manual:SN-99",
            "serial": "SN-99",
            "asset_state": "DAMAGED_AT_DC",
            "exterior": "SCREEN_BROKEN",
            "recall_state": "RECALL_PENDING",
            "asset_revision": 4,
            "device_policy_revision": 2,
            "package_deny": ["com.blocked.app"]
        });
        let a2 = CanonicalAsset::from_row(&v21_row);
        assert!(a2.is_manual());
        assert_eq!(a2.asset_state, Some(AssetState::DamagedAtDc));
        assert_eq!(a2.exterior, Some(Exterior::ScreenBroken));
        assert_eq!(a2.recall_state, RecallState::RecallPending);
        assert_eq!(a2.asset_revision, 4);
        assert_eq!(a2.device_policy_revision, 2);
        assert_eq!(a2.package_deny, vec!["com.blocked.app"]);
        assert_eq!(Exterior::parse("INTACT"), Some(Exterior::Good));

        assert_eq!(KpiV21::from_stats(None), None);
        assert_eq!(KpiV21::from_stats(Some(&json!({"kpi_v2": {"total": 2, "available": 2}}))), None);
        let kpi = KpiV21::from_stats(Some(&json!({"kpi_v21": {"available": 3, "in_use": 2, "damaged_at_dc": 1, "sent_for_repair": 1, "launcher_locked": 1}}))).unwrap();
        assert_eq!(kpi.total, 7);
        assert_eq!((kpi.available, kpi.in_use, kpi.damaged_at_dc, kpi.sent_for_repair, kpi.launcher_locked), (3, 2, 1, 1, 1));
    }
    #[test] fn asset_update_supports_enrolled_manual_cas_conflict_and_recall_state() {
        let f = Fake::new(vec![
            Ok(json!({
                "ok": true, "request_id": "req-au-1", "applied_rule": "ASSET_UPDATE",
                "asset_state": "AVAILABLE", "exterior": "GOOD", "recall_state": "IDLE",
                "review_required": false, "asset_revision": 3, "loan_session_revoked": false,
                "tombstone_id": null, "server_now_ms": 1733300003000i64
            })),
            Ok(json!({
                "ok": true, "request_id": "req-au-2", "applied_rule": "ASSET_UPDATE_RECALL",
                "asset_state": "DAMAGED_AT_DC", "exterior": "SCREEN_BROKEN", "recall_state": "RECALLED",
                "review_required": true, "asset_revision": 5, "loan_session_revoked": true,
                "tombstone_id": null, "server_now_ms": 1733300004000i64
            })),
            Err(ApiError::RevisionConflict(REVISION_CONFLICT_PROMPT.into())),
            Ok(json!({"ok": false, "error_code": "CAS_CONFLICT", "http_status": 409})),
        ]);
        let c = V2Client::new(&f);
        let enrolled_req = AssetUpdateRequest {
            device_key: Some(k('a')), serial: None, request_id: "req-au-1".into(),
            expected_asset_revision: 2, asset_state: Some(AssetState::Available),
            exterior: Some(Exterior::Good), physical_state: Some("INTACT".into()),
            employee_code: None, expected_loan_session_id: None, expected_revision: None, review_required: None, expected_manual_only: None, allow_loan_recall: None,
        };
        let res1 = c.asset_update(&enrolled_req).unwrap();
        assert_eq!(res1.asset_revision, 3);
        assert_eq!(res1.recall_state, RecallState::Idle);
        assert!(!res1.loan_session_revoked);

        let manual_req = AssetUpdateRequest {
            device_key: None, serial: Some("SN-MANUAL-01".into()), request_id: "req-au-2".into(),
            expected_asset_revision: 4, asset_state: Some(AssetState::DamagedAtDc),
            exterior: Some(Exterior::ScreenBroken), physical_state: Some("DAMAGED".into()),
            employee_code: None, expected_loan_session_id: Some("sess-1".into()), expected_revision: Some(2), review_required: Some(true), expected_manual_only: None, allow_loan_recall: None,
        };
        let res2 = c.asset_update(&manual_req).unwrap();
        assert_eq!(res2.asset_state, AssetState::DamagedAtDc);
        assert_eq!(res2.recall_state, RecallState::Recalled);
        assert!(res2.loan_session_revoked);

        let err1 = c.asset_update(&enrolled_req).unwrap_err();
        assert!(matches!(err1, ApiError::RevisionConflict(ref m) if m.contains("tải lại")));
        let err2 = c.asset_update(&enrolled_req).unwrap_err();
        assert!(matches!(err2, ApiError::RevisionConflict(ref m) if m.contains("tải lại")));

        let calls = f.calls.borrow();
        assert_eq!(calls[0].0, "asset/update");
        assert_eq!(calls[1].0, "asset/update");
        assert_eq!(calls[1].1["serial"], "SN-MANUAL-01");
        assert!(calls[1].1.get("device_key").is_none());

        // Invalid input never hits network
        let empty_fake = Fake::new(vec![]);
        let c_empty = V2Client::new(&empty_fake);
        let mut bad = enrolled_req.clone();
        bad.device_key = None;
        bad.serial = None;
        assert_eq!(c_empty.asset_update(&bad), Err(ApiError::Invalid("device_key_or_serial")));
        assert!(empty_fake.calls.borrow().is_empty());
    }
    #[test] fn otp_provision_in_memory_lifecycle_and_secret_redaction() {
        let dk = k('c');
        let secret_hex = "a8e83326c4b7bea32c168d7837a7dd721f49157348e73f30f3d796db983e2bd4";
        let f = Fake::new(vec![
            Ok(json!({"device_key": dk, "serial": "SN-01", "otp_key_version": 1, "state": "PENDING", "acked": false, "server_now_ms": 100})),
            Ok(json!({"device_key": dk, "serial": "SN-01", "otp_key_version": 1, "device_otp_key_hex": secret_hex, "state": "ACTIVE", "acked_at": 150, "server_now_ms": 200})),
            Ok(json!({"device_key": dk, "serial": "SN-01", "revoked": true, "server_now_ms": 300})),
            Ok(json!({"ok": false, "error_code": "KEY_VERSION_MISMATCH"})),
        ]);
        let c = V2Client::new(&f);
        let p1 = c.otp_provision(&OtpProvisionRequest {
            device_key: Some(dk.clone()), action: Some(OtpProvisionAction::Prepare), ..Default::default()
        }).unwrap();
        assert!(matches!(p1, OtpProvisionResult::Pending { otp_key_version: 1, state: OtpKeyState::Pending, .. }));

        let p2 = c.otp_provision(&OtpProvisionRequest {
            device_key: Some(dk.clone()), otp_key_version: Some(1), ..Default::default()
        }).unwrap();
        let dbg = format!("{p2:?}");
        assert!(!dbg.contains(secret_hex), "Debug output must NEVER leak OTP secret hex");
        assert!(dbg.contains("[REDACTED]"));
        match p2 {
            OtpProvisionResult::ActiveKey(active) => {
                assert_eq!(active.otp_key_version, 1);
                assert_eq!(active.state, OtpKeyState::Active);
                assert_eq!(active.acked_at, 150);
                // Verify we can immediately compute V2.1 recovery from the zeroizing key
                let code = crate::offline_otp::v21_recovery_4to6(active.key_bytes(), &active.device_key, &active.serial, active.otp_key_version, "0001").unwrap();
                assert_eq!(code.len(), 6);
            }
            _ => panic!("expected ActiveKey"),
        }

        let p3 = c.otp_provision(&OtpProvisionRequest {
            serial: Some("SN-01".into()), action: Some(OtpProvisionAction::Revoke), ..Default::default()
        }).unwrap();
        assert!(matches!(p3, OtpProvisionResult::Revoked { .. }));

        let err = c.otp_provision(&OtpProvisionRequest {
            device_key: Some(dk), otp_key_version: Some(99), ..Default::default()
        }).unwrap_err();
        assert_eq!(err, ApiError::Rejected("KEY_VERSION_MISMATCH".into()));

        assert_eq!(f.calls.borrow()[0].0, "otp/provision");
    }

    #[test]
    fn policy_batch_evaluate_live_tracks_ack_superseded_limited_and_package_counts() {
        let dk_owner = "a".repeat(64);
        let dk_normal = "b".repeat(64);
        let dk_received = "c".repeat(64);
        let dk_offline = "d".repeat(64);
        let dk_superseded = "e".repeat(64);
        let dk_old = "f".repeat(64);

        let resp: PolicyBatchResponse = serde_json::from_value(json!({
            "phase": "APPLY",
            "policy_rev": 10,
            "summary": { "selected": 6, "total": 6, "applied": 5, "updated": 5, "unsupported": 1 },
            "results": [
                {
                    "device_key": dk_owner, "serial": "PDA-01", "status": "UPDATED", "applied": true, "changed": true,
                    "device_policy_revision": 2, "policy_rev": 10, "package_deny": ["com.ext.scan"],
                    "policy_delivery": { "state": "PENDING_DELIVERY", "sent_rev": 9, "received_rev": 9, "applied_rev": 9, "target_policy_rev": 10, "device_policy_revision": 2 },
                    "app_results": [
                        { "package_name": "com.ext.scan", "action": "DENY", "status": "WILL_CHANGE", "reason": "ADD_PACKAGE_DENY", "will_change": true, "effective_before": true, "effective_after": false, "effective_changed": true },
                        { "package_name": "com.ext.missing", "action": "DENY", "status": "MISSING_APP", "reason": "APP_NOT_INSTALLED", "will_change": false, "effective_before": false, "effective_after": false, "effective_changed": false }
                    ]
                },
                {
                    "device_key": dk_normal, "serial": "PDA-02", "status": "UPDATED", "applied": true, "changed": true,
                    "device_policy_revision": 2, "policy_rev": 10, "package_deny": ["com.ext.scan"],
                    "policy_delivery": { "state": "PENDING_DELIVERY", "sent_rev": 9, "received_rev": 9, "applied_rev": 9, "target_policy_rev": 10, "device_policy_revision": 2 },
                    "app_results": [
                        { "package_name": "com.ext.scan", "action": "DENY", "status": "WILL_CHANGE", "reason": "ADD_PACKAGE_DENY", "will_change": true, "effective_before": true, "effective_after": false, "effective_changed": true }
                    ]
                },
                {
                    "device_key": dk_received, "serial": "PDA-03", "status": "UPDATED", "applied": true, "changed": true,
                    "device_policy_revision": 2, "policy_rev": 10, "package_deny": ["com.ext.scan"],
                    "policy_delivery": { "state": "PENDING_DELIVERY", "sent_rev": 9, "received_rev": 9, "applied_rev": 9, "target_policy_rev": 10, "device_policy_revision": 2 },
                    "app_results": []
                },
                {
                    "device_key": dk_offline, "serial": "PDA-04", "status": "UPDATED", "applied": true, "changed": true,
                    "device_policy_revision": 2, "policy_rev": 10, "package_deny": ["com.ext.scan"],
                    "policy_delivery": { "state": "PENDING_DELIVERY", "sent_rev": 9, "received_rev": 9, "applied_rev": 9, "target_policy_rev": 10, "device_policy_revision": 2 },
                    "app_results": []
                },
                {
                    "device_key": dk_superseded, "serial": "PDA-05", "status": "UPDATED", "applied": true, "changed": true,
                    "device_policy_revision": 2, "policy_rev": 10, "package_deny": ["com.ext.scan"],
                    "policy_delivery": { "state": "PENDING_DELIVERY", "sent_rev": 9, "received_rev": 9, "applied_rev": 9, "target_policy_rev": 10, "device_policy_revision": 2 },
                    "app_results": [
                        { "package_name": "com.ext.scan", "action": "DENY", "status": "WILL_CHANGE", "reason": "ADD_PACKAGE_DENY", "will_change": true, "effective_before": true, "effective_after": false, "effective_changed": true }
                    ]
                },
                {
                    "device_key": dk_old, "serial": "PDA-OLD", "status": "UNSUPPORTED", "applied": false, "launcher_version": "0.4.12", "app_results": []
                }
            ]
        })).unwrap();

        // Right after APPLY, immutable snapshot had 0 applied_on_device
        assert_eq!(resp.applied_on_device_count(), 0);

        // Live sync snapshot arrives: Owner applied, Normal applied (limited), Received only (guard not ready), Offline waiting, Superseded by rev 3!
        let live_devices = vec![
            json!({ "device_key": dk_owner, "serial": "PDA-01", "device_policy_revision": 2, "policy_received_rev": 10, "policy_applied_rev": 10, "connectivity": "ONLINE", "launcher_mode": "DEVICE_OWNER", "enforcement_health": "FULL", "home_verified": true, "guard_connected": true, "package_deny": ["com.ext.scan"] }),
            json!({ "device_key": dk_normal, "serial": "PDA-02", "device_policy_revision": 2, "policy_received_rev": 10, "policy_applied_rev": 10, "connectivity": "ONLINE", "launcher_mode": "NORMAL", "enforcement_health": "LIMITED", "guard_connected": true, "package_deny": ["com.ext.scan"] }),
            json!({ "device_key": dk_received, "serial": "PDA-03", "device_policy_revision": 2, "policy_received_rev": 10, "policy_applied_rev": 9, "connectivity": "ONLINE", "launcher_mode": "NORMAL", "enforcement_health": "DEGRADED", "guard_connected": false, "package_deny": ["com.ext.scan"] }),
            json!({ "device_key": dk_offline, "serial": "PDA-04", "device_policy_revision": 2, "policy_received_rev": 9, "policy_applied_rev": 9, "connectivity": "OFFLINE", "launcher_mode": "DEVICE_OWNER", "package_deny": ["com.ext.scan"] }),
            json!({ "device_key": dk_superseded, "serial": "PDA-05", "device_policy_revision": 3, "policy_received_rev": 11, "policy_applied_rev": 11, "connectivity": "ONLINE", "launcher_mode": "DEVICE_OWNER", "package_deny": [] }),
            json!({ "device_key": dk_old, "serial": "PDA-OLD", "launcher_version": "0.4.12", "connectivity": "ONLINE" }),
        ];

        let report = resp.evaluate_live(&live_devices, &[]);
        assert_eq!(report.summary.total_pdas, 6);
        assert_eq!(report.summary.saved_on_server, 5);
        assert_eq!(report.summary.applied_on_device, 1);
        assert_eq!(report.summary.applied_limited, 1);
        assert_eq!(report.summary.received_pending_apply, 1);
        assert_eq!(report.summary.waiting_connection, 1);
        assert_eq!(report.summary.superseded, 1); // MUST NOT count as applied!
        assert_eq!(report.summary.unsupported, 1);
        assert!(report.summary.has_pending());
        // Package counts separated from PDA counts
        assert_eq!(report.summary.total_packages, 4);
        assert_eq!(report.summary.pkg_changed, 3);
        assert_eq!(report.summary.pkg_missing_apk, 1);
        // Row-level statuses match summary identically
        assert_eq!(report.rows[0].status, PolicyBatchLiveStatus::AppliedOnDevice);
        assert_eq!(report.rows[1].status, PolicyBatchLiveStatus::AppliedLimited);
        assert_eq!(report.rows[2].status, PolicyBatchLiveStatus::ReceivedPendingApply);
        assert_eq!(report.rows[3].status, PolicyBatchLiveStatus::WaitingConnection);
        assert_eq!(report.rows[4].status, PolicyBatchLiveStatus::Superseded);
        assert_eq!(report.rows[5].status, PolicyBatchLiveStatus::Unsupported);
        assert_eq!(report.rows[5].launcher_version.as_deref(), Some("0.4.12"));
    }

    #[test]
    fn policy_batch_evaluate_live_uses_real_launcher_capabilities_without_overclaiming_enforcement() {
        let dk_std_healthy = "1".repeat(64);
        let dk_do_healthy = "2".repeat(64);
        let dk_do_maint = "3".repeat(64);
        let dk_do_degraded = "4".repeat(64);
        let dk_do_no_home = "5".repeat(64);
        let dk_do_no_guard = "6".repeat(64);
        let dk_unreported = "7".repeat(64);
        let dk_legacy_full = "8".repeat(64);
        let dk_legacy_normal = "9".repeat(64);
        let dk_matched = "a".repeat(64);
        let dk_superseded = "b".repeat(64);
        let dk_missing_live = "c".repeat(64);

        let mk_result = |dk: &str, serial: &str, status: &str, changed: bool, app_status: &str, app_applied: Option<i64>| {
            json!({
                "device_key": dk,
                "serial": serial,
                "status": status,
                "applied": true,
                "changed": changed,
                "device_policy_revision": 4,
                "policy_rev": 20,
                "policy_applied_rev": app_applied,
                "package_deny": ["com.ext.camera"],
                "policy_delivery": {
                    "state": if app_applied.is_some() { "APPLIED_ON_DEVICE" } else { "PENDING_DELIVERY" },
                    "sent_rev": 20,
                    "received_rev": app_applied.unwrap_or(19),
                    "applied_rev": app_applied.unwrap_or(19),
                    "target_policy_rev": 20,
                    "device_policy_revision": 4
                },
                "app_results": [
                    {
                        "package_name": "com.ext.camera",
                        "action": "DENY",
                        "status": app_status,
                        "reason": if app_status == "ALREADY_MATCHED" { "ALREADY_DENIED" } else { "ADD_PACKAGE_DENY" },
                        "will_change": changed,
                        "effective_before": changed,
                        "effective_after": false,
                        "effective_changed": changed
                    }
                ]
            })
        };

        let mut results = vec![
            mk_result(&dk_std_healthy, "PDA-STD", "UPDATED", true, "WILL_CHANGE", None),
            mk_result(&dk_do_healthy, "PDA-DO-OK", "UPDATED", true, "WILL_CHANGE", None),
            mk_result(&dk_do_maint, "PDA-DO-MAINT", "UPDATED", true, "WILL_CHANGE", None),
            mk_result(&dk_do_degraded, "PDA-DO-DEG", "UPDATED", true, "WILL_CHANGE", None),
            mk_result(&dk_do_no_home, "PDA-DO-HOME", "UPDATED", true, "WILL_CHANGE", None),
            mk_result(&dk_do_no_guard, "PDA-DO-GUARD", "UPDATED", true, "WILL_CHANGE", None),
            mk_result(&dk_unreported, "PDA-OLD-META", "UPDATED", true, "WILL_CHANGE", None),
            mk_result(&dk_legacy_full, "PDA-LEG-FULL", "UPDATED", true, "WILL_CHANGE", None),
            mk_result(&dk_legacy_normal, "PDA-LEG-NORM", "UPDATED", true, "WILL_CHANGE", None),
            mk_result(&dk_matched, "PDA-MATCHED", "UNCHANGED", false, "ALREADY_MATCHED", None),
            mk_result(&dk_superseded, "PDA-SUPER", "UPDATED", true, "WILL_CHANGE", None),
            mk_result(&dk_missing_live, "PDA-NOLIVE", "UPDATED", true, "WILL_CHANGE", Some(20)),
        ];
        // Include a protected package on PDA-DO-OK to verify package stats remain accurate.
        results[1]["app_results"].as_array_mut().unwrap().push(json!({
            "package_name": "cd.cc.supra.inventory.beta",
            "action": "DENY",
            "status": "PROTECTED",
            "reason": "PROTECTED_PACKAGE",
            "will_change": false,
            "effective_before": true,
            "effective_after": true,
            "effective_changed": false
        }));

        let resp: PolicyBatchResponse = serde_json::from_value(json!({
            "phase": "APPLY",
            "policy_rev": 20,
            "summary": { "selected": 12, "total": 12, "applied": 12, "updated": 11, "unchanged": 1 },
            "results": results
        }))
        .unwrap();

        // Exact wire shape emitted by I: service/src/pda-manager-relay.ts::safeDevice
        let mk_live = |dk: &str, serial: &str, mode: Option<&str>, health: Option<&str>, home: Option<bool>, guard: Option<bool>, reported: bool, owner_str: &str, dev_rev: i64, deny: Vec<&str>| {
            json!({
                "device_key": dk,
                "serial": serial,
                "device_policy_revision": dev_rev,
                "policy_received_rev": 20,
                "policy_applied_rev": 20,
                "connectivity": "ONLINE",
                "launcher_mode": mode,
                "enforcement_health": health,
                "home_verified": home,
                "guard_connected": guard,
                "launcher_capabilities": {
                    "reported": reported,
                    "launcher_mode": mode,
                    "enforcement_health": health,
                    "lock_level": "UNLOCKED",
                    "home_verified": home,
                    "guard_connected": guard,
                    "updated_at": if reported { 1766590000000_i64 } else { 0 }
                },
                "device_info": { "android_version": "11", "launcher_version": "0.4.16", "owner": owner_str },
                "package_deny": deny
            })
        };

        let live_devices = vec![
            // Real STANDARD + HEALTHY + guard_connected=true MUST NOT claim full system enforcement
            mk_live(&dk_std_healthy, "PDA-STD", Some("STANDARD"), Some("HEALTHY"), Some(true), Some(true), true, "Không", 4, vec!["com.ext.camera"]),
            // Real DEVICE_OWNER + HEALTHY + home_verified=true + guard_connected=true -> full enforcement
            mk_live(&dk_do_healthy, "PDA-DO-OK", Some("DEVICE_OWNER"), Some("HEALTHY"), Some(true), Some(true), true, "Có", 4, vec!["com.ext.camera"]),
            // Real DEVICE_OWNER + MAINTENANCE_PAUSED -> limited
            mk_live(&dk_do_maint, "PDA-DO-MAINT", Some("DEVICE_OWNER"), Some("MAINTENANCE_PAUSED"), Some(true), Some(true), true, "Có", 4, vec!["com.ext.camera"]),
            // Real DEVICE_OWNER + DEGRADED -> limited
            mk_live(&dk_do_degraded, "PDA-DO-DEG", Some("DEVICE_OWNER"), Some("DEGRADED"), Some(true), Some(true), true, "Có", 4, vec!["com.ext.camera"]),
            // Home unverified -> limited
            mk_live(&dk_do_no_home, "PDA-DO-HOME", Some("DEVICE_OWNER"), Some("HEALTHY"), Some(false), Some(true), true, "Có", 4, vec!["com.ext.camera"]),
            // Missing guard_connected -> limited
            mk_live(&dk_do_no_guard, "PDA-DO-GUARD", Some("DEVICE_OWNER"), Some("HEALTHY"), Some(true), None, true, "Có", 4, vec!["com.ext.camera"]),
            // Unreported / legacy metadata (even if device_info.owner == "Có") -> limited
            mk_live(&dk_unreported, "PDA-OLD-META", None, None, None, None, false, "Có", 4, vec!["com.ext.camera"]),
            // Legacy alias DEVICE_OWNER + FULL + home_verified=true + guard_connected=true -> full enforcement
            json!({
                "device_key": dk_legacy_full, "serial": "PDA-LEG-FULL",
                "device_policy_revision": 4, "policy_received_rev": 20, "policy_applied_rev": 20,
                "connectivity": "ONLINE", "launcher_mode": "DEVICE_OWNER", "enforcement_health": "FULL",
                "home_verified": true, "guard_connected": true, "package_deny": ["com.ext.camera"]
            }),
            // Legacy alias NORMAL + LIMITED -> limited
            json!({
                "device_key": dk_legacy_normal, "serial": "PDA-LEG-NORM",
                "device_policy_revision": 4, "policy_received_rev": 20, "policy_applied_rev": 20,
                "connectivity": "ONLINE", "launcher_mode": "NORMAL", "enforcement_health": "LIMITED",
                "home_verified": true, "guard_connected": true, "package_deny": ["com.ext.camera"]
            }),
            // AlreadyMatched on STANDARD remains AlreadyMatched
            mk_live(&dk_matched, "PDA-MATCHED", Some("STANDARD"), Some("HEALTHY"), Some(true), Some(true), true, "Không", 4, vec!["com.ext.camera"]),
            // Superseded by device_policy_revision 5
            mk_live(&dk_superseded, "PDA-SUPER", Some("DEVICE_OWNER"), Some("HEALTHY"), Some(true), Some(true), true, "Có", 5, vec![]),
            // dk_missing_live intentionally omitted from live_devices
        ];

        let report = resp.evaluate_live(&live_devices, &[]);
        assert_eq!(report.rows[0].status, PolicyBatchLiveStatus::AppliedLimited, "STANDARD + HEALTHY must be AppliedLimited");
        assert_eq!(report.rows[1].status, PolicyBatchLiveStatus::AppliedOnDevice, "DEVICE_OWNER + HEALTHY + home + guard must be AppliedOnDevice");
        assert_eq!(report.rows[2].status, PolicyBatchLiveStatus::AppliedLimited, "MAINTENANCE_PAUSED must be AppliedLimited");
        assert_eq!(report.rows[3].status, PolicyBatchLiveStatus::AppliedLimited, "DEGRADED must be AppliedLimited");
        assert_eq!(report.rows[4].status, PolicyBatchLiveStatus::AppliedLimited, "home_verified=false must be AppliedLimited");
        assert_eq!(report.rows[5].status, PolicyBatchLiveStatus::AppliedLimited, "missing guard_connected must be AppliedLimited");
        assert_eq!(report.rows[6].status, PolicyBatchLiveStatus::AppliedLimited, "unreported metadata must not claim full enforcement");
        assert_eq!(report.rows[7].status, PolicyBatchLiveStatus::AppliedOnDevice, "legacy DEVICE_OWNER + FULL with home + guard must be AppliedOnDevice");
        assert_eq!(report.rows[8].status, PolicyBatchLiveStatus::AppliedLimited, "legacy NORMAL + LIMITED must be AppliedLimited");
        assert_eq!(report.rows[9].status, PolicyBatchLiveStatus::AlreadyMatched, "unchanged ALREADY_MATCHED must remain AlreadyMatched");
        assert_eq!(report.rows[10].status, PolicyBatchLiveStatus::Superseded, "superseded revision must remain Superseded");
        assert_eq!(report.rows[11].status, PolicyBatchLiveStatus::AppliedLimited, "missing live capability data must not claim full enforcement");

        assert_eq!(report.summary.total_pdas, 12);
        assert_eq!(report.summary.saved_on_server, 12);
        assert_eq!(report.summary.applied_on_device, 2);
        assert_eq!(report.summary.applied_limited, 8);
        assert_eq!(report.summary.already_matched, 1);
        assert_eq!(report.summary.superseded, 1);
        assert_eq!(report.summary.pkg_protected, 1);
        assert_eq!(report.summary.pkg_changed, 11);
        assert_eq!(report.summary.pkg_already_matched, 1);
    }
}
