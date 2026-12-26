//! S7 (2B): Cold-start Offline OTP Rescue Mode (restricted privilege, never production-default).
//!
//! Security invariants:
//! - Strictly separated from normal session/tokens (`manager_offline_otp_rescue_v1`, DPAPI user-scoped).
//! - Disabled by default; requires explicit online opt-in by an authenticated OTP-eligible operator
//!   on a registered Manager.
//! - Hard 24-hour expiry anchored to the last full online authentication server timestamp (never
//!   extended by sync, token refresh, offline use, reboot, or clock changes).
//! - Hard 5-minute idle timeout (or tighter Manager idle setting, whichever comes first).
//! - Never creates a fake RelayClient, never sets authenticated/online/state_ready/admin to true.
//! - Requires live OS local verification (Windows Hello via official UserConsentVerifier API)
//!   bound to the exact Windows user, machine, Manager ID, environment, and operator.
//! - Never falls back to weaker methods on cancel/reject/unavailable; never uses DPAPI readability
//!   or business codes as authentication proof.
//! - Issues ONLY EXIT_SESSION or ADMIN REC4P OTPs from already-ACTIVE/ACKed per-device DPAPI keys.
use serde::{Deserialize, Serialize};
use supra_pda_manager_core::{
    offline_otp::{v22_recovery_4to6_purpose, OtpPurpose},
    session_gate::{HelloOutcome, HelloStatus, HelloVerifier},
    store::Store,
};
use zeroize::Zeroizing;

pub const RESCUE_PROFILE_KEY: &str = "manager_offline_otp_rescue_v1";
pub const MAX_RESCUE_WINDOW_MS: i64 = 24 * 60 * 60 * 1000; // 24 hours from last full online auth
pub const MAX_RESCUE_IDLE_MS: i64 = 5 * 60 * 1000; // 5 minutes idle cap
const CLOCK_ROLLBACK_TOLERANCE_MS: i64 = 60_000; // 60s tolerance for minor NTP skew

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostIdentity {
    pub windows_user: String,
    pub machine_name: String,
}

impl HostIdentity {
    pub fn current() -> Self {
        let user = std::env::var("USERNAME").unwrap_or_default().trim().to_ascii_lowercase();
        let domain = std::env::var("USERDOMAIN").unwrap_or_default().trim().to_ascii_lowercase();
        let machine = std::env::var("COMPUTERNAME").unwrap_or_default().trim().to_ascii_lowercase();
        let win_user = if domain.is_empty() { user } else { format!("{domain}\\{user}") };
        Self {
            windows_user: win_user,
            machine_name: machine,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RescueProfile {
    pub version: u8,
    pub enabled: bool,
    pub operator: String,
    pub windows_user: String,
    pub machine_name: String,
    pub manager_id: String,
    pub base_url: String,
    pub full_online_auth_server_ms: i64,
    pub expires_at_server_ms: i64,
    pub last_observed_wall_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RescueDeviceSummary {
    pub device_key: String,
    pub serial: String,
    pub otp_key_version: u64,
}

#[derive(Clone, Debug)]
pub struct ActiveRescue {
    pub operator: String,
    pub manager_id: String,
    pub base_url: String,
    pub expires_at_ms: i64,
    pub last_activity_ms: i64,
    pub idle_limit_ms: i64,
    pub rescue_gen: u64,
    pub devices: Vec<RescueDeviceSummary>,
}

fn norm_env(base_url: &str) -> String {
    base_url.trim().trim_end_matches('/').to_ascii_lowercase()
}

fn norm_op(operator: &str) -> String {
    operator.trim().to_ascii_lowercase()
}

/// Enable Offline OTP Rescue while online after full authentication.
/// Binds profile to current Windows user, machine, registered Manager ID, environment,
/// operator, and verified server timestamp (+24h hard cap).
pub fn enable_rescue(
    store: &Store,
    host: &HostIdentity,
    base_url: &str,
    manager_id: &str,
    operator: &str,
    full_online_auth_server_ms: i64,
    now_wall_ms: i64,
) -> Result<RescueProfile, String> {
    let op = norm_op(operator);
    let env = norm_env(base_url);
    let mid = manager_id.trim().to_owned();
    if op.is_empty() || env.is_empty() || mid.is_empty() {
        return Err("Thiếu thông tin định danh operator/môi trường/Manager để bật Cứu hộ Offline OTP".into());
    }
    if host.windows_user.is_empty() || host.machine_name.is_empty() {
        return Err("Không xác định được tài khoản Windows hoặc tên máy cục bộ — không thể ràng buộc Cứu hộ".into());
    }
    if full_online_auth_server_ms <= 0 {
        return Err("Thiếu mốc giờ máy chủ đã xác minh của lần đăng nhập online đầy đủ".into());
    }
    let profile = RescueProfile {
        version: 1,
        enabled: true,
        operator: op,
        windows_user: host.windows_user.clone(),
        machine_name: host.machine_name.clone(),
        manager_id: mid,
        base_url: env,
        full_online_auth_server_ms,
        expires_at_server_ms: full_online_auth_server_ms.saturating_add(MAX_RESCUE_WINDOW_MS),
        last_observed_wall_ms: now_wall_ms.max(full_online_auth_server_ms),
    };
    save_profile(store, &profile)?;
    Ok(profile)
}

fn save_profile(store: &Store, profile: &RescueProfile) -> Result<(), String> {
    let plain = Zeroizing::new(
        serde_json::to_vec(profile).map_err(|_| "Không mã hóa được hồ sơ Cứu hộ Offline OTP".to_owned())?,
    );
    let blob = crate::vault::protect_local(&plain)
        .map_err(|_| "Không bảo vệ được hồ sơ Cứu hộ Offline OTP bằng DPAPI".to_owned())?;
    store
        .save_setting(RESCUE_PROFILE_KEY, &blob)
        .map_err(|_| "Không lưu được hồ sơ Cứu hộ Offline OTP".to_owned())
}

/// Immediately disable & erase rescue profile (called on explicit Logout, 401/403 revocation, or opt-out).
pub fn disable_rescue(store: &Store) -> Result<(), String> {
    store
        .erase_setting(RESCUE_PROFILE_KEY)
        .map_err(|_| "Không xóa được hồ sơ Cứu hộ Offline OTP".to_owned())
}

/// Validate stored DPAPI rescue profile against current host, environment, Manager ID,
/// 24-hour window, and monotonic clock rollback check.
pub fn load_verified_profile(
    store: &Store,
    host: &HostIdentity,
    base_url: &str,
    expected_manager_id: &str,
    now_wall_ms: i64,
) -> Result<RescueProfile, String> {
    let Some(blob) = store
        .setting(RESCUE_PROFILE_KEY)
        .map_err(|_| "Không đọc được hồ sơ Cứu hộ Offline OTP".to_owned())?
    else {
        return Err("Chưa bật chế độ Cứu hộ Offline OTP cho máy này".into());
    };
    if blob.is_empty() {
        return Err("Chưa bật chế độ Cứu hộ Offline OTP cho máy này".into());
    }
    let plain = Zeroizing::new(
        crate::vault::unprotect_local(&blob)
            .map_err(|_| "Không giải mã được hồ sơ Cứu hộ Offline OTP (sai tài khoản Windows hoặc dữ liệu hỏng)".to_owned())?,
    );
    let mut profile: RescueProfile = serde_json::from_slice(&plain)
        .map_err(|_| "Hồ sơ Cứu hộ Offline OTP bị hỏng".to_owned())?;
    if profile.version != 1 || !profile.enabled {
        return Err("Chế độ Cứu hộ Offline OTP chưa được kích hoạt".into());
    }
    if profile.windows_user != host.windows_user || profile.machine_name != host.machine_name {
        return Err("Hồ sơ Cứu hộ Offline OTP không khớp tài khoản Windows hoặc máy hiện tại".into());
    }
    if profile.base_url != norm_env(base_url) {
        return Err("Hồ sơ Cứu hộ Offline OTP không khớp môi trường máy chủ".into());
    }
    if !expected_manager_id.trim().is_empty() && profile.manager_id != expected_manager_id.trim() {
        return Err("Hồ sơ Cứu hộ Offline OTP không khớp Manager đã đăng ký".into());
    }
    // Clock rollback detection: wall clock must not move backwards before last observed watermark or auth time.
    if now_wall_ms + CLOCK_ROLLBACK_TOLERANCE_MS < profile.last_observed_wall_ms
        || now_wall_ms + CLOCK_ROLLBACK_TOLERANCE_MS < profile.full_online_auth_server_ms
    {
        return Err("Phát hiện đồng hồ hệ thống lùi thời gian — khóa chế độ Cứu hộ Offline OTP để đảm bảo an toàn".into());
    }
    if now_wall_ms >= profile.expires_at_server_ms {
        return Err("Quyền Cứu hộ Offline OTP đã hết hạn 24 giờ kể từ lần xác thực online gần nhất".into());
    }
    if now_wall_ms > profile.last_observed_wall_ms {
        profile.last_observed_wall_ms = now_wall_ms;
        let _ = save_profile(store, &profile);
    }
    Ok(profile)
}

/// Discover minimal cached PDA rows that have a valid DPAPI REC4P key bound to this operator & env.
pub fn discover_rescue_devices(
    store: &Store,
    base_url: &str,
    operator: &str,
) -> Result<Vec<RescueDeviceSummary>, String> {
    let rows = store.device_page(1000, 0).map_err(|_| "Lỗi đọc danh sách PDA cục bộ".to_owned())?;
    let mut out = Vec::new();
    for raw in rows {
        let Ok(r) = serde_json::from_str::<serde_json::Value>(&raw) else { continue; };
        let dk = r.get("device_key").and_then(serde_json::Value::as_str).unwrap_or("");
        if dk.len() != 64 {
            continue;
        }
        let otp_state = r.get("otp_key_state").and_then(serde_json::Value::as_str).unwrap_or("");
        let otp_ver = r.get("otp_key_version").and_then(serde_json::Value::as_u64).unwrap_or(0);
        let serial = r.get("serial").and_then(serde_json::Value::as_str).unwrap_or("").trim();
        if otp_state != "ACTIVE" || otp_ver == 0 || serial.is_empty() {
            continue;
        }
        if let Ok(Some(rec)) = crate::device_secret::load_v21_otp_key(
            store,
            base_url,
            operator,
            dk,
            Some(serial),
            Some(otp_ver),
        ) {
            out.push(RescueDeviceSummary {
                device_key: dk.to_owned(),
                serial: rec.serial,
                otp_key_version: rec.otp_key_version,
            });
        }
    }
    Ok(out)
}

/// Check if cold-start rescue button may be offered (never auto-opens!).
pub fn is_rescue_eligible(
    store: &Store,
    host: &HostIdentity,
    base_url: &str,
    expected_manager_id: &str,
    now_wall_ms: i64,
) -> bool {
    let Ok(profile) = load_verified_profile(store, host, base_url, expected_manager_id, now_wall_ms) else {
        return false;
    };
    discover_rescue_devices(store, base_url, &profile.operator)
        .map(|d| !d.is_empty())
        .unwrap_or(false)
}

/// Enter restricted Offline OTP Rescue mode after OS-level Windows Hello verification.
/// Samples a fresh timestamp AFTER Windows Hello returns so expiry/revocation/profile-swap
/// occurring while the OS prompt was open is always rejected safely.
pub fn enter_rescue_with_clock<F: FnMut() -> i64>(
    store: &Store,
    host: &HostIdentity,
    base_url: &str,
    expected_manager_id: &str,
    mut now_fn: F,
    idle_minutes_setting: u32,
    rescue_gen: u64,
    verifier: &dyn HelloVerifier,
) -> Result<ActiveRescue, String> {
    let now_before = now_fn();
    let profile = load_verified_profile(store, host, base_url, expected_manager_id, now_before)?;
    let devices_before = discover_rescue_devices(store, base_url, &profile.operator)?;
    if devices_before.is_empty() {
        return Err("Không có PDA nào có khóa REC4P ACTIVE đã lưu cục bộ cho tài khoản này".into());
    }
    match verifier.status() {
        HelloStatus::Available => {}
        HelloStatus::NotConfigured => {
            return Err("Windows Hello chưa được cấu hình cho tài khoản Windows này — không cho phép hạ chuẩn xác thực".into());
        }
        HelloStatus::Unsupported => {
            return Err("Thiết bị không hỗ trợ Windows Hello — không cho phép hạ chuẩn xác thực".into());
        }
        HelloStatus::Error => {
            return Err("Không kiểm tra được trạng thái Windows Hello — khóa an toàn chế độ Cứu hộ".into());
        }
    }
    let prompt = format!(
        "Xác minh danh tính ({}) để mở Cứu hộ Offline OTP trên SUPRA PDA Manager",
        profile.operator
    );
    let attempt = crate::lock::attempt_unlock(
        store,
        now_before,
        crate::lock::UnlockMethod::WindowsHello,
        &profile.operator,
        || match verifier.verify(&prompt) {
            Ok(HelloOutcome::Verified) => Ok(true),
            Ok(HelloOutcome::Canceled) => Err("Đã hủy xác minh Windows Hello".into()),
            Ok(HelloOutcome::Failed) => Ok(false),
            Err(()) => Err("Lỗi xác minh Windows Hello".into()),
        },
    );
    match attempt {
        crate::lock::AttemptResult::Unlocked => {}
        crate::lock::AttemptResult::Invalid { remaining } => {
            return Err(format!("Xác minh Windows Hello không thành công (còn {remaining} lần thử)"));
        }
        crate::lock::AttemptResult::LockedOut { .. } => {
            return Err("Đã tạm khóa Cứu hộ Offline OTP do sai xác minh quá ngưỡng".into());
        }
        crate::lock::AttemptResult::VerificationUnavailable(reason) => {
            return Err(reason);
        }
        crate::lock::AttemptResult::StorageError(e) => {
            return Err(e);
        }
    }

    // Sample a FRESH timestamp AFTER the OS dialog returns (never reuse stale pre-dialog timestamp).
    let now_after = now_fn();
    if now_after + CLOCK_ROLLBACK_TOLERANCE_MS < now_before {
        return Err("Phát hiện đồng hồ hệ thống lùi thời gian trong lúc xác minh Windows Hello — khóa an toàn chế độ Cứu hộ".into());
    }
    let fresh = load_verified_profile(store, host, base_url, expected_manager_id, now_after)?;
    if fresh.operator != profile.operator
        || fresh.manager_id != profile.manager_id
        || fresh.base_url != profile.base_url
        || fresh.full_online_auth_server_ms != profile.full_online_auth_server_ms
    {
        return Err("Hồ sơ Cứu hộ Offline OTP đã thay đổi trong lúc xác minh Windows Hello — cần thử lại".into());
    }
    let devices = discover_rescue_devices(store, base_url, &fresh.operator)?;
    if devices.is_empty() {
        return Err("Không còn PDA nào có khóa REC4P ACTIVE hợp lệ sau xác minh Windows Hello".into());
    }
    let tighter_idle = if idle_minutes_setting > 0 {
        i64::from(idle_minutes_setting).saturating_mul(60_000).min(MAX_RESCUE_IDLE_MS)
    } else {
        MAX_RESCUE_IDLE_MS
    };
    supra_pda_manager_core::diagnostics::record("offline_rescue_enter", "ok", "", None, 0, "");
    Ok(ActiveRescue {
        operator: fresh.operator,
        manager_id: fresh.manager_id,
        base_url: fresh.base_url,
        expires_at_ms: fresh.expires_at_server_ms,
        last_activity_ms: now_after,
        idle_limit_ms: tighter_idle,
        rescue_gen,
        devices,
    })
}

/// Convenience wrapper with a fixed wall-clock timestamp (for tests with deterministic clock).
pub fn enter_rescue(
    store: &Store,
    host: &HostIdentity,
    base_url: &str,
    expected_manager_id: &str,
    now_wall_ms: i64,
    idle_minutes_setting: u32,
    rescue_gen: u64,
    verifier: &dyn HelloVerifier,
) -> Result<ActiveRescue, String> {
    enter_rescue_with_clock(
        store,
        host,
        base_url,
        expected_manager_id,
        || now_wall_ms,
        idle_minutes_setting,
        rescue_gen,
        verifier,
    )
}

/// Issue a purpose-bound REC4P OTP inside active Rescue mode (zero network calls).
/// Re-checks expiry, idle timeout, clock rollback, and DPAPI key binding before issuance.
pub fn issue_rescue_otp(
    store: &Store,
    host: &HostIdentity,
    rescue: &mut ActiveRescue,
    device_key: &str,
    challenge_4: &str,
    purpose: OtpPurpose,
    now_wall_ms: i64,
) -> Result<(Zeroizing<String>, String, u64), String> {
    if now_wall_ms >= rescue.expires_at_ms {
        return Err("Chế độ Cứu hộ Offline OTP đã hết hạn 24 giờ — đã đóng phiên cứu hộ".into());
    }
    if now_wall_ms < rescue.last_activity_ms.saturating_sub(CLOCK_ROLLBACK_TOLERANCE_MS) {
        return Err("Phát hiện đồng hồ hệ thống lùi thời gian — đã đóng phiên cứu hộ".into());
    }
    if now_wall_ms.saturating_sub(rescue.last_activity_ms) >= rescue.idle_limit_ms {
        return Err("Chế độ Cứu hộ Offline OTP đã tự đóng do quá 5 phút không hoạt động".into());
    }
    // Re-verify persisted profile (catches concurrent logout/revocation/tamper)
    let _ = load_verified_profile(store, host, &rescue.base_url, &rescue.manager_id, now_wall_ms)?;

    let summary = rescue
        .devices
        .iter()
        .find(|d| d.device_key == device_key)
        .ok_or_else(|| "PDA không nằm trong danh sách khóa REC4P đã lưu của phiên cứu hộ".to_owned())?
        .clone();

    let rec = crate::device_secret::load_v21_otp_key(
        store,
        &rescue.base_url,
        &rescue.operator,
        &summary.device_key,
        Some(&summary.serial),
        Some(summary.otp_key_version),
    )?
    .ok_or_else(|| "Khóa REC4P cục bộ không còn hợp lệ hoặc đã thay đổi phiên bản".to_owned())?;

    let code = Zeroizing::new(
        v22_recovery_4to6_purpose(
            &rec.secret,
            purpose,
            &summary.device_key,
            &rec.serial,
            rec.otp_key_version,
            challenge_4,
        )
        .map_err(|e| format!("Không tính được mã OTP cứu hộ: {e}"))?,
    );

    rescue.last_activity_ms = now_wall_ms;
    // Minimal secret-free local diagnostic log (never logs OTP, challenge, or key).
    supra_pda_manager_core::diagnostics::record("offline_rescue_otp", "ok", "", None, 0, "");
    Ok((code, rec.serial, rec.otp_key_version))
}
