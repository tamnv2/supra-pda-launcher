//! Local Manager diagnostic log (M12):
//! - Auto-creates `%LOCALAPPDATA%\SUPRA-PDA-Manager\logs`
//! - Rotates at 2 MB or after 4 hours with data
//! - Retains rotated diagnostic input until it has entered the durable upload spool
//! - Records only allowlisted fields and strips secrets/PII before write & export
use serde_json::json;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024; // 2 MB
pub const MAX_ACTIVE_AGE_MS: u64 = 4 * 60 * 60 * 1000; // 4 hours with data
pub const MAX_ROTATED_FILES: usize = 10;
pub const MAX_TOTAL_BYTES: u64 = 20 * 1024 * 1024; // 20 MB cap
const SPAM_WINDOW_MS: u64 = 5_000;
const SPAM_MAX_PER_WINDOW: u32 = 10;

#[derive(Default)]
struct DirLoggerState {
    first_write_ms: Option<u64>,
    spam: HashMap<String, (u64, u32)>,
}

static STATE: OnceLock<Mutex<HashMap<PathBuf, DirLoggerState>>> = OnceLock::new();

fn state() -> &'static Mutex<HashMap<PathBuf, DirLoggerState>> {
    STATE.get_or_init(|| Mutex::new(HashMap::new()))
}

thread_local! {
    static THREAD_LOG_DIR_OVERRIDE: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// RAII guard that redirects `diagnostics::log_dir()` on the current thread only,
/// without mutating process-wide environment variables or production release paths.
pub struct ScopedLogDirOverride {
    prev: Option<PathBuf>,
}

impl Drop for ScopedLogDirOverride {
    fn drop(&mut self) {
        let prev = self.prev.take();
        THREAD_LOG_DIR_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = prev;
        });
    }
}

pub fn override_thread_log_dir(dir: PathBuf) -> ScopedLogDirOverride {
    let prev = THREAD_LOG_DIR_OVERRIDE.with(|cell| cell.borrow_mut().replace(dir));
    ScopedLogDirOverride { prev }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn log_dir() -> PathBuf {
    if let Some(overridden) = THREAD_LOG_DIR_OVERRIDE.with(|cell| cell.borrow().clone()) {
        return overridden;
    }
    std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("APPDATA"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("SUPRA-PDA-Manager")
        .join("logs")
}

pub fn active_log_path_in(dir: &Path) -> PathBuf {
    dir.join("manager-current.jsonl")
}

/// Scrub any secret, credential, token, OTP, password, auth header, key, or personnel PII.
pub fn sanitize_field(value: &str, max_len: usize) -> String {
    let mut s: String = value
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max_len.saturating_mul(2).max(256))
        .collect();
    // Redact Bearer / JWT / hex secrets / obvious key=value pairs
    let lower = s.to_ascii_lowercase();
    for marker in [
        "bearer ",
        "authorization:",
        "password",
        "passwd",
        "mật khẩu",
        "mat khau",
        "otp",
        "totp",
        "secret",
        "token",
        "credential",
        "private key",
        "-----begin",
        "employee_code",
        "full_name",
        "display_name",
        "họ tên",
        "ho ten",
        "contractor",
        "mnv",
    ] {
        if lower.contains(marker) {
            return "[REDACTED]".to_owned();
        }
    }
    // Redact inline employee code patterns (e.g. NV001, EMP123)
    if s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .any(|tok| {
            let u = tok.to_ascii_uppercase();
            (u.starts_with("NV") || u.starts_with("EMP"))
                && u.len() >= 4
                && u.chars().skip(2).any(|c| c.is_ascii_digit())
        })
    {
        return "[REDACTED]".to_owned();
    }
    if s.contains("eyJ") && s.matches('.').count() >= 2 {
        return "[REDACTED_JWT]".to_owned();
    }
    // Redact standalone 64-char hex credentials/keys
    if s.len() >= 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return "[REDACTED_HEX]".to_owned();
    }
    if s.len() > max_len {
        s.truncate(s.floor_char_boundary(max_len));
    }
    s.trim().to_owned()
}

pub fn record(
    action: &str,
    result: &str,
    error_code: &str,
    http_status: Option<u16>,
    duration_ms: u64,
    correlation_id: &str,
) {
    let dir = log_dir();
    let written = record_in(
        &dir,
        now_ms(),
        action,
        result,
        error_code,
        http_status,
        duration_ms,
        correlation_id,
    ).unwrap_or(false);
    if written {
        // Best-effort local spooling must never affect Manager operations.
        let _ = crate::manager_log_sender::spool_active_log_in(&dir, now_ms());
    }
}

pub fn record_in(
    dir: &Path,
    ts_ms: u64,
    action: &str,
    result: &str,
    error_code: &str,
    http_status: Option<u16>,
    duration_ms: u64,
    correlation_id: &str,
) -> std::io::Result<bool> {
    fs::create_dir_all(dir)?;
    let safe_action = sanitize_field(action, 64);
    let safe_result = sanitize_field(result, 32);
    let safe_err = sanitize_field(error_code, 80);
    let safe_corr = sanitize_field(correlation_id, 96);

    let mut map_guard = state().lock().unwrap_or_else(|e| e.into_inner());
    let guard = map_guard.entry(dir.to_path_buf()).or_default();
    let spam_key = format!("{safe_action}|{safe_result}|{safe_err}");
    let entry = guard.spam.entry(spam_key).or_insert((ts_ms, 0));
    if ts_ms.saturating_sub(entry.0) > SPAM_WINDOW_MS {
        *entry = (ts_ms, 1);
    } else {
        entry.1 = entry.1.saturating_add(1);
        if entry.1 > SPAM_MAX_PER_WINDOW {
            return Ok(false);
        }
    }
    if guard.spam.len() > 128 {
        guard.spam.retain(|_, (t, _)| ts_ms.saturating_sub(*t) <= SPAM_WINDOW_MS);
    }

    let active = active_log_path_in(dir);
    let current_size = fs::metadata(&active).map(|m| m.len()).unwrap_or(0);
    let should_rotate = current_size > 0
        && (current_size >= MAX_FILE_BYTES
            || guard
                .first_write_ms
                .is_some_and(|first| ts_ms.saturating_sub(first) >= MAX_ACTIVE_AGE_MS));
    if should_rotate {
        let rotated = dir.join(format!("manager-{ts_ms}.jsonl"));
        let _ = fs::rename(&active, &rotated);
        guard.first_write_ms = None;
        prune_rotated_in(dir);
    }

    let line = json!({
        "ts_ms": ts_ms,
        "action": safe_action,
        "result": safe_result,
        "error_code": safe_err,
        "http_status": http_status,
        "duration_ms": duration_ms,
        "correlation_id": safe_corr,
    })
    .to_string();

    let mut file = OpenOptions::new().create(true).append(true).open(&active)?;
    writeln!(file, "{line}")?;
    if guard.first_write_ms.is_none() {
        guard.first_write_ms = Some(ts_ms);
    }
    Ok(true)
}

fn prune_rotated_in(dir: &Path) {
    let _ = dir;
    // The sender removes a rotated file only after atomically copying each bundle to spool.
}

/// Seal the file that is still being written so the sender can deliver its lines
/// without waiting for another record or a business sync. The writer lock is held
/// so no append handle stays open across the rename (Windows refuses that).
pub fn seal_active_log_in(dir: &Path, ts_ms: u64) -> std::io::Result<Option<PathBuf>> {
    let active = active_log_path_in(dir);
    if fs::metadata(&active).map(|m| m.len()).unwrap_or(0) == 0 {
        return Ok(None);
    }
    let mut map_guard = state().lock().unwrap_or_else(|e| e.into_inner());
    // Re-check under the lock: a record may have landed while we waited.
    if fs::metadata(&active).map(|m| m.len()).unwrap_or(0) == 0 {
        return Ok(None);
    }
    let guard = map_guard.entry(dir.to_path_buf()).or_default();
    // Never clobber an earlier sealed file that the sender could not spool yet.
    let mut sealed = dir.join(format!("manager-{ts_ms}-sealed.jsonl"));
    let mut suffix = 1u32;
    while sealed.exists() {
        sealed = dir.join(format!("manager-{ts_ms}-sealed-{suffix}.jsonl"));
        suffix += 1;
    }
    fs::rename(&active, &sealed)?;
    guard.first_write_ms = None;
    Ok(Some(sealed))
}

pub fn recent_lines(max_lines: usize) -> Vec<String> {
    recent_lines_in(&log_dir(), max_lines)
}

pub fn recent_lines_in(dir: &Path, max_lines: usize) -> Vec<String> {
    let active = active_log_path_in(dir);
    let Ok(text) = fs::read_to_string(&active) else {
        return Vec::new();
    };
    let lines: Vec<String> = text.lines().map(|l| sanitize_line(l)).collect();
    if lines.len() <= max_lines {
        lines
    } else {
        lines[lines.len() - max_lines..].to_vec()
    }
}

fn sanitize_line(line: &str) -> String {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
        return sanitize_field(line, 240);
    };
    json!({
        "ts_ms": v.get("ts_ms").and_then(|x| x.as_u64()).unwrap_or(0),
        "action": sanitize_field(v.get("action").and_then(|x| x.as_str()).unwrap_or(""), 64),
        "result": sanitize_field(v.get("result").and_then(|x| x.as_str()).unwrap_or(""), 32),
        "error_code": sanitize_field(v.get("error_code").and_then(|x| x.as_str()).unwrap_or(""), 80),
        "http_status": v.get("http_status").and_then(|x| x.as_u64()),
        "duration_ms": v.get("duration_ms").and_then(|x| x.as_u64()).unwrap_or(0),
        "correlation_id": sanitize_field(v.get("correlation_id").and_then(|x| x.as_str()).unwrap_or(""), 96),
    })
    .to_string()
}

pub fn export_sanitized_log_in(dir: &Path, dest: &Path) -> Result<PathBuf, String> {
    let _ = fs::create_dir_all(dir);
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("Không đọc được thư mục log: {e}"))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("jsonl"))
        .collect();
    files.sort();

    let mut out_lines = Vec::new();
    for path in files {
        if let Ok(content) = fs::read_to_string(&path) {
            for line in content.lines() {
                if !line.trim().is_empty() {
                    out_lines.push(sanitize_line(line));
                }
            }
        }
    }
    if let Some(parent) = dest.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(dest, out_lines.join("\n")).map_err(|e| format!("Không xuất được tệp log: {e}"))?;
    Ok(dest.to_path_buf())
}

pub fn export_sanitized_log() -> Result<PathBuf, String> {
    let docs = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("Documents");
    let dest = docs.join(format!("SUPRA-PDA-Manager-Log-{}.jsonl", now_ms()));
    export_sanitized_log_in(&log_dir(), &dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_and_pii() {
        assert_eq!(sanitize_field("Bearer abcdef1234567890", 64), "[REDACTED]");
        assert_eq!(sanitize_field("otp=123456", 64), "[REDACTED]");
        assert_eq!(sanitize_field("password123", 64), "[REDACTED]");
        assert_eq!(sanitize_field("employee_code:NV001", 64), "[REDACTED]");
        assert_eq!(sanitize_field("user NV12345 failed", 64), "[REDACTED]");
        assert_eq!(sanitize_field("mật khẩu sai", 64), "[REDACTED]");
        assert_eq!(sanitize_field(&"a".repeat(64), 64), "[REDACTED_HEX]");
        assert_eq!(sanitize_field("policy_batch_apply", 64), "policy_batch_apply");
    }

    #[test]
    fn export_re_sanitizes_dirty_legacy_lines() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("supra-diag-export-{}-{}", std::process::id(), now_ms()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let active = active_log_path_in(&dir);
        fs::write(
            &active,
            "{\"ts_ms\":1,\"action\":\"sync\",\"result\":\"error\",\"error_code\":\"Bearer secret12345678\",\"http_status\":401,\"duration_ms\":9,\"correlation_id\":\"NV001\"}\n",
        )
        .unwrap();
        let dest = dir.join("exported.jsonl");
        export_sanitized_log_in(&dir, &dest).unwrap();
        let exported = fs::read_to_string(&dest).unwrap();
        assert!(!exported.contains("secret12345678"));
        assert!(!exported.contains("NV001"));
        assert!(exported.contains("[REDACTED]"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotates_after_4h_and_throttles_spam() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("supra-diag-test-{}-{}", std::process::id(), now_ms()));
        let _ = fs::remove_dir_all(&dir);
        let t0 = 1_700_000_000_000u64;
        assert!(record_in(&dir, t0, "sync", "ok", "", Some(200), 12, "c1").unwrap());
        // Spam throttle beyond 10 identical entries within 5s
        let mut accepted = 1;
        for i in 0..15 {
            if record_in(&dir, t0 + 100 + i, "sync", "ok", "", Some(200), 12, "c1").unwrap() {
                accepted += 1;
            }
        }
        assert!(accepted <= SPAM_MAX_PER_WINDOW);
        // After 4 hours with data -> rotates
        assert!(record_in(&dir, t0 + MAX_ACTIVE_AGE_MS + 1000, "sync", "ok", "", Some(200), 15, "c2").unwrap());
        let rotated_count = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("manager-") && e.file_name() != "manager-current.jsonl")
            .count();
        assert_eq!(rotated_count, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pruning_keeps_rotated_input_for_sender() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("supra-diag-retain-{}-{}", std::process::id(), now_ms()));
        let _ = fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap();
        for i in 0..MAX_ROTATED_FILES + 2 { fs::write(dir.join(format!("manager-{i}.jsonl")), "{}\n").unwrap(); }
        prune_rotated_in(&dir);
        let retained = fs::read_dir(&dir).unwrap().flatten().filter(|entry| entry.file_name().to_string_lossy().starts_with("manager-")).count();
        assert_eq!(retained, MAX_ROTATED_FILES + 2);
        let _ = fs::remove_dir_all(&dir);
    }
}
