//! Authenticated, fail-closed delivery for the Manager diagnostics spool.
//!
//! The existing Manager relay session is the only accepted credential. It is supplied
//! by the caller and held only for the duration of one drain attempt.
use crate::{diagnostics, relay};
use chrono::{SecondsFormat, Utc};
use reqwest::blocking::Client;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SPOOL_DIR: &str = "upload-spool";
const MAX_SPOOL_ITEMS: usize = 20;
const MAX_EVENTS_PER_BUNDLE: usize = 180;
const BASE_RETRY_MS: u64 = 30_000;
const MAX_RETRY_MS: u64 = 60 * 60 * 1000;
pub const SEND_INTERVAL_MS: u64 = 4 * 60 * 60 * 1000;
/// Quiet window is a fixed UTC+07:00 wall clock (site 1291), never the machine zone.
const QUIET_END_MIN: u64 = 5 * 60;
const SCHEDULE_KEY: &str = "manager_log_send_v1";
const RATE_LIMIT_STATE_FILE: &str = "rate-limit-state.json";
// Overflow-safe upper bound (~10 years) only to guard integer/chrono overflow;
// valid server Retry-After directives (>6h and >7d) are honoured verbatim.
const MAX_SAFE_RETRY_AFTER_MS: u64 = 10 * 365 * 24 * 60 * 60 * 1000;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
static IN_FLIGHT: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DrainSummary { pub sent: usize, pub retained: usize, pub deferred: usize }

/// What the Manager reports for the log sender. `Sending` is derived from the live
/// single-flight guard, so a queued packet is never displayed as acknowledged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendState { Waiting, Acknowledged, Error }

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SendOutcome { pub busy: bool, pub quiet: bool, pub had_data: bool, pub summary: DrainSummary }

pub fn spool_dir_in(log_dir: &Path) -> PathBuf { log_dir.join(SPOOL_DIR) }

fn now_ms() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }
fn hash(value: &[u8]) -> String { format!("{:x}", Sha256::digest(value)) }
fn lower_hex_64(value: &str) -> bool { value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')) }

/// True inside 00:00-05:00 Asia/Ho_Chi_Minh. Derived from the epoch in UTC+07:00,
/// so the machine's own time zone can never move the window.
pub fn is_quiet_hours(at_ms: u64) -> bool {
    (at_ms / 60_000 + 7 * 60) % (24 * 60) < QUIET_END_MIN
}

/// Durable 4-hour anchor. Advanced only by the timer turn, never by a manual send.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SendSchedule { pub next_due_ms: u64, pub last_success_ms: u64 }

impl SendSchedule {
    pub fn anchor(now: u64) -> Self { Self { next_due_ms: now.saturating_add(SEND_INTERVAL_MS), last_success_ms: 0 } }
    pub fn due(&self, now: u64) -> bool { self.next_due_ms != 0 && now >= self.next_due_ms }
    /// Jump to the first slot after `now`. Missed slots are never replayed, so a
    /// 02:00 slot deferred by quiet hours merges into the 06:00 slot.
    pub fn advance_past(&mut self, now: u64) {
        if self.next_due_ms == 0 { self.next_due_ms = now.saturating_add(SEND_INTERVAL_MS); return; }
        while self.next_due_ms <= now { self.next_due_ms = self.next_due_ms.saturating_add(SEND_INTERVAL_MS); }
    }
}

pub fn load_schedule(store: &crate::store::Store) -> SendSchedule {
    store.setting(SCHEDULE_KEY).ok().flatten()
        .and_then(|raw| serde_json::from_slice::<SendSchedule>(&raw).ok())
        .unwrap_or_default()
}

pub fn save_schedule(store: &crate::store::Store, schedule: &SendSchedule) -> Result<(), String> {
    let raw = serde_json::to_vec(schedule).map_err(|e| e.to_string())?;
    store.save_setting(SCHEDULE_KEY, &raw).map_err(|e| e.to_string())
}

/// One send in flight at a time; the timer, the manual button, retry and the
/// post-sync drain all take this lease.
struct SingleFlight;
impl SingleFlight {
    fn acquire() -> Option<Self> {
        IN_FLIGHT.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).ok().map(|_| Self)
    }
}
impl Drop for SingleFlight {
    fn drop(&mut self) { IN_FLIGHT.store(false, Ordering::Release); }
}
pub fn in_flight() -> bool { IN_FLIGHT.load(Ordering::Acquire) }

/// Pending packet count and the earliest durable retry time, read from the spool.
/// A packet with `next_attempt_at_ms == 0` has never been attempted, so it is not a
/// retry trigger: it waits for the scheduled anchor instead of polling every tick.
pub fn pending_state_in(log_dir: &Path) -> (usize, u64) {
    let dir = spool_dir_in(log_dir);
    let Ok(entries) = fs::read_dir(&dir) else { return (0, u64::MAX); };
    let mut count = 0usize;
    let mut earliest = u64::MAX;
    for entry in entries.flatten() {
        if entry.path().extension().and_then(|x| x.to_str()) != Some("json") { continue; }
        count += 1;
        let next = fs::read_to_string(entry.path()).ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|item| item.get("next_attempt_at_ms").and_then(Value::as_u64))
            .unwrap_or(0);
        if next > 0 { earliest = earliest.min(next); }
    }
    (count, earliest)
}

/// A stamp that was never recorded is reported as null, never as epoch zero or as the
/// "no retry" sentinel, so the panel shows "—" instead of a plausible clock time.
fn stamp_or_null(ms: u64) -> Value {
    if ms == 0 || ms == u64::MAX { Value::Null } else { json!(ms) }
}

/// Snapshot for the Manager log panel. State comes from the caller's last attempt,
/// and `sending` is read live from the guard. A queued packet is only ever counted;
/// it is never reported as a success, and no unrecorded instant is invented.
pub fn status_json(log_dir: &Path, schedule: &SendSchedule, state: SendState) -> Value {
    let (pending, next_attempt_ms) = pending_state_in(log_dir);
    json!({
        "state": match state { SendState::Acknowledged => "acknowledged", SendState::Error => "error", SendState::Waiting => "waiting" },
        "sending": in_flight(),
        "pending": pending,
        "last_success_ms": stamp_or_null(schedule.last_success_ms),
        "next_due_ms": stamp_or_null(schedule.next_due_ms),
        "next_attempt_ms": stamp_or_null(next_attempt_ms),
    })
}

/// The single delivery path for the 4-hour timer, the manual button, retry and the
/// post-sync drain. It seals the file still being written so nothing waits for the
/// next rotation or a business sync, and a request that arrives while a send is in
/// flight is dropped instead of becoming a second packet.
pub fn send_due_logs_in(log_dir: &Path, manager_bearer: &str, now: u64) -> Result<SendOutcome, String> {
    let Some(_lease) = SingleFlight::acquire() else {
        return Ok(SendOutcome { busy: true, ..Default::default() });
    };
    diagnostics::seal_active_log_in(log_dir, now).map_err(|e| e.to_string())?;
    spool_active_log_in(log_dir, now)?;
    let mut outcome = SendOutcome { had_data: pending_state_in(log_dir).0 > 0, ..Default::default() };
    if !outcome.had_data { return Ok(outcome); } // never an empty packet
    if is_quiet_hours(now) { outcome.quiet = true; return Ok(outcome); }
    outcome.summary = drain_spool_unguarded_in(log_dir, manager_bearer, now)?;
    Ok(outcome)
}

fn spool_files(dir: &Path) -> Result<Vec<(PathBuf, u64)>, String> {
    let entries = fs::read_dir(dir).map_err(|e| e.to_string())?;
    Ok(entries.flatten().filter_map(|entry| {
        if !entry.file_type().ok()?.is_file() || entry.path().extension()?.to_str()? != "json" { return None; }
        let path = entry.path();
        let created = fs::read_to_string(&path).ok().and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|item| item.get("created_at_ms").and_then(Value::as_u64)).unwrap_or(0);
        Some((path, created))
    }).collect())
}

fn sanitized_event(value: Value) -> Value {
    json!({
            "ts_ms": value.get("ts_ms").and_then(Value::as_u64).unwrap_or(0),
            "action": diagnostics::sanitize_field(value.get("action").and_then(Value::as_str).unwrap_or(""), 64),
            "result": diagnostics::sanitize_field(value.get("result").and_then(Value::as_str).unwrap_or(""), 32),
            "error_code": diagnostics::sanitize_field(value.get("error_code").and_then(Value::as_str).unwrap_or(""), 80),
        })
}

fn oldest_event_bundle(raw: &str) -> (Vec<Value>, usize) {
    let mut events = Vec::new();
    let mut consumed = 0;
    for line in raw.lines() {
        consumed += 1;
        if let Ok(value) = serde_json::from_str::<Value>(line) {
            events.push(sanitized_event(value));
            if events.len() == MAX_EVENTS_PER_BUNDLE { break; }
        }
    }
    (events, consumed)
}

fn atomic_write(path: &Path, record: &Value, stamp: u64) -> Result<(), String> {
    atomic_write_bytes(path, record.to_string().as_bytes(), stamp)
}

fn atomic_write_bytes(path: &Path, contents: &[u8], stamp: u64) -> Result<(), String> {
    let parent = path.parent().ok_or_else(|| "missing spool parent".to_owned())?;
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(".{}.{}.{}.tmp", path.file_name().and_then(|x| x.to_str()).unwrap_or("spool"), stamp, sequence));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&temp).map_err(|e| e.to_string())?;
    file.write_all(contents).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?; drop(file);
    if let Err(error) = replace_file(&temp, path) { let _ = fs::remove_file(&temp); return Err(error); }
    Ok(())
}

fn replace_file(temp: &Path, path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        if path.exists() {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;
            let target: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let replacement: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
            if unsafe { ReplaceFileW(target.as_ptr(), replacement.as_ptr(), std::ptr::null(), 0, std::ptr::null(), std::ptr::null()) } == 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            return Ok(());
        }
    }
    fs::rename(temp, path).map_err(|error| error.to_string())
}

fn spool_events(dir: &Path, events: Vec<Value>, now_ms: u64) -> Result<Option<PathBuf>, String> {
    if events.is_empty() { return Ok(None); }
    let payload = json!({ "client_kind": "PDA_MANAGER", "events": events });
    let content_sha256 = hash(payload.to_string().as_bytes());
    let bundle_id = hash(format!("manager|{content_sha256}").as_bytes());
    let body = json!({
        "source": "MANAGER", "severity": "INFO", "reason": "pda_manager_diagnostics",
        "app_version": env!("CARGO_PKG_VERSION"),
        "generated_at": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        "bundle_id": bundle_id, "content_sha256": content_sha256,
        "receipt_capabilities": ["archive_receipt_v2"], "payload": payload,
    });
    let dest = dir.join(format!("{bundle_id}.json"));
    if !dest.exists() {
        if spool_files(dir)?.len() >= MAX_SPOOL_ITEMS { return Ok(None); }
        let record = json!({ "created_at_ms": now_ms, "body": body, "bundle_id": bundle_id, "content_sha256": content_sha256, "attempts": 0, "next_attempt_at_ms": 0 });
        atomic_write(&dest, &record, now_ms)?;
    }
    Ok(Some(dest))
}

fn spool_rotated_logs_in(log_dir: &Path, dir: &Path, now_ms: u64) -> Result<(), String> {
    let active = diagnostics::active_log_path_in(log_dir);
    let mut logs: Vec<PathBuf> = fs::read_dir(log_dir).map_err(|e| e.to_string())?.flatten().filter_map(|entry| {
        let path = entry.path();
        let name = path.file_name()?.to_str()?;
        (path != active && entry.file_type().ok()?.is_file() && name.starts_with("manager-") && name.ends_with(".jsonl")).then_some(path)
    }).collect();
    logs.sort();
    for path in logs {
        loop {
            if spool_files(dir)?.len() >= MAX_SPOOL_ITEMS { return Ok(()); }
            let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let (events, consumed) = oldest_event_bundle(&raw);
            if events.is_empty() { fs::remove_file(&path).map_err(|e| e.to_string())?; break; }
            if spool_events(dir, events, now_ms)?.is_none() { return Ok(()); }
            let remainder = raw.lines().skip(consumed).collect::<Vec<_>>().join("\n");
            if remainder.is_empty() { fs::remove_file(&path).map_err(|e| e.to_string())?; break; }
            atomic_write_bytes(&path, format!("{remainder}\n").as_bytes(), now_ms)?;
        }
    }
    Ok(())
}

/// Ingest immutable rotated diagnostics. The active file is never uploaded or rewritten:
/// rotation is the durable boundary that prevents mutable-file duplicates.
pub fn spool_active_log_in(log_dir: &Path, now_ms: u64) -> Result<Option<PathBuf>, String> {
    let dir = spool_dir_in(log_dir); fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    spool_rotated_logs_in(log_dir, &dir, now_ms)?;
    Ok(None)
}

fn receipt_is_terminal(receipt: &Value, bundle_id: &str, content_sha256: &str) -> bool {
    let stored_at = receipt.get("stored_at").and_then(Value::as_str).unwrap_or("");
    receipt.get("receipt_version").and_then(Value::as_u64) == Some(2)
        && receipt.get("status").and_then(Value::as_str) == Some("ARCHIVE_SYNCED")
        && receipt.get("durable").and_then(Value::as_bool) == Some(true)
        && receipt.get("archived").and_then(Value::as_bool) == Some(true)
        && receipt.get("content_verified").and_then(Value::as_bool) == Some(true)
        && receipt.get("bundle_id").and_then(Value::as_str) == Some(bundle_id)
        && receipt.get("content_sha256").and_then(Value::as_str) == Some(content_sha256)
        && receipt.get("receipt_id").and_then(Value::as_str).is_some_and(|id| !id.trim().is_empty())
        && stored_at.contains('T') && stored_at.ends_with('Z')
}

fn retry_delay_ms(attempts: u64) -> u64 { BASE_RETRY_MS.saturating_mul(1u64 << attempts.saturating_sub(1).min(7)).min(MAX_RETRY_MS) }
/// Capped exponential backoff with bounded deterministic jitter, so a long offline
/// period or a restart spreads the backlog instead of stampeding it.
fn backoff_with_jitter(attempts: u64, at: u64) -> u64 {
    let base = retry_delay_ms(attempts);
    let spread = base / 5;
    let hash = at.wrapping_mul(6364136223846793005).wrapping_add(u64::from(attempts as u32).wrapping_mul(1442695040888963407));
    let offset = if spread == 0 { 0 } else { hash % (spread * 2 + 1) };
    at.saturating_add(base.saturating_sub(spread).saturating_add(offset))
}

/// Honour Retry-After as delta-seconds or an HTTP-date, plus JSON body
/// `retry_after_seconds`, taking the latest valid future instant. A past
/// HTTP-date or missing directive falls back to capped exponential backoff with
/// jitter. The wake instant is clamped outside VN quiet hours [00:00, 05:00).
fn clamp_out_of_quiet_hours_ms(target_ms: u64) -> u64 {
    if !is_quiet_hours(target_ms) {
        return target_ms;
    }
    let vn_total_min = target_ms / 60_000 + 7 * 60;
    let vn_day = vn_total_min / (24 * 60);
    // Merge into the 06:00 VN slot (matching Manager's 02:00 -> 06:00 schedule).
    let open_vn_min = vn_day * (24 * 60) + 6 * 60;
    open_vn_min.saturating_sub(7 * 60).saturating_mul(60_000)
}

fn rate_limit_state_path(log_dir: &Path) -> PathBuf { log_dir.join(RATE_LIMIT_STATE_FILE) }

fn load_group_halt_ms(log_dir: &Path) -> u64 {
    fs::read_to_string(rate_limit_state_path(log_dir)).ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|item| item.get("next_attempt_at_ms").and_then(Value::as_u64))
        .unwrap_or(0)
}

fn save_group_halt_ms(log_dir: &Path, next_attempt_at_ms: u64, stamp: u64) -> Result<(), String> {
    let path = rate_limit_state_path(log_dir);
    let value = json!({ "next_attempt_at_ms": next_attempt_at_ms });
    atomic_write(&path, &value, stamp)
}

fn retry_after_at_ms(
    headers: &reqwest::header::HeaderMap,
    body_text: &str,
    attempts: u64,
    at: u64,
) -> u64 {
    let mut best: Option<u64> = None;
    let max_safe = at.saturating_add(MAX_SAFE_RETRY_AFTER_MS);
    let mut consider = |candidate: u64| {
        if candidate > at {
            let safe = candidate.min(max_safe);
            best = Some(best.map_or(safe, |cur| cur.max(safe)));
        }
    };
    if let Some(raw) = headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
    {
        if let Ok(seconds) = raw.parse::<u64>() {
            consider(at.saturating_add(seconds.saturating_mul(1000).min(MAX_SAFE_RETRY_AFTER_MS)));
        } else if let Ok(date) = chrono::DateTime::parse_from_rfc2822(raw) {
            let target = date.timestamp_millis();
            if target > 0 {
                consider(target as u64);
            }
        }
    }
    if let Ok(json_body) = serde_json::from_str::<Value>(body_text) {
        if let Some(seconds) = json_body.get("retry_after_seconds").and_then(Value::as_u64) {
            consider(at.saturating_add(seconds.saturating_mul(1000).min(MAX_SAFE_RETRY_AFTER_MS)));
        }
    }
    let chosen = best.unwrap_or_else(|| backoff_with_jitter(attempts.saturating_add(1), at));
    clamp_out_of_quiet_hours_ms(chosen)
}
fn update_retry(path: &Path, record: &mut Value, now: u64) -> Result<(), String> {
    let attempts = record.get("attempts").and_then(Value::as_u64).unwrap_or(0).saturating_add(1);
    record["attempts"] = json!(attempts); record["next_attempt_at_ms"] = json!(backoff_with_jitter(attempts, now));
    atomic_write(path, record, now)
}

/// Post-sync flush entry point. It takes the same lease as the timer, the retry and the
/// manual send, so a business sync can never overlap a scheduled send, never double-deliver
/// a packet that is already in flight, and never starts a request inside quiet hours.
pub fn drain_spool_with_manager_bearer_in(log_dir: &Path, manager_bearer: &str, now: u64) -> Result<DrainSummary, String> {
    let Some(_lease) = SingleFlight::acquire() else { return Ok(DrainSummary::default()); };
    drain_spool_unguarded_in(log_dir, manager_bearer, now)
}

/// Sends due records with a caller-provided Manager session bearer. A spool item is
/// deleted only after the full archive_receipt_v2 terminal receipt validates.
fn drain_spool_unguarded_in(log_dir: &Path, manager_bearer: &str, now: u64) -> Result<DrainSummary, String> {
    if !lower_hex_64(manager_bearer.trim()) { return Err("Valid Manager session bearer required for diagnostics upload".into()); }
    let dir = spool_dir_in(log_dir); if !dir.exists() { return Ok(DrainSummary::default()); }
    let client = Client::builder().timeout(Duration::from_secs(15)).build().map_err(|e| e.to_string())?;
    let mut summary = DrainSummary::default(); let mut files = spool_files(&dir)?; files.sort_by_key(|(_, created)| *created);
    let started = std::time::Instant::now();
    let existing_group_halt = load_group_halt_ms(log_dir);
    if existing_group_halt > now {
        summary.deferred = files.len();
        return Ok(summary);
    }
    let mut halted_at: Option<u64> = None;
    for (path, _) in files {
        // Quiet hours are re-checked before every request, mid-batch included.
        let at = now.saturating_add(started.elapsed().as_millis() as u64);
        if is_quiet_hours(at) { summary.deferred += 1; continue; }
        let Ok(raw) = fs::read_to_string(&path) else { summary.retained += 1; continue; };
        let Ok(mut record) = serde_json::from_str::<Value>(&raw) else { summary.retained += 1; continue; };
        let due = record.get("next_attempt_at_ms").and_then(Value::as_u64).unwrap_or(0);
        if let Some(halt) = halted_at {
            // One 429 defers the whole group under the same limit without shortening any packet
            // that already holds a further deadline or incrementing attempts of unsent packets.
            let next_due = due.max(halt);
            if next_due != due {
                record["next_attempt_at_ms"] = json!(next_due);
                atomic_write(&path, &record, at)?;
            }
            summary.retained += 1;
            continue;
        }
        if due > at { summary.deferred += 1; continue; }
        let body = record.get("body").cloned().unwrap_or(Value::Null);
        let attempts = record.get("attempts").and_then(Value::as_u64).unwrap_or(0);
        let bundle_id = record.get("bundle_id").and_then(Value::as_str).unwrap_or("").to_owned();
        let content_sha256 = record.get("content_sha256").and_then(Value::as_str).unwrap_or("").to_owned();
        if !lower_hex_64(&bundle_id) || !lower_hex_64(&content_sha256) { update_retry(&path, &mut record, at)?; summary.retained += 1; continue; }
        let sent = client.post(format!("{}/api/pda-manager/runtime-logs", relay::selected_base_url())).bearer_auth(manager_bearer.trim()).json(&body).send();
        match sent {
            Ok(response) if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS => {
                let headers = response.headers().clone();
                let body_text = response.text().unwrap_or_default();
                let halt = retry_after_at_ms(&headers, &body_text, attempts, at).max(due).max(existing_group_halt);
                record["next_attempt_at_ms"] = json!(halt);
                atomic_write(&path, &record, at)?;
                save_group_halt_ms(log_dir, halt, at)?;
                summary.retained += 1;
                halted_at = Some(halt);
            }
            Ok(response) => {
                let terminal = response.status().is_success()
                    && response.json::<Value>().ok().is_some_and(|r| receipt_is_terminal(&r, &bundle_id, &content_sha256));
                if terminal {
                    if existing_group_halt > 0 { let _ = save_group_halt_ms(log_dir, 0, at); }
                    fs::remove_file(&path).map_err(|e| e.to_string())?;
                    summary.sent += 1;
                }
                else { update_retry(&path, &mut record, at)?; summary.retained += 1; }
            }
            Err(_) => { update_retry(&path, &mut record, at)?; summary.retained += 1; }
        }
    }
    // A receipt may have opened space without another diagnostic record being written.
    let _ = spool_active_log_in(log_dir, now);
    Ok(summary)
}

pub fn drain_spool_with_manager_bearer(manager_bearer: &str) -> Result<DrainSummary, String> {
    drain_spool_with_manager_bearer_in(&diagnostics::log_dir(), manager_bearer, now_ms())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn receipt(bundle: &str, hash: &str) -> Value { json!({"receipt_version":2,"status":"ARCHIVE_SYNCED","durable":true,"archived":true,"content_verified":true,"bundle_id":bundle,"content_sha256":hash,"receipt_id":"local_a","stored_at":"2027-01-01T00:00:00Z"}) }
    #[test] fn spools_rotated_manager_v2_body_with_deterministic_hashes() {
        let dir=std::env::temp_dir().join(format!("supra-manager-spool-{}",std::process::id())); let _=fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("manager-1.jsonl"), "{\"ts_ms\":1,\"action\":\"sync\",\"result\":\"ok\",\"error_code\":\"\"}\n").unwrap();
        spool_active_log_in(&dir, 2).unwrap(); let path=spool_files(&spool_dir_in(&dir)).unwrap().pop().unwrap().0; let item:Value=serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap(); let body=&item["body"];
        assert_eq!(body["source"], "MANAGER"); assert_eq!(body["receipt_capabilities"],json!(["archive_receipt_v2"]));
        assert_eq!(body["app_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(body["content_sha256"],hash(body["payload"].to_string().as_bytes())); assert_eq!(body["bundle_id"],hash(format!("manager|{}",body["content_sha256"].as_str().unwrap()).as_bytes())); let _=fs::remove_dir_all(dir);
    }
    #[test] fn receipt_requires_complete_terminal_archive_proof() { let bundle="a".repeat(64);let hash="b".repeat(64);assert!(receipt_is_terminal(&receipt(&bundle,&hash),&bundle,&hash));let mut invalid=receipt(&bundle,&hash);invalid["content_verified"]=json!(false);assert!(!receipt_is_terminal(&invalid,&bundle,&hash)); }
    #[test] fn retries_replace_existing_records_beyond_eighth_attempt() { let mut item=json!({"attempts":8});let dir=std::env::temp_dir().join(format!("supra-manager-retry-{}",std::process::id()));let _=fs::remove_dir_all(&dir);fs::create_dir_all(&dir).unwrap();let path=dir.join("x.json");atomic_write(&path,&item,99).unwrap();update_retry(&path,&mut item,100).unwrap();let saved:Value=serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();let next=saved["next_attempt_at_ms"].as_u64().unwrap();assert_eq!(saved["attempts"],9);assert!(next>=100+MAX_RETRY_MS*4/5&&next<=100+MAX_RETRY_MS+MAX_RETRY_MS/5,"delay must stay capped and jittered: {next}");assert_eq!(retry_delay_ms(99),MAX_RETRY_MS);assert!(lower_hex_64(&"a".repeat(64)));assert!(!lower_hex_64(&"A".repeat(64)));let _=fs::remove_dir_all(dir); }
    #[test] fn full_spool_retains_and_later_ingests_rotated_log() { let dir=std::env::temp_dir().join(format!("supra-manager-backlog-{}",std::process::id()));let _=fs::remove_dir_all(&dir);fs::create_dir_all(&dir).unwrap();let rotated=dir.join("manager-1.jsonl");fs::write(&rotated,"{\"ts_ms\":1,\"action\":\"sync\",\"result\":\"ok\",\"error_code\":\"\"}\n").unwrap();let spool=spool_dir_in(&dir);fs::create_dir_all(&spool).unwrap();for i in 0..MAX_SPOOL_ITEMS { fs::write(spool.join(format!("full-{i}.json")),"{}").unwrap(); }assert!(spool_active_log_in(&dir,2).unwrap().is_none());assert!(rotated.exists());fs::remove_file(spool.join("full-0.json")).unwrap();spool_active_log_in(&dir,3).unwrap();assert!(!rotated.exists());assert_eq!(spool_files(&spool).unwrap().len(),MAX_SPOOL_ITEMS);let _=fs::remove_dir_all(dir); }
    #[test] fn active_log_is_never_spooled_or_rewritten() { let dir=std::env::temp_dir().join(format!("supra-manager-active-{}",std::process::id()));let _=fs::remove_dir_all(&dir);fs::create_dir_all(&dir).unwrap();let active=diagnostics::active_log_path_in(&dir);let raw="{\"ts_ms\":1,\"action\":\"sync\",\"result\":\"ok\",\"error_code\":\"\"}\n";fs::write(&active,raw).unwrap();spool_active_log_in(&dir,2).unwrap();assert_eq!(fs::read_to_string(&active).unwrap(),raw);assert!(spool_files(&spool_dir_in(&dir)).unwrap().is_empty());let _=fs::remove_dir_all(dir); }
    #[cfg(feature="test-endpoint")]
    #[test] fn terminal_receipt_refills_retained_rotated_backlog() {
        // The drain holds the process-global send lease, so this test must not overlap
        // another test that takes it.
        let _serial = serial();
        use std::io::Read;
        use std::net::TcpListener;
        let dir=std::env::temp_dir().join(format!("supra-manager-refill-{}",std::process::id())); let _=fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap();
        let spool=spool_dir_in(&dir); fs::create_dir_all(&spool).unwrap();
        let existing=spool_events(&spool,vec![json!({"ts_ms":1,"action":"old","result":"ok","error_code":""})],1).unwrap().unwrap();
        for i in 0..MAX_SPOOL_ITEMS - 1 { fs::write(spool.join(format!("blocked-{i}.json")), "{}").unwrap(); }
        let record:Value=serde_json::from_str(&fs::read_to_string(existing).unwrap()).unwrap(); let receipt_body=receipt(record["bundle_id"].as_str().unwrap(),record["content_sha256"].as_str().unwrap()).to_string();
        fs::write(dir.join("manager-2.jsonl"),"{\"ts_ms\":2,\"action\":\"new\",\"result\":\"ok\",\"error_code\":\"\"}\n").unwrap();
        let listener=TcpListener::bind("127.0.0.1:0").unwrap(); let url=format!("http://{}",listener.local_addr().unwrap());
        let server=std::thread::spawn(move || { let (mut stream,_)=listener.accept().unwrap(); let mut request=[0u8;4096]; let _=stream.read(&mut request); let response=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",receipt_body.len(),receipt_body); std::io::Write::write_all(&mut stream,response.as_bytes()).unwrap(); });
        let _endpoint=relay::override_thread_test_base_url(&url); let summary=drain_spool_with_manager_bearer_in(&dir,&"a".repeat(64),2).unwrap(); server.join().unwrap();
        assert_eq!(summary.sent,1); assert!(!dir.join("manager-2.jsonl").exists()); assert_eq!(spool_files(&spool).unwrap().len(),MAX_SPOOL_ITEMS); let _=fs::remove_dir_all(dir);
    }

    // ---- scheduled 4-hour send, quiet hours, backoff and restart ----
    // The single-flight guard is process-global, so the tests that use the shared
    // send path take turns instead of racing on it.
    static GUARD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    fn serial() -> std::sync::MutexGuard<'static, ()> { GUARD_LOCK.lock().unwrap_or_else(|e| e.into_inner()) }
    fn utc_ms(iso: &str) -> u64 { chrono::DateTime::parse_from_rfc3339(iso).unwrap().timestamp_millis() as u64 }
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap(); dir
    }
    fn record_line(ts_ms: u64, action: &str) -> String {
        format!("{}\n", json!({"ts_ms":ts_ms,"action":action,"result":"ok","error_code":""}))
    }
    #[test] fn quiet_hours_use_fixed_vietnam_clock_not_machine_zone() {
        // Instants are absolute (UTC), so this holds whatever the host zone is.
        assert!(!is_quiet_hours(utc_ms("2027-01-02T16:59:59Z"))); // 23:59:59, one second before the window
        assert!(is_quiet_hours(utc_ms("2027-01-02T17:00:00Z")));  // 00:00:00, window opens
        assert!(is_quiet_hours(utc_ms("2027-01-02T21:59:59Z")));  // 04:59:59
        assert!(!is_quiet_hours(utc_ms("2027-01-02T22:00:00Z"))); // 05:00:00
        assert!(!is_quiet_hours(utc_ms("2027-01-02T03:00:00Z"))); // 10:00:00
        // A UTC-based window would silence 02:00 UTC; Vietnam is 09:00 then, so it must not.
        assert!(!is_quiet_hours(utc_ms("2027-01-02T02:00:00Z")));
    }
    #[test] fn quiet_deferral_buffers_records_without_sending_or_losing_them() {
        let _serial = serial();
        let dir = scratch("supra-manager-quiet");
        let night = utc_ms("2027-01-02T19:00:00Z"); // 02:00 Asia/Ho_Chi_Minh
        fs::write(diagnostics::active_log_path_in(&dir), record_line(1, "a") + &record_line(2, "b")).unwrap();
        let outcome = send_due_logs_in(&dir, &"a".repeat(64), night).unwrap();
        assert!(outcome.quiet && outcome.had_data);
        assert_eq!(outcome.summary.sent, 0, "no request may start during quiet hours");
        assert!(!diagnostics::active_log_path_in(&dir).exists(), "the open file is sealed");
        let packets = spool_files(&spool_dir_in(&dir)).unwrap();
        assert_eq!(packets.len(), 1);
        let item: Value = serde_json::from_str(&fs::read_to_string(&packets[0].0).unwrap()).unwrap();
        assert_eq!(item["body"]["payload"]["events"].as_array().unwrap().len(), 2);
        assert_eq!(item["attempts"], 0, "a quiet deferral is not a failed attempt");
        let _ = fs::remove_dir_all(dir);
    }
    #[test] fn four_hours_without_new_events_creates_no_packet() {
        let _serial = serial();
        let dir = scratch("supra-manager-nodata");
        let start = utc_ms("2027-01-02T03:00:00Z"); // 10:00 Asia/Ho_Chi_Minh
        let mut schedule = SendSchedule::anchor(start);
        let due_at = start + SEND_INTERVAL_MS;
        assert!(!schedule.due(start));
        assert!(schedule.due(due_at));
        assert!(!send_due_logs_in(&dir, &"a".repeat(64), due_at).unwrap().had_data);
        assert!(spool_files(&spool_dir_in(&dir)).unwrap().is_empty(), "an empty turn must never create a packet");
        // An existing but empty active file is still no data.
        fs::write(diagnostics::active_log_path_in(&dir), "").unwrap();
        assert!(!send_due_logs_in(&dir, &"a".repeat(64), due_at).unwrap().had_data);
        assert!(spool_files(&spool_dir_in(&dir)).unwrap().is_empty());
        schedule.advance_past(due_at);
        assert_eq!(schedule.next_due_ms, due_at + SEND_INTERVAL_MS);
        assert_eq!(schedule.last_success_ms, 0, "an empty turn is not a success");
        let _ = fs::remove_dir_all(dir);
    }
    #[test] fn a_request_while_one_is_in_flight_creates_no_duplicate_packet() {
        let _serial = serial();
        let dir = scratch("supra-manager-inflight");
        let spool = spool_dir_in(&dir); fs::create_dir_all(&spool).unwrap();
        spool_events(&spool, vec![json!({"ts_ms":1,"action":"a","result":"ok","error_code":""})], 1).unwrap().unwrap();
        let day = utc_ms("2027-01-02T03:00:00Z");
        IN_FLIGHT.store(true, Ordering::Release);
        let second = send_due_logs_in(&dir, &"a".repeat(64), day).unwrap();
        IN_FLIGHT.store(false, Ordering::Release);
        assert!(second.busy, "a concurrent request must be reported as busy");
        assert_eq!(spool_files(&spool).unwrap().len(), 1, "the timer keeps its single packet");
        assert_eq!(pending_state_in(&dir).0, 1);
        let _ = fs::remove_dir_all(dir);
    }
    #[test] fn missed_slots_are_not_replayed_and_quiet_deferral_merges_forward() {
        let mut offline = SendSchedule { next_due_ms: 1_000, last_success_ms: 0 };
        offline.advance_past(4 * SEND_INTERVAL_MS + 500);
        assert_eq!(offline.next_due_ms, 4 * SEND_INTERVAL_MS + 1_000, "two offline days must not replay every slot");
        let slot = utc_ms("2027-01-02T19:00:00Z"); // 02:00 Asia/Ho_Chi_Minh
        let mut deferred = SendSchedule { next_due_ms: slot, last_success_ms: 0 };
        deferred.advance_past(slot);
        assert_eq!(deferred.next_due_ms, slot + SEND_INTERVAL_MS, "a 02:00 slot merges into the 06:00 slot");
    }
    #[test] fn restart_preserves_anchor_and_unacked_packet_identity() {
        let dir = scratch("supra-manager-restart");
        let db = dir.join("store.db");
        let start = utc_ms("2027-01-02T03:00:00Z");
        let mut schedule = SendSchedule::anchor(start);
        schedule.advance_past(start);
        let spool = spool_dir_in(&dir); fs::create_dir_all(&spool).unwrap();
        let packet = spool_events(&spool, vec![json!({"ts_ms":1,"action":"a","result":"ok","error_code":""})], 1).unwrap().unwrap();
        let before: Value = serde_json::from_str(&fs::read_to_string(&packet).unwrap()).unwrap();
        { let store = crate::store::Store::open(&db).unwrap(); save_schedule(&store, &schedule).unwrap(); }
        // Restart: reopen the durable store and rescan the spool.
        let store = crate::store::Store::open(&db).unwrap();
        let reloaded = load_schedule(&store);
        assert_eq!(reloaded, schedule, "the 4-hour anchor must survive a restart");
        assert!(reloaded.due(start + SEND_INTERVAL_MS));
        let after: Value = serde_json::from_str(&fs::read_to_string(&packet).unwrap()).unwrap();
        assert_eq!(after["bundle_id"], before["bundle_id"], "packet id is preserved across restart");
        assert_eq!(after["content_sha256"], before["content_sha256"], "packet hash is preserved across restart");
        assert_eq!(pending_state_in(&dir).0, 1);
        let _ = fs::remove_dir_all(dir);
    }
    #[test] fn only_a_failed_attempt_schedules_a_retry() {
        let dir = scratch("supra-manager-retry-trigger");
        let spool = spool_dir_in(&dir); fs::create_dir_all(&spool).unwrap();
        let packet = spool_events(&spool, vec![json!({"ts_ms":1,"action":"a","result":"ok","error_code":""})], 1).unwrap().unwrap();
        // Never attempted: the 4-hour anchor drives the turn, so quiet hours cannot
        // re-seal and re-spool this packet on every idle tick.
        assert_eq!(pending_state_in(&dir), (1, u64::MAX));
        let mut record: Value = serde_json::from_str(&fs::read_to_string(&packet).unwrap()).unwrap();
        update_retry(&packet, &mut record, 1_000).unwrap();
        let (count, retry_at) = pending_state_in(&dir);
        assert_eq!(count, 1);
        assert!(retry_at > 1_000, "a failed attempt schedules a bounded future retry: {retry_at}");
        let _ = fs::remove_dir_all(dir);
    }
    #[test] fn retry_after_is_honoured_for_seconds_and_http_dates() {
        use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};
        let at = utc_ms("2027-01-02T03:00:00Z");
        let mut seconds = HeaderMap::new();
        seconds.insert(RETRY_AFTER, HeaderValue::from_static("120"));
        assert_eq!(retry_after_at_ms(&seconds, "", 1, at), at + 120_000);
        let mut date = HeaderMap::new();
        date.insert(RETRY_AFTER, HeaderValue::from_static("Sat, 02 Jan 2027 03:05:00 GMT"));
        assert_eq!(retry_after_at_ms(&date, "", 1, at), at + 300_000);
        // A date already in the past must fall back to backoff with jitter, never 0ms.
        let mut past = HeaderMap::new();
        past.insert(RETRY_AFTER, HeaderValue::from_static("Sat, 02 Jan 2021 03:05:00 GMT"));
        assert!(retry_after_at_ms(&past, "", 1, at) > at);
        // JSON body retry_after_seconds wins when larger than Retry-After header.
        assert_eq!(retry_after_at_ms(&seconds, r#"{"retry_after_seconds":240}"#, 1, at), at + 240_000);
        // Wake inside VN quiet hours [00:00, 05:00) clamps to 06:00 VN.
        let vn_0155 = utc_ms("2027-01-01T18:55:00Z"); // 01:55 VN
        let vn_0600 = utc_ms("2027-01-01T23:00:00Z"); // 06:00 VN
        assert_eq!(retry_after_at_ms(&seconds, "", 1, vn_0155), vn_0600);
        // No header: capped exponential backoff with jitter, no earlier than base - 20%.
        let absent = retry_after_at_ms(&HeaderMap::new(), "", 4, at);
        let base = retry_delay_ms(5);
        assert!(absent >= at + base - base / 5, "retry too early: {absent}");
        assert!(absent <= at + base + base / 5, "retry too late: {absent}");
    }
    #[cfg(feature="test-endpoint")]
    #[test] fn quiet_hours_then_morning_slot_sends_each_buffered_record_exactly_once() {
        let _serial = serial();
        use std::io::Read;
        use std::net::TcpListener;
        let dir = scratch("supra-manager-quiet-send");
        fs::write(diagnostics::active_log_path_in(&dir), record_line(1, "a") + &record_line(2, "b")).unwrap();
        assert!(send_due_logs_in(&dir, &"a".repeat(64), utc_ms("2027-01-02T19:00:00Z")).unwrap().quiet);
        let packet = spool_files(&spool_dir_in(&dir)).unwrap().pop().unwrap().0;
        let record: Value = serde_json::from_str(&fs::read_to_string(&packet).unwrap()).unwrap();
        let receipt_body = receipt(record["bundle_id"].as_str().unwrap(), record["content_sha256"].as_str().unwrap()).to_string();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut raw = Vec::new(); let mut buf = [0u8; 8192];
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 { break; }
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw).into_owned();
                if let Some(body) = text.split("\r\n\r\n").nth(1) { if serde_json::from_str::<Value>(body).is_ok() { break; } }
            }
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", receipt_body.len(), receipt_body);
            let _ = std::io::Write::write_all(&mut stream, head.as_bytes());
            String::from_utf8_lossy(&raw).into_owned()
        });
        let _endpoint = relay::override_thread_test_base_url(&url);
        let outcome = send_due_logs_in(&dir, &"a".repeat(64), utc_ms("2027-01-02T23:00:00Z")).unwrap();
        let request = server.join().unwrap();
        assert!(!outcome.quiet);
        assert_eq!(outcome.summary.sent, 1, "the buffered packet goes out once at 06:00");
        assert!(spool_files(&spool_dir_in(&dir)).unwrap().is_empty());
        assert_eq!(request.matches("\"a\"").count(), 1, "record a exactly once");
        assert_eq!(request.matches("\"b\"").count(), 1, "record b exactly once");
        let _ = fs::remove_dir_all(dir);
    }

    // ---- panel truthfulness, quiet-hour clock and the fake 4-hour clock ----
    #[test] fn panel_never_reports_a_fake_success_or_retry_time() {
        let _serial = serial();
        let dir = scratch("supra-manager-status");
        // Nothing has ever been anchored, sent or retried yet.
        let status = status_json(&dir, &SendSchedule::default(), SendState::Waiting);
        assert_eq!(status["last_success_ms"], Value::Null, "no send has succeeded yet");
        assert_eq!(status["next_due_ms"], Value::Null, "no slot is anchored yet");
        assert_eq!(status["next_attempt_ms"], Value::Null, "no retry is scheduled");
        assert_eq!(status["pending"], 0);
        // A queued packet is counted, but it is still neither a success nor a retry.
        let spool = spool_dir_in(&dir); fs::create_dir_all(&spool).unwrap();
        spool_events(&spool, vec![json!({"ts_ms":1,"action":"a","result":"ok","error_code":""})], 1).unwrap().unwrap();
        let status = status_json(&dir, &SendSchedule::default(), SendState::Waiting);
        assert_eq!(status["pending"], 1);
        assert_eq!(status["state"], "waiting", "a queued packet is never acknowledged");
        assert_eq!(status["next_attempt_ms"], Value::Null);
        // Real events keep their real instants.
        let schedule = SendSchedule { next_due_ms: 1_800_000_000_000, last_success_ms: 1_700_000_123_456 };
        let status = status_json(&dir, &schedule, SendState::Acknowledged);
        assert_eq!(status["last_success_ms"], json!(1_700_000_123_456u64));
        assert_eq!(status["next_due_ms"], json!(1_800_000_000_000u64));
        let _ = fs::remove_dir_all(dir);
    }
    #[test] fn a_post_sync_flush_cannot_overlap_a_send_in_flight() {
        let _serial = serial();
        let dir = scratch("supra-manager-flush-busy");
        let spool = spool_dir_in(&dir); fs::create_dir_all(&spool).unwrap();
        let packet = spool.join("busy.json");
        // Ids that fail validation keep this test off the network: the only visible effect
        // of a flush that actually runs is a retry stamp, which must not appear here.
        atomic_write(&packet, &json!({"created_at_ms":1,"body":{},"bundle_id":"pending","content_sha256":"pending","attempts":0,"next_attempt_at_ms":0}), 1).unwrap();
        IN_FLIGHT.store(true, Ordering::Release);
        let summary = drain_spool_with_manager_bearer_in(&dir, &"a".repeat(64), 2).unwrap();
        IN_FLIGHT.store(false, Ordering::Release);
        let record: Value = serde_json::from_str(&fs::read_to_string(&packet).unwrap()).unwrap();
        assert_eq!(summary, DrainSummary::default(), "a flush during a send must be dropped, not run");
        assert_eq!(record["attempts"], 0, "the dropped flush must not touch the packet");
        assert_eq!(pending_state_in(&dir).0, 1);
        let _ = fs::remove_dir_all(dir);
    }
    #[test] fn quiet_hours_track_the_fixed_vietnam_clock_over_many_days() {
        use chrono::{FixedOffset, Timelike};
        let tz = FixedOffset::east_opt(7 * 3600).unwrap();
        let start = utc_ms("2027-01-01T00:00:00Z");
        let (mut quiet, mut open) = (0u32, 0u32);
        for minute in 0..3 * 24 * 60u64 {
            let at = start + minute * 60_000;
            let local = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(at as i64).unwrap().with_timezone(&tz);
            let expected = local.hour() < 5;
            assert_eq!(is_quiet_hours(at), expected, "quiet window drifted at {local}");
            if expected { quiet += 1 } else { open += 1 }
        }
        assert_eq!(quiet, 3 * 5 * 60, "three fixed five-hour windows");
        assert_eq!(open, 3 * 19 * 60);
        // A host in another zone must not move the window: 22:00 UTC is 05:00 in Vietnam.
        assert!(!is_quiet_hours(utc_ms("2027-06-15T22:00:00Z")));
        assert!(is_quiet_hours(utc_ms("2027-06-15T21:59:59Z")));
    }
    #[test] fn fake_clock_fires_one_turn_per_four_hours_and_never_inside_quiet_hours() {
        let start = utc_ms("2027-01-02T01:00:00Z"); // 08:00 Asia/Ho_Chi_Minh
        let mut schedule = SendSchedule::anchor(start);
        let (mut turns, mut quiet_turns) = (0u32, 0u32);
        for minute in 0..=3 * 24 * 60u64 {
            let now = start + minute * 60_000;
            if schedule.due(now) {
                turns += 1;
                if is_quiet_hours(now) { quiet_turns += 1; }
                schedule.advance_past(now);
            }
            assert!(schedule.next_due_ms > now, "the anchor must stay ahead of the clock at {now}");
        }
        assert_eq!(turns, 18, "72 hours at a 4-hour cadence");
        assert_eq!(quiet_turns, 6, "the 00:00 and 04:00 slots fall inside the window");
    }

    #[test] fn retry_after_honors_max_of_header_and_body_without_7d_cap() {
        use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};
        let at = utc_ms("2027-01-02T03:00:00Z"); // 10:00 VN (outside quiet hours)
        // 120s header vs 240s body -> 240s
        let mut h1 = HeaderMap::new();
        h1.insert(RETRY_AFTER, HeaderValue::from_static("120"));
        assert_eq!(retry_after_at_ms(&h1, r#"{"retry_after_seconds":240}"#, 0, at), at + 240_000);
        // 240s header vs 120s body -> 240s
        let mut h2 = HeaderMap::new();
        h2.insert(RETRY_AFTER, HeaderValue::from_static("240"));
        assert_eq!(retry_after_at_ms(&h2, r#"{"retry_after_seconds":120}"#, 0, at), at + 240_000);
        // >7 days (8 days = 691200s) is honoured verbatim without clipping
        let mut h3 = HeaderMap::new();
        h3.insert(RETRY_AFTER, HeaderValue::from_static("691200"));
        assert_eq!(retry_after_at_ms(&h3, "", 0, at), at + 691_200_000);
        // Invalid / missing / past HTTP-date falls back to jittered backoff (> at)
        let mut h4 = HeaderMap::new();
        h4.insert(RETRY_AFTER, HeaderValue::from_static("Sat, 01 Jan 2000 00:00:00 GMT"));
        let fallback = retry_after_at_ms(&h4, r#"{"retry_after_seconds":0}"#, 0, at);
        assert!(fallback >= at + BASE_RETRY_MS * 4 / 5 && fallback <= at + BASE_RETRY_MS + BASE_RETRY_MS / 5);
        // HTTP-date in the future is honoured
        let mut h5 = HeaderMap::new();
        h5.insert(RETRY_AFTER, HeaderValue::from_static("Sun, 10 Jan 2027 03:00:00 GMT"));
        assert_eq!(retry_after_at_ms(&h5, "", 0, at), utc_ms("2027-01-10T03:00:00Z"));
        // Quiet-hour clamp merges 02:00 VN into 06:00 VN
        let night = utc_ms("2027-01-02T18:55:00Z"); // 01:55 VN
        let mut h6 = HeaderMap::new();
        h6.insert(RETRY_AFTER, HeaderValue::from_static("300")); // 02:00 VN
        assert_eq!(retry_after_at_ms(&h6, "", 0, night), utc_ms("2027-01-02T23:00:00Z")); // 06:00 VN
    }

    #[cfg(feature="test-endpoint")]
    #[test] fn rate_limit_429_halts_group_preserves_further_deadline_and_drains_all() {
        let _serial = serial();
        use std::io::Read;
        use std::net::TcpListener;
        use std::sync::{Arc, atomic::{AtomicUsize, Ordering as AOrd}};
        let dir = scratch("supra-manager-429-group");
        let spool = spool_dir_in(&dir);
        fs::create_dir_all(&spool).unwrap();
        let base_at = utc_ms("2027-01-02T03:00:00Z"); // 10:00 VN
        // Create 20 packets; give packet #2 a further existing deadline (+1h)
        let mut ids = Vec::new();
        for i in 0..20 {
            let p = spool_events(&spool, vec![json!({"ts_ms": i + 1, "action": format!("ev_{i}"), "result": "ok", "error_code": ""})], base_at + i as u64).unwrap().unwrap();
            let mut rec: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
            if i == 1 {
                rec["next_attempt_at_ms"] = json!(base_at + 3_600_000);
                atomic_write(&p, &rec, base_at).unwrap();
            }
            ids.push(rec["bundle_id"].as_str().unwrap().to_owned());
        }
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = hits.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for stream in listener.incoming().take(1) {
                let mut stream = stream.unwrap();
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                hits_c.fetch_add(1, AOrd::SeqCst);
                let body = r#"{"retry_after_seconds":240}"#;
                let resp = format!("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                let _ = std::io::Write::write_all(&mut stream, resp.as_bytes());
            }
        });
        let _endpoint = relay::override_thread_test_base_url(&url);
        let s1 = drain_spool_with_manager_bearer_in(&dir, &"a".repeat(64), base_at).unwrap();
        server.join().unwrap();
        assert_eq!(hits.load(AOrd::SeqCst), 1, "only 1 request may be sent before 429 halts the group");
        assert_eq!(s1.sent, 0);
        assert_eq!(pending_state_in(&dir).0, 20);
        // Durable group halt persists across restart and blocks a newly added packet before deadline
        assert_eq!(load_group_halt_ms(&dir), base_at + 240_000);
        // Packet #2 deadline must NOT have been shortened from +1h to +240s
        let mut preserved = false;
        for (p, _) in spool_files(&spool).unwrap() {
            let rec: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
            assert_eq!(rec["attempts"], 0, "429 must not increment attempts");
            if rec["next_attempt_at_ms"].as_u64() == Some(base_at + 3_600_000) { preserved = true; }
        }
        assert!(preserved, "further existing deadline must never be shortened");
        let s2 = drain_spool_with_manager_bearer_in(&dir, &"a".repeat(64), base_at + 60_000).unwrap();
        assert_eq!(s2.sent, 0);
        assert_eq!(s2.deferred, 20);
        let _ = fs::remove_dir_all(dir);
    }
}
