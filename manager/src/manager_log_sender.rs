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
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SPOOL_DIR: &str = "upload-spool";
const MAX_SPOOL_ITEMS: usize = 20;
const MAX_EVENTS_PER_BUNDLE: usize = 180;
const BASE_RETRY_MS: u64 = 30_000;
const MAX_RETRY_MS: u64 = 60 * 60 * 1000;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Default, PartialEq, Eq)]
pub struct DrainSummary { pub sent: usize, pub retained: usize, pub deferred: usize }

pub fn spool_dir_in(log_dir: &Path) -> PathBuf { log_dir.join(SPOOL_DIR) }

fn now_ms() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }
fn hash(value: &[u8]) -> String { format!("{:x}", Sha256::digest(value)) }
fn lower_hex_64(value: &str) -> bool { value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')) }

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
fn update_retry(path: &Path, record: &mut Value, now: u64) -> Result<(), String> {
    let attempts = record.get("attempts").and_then(Value::as_u64).unwrap_or(0).saturating_add(1);
    record["attempts"] = json!(attempts); record["next_attempt_at_ms"] = json!(now.saturating_add(retry_delay_ms(attempts)));
    atomic_write(path, record, now)
}

/// Sends due records with a caller-provided Manager session bearer. A spool item is
/// deleted only after the full archive_receipt_v2 terminal receipt validates.
pub fn drain_spool_with_manager_bearer_in(log_dir: &Path, manager_bearer: &str, now: u64) -> Result<DrainSummary, String> {
    if !lower_hex_64(manager_bearer.trim()) { return Err("Valid Manager session bearer required for diagnostics upload".into()); }
    let dir = spool_dir_in(log_dir); if !dir.exists() { return Ok(DrainSummary::default()); }
    let client = Client::builder().timeout(Duration::from_secs(15)).build().map_err(|e| e.to_string())?;
    let mut summary = DrainSummary::default(); let mut files = spool_files(&dir)?; files.sort_by_key(|(_, created)| *created);
    for (path, _) in files {
        let Ok(raw) = fs::read_to_string(&path) else { summary.retained += 1; continue; };
        let Ok(mut record) = serde_json::from_str::<Value>(&raw) else { summary.retained += 1; continue; };
        let attempts = record.get("attempts").and_then(Value::as_u64).unwrap_or(0);
        let due = record.get("next_attempt_at_ms").and_then(Value::as_u64).unwrap_or(0);
        if due > now { summary.deferred += 1; continue; }
        let body = record.get("body").cloned().unwrap_or(Value::Null);
        let bundle_id = record.get("bundle_id").and_then(Value::as_str).unwrap_or("");
        let content_sha256 = record.get("content_sha256").and_then(Value::as_str).unwrap_or("");
        if !lower_hex_64(bundle_id) || !lower_hex_64(content_sha256) { update_retry(&path, &mut record, now)?; summary.retained += 1; continue; }
        let response = client.post(format!("{}/api/pda-manager/runtime-logs", relay::selected_base_url())).bearer_auth(manager_bearer.trim()).json(&body).send();
        let terminal = response.ok().filter(|r| r.status().is_success()).and_then(|r| r.json::<Value>().ok()).is_some_and(|r| receipt_is_terminal(&r, bundle_id, content_sha256));
        if terminal { fs::remove_file(&path).map_err(|e| e.to_string())?; summary.sent += 1; } else { update_retry(&path, &mut record, now)?; summary.retained += 1; }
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
    #[test] fn retries_replace_existing_records_beyond_eighth_attempt() { let mut item=json!({"attempts":8});let dir=std::env::temp_dir().join(format!("supra-manager-retry-{}",std::process::id()));let _=fs::remove_dir_all(&dir);fs::create_dir_all(&dir).unwrap();let path=dir.join("x.json");atomic_write(&path,&item,99).unwrap();update_retry(&path,&mut item,100).unwrap();let saved:Value=serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();assert_eq!(saved["attempts"],9);assert_eq!(saved["next_attempt_at_ms"],100+MAX_RETRY_MS);assert_eq!(retry_delay_ms(99),MAX_RETRY_MS);assert!(lower_hex_64(&"a".repeat(64)));assert!(!lower_hex_64(&"A".repeat(64)));let _=fs::remove_dir_all(dir); }
    #[test] fn full_spool_retains_and_later_ingests_rotated_log() { let dir=std::env::temp_dir().join(format!("supra-manager-backlog-{}",std::process::id()));let _=fs::remove_dir_all(&dir);fs::create_dir_all(&dir).unwrap();let rotated=dir.join("manager-1.jsonl");fs::write(&rotated,"{\"ts_ms\":1,\"action\":\"sync\",\"result\":\"ok\",\"error_code\":\"\"}\n").unwrap();let spool=spool_dir_in(&dir);fs::create_dir_all(&spool).unwrap();for i in 0..MAX_SPOOL_ITEMS { fs::write(spool.join(format!("full-{i}.json")),"{}").unwrap(); }assert!(spool_active_log_in(&dir,2).unwrap().is_none());assert!(rotated.exists());fs::remove_file(spool.join("full-0.json")).unwrap();spool_active_log_in(&dir,3).unwrap();assert!(!rotated.exists());assert_eq!(spool_files(&spool).unwrap().len(),MAX_SPOOL_ITEMS);let _=fs::remove_dir_all(dir); }
    #[test] fn active_log_is_never_spooled_or_rewritten() { let dir=std::env::temp_dir().join(format!("supra-manager-active-{}",std::process::id()));let _=fs::remove_dir_all(&dir);fs::create_dir_all(&dir).unwrap();let active=diagnostics::active_log_path_in(&dir);let raw="{\"ts_ms\":1,\"action\":\"sync\",\"result\":\"ok\",\"error_code\":\"\"}\n";fs::write(&active,raw).unwrap();spool_active_log_in(&dir,2).unwrap();assert_eq!(fs::read_to_string(&active).unwrap(),raw);assert!(spool_files(&spool_dir_in(&dir)).unwrap().is_empty());let _=fs::remove_dir_all(dir); }
    #[cfg(feature="test-endpoint")]
    #[test] fn terminal_receipt_refills_retained_rotated_backlog() {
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
}
