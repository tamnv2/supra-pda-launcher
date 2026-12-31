//! Fail-closed Manager diagnostics spool. Network delivery remains disabled until Manager has its own proven identity.
use crate::diagnostics;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const SPOOL_DIR: &str = "upload-spool";
const MAX_SPOOL_ITEMS: usize = 20;
const MAX_SPOOL_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const MAX_EVENTS_PER_BUNDLE: usize = 180;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub fn spool_dir_in(log_dir: &Path) -> PathBuf {
    log_dir.join(SPOOL_DIR)
}

fn hash(value: &[u8]) -> String {
    format!("{:x}", Sha256::digest(value))
}

fn spool_files(dir: &Path) -> Result<Vec<(PathBuf, u64)>, String> {
    let entries = fs::read_dir(dir).map_err(|e| e.to_string())?;
    Ok(entries
        .flatten()
        .filter_map(|entry| {
            if !entry.file_type().ok()?.is_file() || entry.path().extension()?.to_str()? != "json" {
                return None;
            }
            let path = entry.path();
            let created_at_ms = fs::read_to_string(&path)
                .ok()
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                .and_then(|item| item.get("created_at_ms").and_then(Value::as_u64))
                .unwrap_or(0);
            Some((path, created_at_ms))
        })
        .collect())
}

fn prune(dir: &Path, now_ms: u64) -> Result<(), String> {
    let mut files = spool_files(dir)?;
    for (path, created_at_ms) in &files {
        if now_ms.saturating_sub(*created_at_ms) > MAX_SPOOL_AGE_MS {
            fs::remove_file(path).map_err(|e| e.to_string())?;
        }
    }
    files.retain(|(_, created_at_ms)| now_ms.saturating_sub(*created_at_ms) <= MAX_SPOOL_AGE_MS);
    files.sort_by_key(|(_, created_at_ms)| *created_at_ms);
    while files.len() >= MAX_SPOOL_ITEMS {
        let (path, _) = files.remove(0);
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn sanitized_events(raw: &str) -> Vec<Value> {
    raw.lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .rev()
        .take(MAX_EVENTS_PER_BUNDLE)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|value| json!({
            "ts_ms": value.get("ts_ms").and_then(Value::as_u64).unwrap_or(0),
            "action": diagnostics::sanitize_field(value.get("action").and_then(Value::as_str).unwrap_or(""), 64),
            "result": diagnostics::sanitize_field(value.get("result").and_then(Value::as_str).unwrap_or(""), 32),
            "error_code": diagnostics::sanitize_field(value.get("error_code").and_then(Value::as_str).unwrap_or(""), 80),
        }))
        .collect()
}

/// Atomically snapshot the active sanitized log for a future authenticated sender.
pub fn spool_active_log_in(log_dir: &Path, now_ms: u64) -> Result<Option<PathBuf>, String> {
    let Ok(raw) = fs::read_to_string(diagnostics::active_log_path_in(log_dir)) else {
        return Ok(None);
    };
    let events = sanitized_events(&raw);
    if events.is_empty() {
        return Ok(None);
    }

    let payload = json!({ "client_kind": "PDA_MANAGER", "events": events });
    let content_sha256 = hash(payload.to_string().as_bytes());
    let bundle_id = hash(format!("pda_manager|{content_sha256}").as_bytes());
    // This is the generic Worker v2 envelope shape. It remains on disk until Manager
    // has a separately authenticated Firebase-ID-token lifecycle.
    let body = json!({
        "source": "ANDROID",
        "severity": "INFO",
        "reason": "pda_manager_diagnostics",
        "bundle_id": bundle_id,
        "content_sha256": content_sha256,
        "receipt_capabilities": ["archive_receipt_v2"],
        "payload": payload,
    });

    let dir = spool_dir_in(log_dir);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    prune(&dir, now_ms)?;
    let dest = dir.join(format!("{bundle_id}.json"));
    if dest.exists() {
        return Ok(Some(dest));
    }

    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp = dir.join(format!(".{bundle_id}.{now_ms}.{sequence}.tmp"));
    let record = json!({
        "created_at_ms": now_ms,
        "body": body,
        "bundle_id": bundle_id,
        "content_sha256": content_sha256,
        "attempts": 0,
    });
    let mut file = OpenOptions::new().write(true).create_new(true).open(&temp).map_err(|e| e.to_string())?;
    file.write_all(record.to_string().as_bytes()).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    drop(file);
    if let Err(error) = fs::rename(&temp, &dest) {
        let _ = fs::remove_file(&temp);
        if dest.exists() {
            return Ok(Some(dest));
        }
        return Err(error.to_string());
    }
    Ok(Some(dest))
}

/// Sender intentionally disabled: no Manager Firebase identity/token lifecycle exists yet.
pub fn drain_spool_in(_log_dir: &Path) -> usize {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spools_bounded_v2_compatible_body_without_network_delivery() {
        let dir = std::env::temp_dir().join(format!("supra-manager-spool-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let override_dir = diagnostics::override_thread_log_dir(dir.clone());
        diagnostics::record("sync", "ok", "", Some(200), 1, "");
        drop(override_dir);

        let spool = spool_dir_in(&dir);
        let path = spool_files(&spool).unwrap().pop().unwrap().0;
        let item: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let body = item.get("body").unwrap();
        let payload = body.get("payload").unwrap();
        assert_eq!(body.get("receipt_capabilities").unwrap(), &json!(["archive_receipt_v2"]));
        let expected_hash = hash(payload.to_string().as_bytes());
        assert_eq!(body.get("content_sha256").and_then(Value::as_str), Some(expected_hash.as_str()));
        assert_eq!(body.get("content_sha256"), item.get("content_sha256"));
        assert_eq!(body.get("bundle_id"), item.get("bundle_id"));
        assert_eq!(payload.get("events").and_then(Value::as_array).unwrap().len(), 1);
        assert_eq!(drain_spool_in(&dir), 0);

        for index in 0..MAX_SPOOL_ITEMS {
            fs::write(spool.join(format!("old-{index}.json")), json!({ "created_at_ms": 0 }).to_string()).unwrap();
        }
        spool_active_log_in(&dir, MAX_SPOOL_AGE_MS + 2).unwrap();
        assert!(spool_files(&spool).unwrap().len() <= MAX_SPOOL_ITEMS);
        let _ = fs::remove_dir_all(&dir);
    }
}
