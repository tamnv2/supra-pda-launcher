//! Manual Assets guard (backend commit 039a6118): `manual_asset_only`, tombstones (`delete_v1`),
//! `PENDING_REPAIR` for idle DAMAGED assets, multi-page drain (>100 rows) without duplicates or
//! resurrection of deleted serials, and no trust in the 0% battery placeholder.
use crate::v2_contract::measured_battery;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

pub const PAGE_SIZE: usize = 100;
pub const MAX_PAGES: usize = 1_000;

#[derive(Clone, Debug, PartialEq)]
pub struct Row { pub device_key: String, pub serial: String, pub rev: i64, pub manual_only: bool, pub lifecycle: String, pub condition: String, pub battery: Option<u8>, pub has_session: bool }

#[derive(Debug, PartialEq, Eq)]
pub enum DrainError { Fetch, CursorStuck, TooManyPages, Malformed }

/// One `sync` page as returned by the backend.
pub struct Page { pub devices: Vec<Value>, pub state_cursor: i64, pub more: bool }

#[derive(Default)]
pub struct Projection { live: BTreeMap<String, Row>, tombstone_by_key: HashMap<String, i64>, tombstone_by_serial: HashMap<String, i64> }

/// Idle DAMAGED assets (manual or enrolled) are `PENDING_REPAIR`, never `AVAILABLE`.
pub fn effective_lifecycle(lifecycle: &str, condition: &str, damaged: bool, has_session: bool) -> String {
    if (lifecycle == "AVAILABLE" || lifecycle == "PENDING_REPAIR") && !has_session && (damaged || condition == "DAMAGED") { return "PENDING_REPAIR".into(); }
    lifecycle.to_owned()
}
fn norm_serial(s: &str) -> String { s.trim().to_ascii_uppercase() }

impl Projection {
    pub fn rows(&self) -> Vec<&Row> { self.live.values().collect() }
    pub fn get(&self, key: &str) -> Option<&Row> { self.live.get(key) }
    pub fn len(&self) -> usize { self.live.len() }
    pub fn is_empty(&self) -> bool { self.live.is_empty() }

    /// Applies one device-row. Returns true when the projection changed.
    pub fn apply(&mut self, v: &Value) -> Result<bool, DrainError> {
        let key = v.get("device_key").and_then(Value::as_str).filter(|k| k.len() == 64).ok_or(DrainError::Malformed)?.to_owned();
        let rev = v.get("state_rev").and_then(Value::as_i64).filter(|r| *r >= 0).ok_or(DrainError::Malformed)?;
        if self.tombstone_by_key.get(&key).is_some_and(|t| *t >= rev) { return Ok(false); }
        if self.live.get(&key).is_some_and(|r| r.rev >= rev) { return Ok(false); } // duplicate / stale row
        if v.get("deleted").and_then(Value::as_bool) == Some(true) {
            if let Some(old) = self.live.remove(&key) { if !old.serial.is_empty() { self.tombstone_by_serial.insert(old.serial, rev); } }
            self.tombstone_by_key.insert(key, rev);
            return Ok(true);
        }
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
        let serial = norm_serial(&s("serial"));
        // A deleted serial stays dead unless the backend re-issues it with a strictly newer revision.
        if !serial.is_empty() && self.tombstone_by_serial.get(&serial).is_some_and(|t| *t >= rev) { return Ok(false); }
        let manual_only = v.get("manual_asset_only").and_then(Value::as_bool) == Some(true);
        let has_session = !s("session").is_empty();
        let damaged = v.get("damaged").and_then(Value::as_bool).unwrap_or(false);
        let condition = s("condition_state");
        let row = Row { device_key: key.clone(), serial: serial.clone(), rev, manual_only, lifecycle: effective_lifecycle(&s("lifecycle"), &condition, damaged, has_session), condition, battery: if manual_only { None } else { measured_battery(v) }, has_session };
        if !serial.is_empty() {
            // One row per serial: an enrolled device supersedes its manual placeholder, never the reverse.
            let dup = self.live.values().find(|r| r.serial == serial && r.device_key != key).map(|r| (r.device_key.clone(), r.manual_only, r.rev));
            if let Some((other, other_manual, other_rev)) = dup {
                if manual_only && !other_manual { return Ok(false); }
                if !manual_only && other_manual { self.live.remove(&other); }
                else if other_rev >= rev { return Ok(false); }
                else { self.live.remove(&other); }
            }
        }
        self.live.insert(key, row);
        Ok(true)
    }
    /// Drains every page after `cursor`; guards against a stuck cursor and unbounded loops.
    pub fn drain(&mut self, mut cursor: i64, mut fetch: impl FnMut(i64) -> Result<Page, DrainError>) -> Result<i64, DrainError> {
        for _ in 0..MAX_PAGES {
            let page = fetch(cursor)?;
            if page.devices.len() > PAGE_SIZE || page.state_cursor < cursor { return Err(DrainError::Malformed); }
            for d in &page.devices { self.apply(d)?; }
            let full = page.more || page.devices.len() == PAGE_SIZE;
            if !full { return Ok(page.state_cursor); }
            if page.state_cursor <= cursor { return Err(DrainError::CursorStuck); }
            cursor = page.state_cursor;
        }
        Err(DrainError::TooManyPages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn key(n: usize) -> String { format!("{n:064x}") }
    fn manual(n: usize, rev: i64, damaged: bool) -> Value {
        json!({"device_key": key(n), "state_rev": rev, "serial": format!("sn{n}"), "manual_asset_only": true, "lifecycle": if damaged {"PENDING_REPAIR"} else {"AVAILABLE"}, "damaged": damaged, "condition_state": if damaged {"DAMAGED"} else {"INTACT"}, "session": "", "telemetry_v1": {"battery_pct": 0, "battery_at": 0, "contact_at": 0}})
    }
    fn tomb(n: usize, rev: i64) -> Value { json!({"device_key": key(n), "state_rev": rev, "deleted": true}) }

    #[test] fn manual_rows_keep_flag_and_never_report_placeholder_battery() {
        let mut p = Projection::default(); assert!(p.apply(&manual(1, 1, false)).unwrap());
        let r = p.get(&key(1)).unwrap(); assert!(r.manual_only); assert_eq!(r.battery, None); assert_eq!(r.lifecycle, "AVAILABLE");
    }
    #[test] fn idle_damaged_is_pending_repair_but_borrowed_damaged_is_not_rewritten() {
        assert_eq!(effective_lifecycle("AVAILABLE", "DAMAGED", true, false), "PENDING_REPAIR");
        assert_eq!(effective_lifecycle("AVAILABLE", "DAMAGED", false, false), "PENDING_REPAIR");
        assert_eq!(effective_lifecycle("BORROWED", "DAMAGED", true, true), "BORROWED");
        assert_eq!(effective_lifecycle("AVAILABLE", "SCREEN_BROKEN", false, false), "AVAILABLE");
        let mut p = Projection::default(); p.apply(&manual(2, 1, true)).unwrap(); assert_eq!(p.get(&key(2)).unwrap().lifecycle, "PENDING_REPAIR");
    }
    #[test] fn tombstone_removes_row_and_stale_replay_cannot_resurrect_it() {
        let mut p = Projection::default(); p.apply(&manual(1, 5, false)).unwrap();
        assert!(p.apply(&tomb(1, 9)).unwrap()); assert!(p.get(&key(1)).is_none());
        assert!(!p.apply(&manual(1, 5, false)).unwrap()); assert!(!p.apply(&manual(1, 9, false)).unwrap()); assert!(p.is_empty());
        assert!(p.apply(&manual(1, 10, false)).unwrap(), "strictly newer revision is a legitimate re-add");
    }
    #[test] fn deleted_serial_stays_dead_under_a_new_key_with_older_revision() {
        let mut p = Projection::default(); p.apply(&manual(1, 5, false)).unwrap(); p.apply(&tomb(1, 9)).unwrap();
        let mut again = manual(2, 7, false); again["serial"] = json!("SN1");
        assert!(!p.apply(&again).unwrap()); assert!(p.is_empty());
    }
    #[test] fn duplicate_rows_and_enrolled_device_supersede_manual_placeholder() {
        let mut p = Projection::default(); p.apply(&manual(1, 1, false)).unwrap(); assert!(!p.apply(&manual(1, 1, false)).unwrap());
        let real = json!({"device_key": key(7), "state_rev": 4, "serial": "SN1", "lifecycle": "AVAILABLE", "session": "", "telemetry_v1": {"battery_pct": 63, "battery_at": 10, "contact_at": 10}});
        assert!(p.apply(&real).unwrap()); assert_eq!(p.len(), 1); assert_eq!(p.get(&key(7)).unwrap().battery, Some(63));
        assert!(!p.apply(&manual(1, 8, false)).unwrap(), "manual placeholder cannot displace an enrolled device");
    }
    fn pages(total: usize, tombs: &[(usize, i64)]) -> impl FnMut(i64) -> Result<Page, DrainError> {
        let mut all: Vec<Value> = (1..=total).map(|n| manual(n, n as i64, false)).collect();
        for (n, rev) in tombs { all.push(tomb(*n, *rev)); }
        all.sort_by_key(|v| v["state_rev"].as_i64().unwrap());
        move |cursor| {
            let rows: Vec<Value> = all.iter().filter(|v| v["state_rev"].as_i64().unwrap() > cursor).take(PAGE_SIZE).cloned().collect();
            let more = rows.len() == PAGE_SIZE;
            let next = rows.last().map_or(cursor, |v| v["state_rev"].as_i64().unwrap());
            Ok(Page { devices: rows, state_cursor: next, more })
        }
    }
    #[test] fn drain_over_100_rows_has_no_duplicates_and_honours_late_tombstones() {
        let mut p = Projection::default();
        let end = p.drain(0, pages(250, &[(3, 300), (120, 301), (250, 302)])).unwrap();
        assert_eq!(end, 302); assert_eq!(p.len(), 247);
        for gone in [3, 120, 250] { assert!(p.get(&key(gone)).is_none()); }
        let serials: std::collections::HashSet<_> = p.rows().iter().map(|r| r.serial.clone()).collect(); assert_eq!(serials.len(), p.len());
        assert!(p.rows().iter().all(|r| r.manual_only && r.battery.is_none()));
    }
    #[test] fn drain_exact_page_boundary_terminates_and_stuck_cursor_is_an_error() {
        let mut p = Projection::default(); assert_eq!(p.drain(0, pages(200, &[])).unwrap(), 200); assert_eq!(p.len(), 200);
        let mut q = Projection::default();
        let r = q.drain(5, |c| Ok(Page { devices: (0..100).map(|i| manual(i + 1, 1, false)).collect(), state_cursor: c, more: true }));
        assert_eq!(r, Err(DrainError::CursorStuck));
        assert_eq!(Projection::default().drain(0, |_| Err(DrainError::Fetch)), Err(DrainError::Fetch));
        assert_eq!(Projection::default().drain(10, |_| Ok(Page { devices: vec![], state_cursor: 3, more: false })), Err(DrainError::Malformed));
    }
    #[test] fn malformed_rows_are_rejected() {
        let mut p = Projection::default();
        assert_eq!(p.apply(&json!({"device_key":"short","state_rev":1})), Err(DrainError::Malformed));
        assert_eq!(p.apply(&json!({"device_key":key(1)})), Err(DrainError::Malformed));
    }
}
