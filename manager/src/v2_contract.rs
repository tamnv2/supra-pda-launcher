//! PDA V2 Contract (Backend B2): command lifecycle, condition/status models, battery revisions,
//! manager WebSocket events and the V2 command client. Pure data + an `Api` seam, no I/O.
use serde_json::{json, Value};
use std::collections::HashMap;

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
        _ => ManagerEvent::Unknown,
    }
}

// ---------- Client lệnh V2 ----------
#[derive(Debug, PartialEq, Eq)]
pub enum ApiError { Transport, Rejected(String), Invalid(&'static str), Locked }
pub trait Api {
    fn call(&self, op: &str, body: Value) -> Result<Value, ApiError>;
    fn auth_call(&self, op: &str, body: Value) -> Result<Value, ApiError> {
        self.call(op, body)
    }
}
impl Api for crate::relay::RelayClient {
    fn call(&self, op: &str, body: Value) -> Result<Value, ApiError> {
        crate::relay::RelayClient::call(self, op, body).map_err(|e| match e { crate::relay::RelayError::Transport => ApiError::Transport, other => ApiError::Rejected(format!("{other:?}")) })
    }
    fn auth_call(&self, op: &str, body: Value) -> Result<Value, ApiError> {
        crate::relay::RelayClient::auth_action(self, op, body).map_err(|e| match e { crate::relay::RelayError::Transport => ApiError::Transport, other => ApiError::Rejected(format!("{other:?}")) })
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
}
