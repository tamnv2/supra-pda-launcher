//! PDA V2 §07/§09 — WebSocket-first sync planning with HTTP fallback, and the
//! Manager-driven presence sweep (every 60 s, no extra HTTP polling while the socket is live).
//! Pure state machines with injected millisecond clocks; no sockets here.
use std::collections::HashMap;

pub const SWEEP_INTERVAL_MS: u64 = 60_000;
pub const DISCONNECT_GRACE_MS: u64 = 20_000; // spec: grace 15–20 s
pub const ZOMBIE_MS: u64 = 120_000; // spec: zombie socket 90–120 s
pub const HINT_DEBOUNCE_MS: u64 = 1_000;
pub const WS_RECONCILE_MS: u64 = 600_000; // safety net while the socket is healthy
pub const FALLBACK_BASE_MS: u64 = 15_000;
pub const FALLBACK_MAX_MS: u64 = 300_000;
pub const OFFLINE_MAX_MS: u64 = 600_000; // spec: offline 5–10 min
pub const SCREEN_OFFLINE_MS: i64 = 300_000; // 1A/2A/3A: 300s screen-off expiry

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScreenPresence {
    pub interactive: bool,
    pub last_active_at: i64,
    pub off_since_at: Option<i64>,
    pub offline_at: Option<i64>,
    /// local_now_ms - server_now_ms captured when received, so local expiry uses server anchor safely.
    pub local_offset_ms: i64,
    pub seq: u64,
    pub session_id: String,
}

impl ScreenPresence {
    pub fn from_wire(v: &serde_json::Value, local_now_ms: i64) -> Option<Self> {
        if v.get("supported").and_then(serde_json::Value::as_bool) != Some(true) {
            return None;
        }
        let interactive = v.get("interactive").and_then(serde_json::Value::as_bool)?;
        let last_active_at = v.get("last_active_at").and_then(serde_json::Value::as_i64).unwrap_or(0);
        let off_since_at = v.get("off_since_at").and_then(serde_json::Value::as_i64).filter(|&t| t > 0);
        let offline_at = v.get("offline_at").and_then(serde_json::Value::as_i64).filter(|&t| t > 0);
        let server_now = v.get("server_now_ms").and_then(serde_json::Value::as_i64).unwrap_or(local_now_ms);
        let seq = v.get("seq").and_then(serde_json::Value::as_u64).unwrap_or(0);
        let session_id = v.get("session_id").and_then(serde_json::Value::as_str).unwrap_or("").to_owned();
        Some(Self {
            interactive,
            last_active_at,
            off_since_at,
            offline_at,
            local_offset_ms: local_now_ms.saturating_sub(server_now),
            seq,
            session_id,
        })
    }

    pub fn estimated_server_now(&self, local_now_ms: i64) -> i64 {
        local_now_ms.saturating_sub(self.local_offset_ms)
    }

    pub fn is_online_at(&self, local_now_ms: i64) -> bool {
        let s_now = self.estimated_server_now(local_now_ms);
        if self.interactive {
            self.last_active_at > 0 && s_now < self.last_active_at.saturating_add(SCREEN_OFFLINE_MS)
        } else {
            self.off_since_at.is_some()
                && self.offline_at.is_some_and(|dl| s_now < dl)
        }
    }

    pub fn local_expiry_ms(&self) -> Option<i64> {
        let server_dl = if self.interactive {
            (self.last_active_at > 0).then(|| self.last_active_at.saturating_add(SCREEN_OFFLINE_MS))
        } else {
            self.offline_at
        }?;
        Some(server_dl.saturating_add(self.local_offset_ms))
    }
}

#[derive(Default, Debug)]
pub struct ScreenPresenceTracker {
    map: HashMap<String, ScreenPresence>,
}

impl ScreenPresenceTracker {
    pub fn get(&self, key: &str) -> Option<&ScreenPresence> {
        self.map.get(key)
    }

    pub fn apply(&mut self, key: &str, incoming: ScreenPresence) -> bool {
        if let Some(prev) = self.map.get(key) {
            if !prev.session_id.is_empty() && prev.session_id == incoming.session_id {
                if incoming.seq < prev.seq {
                    return false;
                }
                if incoming.seq == prev.seq
                    && incoming.last_active_at <= prev.last_active_at
                    && incoming.interactive == prev.interactive
                {
                    return false;
                }
            }
        }
        self.map.insert(key.to_owned(), incoming);
        true
    }

    pub fn remove(&mut self, key: &str) {
        self.map.remove(key);
    }

    pub fn clear(&mut self) {
        self.map.clear();
    }

    pub fn snapshot(&self) -> std::collections::BTreeMap<String, ScreenPresence> {
        self.map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action { Idle, HttpSync, Sweep }

const HINT_BACKOFF_BASE_MS: u64 = 5_000;
const HINT_BACKOFF_MAX_MS: u64 = 60_000;

#[derive(Debug)]
pub struct SyncPlanner {
    ws_live: bool,
    next_http: u64,
    backoff: u64,
    hint_at: Option<u64>,
    hint_failures: u32,
    hint_backoff_until: u64,
    next_sweep: u64,
    offline: bool,
}
impl SyncPlanner {
    pub fn new(now: u64) -> Self {
        Self {
            ws_live: false,
            next_http: now,
            backoff: FALLBACK_BASE_MS,
            hint_at: None,
            hint_failures: 0,
            hint_backoff_until: 0,
            next_sweep: now + SWEEP_INTERVAL_MS,
            offline: false,
        }
    }
    pub fn ws_live(&self) -> bool { self.ws_live }
    pub fn ws_connected(&mut self, now: u64) {
        self.ws_live = true;
        self.backoff = FALLBACK_BASE_MS;
        self.offline = false;
        self.hint_failures = 0;
        self.hint_backoff_until = 0;
        self.next_http = now; // one catch-up sync after (re)connecting, then only hints
        self.next_sweep = now + SWEEP_INTERVAL_MS;
    }
    pub fn ws_lost(&mut self, now: u64) {
        self.ws_live = false;
        self.backoff = FALLBACK_BASE_MS;
        self.hint_failures = 0;
        self.hint_backoff_until = 0;
        self.next_http = now + FALLBACK_BASE_MS;
    }
    /// A one-way `{"type":"changed"}` hint: trigger a single debounced delta sync.
    /// When recent HTTP syncs failed (e.g. HTTP 500), coalesce hints behind bounded backoff.
    pub fn on_hint(&mut self, now: u64) {
        let earliest = (now + HINT_DEBOUNCE_MS).max(self.hint_backoff_until);
        match self.hint_at {
            None => self.hint_at = Some(earliest),
            Some(existing) if existing < self.hint_backoff_until => self.hint_at = Some(self.hint_backoff_until),
            Some(_) => {}
        }
    }
    fn jittered_hint_delay(failures: u32, now: u64) -> u64 {
        let shift = failures.saturating_sub(1).min(4);
        let base = HINT_BACKOFF_BASE_MS.saturating_mul(1u64 << shift).min(HINT_BACKOFF_MAX_MS);
        // Bounded deterministic jitter (±20%) derived from current time + failure count so retries spread out.
        let spread = base / 5;
        let hash = now.wrapping_mul(6364136223846793005).wrapping_add(u64::from(failures).wrapping_mul(1442695040888963407));
        let offset = if spread == 0 { 0 } else { hash % (spread * 2 + 1) };
        base.saturating_sub(spread).saturating_add(offset).clamp(HINT_BACKOFF_BASE_MS / 2, HINT_BACKOFF_MAX_MS)
    }
    pub fn http_result(&mut self, now: u64, ok: bool, changed: bool) {
        if self.ws_live {
            if ok {
                self.hint_failures = 0;
                self.hint_backoff_until = 0;
                self.offline = false;
            } else {
                self.offline = true;
                self.hint_failures = self.hint_failures.saturating_add(1).min(10);
                let delay = Self::jittered_hint_delay(self.hint_failures, now);
                self.hint_backoff_until = self.hint_backoff_until.max(now.saturating_add(delay));
                if let Some(t) = self.hint_at {
                    if t < self.hint_backoff_until {
                        self.hint_at = Some(self.hint_backoff_until);
                    }
                }
            }
            self.next_http = now + WS_RECONCILE_MS;
            return;
        }
        if !ok { self.offline = true; self.backoff = (self.backoff * 2).min(OFFLINE_MAX_MS); }
        else {
            self.offline = false;
            self.backoff = if changed { FALLBACK_BASE_MS } else { (self.backoff * 2).min(FALLBACK_MAX_MS) };
        }
        self.next_http = now + self.backoff;
    }
    pub fn next_action(&mut self, now: u64) -> Action {
        if self.ws_live && now >= self.next_sweep { self.next_sweep = now + SWEEP_INTERVAL_MS; return Action::Sweep; }
        if let Some(t) = self.hint_at {
            if now >= t && now >= self.hint_backoff_until && self.ws_live {
                self.hint_at = None;
                return Action::HttpSync;
            }
        }
        if now >= self.next_http { return Action::HttpSync; }
        Action::Idle
    }
    /// Without a live socket the backend sync already runs its own sweep; a dedicated call would be redundant.
    pub fn needs_separate_sweep(&self) -> bool { self.ws_live }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence { Online, Grace, Offline }
#[derive(Debug)]
struct Entry { presence: Presence, generation: u64, last_contact: u64, grace_since: u64 }
#[derive(Default, Debug)]
pub struct PresenceTracker { map: HashMap<String, Entry> }
impl PresenceTracker {
    pub fn get(&self, key: &str) -> Presence { self.map.get(key).map_or(Presence::Offline, |e| e.presence) }
    /// Any message/ping from the device socket. Older generations are stale sockets and are ignored.
    pub fn contact(&mut self, key: &str, generation: u64, now: u64) {
        let e = self.map.entry(key.to_owned()).or_insert(Entry { presence: Presence::Offline, generation: 0, last_contact: 0, grace_since: 0 });
        if generation < e.generation { return; }
        e.generation = generation; e.last_contact = now; e.presence = Presence::Online;
    }
    pub fn disconnecting(&mut self, key: &str, generation: u64, now: u64) {
        let Some(e) = self.map.get_mut(key) else { return };
        if generation < e.generation || e.presence != Presence::Online { return; }
        e.generation = generation; e.presence = Presence::Grace; e.grace_since = now;
    }
    /// Authoritative presence update from HTTP sync without being blocked by a
    /// previous WebSocket generation number.
    pub fn sync_online(&mut self, key: &str, online: bool, generation: Option<u64>, now: u64) {
        let e = self.map.entry(key.to_owned()).or_insert(Entry { presence: Presence::Offline, generation: 0, last_contact: 0, grace_since: 0 });
        if let Some(g) = generation {
            if g > e.generation { e.generation = g; }
        }
        if online {
            e.last_contact = now;
            e.presence = Presence::Online;
        } else {
            e.presence = Presence::Offline;
        }
    }
    pub fn remove(&mut self, key: &str) {
        self.map.remove(key);
    }
    /// Manager-driven sweep: expire grace periods from `device_disconnecting`.
    /// Online sockets are swept server-side via DO `sweep`, never expired locally at 120s.
    pub fn sweep(&mut self, now: u64) -> Vec<String> {
        let mut out = Vec::new();
        for (k, e) in self.map.iter_mut() {
            let expired = match e.presence {
                Presence::Grace => now.saturating_sub(e.grace_since) >= DISCONNECT_GRACE_MS,
                Presence::Online | Presence::Offline => false,
            };
            if expired { e.presence = Presence::Offline; out.push(k.clone()); }
        }
        out.sort(); out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn ws_live_means_no_periodic_http_polling_only_hints_and_reconcile() {
        let mut p = SyncPlanner::new(0); p.ws_connected(0);
        assert_eq!(p.next_action(0), Action::HttpSync); p.http_result(0, true, true); // catch-up
        for t in (1_000..SWEEP_INTERVAL_MS).step_by(1_000) { assert_eq!(p.next_action(t), Action::Idle, "t={t}"); }
        p.on_hint(10_000); assert_eq!(p.next_action(10_500), Action::Idle); assert_eq!(p.next_action(11_000), Action::HttpSync);
        p.on_hint(11_000); p.on_hint(11_100); assert_eq!(p.next_action(12_000), Action::HttpSync); assert_eq!(p.next_action(12_001), Action::Idle, "hints coalesce");
    }
    #[test] fn sweep_fires_every_60s_only_while_socket_is_live() {
        let mut p = SyncPlanner::new(0); p.ws_connected(0); p.next_action(0); p.http_result(0, true, false);
        assert_eq!(p.next_action(59_999), Action::Idle); assert_eq!(p.next_action(60_000), Action::Sweep);
        assert_eq!(p.next_action(60_001), Action::Idle); assert_eq!(p.next_action(120_000), Action::Sweep);
        p.ws_lost(130_000); assert!(!p.needs_separate_sweep());
        for t in [150_000, 180_000, 190_000] { assert_ne!(p.next_action(t), Action::Sweep); }
    }
    #[test] fn http_fallback_backs_off_and_resets_on_change() {
        let mut p = SyncPlanner::new(0); p.ws_lost(0);
        assert_eq!(p.next_action(FALLBACK_BASE_MS), Action::HttpSync);
        let mut now = FALLBACK_BASE_MS; let mut last = FALLBACK_BASE_MS;
        for _ in 0..8 { p.http_result(now, true, false); let gap = p.next_http - now; assert!(gap >= last.min(FALLBACK_MAX_MS) && gap <= FALLBACK_MAX_MS); last = gap; now = p.next_http; }
        assert_eq!(last, FALLBACK_MAX_MS);
        p.http_result(now, true, true); assert_eq!(p.next_http - now, FALLBACK_BASE_MS);
        for _ in 0..10 { p.http_result(now, false, false); }
        assert_eq!(p.next_http - now, OFFLINE_MAX_MS);
    }
    #[test] fn reconnect_returns_to_ws_first_with_one_catch_up_sync() {
        let mut p = SyncPlanner::new(0); p.ws_lost(0); p.http_result(15_000, true, false);
        p.ws_connected(100_000); assert_eq!(p.next_action(100_000), Action::HttpSync);
        p.http_result(100_000, true, true); assert_eq!(p.next_action(150_000), Action::Idle);
    }
    #[test] fn disconnect_event_starts_grace_then_goes_offline_on_sweep() {
        let mut t = PresenceTracker::default(); t.contact("d", 1, 0); assert_eq!(t.get("d"), Presence::Online);
        t.disconnecting("d", 1, 1_000); assert_eq!(t.get("d"), Presence::Grace);
        assert!(t.sweep(20_999).is_empty()); assert_eq!(t.sweep(21_000), ["d"]); assert_eq!(t.get("d"), Presence::Offline);
    }
    #[test] fn reconnect_within_grace_and_stale_generations_are_handled() {
        let mut t = PresenceTracker::default(); t.contact("d", 1, 0); t.disconnecting("d", 1, 100);
        t.contact("d", 2, 5_000); assert_eq!(t.get("d"), Presence::Online); assert!(t.sweep(30_000).is_empty());
        t.disconnecting("d", 1, 31_000); assert_eq!(t.get("d"), Presence::Online, "late close of an older socket is ignored");
        t.contact("d", 1, 32_000); assert_eq!(t.get("d"), Presence::Online);
    }
    #[test] fn online_does_not_auto_expire_on_client_sweep_and_http_sync_updates_presence() {
        let mut t = PresenceTracker::default(); t.contact("d", 5, 0);
        assert!(t.sweep(120_000).is_empty(), "Online must not auto-expire at 120s client-side");
        assert!(t.sweep(600_000).is_empty());
        assert_eq!(t.get("d"), Presence::Online);
        t.sync_online("d", false, None, 601_000);
        assert_eq!(t.get("d"), Presence::Offline, "HTTP sync false must update even with higher WS generation");
        t.sync_online("d", true, Some(1), 602_000);
        assert_eq!(t.get("d"), Presence::Online);
        t.remove("d");
        assert_eq!(t.get("d"), Presence::Offline);
        assert_eq!(t.get("unknown"), Presence::Offline);
    }
    #[test] fn screen_presence_299s_300s_local_expiry_and_order_guards() {
        let mut st = ScreenPresenceTracker::default();
        let on_wire = serde_json::json!({
            "supported": true, "interactive": true, "last_active_at": 1_000_000,
            "off_since_at": null, "offline_at": 1_300_000, "server_now_ms": 1_000_000,
            "seq": 2, "session_id": "s1"
        });
        let sp_on = ScreenPresence::from_wire(&on_wire, 1_005_000).unwrap();
        assert!(st.apply("k1", sp_on));
        assert!(st.get("k1").unwrap().is_online_at(1_005_000));
        // Stale seq=1 ignored
        let stale_off = serde_json::json!({
            "supported": true, "interactive": false, "last_active_at": 900_000,
            "off_since_at": 950_000, "offline_at": 1_250_000, "server_now_ms": 1_000_000,
            "seq": 1, "session_id": "s1"
        });
        assert!(!st.apply("k1", ScreenPresence::from_wire(&stale_off, 1_005_000).unwrap()));
        // Screen OFF at server t=1_010_000 -> offline_at=1_310_000 (local offset +5000 -> local deadline 1_315_000)
        let off_wire = serde_json::json!({
            "supported": true, "interactive": false, "last_active_at": 1_000_000,
            "off_since_at": 1_010_000, "offline_at": 1_310_000, "server_now_ms": 1_010_000,
            "seq": 3, "session_id": "s1"
        });
        assert!(st.apply("k1", ScreenPresence::from_wire(&off_wire, 1_015_000).unwrap()));
        assert!(st.get("k1").unwrap().is_online_at(1_314_999), "299.999s after OFF must stay Online");
        assert!(!st.get("k1").unwrap().is_online_at(1_315_000), "300s after OFF must expire Offline locally");
        assert_eq!(st.get("k1").unwrap().local_expiry_ms(), Some(1_315_000));
    }
    #[test] fn pack5_a5_ws_hint_http_failure_backs_off_with_jitter_and_resets_on_ok() {
        let mut p = SyncPlanner::new(0);
        p.ws_connected(0);
        assert_eq!(p.next_action(0), Action::HttpSync);
        p.http_result(0, true, false);
        // Healthy WS hint fires after exact 1s debounce (zero slowdown)
        p.on_hint(10_000);
        assert_eq!(p.next_action(10_999), Action::Idle);
        assert_eq!(p.next_action(11_000), Action::HttpSync);
        // Simulate HTTP 500 failure on hinted read sync -> bounded backoff (5s ±20% jitter -> >=4s) prevents hammering
        p.http_result(11_000, false, false);
        p.on_hint(11_100);
        assert_eq!(p.next_action(14_999), Action::Idle, "must wait at least 4s (5s - 20% jitter) after 1st WS-hint HTTP failure");
        let mut t = 15_000;
        while t < 17_500 && p.next_action(t) != Action::HttpSync { t += 100; }
        assert!(t >= 15_000 && t <= 17_100, "1st failure retry should fire in [4s, 6s] jitter window, got {}ms", t - 11_000);
        // Subsequent failures grow exponentially and cap in [48s, 60s]
        for _ in 0..6 {
            p.http_result(t, false, false);
            p.on_hint(t + 10);
            t += 100;
        }
        assert!(p.hint_backoff_until >= t + 47_000 && p.hint_backoff_until <= t + 60_500);
        // Recovery resets backoff immediately so healthy flow returns to 1s debounce
        let retry_at = p.hint_at.unwrap_or(p.hint_backoff_until).max(p.hint_backoff_until);
        let first = p.next_action(retry_at);
        let sync_act = if first == Action::Sweep { p.next_action(retry_at) } else { first };
        assert_eq!(sync_act, Action::HttpSync);
        p.http_result(retry_at, true, true);
        assert_eq!(p.hint_failures, 0);
        let ok_at = retry_at + 1_000;
        p.on_hint(ok_at);
        let next = p.next_action(ok_at + 1_000);
        let next_sync = if next == Action::Sweep { p.next_action(ok_at + 1_000) } else { next };
        assert_eq!(next_sync, Action::HttpSync);
    }
}
