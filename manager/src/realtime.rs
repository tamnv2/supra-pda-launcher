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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action { Idle, HttpSync, Sweep }

#[derive(Debug)]
pub struct SyncPlanner { ws_live: bool, next_http: u64, backoff: u64, hint_at: Option<u64>, next_sweep: u64, offline: bool }
impl SyncPlanner {
    pub fn new(now: u64) -> Self { Self { ws_live: false, next_http: now, backoff: FALLBACK_BASE_MS, hint_at: None, next_sweep: now + SWEEP_INTERVAL_MS, offline: false } }
    pub fn ws_live(&self) -> bool { self.ws_live }
    pub fn ws_connected(&mut self, now: u64) {
        self.ws_live = true; self.backoff = FALLBACK_BASE_MS; self.offline = false;
        self.next_http = now; // one catch-up sync after (re)connecting, then only hints
        self.next_sweep = now + SWEEP_INTERVAL_MS;
    }
    pub fn ws_lost(&mut self, now: u64) { self.ws_live = false; self.backoff = FALLBACK_BASE_MS; self.next_http = now + FALLBACK_BASE_MS; }
    /// A one-way `{"type":"changed"}` hint: trigger a single debounced delta sync.
    pub fn on_hint(&mut self, now: u64) { if self.hint_at.is_none() { self.hint_at = Some(now + HINT_DEBOUNCE_MS); } }
    pub fn http_result(&mut self, now: u64, ok: bool, changed: bool) {
        if self.ws_live {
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
        if let Some(t) = self.hint_at { if now >= t && self.ws_live { self.hint_at = None; return Action::HttpSync; } }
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
}
