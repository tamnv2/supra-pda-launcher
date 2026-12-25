//! PDA V2 §01 — Idle Lock state machine and unlock gate (pure, clock-injected).
//!
//! Security properties:
//! * Fail-closed: once locked the session stays locked until an `UnlockProof`
//!   exists. A proof can only be minted after a verifier returned success.
//! * No check-then-act bypass: a command is authorized with a `Permit` that
//!   carries the lock epoch; `Permit::commit` re-validates under the same mutex,
//!   so a lock that lands between authorization and dispatch cancels the send.
//! * While locked only read-only/continuation work is permitted. New relay
//!   mutations and background commands are refused. Already-started ADB Setup
//!   work may continue (spec: "khóa không dừng Setup ADB").
use std::sync::Mutex;

/// Idle thresholds: disabled (`Off`) or custom integer minutes `1..=1440`.
pub const IDLE_MIN_MINUTES: u32 = 1;
pub const IDLE_MAX_MINUTES: u32 = 1440;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdlePolicy { Off, Minutes(u32) }
impl IdlePolicy {
    pub const MIN5: Self = Self::Minutes(5);
    pub const MIN10: Self = Self::Minutes(10);
    pub const MIN15: Self = Self::Minutes(15);
    pub const MIN30: Self = Self::Minutes(30);

    pub fn from_minutes(m: u32) -> Option<Self> {
        match m {
            0 => Some(Self::Off),
            IDLE_MIN_MINUTES..=IDLE_MAX_MINUTES => Some(Self::Minutes(m)),
            _ => None,
        }
    }
    pub fn threshold_ms(self) -> Option<u64> {
        match self {
            Self::Off => None,
            Self::Minutes(m) => Some(u64::from(m) * 60_000),
        }
    }
}
impl Default for IdlePolicy { fn default() -> Self { Self::MIN5 } }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockReason { Idle, Manual, MinimizedTooLong, SessionRevoked }
impl LockReason {
    pub fn audit_name(self) -> &'static str {
        match self { Self::Idle => "idle", Self::Manual => "manual", Self::MinimizedTooLong => "minimized", Self::SessionRevoked => "revoked" }
    }
}

/// What a caller wants to do while the gate may be locked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpClass {
    /// Starts a relay mutation / lệnh nền (lock, recall, notice, condition, ...).
    NewCommand,
    /// Passive read of already-local data.
    LocalRead,
    /// Continuation of an ADB Setup job that began before the lock.
    AdbContinuation,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Locked;

struct Inner {
    locked: bool,
    reason: Option<LockReason>,
    epoch: u64,
    policy: IdlePolicy,
    last_activity_ms: u64,
    long_tasks: u32,
    minimized_at_ms: Option<u64>,
}
pub struct SessionGate { inner: Mutex<Inner>, on_lock: Mutex<Option<Box<dyn Fn() + Send + Sync>>> }

/// Proof that a verifier accepted the unlock attempt. Not constructible outside this module.
pub struct UnlockProof(());

pub struct Permit { epoch: u64 }

impl SessionGate {
    pub fn new(policy: IdlePolicy, now_ms: u64) -> Self {
        Self { inner: Mutex::new(Inner { locked: false, reason: None, epoch: 0, policy, last_activity_ms: now_ms, long_tasks: 0, minimized_at_ms: None }), on_lock: Mutex::new(None) }
    }
    fn g(&self) -> std::sync::MutexGuard<'_, Inner> { self.inner.lock().unwrap_or_else(|e| e.into_inner()) }
    /// Hook run on every transition to locked (e.g. wipe in-memory fleet key).
    pub fn set_on_lock(&self, f: Box<dyn Fn() + Send + Sync>) { *self.on_lock.lock().unwrap_or_else(|e| e.into_inner()) = Some(f); }
    fn fire(&self) { if let Some(f) = self.on_lock.lock().unwrap_or_else(|e| e.into_inner()).as_ref() { f(); } }

    pub fn is_locked(&self) -> bool { self.g().locked }
    pub fn reason(&self) -> Option<LockReason> { self.g().reason }
    pub fn set_policy(&self, policy: IdlePolicy, now_ms: u64) { let mut i = self.g(); i.policy = policy; i.last_activity_ms = now_ms; }

    /// Real mouse/keyboard input. Ignored while locked: input on the overlay must never reset idle state.
    pub fn activity(&self, now_ms: u64) {
        let mut i = self.g();
        if !i.locked { i.last_activity_ms = now_ms; }
    }
    /// Long task start (Setup ADB, OTA...). While >0 the idle timer does not run.
    pub fn task_begin(&self) { let mut i = self.g(); i.long_tasks = i.long_tasks.saturating_add(1); }
    pub fn task_end(&self, now_ms: u64) {
        let mut i = self.g();
        i.long_tasks = i.long_tasks.saturating_sub(1);
        if !i.locked { i.last_activity_ms = now_ms; }
    }
    pub fn set_minimized(&self, minimized: bool, now_ms: u64) {
        let mut i = self.g();
        if minimized { if i.minimized_at_ms.is_none() { i.minimized_at_ms = Some(now_ms); } }
        else { i.minimized_at_ms = None; }
    }
    /// Window restored: lock now if idle or minimised beyond the threshold.
    /// Never resets `last_activity_ms` on a short minimise/restore cycle.
    pub fn on_restore(&self, now_ms: u64) -> bool {
        let lock = {
            let mut i = self.g();
            let since = i.minimized_at_ms.take();
            match i.policy.threshold_ms() {
                Some(th)
                    if !i.locked
                        && (since.is_some_and(|t| now_ms.saturating_sub(t) >= th)
                            || now_ms.saturating_sub(i.last_activity_ms) >= th) =>
                {
                    true
                }
                _ => false,
            }
        };
        if lock { self.lock(LockReason::MinimizedTooLong); }
        lock
    }
    /// Periodic tick. Returns true when this call locked the session.
    pub fn tick(&self, now_ms: u64) -> bool {
        let due = {
            let i = self.g();
            !i.locked && i.long_tasks == 0 && i.minimized_at_ms.is_none()
                && i.policy.threshold_ms().is_some_and(|th| now_ms.saturating_sub(i.last_activity_ms) >= th)
        };
        if due { self.lock(LockReason::Idle); }
        due
    }
    /// Ctrl+L or session revocation. Idempotent; bumps the epoch so stale permits die.
    pub fn lock(&self, reason: LockReason) {
        let mut i = self.g();
        if i.locked { return; }
        i.locked = true;
        i.reason = Some(reason);
        i.epoch = i.epoch.wrapping_add(1);
        self.fire();
    }
    /// Hold the transition mutex through a local update or secret use.
    /// The closure must not call back into this gate.
    pub fn run_if_unlocked<T>(&self, run: impl FnOnce() -> T) -> Result<T, Locked> {
        let i = self.g();
        if i.locked { return Err(Locked); }
        Ok(run())
    }
    pub fn authorize(&self, class: OpClass) -> Result<Permit, Locked> {
        let i = self.g();
        if i.locked && class == OpClass::NewCommand { return Err(Locked); }
        Ok(Permit { epoch: i.epoch })
    }
    fn revalidate(&self, p: &Permit, class: OpClass) -> Result<(), Locked> {
        let i = self.g();
        if i.epoch != p.epoch || (i.locked && class == OpClass::NewCommand) { Err(Locked) } else { Ok(()) }
    }
    fn unlock_with(&self, _proof: UnlockProof, now_ms: u64) {
        let mut i = self.g();
        i.locked = false; i.reason = None; i.last_activity_ms = now_ms; i.minimized_at_ms = None;
        i.epoch = i.epoch.wrapping_add(1);
    }
}
impl Permit {
    /// Re-check at the moment of dispatch; run `send` only when no lock happened since `authorize`.
    pub fn commit<T>(self, gate: &SessionGate, class: OpClass, send: impl FnOnce() -> T) -> Result<T, Locked> {
        gate.revalidate(&self, class)?;
        Ok(send())
    }
}

// ---- Windows Hello with fallback ----
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelloStatus { Available, NotConfigured, Unsupported, Error }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelloOutcome { Verified, Canceled, Failed }
pub trait HelloVerifier {
    fn status(&self) -> HelloStatus;
    fn verify(&self, prompt: &str) -> Result<HelloOutcome, ()>;
}
/// Run the blocking prompt without access to the gate.
pub fn verify_hello(hello: &dyn HelloVerifier) -> Result<HelloOutcome, ()> {
    if hello.status() != HelloStatus::Available { return Err(()); }
    hello.verify("SUPRA PDA Manager")
}
/// Existing fallback (6-digit authenticator code, admin password...). `verify` must itself
/// perform lockout accounting (see `lock::attempt_unlock`); only `Ok(true)` unlocks.
pub fn unlock_with_fallback(gate: &SessionGate, now_ms: u64, verify: impl FnOnce() -> Result<bool, String>) -> bool {
    if !gate.is_locked() { return true; }
    match verify() { Ok(true) => { gate.unlock_with(UnlockProof(()), now_ms); true } _ => false }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{atomic::{AtomicU32, Ordering}, Arc};
    const MIN: u64 = 60_000;
    struct H(HelloStatus, Result<HelloOutcome, ()>);
    impl HelloVerifier for H { fn status(&self) -> HelloStatus { self.0 } fn verify(&self, _: &str) -> Result<HelloOutcome, ()> { self.1 } }

    #[test] fn policy_matches_spec_options() {
        for (m, ms) in [(1, MIN), (5, 5 * MIN), (7, 7 * MIN), (10, 10 * MIN), (15, 15 * MIN), (30, 30 * MIN), (1440, 1440 * MIN)] {
            assert_eq!(IdlePolicy::from_minutes(m).unwrap().threshold_ms(), Some(ms));
        }
        assert_eq!(IdlePolicy::from_minutes(0).unwrap().threshold_ms(), None);
        assert!(IdlePolicy::from_minutes(1441).is_none());
        assert!(IdlePolicy::from_minutes(u32::MAX).is_none());
    }
    #[test] fn idle_locks_after_threshold_and_activity_resets() {
        let g = SessionGate::new(IdlePolicy::MIN5, 0);
        assert!(!g.tick(5 * MIN - 1)); g.activity(4 * MIN);
        assert!(!g.tick(9 * MIN - 1)); assert!(g.tick(9 * MIN)); assert!(g.is_locked());
        assert_eq!(g.reason(), Some(LockReason::Idle));
    }
    #[test] fn disabled_policy_and_long_tasks_never_idle_lock() {
        let g = SessionGate::new(IdlePolicy::Off, 0); assert!(!g.tick(99 * MIN));
        let g = SessionGate::new(IdlePolicy::MIN5, 0); g.task_begin();
        assert!(!g.tick(60 * MIN)); g.task_end(60 * MIN); assert!(!g.tick(64 * MIN)); assert!(g.tick(65 * MIN));
    }
    #[test] fn locked_gate_refuses_new_commands_but_allows_adb_continuation() {
        let g = SessionGate::new(IdlePolicy::MIN5, 0); g.lock(LockReason::Manual);
        assert_eq!(g.authorize(OpClass::NewCommand).err(), Some(Locked));
        assert!(g.authorize(OpClass::AdbContinuation).is_ok()); assert!(g.authorize(OpClass::LocalRead).is_ok());
    }
    #[test] fn lock_between_authorize_and_commit_cancels_dispatch() {
        let g = SessionGate::new(IdlePolicy::MIN5, 0);
        let permit = g.authorize(OpClass::NewCommand).unwrap();
        g.lock(LockReason::Manual);
        let sent = AtomicU32::new(0);
        let r = permit.commit(&g, OpClass::NewCommand, || sent.fetch_add(1, Ordering::SeqCst));
        assert_eq!(r.err(), Some(Locked)); assert_eq!(sent.load(Ordering::SeqCst), 0);
    }
    #[test] fn permit_issued_before_unlock_cycle_stays_dead() {
        let g = SessionGate::new(IdlePolicy::MIN5, 0);
        let permit = g.authorize(OpClass::NewCommand).unwrap();
        g.lock(LockReason::Manual);
        assert!(unlock_with_fallback(&g, 5, || Ok(true)));
        assert!(permit.commit(&g, OpClass::NewCommand, || ()).is_err());
    }
    #[test] fn input_while_locked_does_not_unlock_or_reset() {
        let g = SessionGate::new(IdlePolicy::MIN5, 0); g.lock(LockReason::Idle); g.activity(1); g.activity(2);
        assert!(g.is_locked());
    }
    #[test] fn minimized_beyond_threshold_locks_on_restore_only() {
        let g = SessionGate::new(IdlePolicy::MIN5, 0); g.set_minimized(true, 0);
        assert!(!g.tick(20 * MIN)); assert!(!g.is_locked());
        assert!(g.on_restore(20 * MIN)); assert_eq!(g.reason(), Some(LockReason::MinimizedTooLong));
        let g = SessionGate::new(IdlePolicy::MIN5, 0); g.set_minimized(true, 0); assert!(!g.on_restore(MIN)); assert!(!g.is_locked());
    }
    #[test] fn lock_runs_wipe_hook_once() {
        let g = SessionGate::new(IdlePolicy::MIN5, 0); let n = Arc::new(AtomicU32::new(0)); let n2 = n.clone();
        g.set_on_lock(Box::new(move || { n2.fetch_add(1, Ordering::SeqCst); }));
        g.lock(LockReason::Manual); g.lock(LockReason::Idle); assert_eq!(n.load(Ordering::SeqCst), 1);
    }
    #[test] fn lock_waits_for_secret_install_and_wipes_before_returning() {
        use std::sync::{mpsc, TryLockError};
        let gate = SessionGate::new(IdlePolicy::MIN5, 0);
        let secret = Arc::new(Mutex::new(None));
        let wiped = secret.clone();
        gate.set_on_lock(Box::new(move || {
            assert_eq!(wiped.lock().unwrap().take(), Some(42));
        }));
        std::thread::scope(|scope| {
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let gate_ref = &gate;
            let slot = &secret;
            let install = scope.spawn(move || gate_ref.run_if_unlocked(|| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                *slot.lock().unwrap() = Some(42);
            }));
            entered_rx.recv().unwrap();
            // The installer has entered its callback while still holding the
            // transition mutex. A concurrent lock cannot wipe ahead of it.
            let (locking_tx, locking_rx) = mpsc::channel();
            let locker = scope.spawn(move || {
                let blocked = matches!(gate_ref.inner.try_lock(), Err(TryLockError::WouldBlock));
                locking_tx.send(blocked).unwrap();
                gate_ref.lock(LockReason::Manual);
            });
            let blocked = locking_rx.recv().unwrap();
            release_tx.send(()).unwrap();
            assert!(blocked);
            assert_eq!(install.join().unwrap(), Ok(()));
            locker.join().unwrap();
        });
        assert!(secret.lock().unwrap().is_none());
        assert_eq!(gate.run_if_unlocked(|| panic!("locked gate accepted a write")), Err::<(), _>(Locked));
    }
    #[test] fn hello_verified_result_alone_cannot_unlock() {
        let g = SessionGate::new(IdlePolicy::MIN5, 0); g.lock(LockReason::Manual);
        assert_eq!(verify_hello(&H(HelloStatus::Available, Ok(HelloOutcome::Verified))), Ok(HelloOutcome::Verified));
        assert!(g.is_locked());
    }
    #[test] fn hello_unavailable_or_error_falls_back_and_stays_locked() {
        for st in [HelloStatus::NotConfigured, HelloStatus::Unsupported, HelloStatus::Error] {
            let g = SessionGate::new(IdlePolicy::MIN5, 0); g.lock(LockReason::Manual);
            assert_eq!(verify_hello(&H(st, Ok(HelloOutcome::Verified))), Err(())); assert!(g.is_locked());
        }
        let g = SessionGate::new(IdlePolicy::MIN5, 0); g.lock(LockReason::Manual);
        assert_eq!(verify_hello(&H(HelloStatus::Available, Err(()))), Err(())); assert!(g.is_locked());
    }
    #[test] fn hello_canceled_or_failed_never_unlocks() {
        for o in [HelloOutcome::Canceled, HelloOutcome::Failed] {
            let g = SessionGate::new(IdlePolicy::MIN5, 0); g.lock(LockReason::Manual);
            assert_eq!(verify_hello(&H(HelloStatus::Available, Ok(o))), Ok(o)); assert!(g.is_locked());
        }
    }
    #[test] fn fallback_unlocks_only_on_explicit_success() {
        let g = SessionGate::new(IdlePolicy::MIN5, 0); g.lock(LockReason::Manual);
        assert!(!unlock_with_fallback(&g, 1, || Ok(false))); assert!(!unlock_with_fallback(&g, 1, || Err("x".into())));
        assert!(g.is_locked()); assert!(unlock_with_fallback(&g, 1, || Ok(true))); assert!(!g.is_locked());
    }
    #[test] fn short_minimize_restore_does_not_reset_idle_and_locks_when_idle_exceeds_threshold() {
        let wiped = Arc::new(AtomicU32::new(0));
        let wiped2 = wiped.clone();
        let g = SessionGate::new(IdlePolicy::MIN5, 0);
        g.set_on_lock(Box::new(move || { wiped2.fetch_add(1, Ordering::SeqCst); }));
        // Idle for 4 minutes, minimize for 30s, restore at 4m30s: must NOT reset last_activity_ms
        g.set_minimized(true, 4 * MIN);
        assert!(!g.on_restore(4 * MIN + 30_000));
        assert!(!g.is_locked());
        // 30s later (total 5m since last activity at 0) -> must lock!
        assert!(g.tick(5 * MIN));
        assert!(g.is_locked());
        assert_eq!(wiped.load(Ordering::SeqCst), 1);

        // Idle for 4m, minimize for 1m30s -> total idle 5m30s >= 5m -> on_restore locks immediately & fires on_lock
        let wiped3 = Arc::new(AtomicU32::new(0));
        let wiped4 = wiped3.clone();
        let g2 = SessionGate::new(IdlePolicy::MIN5, 0);
        g2.set_on_lock(Box::new(move || { wiped4.fetch_add(1, Ordering::SeqCst); }));
        g2.set_minimized(true, 4 * MIN);
        assert!(g2.on_restore(5 * MIN + 30_000));
        assert!(g2.is_locked());
        assert_eq!(g2.reason(), Some(LockReason::MinimizedTooLong));
        assert_eq!(wiped3.load(Ordering::SeqCst), 1);
    }
}
