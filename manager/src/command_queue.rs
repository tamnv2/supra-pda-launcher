//! Bounded, session-scoped command queue and 5-second non-blocking toast state
//! for SUPRA PDA Manager. Pure, clock-injected where needed so tests can verify
//! concurrency, conflict serialization, session isolation, and exact toast expiry.
use std::collections::{BTreeSet, VecDeque};

pub const MAX_QUEUED: usize = 32;
pub const MAX_RECENT_OPS: usize = 20;
pub const TOAST_DURATION_MS: u64 = 5_000;
pub const MAX_VISIBLE_TOASTS: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpKind {
    AuthBarrier,
    GlobalBarrier,
    TargetMutation(BTreeSet<String>),
    ReadOnly,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompleteResult {
    pub entry: OpEntry,
    pub is_current_session: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpOutcome {
    Succeeded,
    Partial,
    SavedRefreshFailed,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpState {
    Queued,
    InFlight,
    ServerSaved,
    WaitingPda,
    Succeeded,
    Failed,
}

impl OpState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Queued => "Đã xếp hàng",
            Self::InFlight => "Đang gửi",
            Self::ServerSaved => "Máy chủ đã lưu",
            Self::WaitingPda => "Chờ PDA xác nhận",
            Self::Succeeded => "Thành công",
            Self::Failed => "Thất bại",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpEntry {
    pub id: u64,
    pub session_gen: u64,
    pub kind: OpKind,
    pub state: OpState,
    pub label: String,
    pub message: String,
    pub refresh_failed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueError {
    Full,
    BarrierActive,
    DuplicateTarget,
}

impl QueueError {
    pub fn message(self) -> &'static str {
        match self {
            Self::Full => "Hàng đợi lệnh đã đầy (32/32). Chờ thao tác hiện tại hoàn tất.",
            Self::BarrierActive => "Đang xử lý thao tác phiên/toàn cục. Vui lòng chờ giây lát.",
            Self::DuplicateTarget => "Thao tác trên thiết bị này đang được xử lý.",
        }
    }
}

pub struct CommandQueue {
    session_gen: u64,
    next_id: u64,
    in_flight: Option<OpEntry>,
    pending: VecDeque<OpEntry>,
    recent: VecDeque<OpEntry>,
}

impl Default for CommandQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl CommandQueue {
    pub fn new() -> Self {
        Self {
            session_gen: 1,
            next_id: 1,
            in_flight: None,
            pending: VecDeque::new(),
            recent: VecDeque::new(),
        }
    }

    pub fn session_gen(&self) -> u64 {
        self.session_gen
    }

    pub fn len(&self) -> usize {
        self.pending.len() + usize::from(self.in_flight.is_some())
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty() && self.in_flight.is_none()
    }

    pub fn has_auth_barrier(&self) -> bool {
        self.in_flight
            .as_ref()
            .is_some_and(|e| matches!(e.kind, OpKind::AuthBarrier))
            || self
                .pending
                .iter()
                .any(|e| matches!(e.kind, OpKind::AuthBarrier))
    }

    pub fn has_barrier(&self) -> bool {
        self.in_flight
            .as_ref()
            .is_some_and(|e| matches!(e.kind, OpKind::AuthBarrier | OpKind::GlobalBarrier))
            || self
                .pending
                .iter()
                .any(|e| matches!(e.kind, OpKind::AuthBarrier | OpKind::GlobalBarrier))
    }

    pub fn has_target_conflict(&self, targets: &BTreeSet<String>) -> bool {
        if targets.is_empty() {
            return false;
        }
        let overlaps = |e: &OpEntry| match &e.kind {
            OpKind::TargetMutation(existing) => !existing.is_disjoint(targets),
            OpKind::AuthBarrier | OpKind::GlobalBarrier => true,
            OpKind::ReadOnly => false,
        };
        self.in_flight.as_ref().is_some_and(overlaps) || self.pending.iter().any(overlaps)
    }

    pub fn has_pending_or_active_read(&self, label: &str) -> bool {
        let same = |e: &OpEntry| matches!(e.kind, OpKind::ReadOnly) && e.label == label;
        self.in_flight.as_ref().is_some_and(same) || self.pending.iter().any(same)
    }

    pub fn can_enqueue(&self, kind: &OpKind) -> Result<(), QueueError> {
        if matches!(kind, OpKind::AuthBarrier) {
            return if self.has_auth_barrier() {
                Err(QueueError::BarrierActive)
            } else {
                Ok(())
            };
        }
        if self.pending.len() >= MAX_QUEUED {
            return Err(QueueError::Full);
        }
        match kind {
            OpKind::AuthBarrier => unreachable!(),
            OpKind::GlobalBarrier => {
                if self.has_barrier() {
                    return Err(QueueError::BarrierActive);
                }
            }
            OpKind::TargetMutation(targets) => {
                if self.has_barrier() {
                    return Err(QueueError::BarrierActive);
                }
                if self.has_target_conflict(targets) {
                    return Err(QueueError::DuplicateTarget);
                }
            }
            OpKind::ReadOnly => {}
        }
        Ok(())
    }

    pub fn enqueue(&mut self, kind: OpKind, label: impl Into<String>) -> Result<OpEntry, QueueError> {
        self.can_enqueue(&kind)?;
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let entry = OpEntry {
            id,
            session_gen: self.session_gen,
            kind,
            state: OpState::Queued,
            label: label.into(),
            message: String::new(),
            refresh_failed: false,
        };
        self.pending.push_back(entry.clone());
        Ok(entry)
    }

    /// Promote the next queued operation to `InFlight` if the worker slot is free.
    pub fn start_next(&mut self) -> Option<OpEntry> {
        if self.in_flight.is_some() {
            return None;
        }
        while let Some(mut entry) = self.pending.pop_front() {
            if entry.session_gen != self.session_gen && !matches!(entry.kind, OpKind::AuthBarrier) {
                continue;
            }
            entry.state = OpState::InFlight;
            self.in_flight = Some(entry.clone());
            return Some(entry);
        }
        None
    }

    pub fn in_flight(&self) -> Option<&OpEntry> {
        self.in_flight.as_ref()
    }

    /// Always reclaims the matching in-flight slot (exact op_id AND session_gen) so stale
    /// completions never deadlock the queue and wrong/duplicate completions never free another op.
    /// `is_current_session` tells the UI whether it may display/apply the payload.
    pub fn complete(
        &mut self,
        op_id: u64,
        session_gen: u64,
        state: OpState,
        message: impl Into<String>,
        refresh_failed: bool,
    ) -> Option<CompleteResult> {
        let mut entry = self
            .in_flight
            .take_if(|e| e.id == op_id && e.session_gen == session_gen)?;
        let is_current_session =
            entry.session_gen == self.session_gen && session_gen == self.session_gen;
        entry.state = state;
        entry.message = sanitize_message(&message.into());
        entry.refresh_failed = refresh_failed;
        if is_current_session {
            self.push_recent(entry.clone());
        }
        Some(CompleteResult {
            entry,
            is_current_session,
        })
    }

    /// Bumps session generation and cancels all queued non-auth operations from the prior session,
    /// including stale non-auth GlobalBarriers (e.g. Save / PolicyBatchApply).
    pub fn on_session_change(&mut self) -> Vec<OpEntry> {
        self.session_gen = self.session_gen.wrapping_add(1);
        let mut dropped = Vec::new();
        let mut keep = VecDeque::new();
        while let Some(mut e) = self.pending.pop_front() {
            if matches!(e.kind, OpKind::AuthBarrier) {
                keep.push_back(e);
            } else {
                e.state = OpState::Failed;
                e.message = "Đã hủy do thay đổi phiên đăng nhập".into();
                dropped.push(e);
            }
        }
        self.pending = keep;
        dropped
    }

    pub fn recent(&self) -> impl Iterator<Item = &OpEntry> {
        self.recent.iter().rev()
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    fn push_recent(&mut self, entry: OpEntry) {
        if self.recent.len() >= MAX_RECENT_OPS {
            self.recent.pop_front();
        }
        self.recent.push_back(entry);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastKind {
    Success,
    Partial,
    Error,
    Info,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToastItem {
    pub id: u64,
    pub kind: ToastKind,
    pub title: String,
    pub detail: String,
    pub shown_at_ms: u64,
    pub repeat_count: u32,
}

#[derive(Default)]
pub struct ToastManager {
    next_id: u64,
    active: VecDeque<ToastItem>,
    history: VecDeque<ToastItem>,
}

impl ToastManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, kind: ToastKind, title: impl Into<String>, detail: impl Into<String>, now_ms: u64) {
        let title = sanitize_message(&title.into());
        let detail = sanitize_message(&detail.into());
        self.prune(now_ms);
        // Coalesce identical active toasts instead of spamming the corner.
        if let Some(existing) = self
            .active
            .iter_mut()
            .find(|t| t.kind == kind && t.title == title && t.detail == detail)
        {
            existing.repeat_count = existing.repeat_count.saturating_add(1);
            existing.shown_at_ms = now_ms;
            return;
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let item = ToastItem {
            id,
            kind,
            title,
            detail,
            shown_at_ms: now_ms,
            repeat_count: 1,
        };
        if self.history.len() >= MAX_RECENT_OPS {
            self.history.pop_front();
        }
        self.history.push_back(item.clone());
        while self.active.len() >= MAX_VISIBLE_TOASTS {
            self.active.pop_front();
        }
        self.active.push_back(item);
    }

    pub fn prune(&mut self, now_ms: u64) {
        self.active
            .retain(|t| now_ms.saturating_sub(t.shown_at_ms) < TOAST_DURATION_MS);
    }

    pub fn visible(&mut self, now_ms: u64) -> Vec<ToastItem> {
        self.prune(now_ms);
        self.active.iter().cloned().collect()
    }

    pub fn next_expiry_ms(&self, now_ms: u64) -> Option<u64> {
        self.active
            .iter()
            .map(|t| TOAST_DURATION_MS.saturating_sub(now_ms.saturating_sub(t.shown_at_ms)))
            .filter(|rem| *rem > 0)
            .min()
    }

    pub fn clear_active(&mut self) {
        self.active.clear();
    }

    pub fn history(&self) -> impl Iterator<Item = &ToastItem> {
        self.history.iter().rev()
    }
}

/// Never display raw secrets, bearer tokens, passwords, or OTP codes inside toast/status history.
pub fn sanitize_message(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if ["password=", "secret=", "token=", "device_key=", "authorization:"]
        .iter()
        .any(|k| lower.contains(k))
    {
        return "Nội dung nhạy cảm đã được ẩn.".into();
    }
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(240)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_set(k: &str) -> BTreeSet<String> {
        let mut s = BTreeSet::new();
        s.insert(k.to_owned());
        s
    }

    #[test]
    fn allows_independent_targets_blocks_duplicates_and_enforces_queue_limit() {
        let mut q = CommandQueue::new();
        let a = q
            .enqueue(OpKind::TargetMutation(key_set("pda-A")), "Khóa A")
            .unwrap();
        let started = q.start_next().unwrap();
        assert_eq!(started.id, a.id);
        assert_eq!(started.state, OpState::InFlight);

        // Duplicate mutation on A is blocked while A is in-flight.
        assert_eq!(
            q.enqueue(OpKind::TargetMutation(key_set("pda-A")), "Khóa A lần 2"),
            Err(QueueError::DuplicateTarget)
        );
        // Independent target B is allowed immediately.
        let b = q
            .enqueue(OpKind::TargetMutation(key_set("pda-B")), "Khóa B")
            .unwrap();
        assert_eq!(b.state, OpState::Queued);

        // Fill remaining capacity up to MAX_QUEUED.
        for i in 1..MAX_QUEUED {
            q.enqueue(
                OpKind::TargetMutation(key_set(&format!("pda-{i}"))),
                format!("Op {i}"),
            )
            .unwrap();
        }
        assert_eq!(
            q.enqueue(OpKind::TargetMutation(key_set("pda-overflow")), "Overflow"),
            Err(QueueError::Full)
        );

        // Completing A frees slot and starts B next.
        let done = q
            .complete(a.id, a.session_gen, OpState::Succeeded, "Đã khóa A", false)
            .unwrap();
        assert!(done.is_current_session);
        assert_eq!(done.entry.state, OpState::Succeeded);
        let next = q.start_next().unwrap();
        assert_eq!(next.id, b.id);
    }

    #[test]
    fn barrier_blocks_mutations_and_session_change_drops_stale_entries() {
        let mut q = CommandQueue::new();
        let b1 = q.enqueue(OpKind::GlobalBarrier, "Đăng xuất").unwrap();
        assert_eq!(
            q.enqueue(OpKind::TargetMutation(key_set("pda-A")), "Khóa A"),
            Err(QueueError::BarrierActive)
        );
        let _ = q.start_next();
        q.complete(b1.id, b1.session_gen, OpState::Succeeded, "Đã đăng xuất", false);

        // Enqueue mutation in old session, then switch session -> old mutation dropped.
        let old = q
            .enqueue(OpKind::TargetMutation(key_set("pda-X")), "Sửa X")
            .unwrap();
        let dropped = q.on_session_change();
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0].id, old.id);
        assert!(q.start_next().is_none());
    }

    #[test]
    fn r2a_step_a_session_change_drops_stale_non_auth_barrier() {
        let mut q = CommandQueue::new();
        let save = q.enqueue(OpKind::GlobalBarrier, "Lưu chính sách ứng dụng").unwrap();
        let dropped = q.on_session_change();
        assert!(
            dropped.iter().any(|e| e.id == save.id),
            "stale non-auth GlobalBarrier must be dropped on session change"
        );
        assert!(!q.has_barrier());
    }

    #[test]
    fn toast_auto_hides_at_exact_5s_and_redacts_secrets() {
        let mut toasts = ToastManager::new();
        toasts.push(ToastKind::Success, "Đã lưu", "Cập nhật PDA-01", 1_000);
        assert_eq!(toasts.visible(5_999).len(), 1);
        assert_eq!(toasts.next_expiry_ms(5_999), Some(1));
        assert_eq!(toasts.visible(6_000).len(), 0);
        assert_eq!(toasts.next_expiry_ms(6_000), None);
        // History remains accessible after toast auto-hides.
        assert_eq!(toasts.history().count(), 1);

        // Identical active toast coalesces instead of spamming.
        toasts.push(ToastKind::Error, "Lỗi mạng", "Thử lại", 10_000);
        toasts.push(ToastKind::Error, "Lỗi mạng", "Thử lại", 10_500);
        let vis = toasts.visible(11_000);
        assert_eq!(vis.len(), 1);
        assert_eq!(vis[0].repeat_count, 2);

        // Secrets are redacted.
        toasts.push(ToastKind::Error, "Lỗi", "password=supersecret token=abc", 12_000);
        let latest = toasts.history().next().unwrap();
        assert!(!latest.detail.contains("supersecret"));
        assert!(!latest.detail.contains("abc"));
    }
}
