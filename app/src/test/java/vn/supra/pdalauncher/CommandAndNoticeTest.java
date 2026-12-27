package vn.supra.pdalauncher;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.junit.Assert.*;

public class CommandAndNoticeTest {

    @Test
    public void ackDecisionHandlesConditionMatchedExecuteAllowedDuplicateAndTombstone() throws Exception {
        JSONObject ok = new JSONObject()
                .put("condition_matched", true)
                .put("execute_allowed", true)
                .put("duplicate", false);
        assertTrue(V2Commands.shouldExecuteAfterAck(false, ok, false));
        assertFalse(V2Commands.shouldExecuteAfterAck(false, ok, true));

        JSONObject dup = new JSONObject()
                .put("condition_matched", true)
                .put("execute_allowed", false)
                .put("duplicate", true);
        assertFalse(V2Commands.shouldExecuteAfterAck(false, dup, false));
        assertFalse(V2Commands.shouldExecuteAfterAck(true, dup, false));

        // L11: Retry ACK when server already recorded ACKED and returned execute_allowed=true
        JSONObject dupAckedAllowed = new JSONObject()
                .put("state", "ACKED")
                .put("condition_matched", true)
                .put("execute_allowed", true)
                .put("duplicate", true);
        assertTrue(V2Commands.shouldExecuteAfterAck(false, dupAckedAllowed, false));
        assertFalse(V2Commands.shouldExecuteAfterAck(false, dupAckedAllowed, true));

        JSONObject blocked = new JSONObject()
                .put("condition_matched", true)
                .put("execute_allowed", false)
                .put("duplicate", false);
        assertFalse(V2Commands.shouldExecuteAfterAck(false, blocked, false));
        assertFalse(V2Commands.shouldExecuteAfterAck(true, blocked, false));

        JSONObject mismatch = new JSONObject()
                .put("condition_matched", false)
                .put("execute_allowed", true)
                .put("duplicate", false);
        assertFalse(V2Commands.shouldExecuteAfterAck(false, mismatch, false));
        assertTrue(V2Commands.shouldExecuteAfterAck(true, mismatch, false));

        // Legacy server without execute_allowed/duplicate remains compatible
        JSONObject legacy = new JSONObject().put("condition_matched", true);
        assertTrue(V2Commands.shouldExecuteAfterAck(false, legacy, false));
    }

    @Test
    public void recallAndReassignResultPayloadsIncludeSessionRevokedAndLockApplied() throws Exception {
        JSONObject observed = new JSONObject().put("session", "loan-xyz").put("revision", 7L);

        JSONObject recallOk = V2Commands.resultPayload(
                "123e4567-e89b-12d3-a456-426614174000", "RECALL_LOAN",
                true, "", LockController.NONE, observed, true, false);
        assertEquals("RESULT", recallOk.getString("stage"));
        assertEquals("EXECUTED", recallOk.getString("status"));
        assertTrue(recallOk.getBoolean("session_revoked"));
        assertFalse(recallOk.getBoolean("lock_applied"));
        assertTrue(recallOk.getJSONObject("result").getBoolean("session_revoked"));
        assertFalse(recallOk.getJSONObject("result").getBoolean("lock_applied"));

        JSONObject reassignOk = V2Commands.resultPayload(
                "123e4567-e89b-12d3-a456-426614174001", "REASSIGN_REVOKE_LOCK",
                true, "", LockController.FULL_DO, observed, true, true);
        assertTrue(reassignOk.getBoolean("session_revoked"));
        assertTrue(reassignOk.getBoolean("lock_applied"));
        assertTrue(reassignOk.getJSONObject("result").getBoolean("session_revoked"));
        assertTrue(reassignOk.getJSONObject("result").getBoolean("lock_applied"));

        JSONObject reassignLockFailed = V2Commands.resultPayload(
                "123e4567-e89b-12d3-a456-426614174002", "REASSIGN_REVOKE_LOCK",
                false, "LOCK_FAILED", LockController.FAILED, observed, true, false);
        assertEquals("FAILED", reassignLockFailed.getString("status"));
        assertEquals("LOCK_FAILED", reassignLockFailed.getString("error_code"));
        assertTrue(reassignLockFailed.getBoolean("session_revoked"));
        assertFalse(reassignLockFailed.getBoolean("lock_applied"));
    }

    @Test
    public void noticeMergeCanonicalizesIdKeepsDismissedTerminalAndSkipsExpired() throws Exception {
        String upperId = "  11111111-AAAA-4BBB-8CCC-222222222222  ";
        String canonicalId = "11111111-aaaa-4bbb-8ccc-222222222222";
        String expiredZeroId = "22222222-aaaa-4bbb-8ccc-333333333333";
        String expiredNegId = "33333333-aaaa-4bbb-8ccc-444444444444";

        JSONArray incoming = new JSONArray()
                .put(new JSONObject().put("message_id", upperId).put("text", "Thông báo kiểm kê").put("remaining_ms", 60_000L))
                .put(new JSONObject().put("message_id", expiredZeroId).put("text", "Hết hạn 0").put("remaining_ms", 0L))
                .put(new JSONObject().put("message_id", expiredNegId).put("text", "Hết hạn âm").put("remaining_ms", -500L));

        NoticeInbox.MergeResult first = NoticeInbox.mergeSnapshot(
                new JSONArray(), Collections.emptySet(), incoming, 10_000L, 1, true);
        assertEquals(1, first.items.length());
        assertEquals(canonicalId, first.items.getJSONObject(0).getString("message_id"));
        assertEquals(0, first.items.getJSONObject(0).getInt("stage"));

        // Dismissed is terminal even after an empty snapshot drops the row from items
        Set<String> dismissed = new HashSet<>();
        dismissed.add(canonicalId);
        NoticeInbox.MergeResult afterEmpty = NoticeInbox.mergeSnapshot(
                new JSONArray(), dismissed, new JSONArray(), 12_000L, 1, true);
        assertEquals(0, afterEmpty.items.length());
        assertTrue(afterEmpty.dismissedIds.contains(canonicalId));

        // Re-delivering the same canonical ID (even uppercase) must stay dismissed (stage=2)
        JSONArray redeliver = new JSONArray()
                .put(new JSONObject().put("message_id", upperId).put("text", "Thông báo kiểm kê").put("remaining_ms", 60_000L));
        NoticeInbox.MergeResult afterRedeliver = NoticeInbox.mergeSnapshot(
                afterEmpty.items, afterEmpty.dismissedIds, redeliver, 15_000L, 1, true);
        assertEquals(1, afterRedeliver.items.length());
        assertEquals(2, afterRedeliver.items.getJSONObject(0).getInt("stage"));
        assertTrue(afterRedeliver.dismissedIds.contains(canonicalId));

        // Incoming dismissed=true marks terminal and does not display
        String serverDismissedId = "44444444-aaaa-4bbb-8ccc-555555555555";
        JSONArray incomingDismissed = new JSONArray()
                .put(new JSONObject().put("message_id", serverDismissedId).put("text", "Đã đóng").put("remaining_ms", 60_000L).put("dismissed", true));
        NoticeInbox.MergeResult afterServerDismissed = NoticeInbox.mergeSnapshot(
                new JSONArray(), Collections.emptySet(), incomingDismissed, 20_000L, 1, true);
        assertEquals(0, afterServerDismissed.items.length());
        assertTrue(afterServerDismissed.dismissedIds.contains(serverDismissedId));
    }

    @Test
    public void noticeMergePreservesFallbackDistinctFromDisplayed() throws Exception {
        String id = "55555555-aaaa-4bbb-8ccc-666666666666";
        JSONArray incomingFallback = new JSONArray()
                .put(new JSONObject().put("message_id", id).put("text", "Dự phòng").put("remaining_ms", 60_000L).put("fallback_notified", true).put("displayed", false));
        NoticeInbox.MergeResult fb = NoticeInbox.mergeSnapshot(
                new JSONArray(), Collections.emptySet(), incomingFallback, 10_000L, 1, true);
        assertEquals(1, fb.items.length());
        JSONObject row = fb.items.getJSONObject(0);
        assertTrue(row.getBoolean("fallback_sent"));
        assertTrue(row.getBoolean("fallback_ack"));
        assertFalse(row.getBoolean("displayed_seen"));
        assertEquals(0, row.getInt("stage"));
    }

    @Test
    public void diagnosticsScrubsFreeTextSecretsAndDrainsFutureDatedFiles() throws Exception {
        String scrubbed = LauncherDiagnostics.scrubLogString(
                "err otp=654321 mật khẩu=Pass999 NV12345 Bearer tok1234567890 " +
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assertFalse(scrubbed.contains("654321"));
        assertFalse(scrubbed.contains("Pass999"));
        assertFalse(scrubbed.contains("NV12345"));
        assertFalse(scrubbed.contains("tok1234567890"));
        assertFalse(scrubbed.contains("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));

        // Future-dated skewed file must be considered due when checked against trustedNowMs
        java.io.File futureFile = new java.io.File("launcher-log-2099-05-05-s1230-p000.jsonl");
        long trustedNow = 1766554800000L; // 2025-12-24
        assertTrue(LauncherDiagnostics.isUploadDue("a".repeat(64), futureFile, trustedNow));
    }

    @Test
    public void pack1CandidateBackendWireContract() throws Exception {
        String path = System.getProperty("pdam.candidate.fixture");
        if (path == null || path.trim().isEmpty()) {
            path = System.getenv("PDAM_CANDIDATE_FIXTURE");
        }
        if (path == null || path.trim().isEmpty()) {
            return;
        }
        byte[] bytes = java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(path));
        JSONObject fx = new JSONObject(new String(bytes, java.nio.charset.StandardCharsets.UTF_8));
        assertEquals("pack1-candidate", fx.getString("contract_kind"));
        String sha = fx.getString("backend_sha");
        assertEquals(40, sha.length());
        String expectedSha = System.getProperty("pdam.candidate.sha");
        if (expectedSha == null || expectedSha.trim().isEmpty()) {
            expectedSha = System.getenv("PDAM_CANDIDATE_SHA");
        }
        if (expectedSha != null && !expectedSha.trim().isEmpty()) {
            assertEquals(expectedSha.trim(), sha);
        }
        // Lock/unlock wire assertions
        JSONObject lock = fx.getJSONObject("lock");
        assertEquals("PERMANENT_LOCK_DISABLED", lock.getJSONObject("sec_blocked").getString("error"));
        assertEquals("PERMANENT_LOCK_DISABLED", lock.getJSONObject("lock_device_blocked").getString("error"));
        assertEquals(1, lock.getJSONObject("batch_lock_blocked").getInt("failure_count"));
        assertEquals(1L, lock.getJSONObject("dev_locked").getLong("revision"));
        assertEquals(2L, lock.getJSONObject("dev_unlocked").getLong("revision"));
        assertEquals(0L, lock.getJSONObject("dev_unlocked").getLong("until_ms"));
        // Recall ACK/RESULT consumer assertions
        JSONObject recall = fx.getJSONObject("recall");
        assertTrue(V2Commands.shouldExecuteAfterAck(false, recall.getJSONObject("ack"), false));
        assertTrue(V2Commands.shouldExecuteAfterAck(false, recall.getJSONObject("ack_replay"), false));
        assertEquals("EXECUTED", recall.getJSONObject("result").getString("state"));
        assertTrue(recall.getJSONObject("result_replay").getBoolean("duplicate"));
        // Policy batch wire assertions
        JSONObject pb = fx.getJSONObject("policy_batch");
        assertEquals("UPDATED", pb.getJSONObject("apply").getJSONArray("results").getJSONObject(0).getString("status"));
        assertTrue(pb.getJSONObject("retry").getBoolean("idempotent_replay"));
        assertEquals(1L, pb.getLong("device_policy_rev"));
        // Fallback notice consumer assertions
        JSONObject notice = fx.getJSONObject("notice");
        JSONArray syncNotices = notice.getJSONArray("device_sync_notices");
        NoticeInbox.MergeResult merged = NoticeInbox.mergeSnapshot(
                new JSONArray(), Collections.emptySet(), syncNotices, 10_000L, 1, true);
        assertEquals(1, merged.items.length());
        assertEquals(notice.getString("message_id"), merged.items.getJSONObject(0).getString("message_id"));
        assertTrue(notice.getJSONObject("after_fallback").getLong("fallback_notified_at") > 0L);
        assertEquals(0L, notice.getJSONObject("after_fallback").getLong("displayed_at"));
        assertTrue(notice.getJSONObject("after_dismiss").getLong("dismissed_at") > 0L);
    }

    @Test
    public void supersededRecallAndConditionalHoldReleaseAfterServerImmediateForceReturn() throws Exception {
        // Stale RECALL_LOAN ACK/RESULT response after server_immediate force-return returns SUPERSEDED / LOAN_CLOSED
        JSONObject superseded = new JSONObject()
                .put("state", "SUPERSEDED")
                .put("error_code", "LOAN_CLOSED")
                .put("condition_matched", false)
                .put("execute_allowed", false)
                .put("duplicate", true);
        assertTrue(V2Commands.isTerminalAckState(superseded));
        assertFalse(V2Commands.shouldExecuteAfterAck(false, superseded, false));

        // Conditional hold released when RECALL_LOAN disappeared from active commands and server session_revision advanced
        Set<String> noActive = Collections.emptySet();
        Set<String> stillActive = Collections.singleton("cmd-recall-1");
        assertTrue(OfflineSessionJournal.shouldReleaseConditionalHold(
                "cmd-recall-1", noActive, false, 1L, 2L, false, false, false));
        // Must NOT release if command is still active on server
        assertFalse(OfflineSessionJournal.shouldReleaseConditionalHold(
                "cmd-recall-1", stillActive, false, 1L, 2L, false, false, false));
        // Must NOT release while local RESULT is still pending flush
        assertFalse(OfflineSessionJournal.shouldReleaseConditionalHold(
                "cmd-recall-1", noActive, false, 1L, 2L, true, false, false));
        // Must NOT release while offline journal is pending flush (server deferred non-security commands)
        assertFalse(OfflineSessionJournal.shouldReleaseConditionalHold(
                "cmd-recall-1", noActive, false, 1L, 2L, false, true, false));
        // Must NOT release while security lock is active
        assertFalse(OfflineSessionJournal.shouldReleaseConditionalHold(
                "cmd-recall-1", noActive, false, 1L, 2L, false, false, true));
        // Must NOT release if server session_revision has NOT advanced and not aligned
        assertFalse(OfflineSessionJournal.shouldReleaseConditionalHold(
                "cmd-recall-1", noActive, false, 2L, 2L, false, false, false));
    }

    private static final class InMemoryResultStore implements V2Commands.PendingResultStore {
        final java.util.Map<String, JSONObject> pending = new java.util.LinkedHashMap<>();
        final Set<String> tombstones = new HashSet<>();
        final java.util.List<String> diagnostics = new java.util.ArrayList<>();

        @Override
        public java.util.Map<String, JSONObject> pendingResults() throws Exception {
            java.util.Map<String, JSONObject> copy = new java.util.LinkedHashMap<>();
            for (java.util.Map.Entry<String, JSONObject> e : pending.entrySet()) {
                copy.put(e.getKey(), new JSONObject(e.getValue().toString()));
            }
            return copy;
        }

        @Override
        public void recordTombstone(String commandId) {
            tombstones.add(commandId);
            pending.remove(commandId);
        }

        @Override
        public void recordDiagnostic(String detail) {
            diagnostics.add(detail);
        }
    }

    @Test
    public void flushPendingResultsReconcilesSentWithoutDroppingAndPreservesDurableAcrossRestart() throws Exception {
        // 1. Server still in SENT when RESULT arrives -> 409 COMMAND_NOT_ACKED -> reconciles via ACK (exact id/session/rev) -> replays RESULT -> EXECUTED -> tombstoned
        String cmdSent = "11111111-1111-4111-8111-111111111111";
        JSONObject recallResult = V2Commands.resultPayload(
                cmdSent, "RECALL_LOAN", true, "", LockController.NONE,
                new JSONObject().put("session", "loan-x").put("revision", 5L), true, false);
        InMemoryResultStore store = new InMemoryResultStore();
        store.pending.put(cmdSent, recallResult);

        final String[] serverState = {"SENT"};
        java.util.List<String> stages = new java.util.ArrayList<>();
        V2Commands.Transport transport = (action, body) -> {
            assertEquals("command-ack", action);
            assertEquals(cmdSent, body.getString("command_id"));
            String stage = body.getString("stage");
            stages.add(stage);
            assertEquals("loan-x", body.getString("observed_loan_session_id"));
            assertEquals(5L, body.getLong("observed_revision"));
            if ("RESULT".equals(stage)) {
                if (!"ACKED".equals(serverState[0])) {
                    throw new ManagedRelay.Rejected(409, "COMMAND_NOT_ACKED");
                }
                serverState[0] = "EXECUTED";
                return new JSONObject().put("command_id", cmdSent).put("state", "EXECUTED").put("duplicate", false);
            }
            if ("ACK".equals(stage)) {
                if (!"SENT".equals(serverState[0])) {
                    throw new ManagedRelay.Rejected(409, "COMMAND_NOT_SENT");
                }
                serverState[0] = "ACKED";
                return new JSONObject().put("command_id", cmdSent).put("state", "ACKED")
                        .put("condition_matched", true).put("execute_allowed", true).put("duplicate", false);
            }
            throw new AssertionError("Unexpected stage: " + stage);
        };

        assertTrue(V2Commands.flushPendingResults(store, transport));
        assertEquals(java.util.Arrays.asList("RESULT", "ACK", "RESULT"), stages);
        assertTrue(store.tombstones.contains(cmdSent));
        assertTrue(store.pending.isEmpty());

        // 2. Interrupted ACK / server still QUEUED -> 409 COMMAND_NOT_ACKED + 409 COMMAND_NOT_SENT:
        //    MUST keep RESULT durable (no tombstone), bounded calls, and MUST NOT block a second pending command (e.g., UNLOCK or new session Y)
        String cmdQueued = "22222222-2222-4222-8222-222222222222";
        String cmdUnlock = "33333333-3333-4333-8333-333333333333";
        InMemoryResultStore restartStore = new InMemoryResultStore();
        restartStore.pending.put(cmdQueued, V2Commands.resultPayload(
                cmdQueued, "RECALL_LOAN", true, "", LockController.NONE,
                new JSONObject().put("session", "loan-x").put("revision", 5L), true, false));
        restartStore.pending.put(cmdUnlock, V2Commands.resultPayload(
                cmdUnlock, "UNLOCK", true, "", LockController.NONE,
                new JSONObject().put("session", "loan-y").put("revision", 9L), null, null));

        final int[] queuedCalls = {0};
        V2Commands.Transport mixedTransport = (action, body) -> {
            String id = body.getString("command_id");
            String stage = body.getString("stage");
            if (cmdQueued.equals(id)) {
                queuedCalls[0]++;
                if ("RESULT".equals(stage)) throw new ManagedRelay.Rejected(409, "COMMAND_NOT_ACKED");
                throw new ManagedRelay.Rejected(409, "COMMAND_NOT_SENT");
            }
            if (cmdUnlock.equals(id)) {
                return new JSONObject().put("command_id", cmdUnlock).put("state", "EXECUTED").put("duplicate", true);
            }
            throw new AssertionError("Unexpected id: " + id);
        };

        assertTrue(V2Commands.flushPendingResults(restartStore, mixedTransport));
        assertEquals(2, queuedCalls[0]); // bounded: 1 RESULT + 1 ACK probe
        assertFalse(restartStore.tombstones.contains(cmdQueued));
        assertTrue(restartStore.pending.containsKey(cmdQueued)); // preserved durable for restart
        assertTrue(restartStore.tombstones.contains(cmdUnlock)); // later command NOT blocked
        assertFalse(restartStore.pending.containsKey(cmdUnlock));

        // 3. After restart, server superseded old recall via force-return (SUPERSEDED / LOAN_CLOSED) -> cleaned up
        V2Commands.Transport afterForceReturn = (action, body) -> new JSONObject()
                .put("command_id", body.getString("command_id"))
                .put("state", "SUPERSEDED")
                .put("error_code", "LOAN_CLOSED")
                .put("condition_matched", false)
                .put("execute_allowed", false)
                .put("duplicate", true);
        assertTrue(V2Commands.flushPendingResults(restartStore, afterForceReturn));
        assertTrue(restartStore.tombstones.contains(cmdQueued));
        assertTrue(restartStore.pending.isEmpty());

        // 4. Session Y moved on: RESULT gets 409 COMMAND_NOT_ACKED, ACK probe gets FAILED/CONDITION_MISMATCH -> terminal -> tombstoned
        String cmdStale = "44444444-4444-4444-8444-444444444444";
        InMemoryResultStore staleStore = new InMemoryResultStore();
        staleStore.pending.put(cmdStale, V2Commands.resultPayload(
                cmdStale, "REASSIGN_REVOKE_LOCK", true, "", LockController.FULL_DO,
                new JSONObject().put("session", "loan-x").put("revision", 5L), true, true));
        V2Commands.Transport mismatchTransport = (action, body) -> {
            if ("RESULT".equals(body.getString("stage"))) {
                throw new ManagedRelay.Rejected(409, "COMMAND_NOT_ACKED");
            }
            return new JSONObject().put("command_id", cmdStale)
                    .put("state", "FAILED")
                    .put("error_code", "CONDITION_MISMATCH")
                    .put("condition_matched", false)
                    .put("execute_allowed", false);
        };
        assertTrue(V2Commands.flushPendingResults(staleStore, mismatchTransport));
        assertTrue(staleStore.tombstones.contains(cmdStale));
        assertTrue(staleStore.pending.isEmpty());
    }

    @Test
    public void noticeSurfaceArbitrationEnforcesSingleSurfaceLockPriorityAndPermissionTruth() throws Exception {
        // Launcher foreground always selects IN_APP_DIALOG (even if overlay permission is granted)
        assertEquals(NoticeInbox.SurfaceDecision.IN_APP_DIALOG,
                NoticeInbox.decideSurface(true, false, false, false, true, true, true));
        // Background with overlay permission selects OVERLAY
        assertEquals(NoticeInbox.SurfaceDecision.OVERLAY,
                NoticeInbox.decideSurface(true, false, false, false, false, true, true));
        // Background with overlay denied -> DEFERRED_NO_PERMISSION (never falls back to status bar notification!)
        assertEquals(NoticeInbox.SurfaceDecision.DEFERRED_NO_PERMISSION,
                NoticeInbox.decideSurface(true, false, false, false, false, false, true));
        // Background with BOTH overlay and notification restricted -> DEFERRED_NO_PERMISSION (never fakes displayed/fallback!)
        assertEquals(NoticeInbox.SurfaceDecision.DEFERRED_NO_PERMISSION,
                NoticeInbox.decideSurface(true, false, false, false, false, false, false));
        // Security lock, maintenance, or revoked ALWAYS suppress notice surface without faking read
        assertEquals(NoticeInbox.SurfaceDecision.SUPPRESSED_LOCK_OR_MAINTENANCE,
                NoticeInbox.decideSurface(true, false, true, false, true, true, true));
        assertEquals(NoticeInbox.SurfaceDecision.SUPPRESSED_LOCK_OR_MAINTENANCE,
                NoticeInbox.decideSurface(true, false, false, true, false, true, true));
        assertEquals(NoticeInbox.SurfaceDecision.SUPPRESSED_LOCK_OR_MAINTENANCE,
                NoticeInbox.decideSurface(true, true, false, false, true, true, true));

        // Per-message fallback notification IDs are deterministic and distinct per message_id
        String m1 = "11111111-1111-4111-8111-111111111111";
        String m2 = "22222222-2222-4222-8222-222222222222";
        assertEquals(NoticeOverlayService.fallbackNotificationId(m1),
                NoticeOverlayService.fallbackNotificationId("  11111111-1111-4111-8111-111111111111 "));
        assertNotEquals(NoticeOverlayService.fallbackNotificationId(m1),
                NoticeOverlayService.fallbackNotificationId(m2));
    }

    @Test
    public void noticeRevocationRemovesOnlyTargetIdBlocksStaleSnapshotAndPreservesReadReceipt() throws Exception {
        String id1 = "11111111-1111-4111-8111-111111111111";
        String id2 = "22222222-2222-4222-8222-222222222222";
        String idRead = "33333333-3333-4333-8333-333333333333";

        // Two notices with identical text (different IDs) + one already locally read (stage=2, ack=1)
        JSONArray prior = new JSONArray()
                .put(new JSONObject().put("message_id", id1).put("text", "Thông báo trùng text").put("deadline", 90_000L).put("boot", 1).put("stage", 1).put("ack", 1))
                .put(new JSONObject().put("message_id", id2).put("text", "Thông báo trùng text").put("deadline", 90_000L).put("boot", 1).put("stage", 0).put("ack", 0))
                .put(new JSONObject().put("message_id", idRead).put("text", "Đã đọc cục bộ").put("deadline", 90_000L).put("boot", 1).put("stage", 2).put("ack", 1));

        JSONArray revokes = new JSONArray()
                .put(new JSONObject().put("message_id", id1).put("revoked_at", 50_000L).put("revoke_revision", 1))
                .put(new JSONObject().put("message_id", idRead).put("revoked_at", 50_000L).put("revoke_revision", 1));

        NoticeInbox.RevokeResult res = NoticeInbox.applyRevocationsToState(
                prior, Collections.emptySet(), Collections.emptySet(), revokes);
        // id1 removed, id2 kept (duplicate text different ID!), idRead kept so its un-acked dismissed receipt still flushes!
        assertEquals(2, res.items.length());
        assertEquals(id2, res.items.getJSONObject(0).getString("message_id"));
        assertEquals(idRead, res.items.getJSONObject(1).getString("message_id"));
        assertTrue(res.revokedIds.contains(id1));
        assertTrue(res.pendingRevokeAcks.contains(id1));
        assertTrue(res.affectedIds.contains(id1));

        // Stale snapshot trying to re-deliver id1 must NOT resurrect it, while id2 remains active
        JSONArray staleSnapshot = new JSONArray()
                .put(new JSONObject().put("message_id", id1).put("text", "Thông báo trùng text").put("remaining_ms", 60_000L))
                .put(new JSONObject().put("message_id", id2).put("text", "Thông báo trùng text").put("remaining_ms", 60_000L));
        NoticeInbox.MergeResult afterStale = NoticeInbox.mergeSnapshot(
                res.items, Collections.emptySet(), res.revokedIds, staleSnapshot, 20_000L, 1, true);
        assertEquals(1, afterStale.items.length());
        assertEquals(id2, afterStale.items.getJSONObject(0).getString("message_id"));
    }

    @Test
    public void pack3AObservedValidationIsolatesMissingOr400WithoutDroppingOrFabricatingZero() throws Exception {
        // Explicit empty session + valid revision 26 is valid; missing session or missing/invalid revision is invalid
        JSONObject validEmpty = new JSONObject()
                .put("observed_loan_session_id", "")
                .put("observed_revision", 26L);
        assertEquals("empty", V2Commands.sessionPresence(validEmpty));
        assertEquals(26L, V2Commands.readObservedRevision(validEmpty));
        assertTrue(V2Commands.hasValidObservedCondition(validEmpty));

        JSONObject missingRev = new JSONObject().put("observed_loan_session_id", "sess-x");
        assertEquals("present", V2Commands.sessionPresence(missingRev));
        assertEquals(-1L, V2Commands.readObservedRevision(missingRev));
        assertFalse(V2Commands.hasValidObservedCondition(missingRev));

        JSONObject badRev = new JSONObject().put("observed_loan_session_id", "").put("observed_revision", "26");
        assertEquals(-1L, V2Commands.readObservedRevision(badRev));
        assertFalse(V2Commands.hasValidObservedCondition(badRev));

        JSONObject missingSess = new JSONObject().put("observed_revision", 26L);
        assertEquals("missing", V2Commands.sessionPresence(missingSess));
        assertFalse(V2Commands.hasValidObservedCondition(missingSess));

        // buildReconcileAck must NOT fabricate revision=0 or expected session when missing
        JSONObject ackMissing = V2Commands.buildReconcileAck("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1", missingRev);
        assertFalse(ackMissing.has("observed_revision"));
        assertEquals("sess-x", ackMissing.getString("observed_loan_session_id"));

        // flushPendingResults: legacy stored RESULT missing observed_revision is preserved durable & isolated;
        // a 400 COMMAND_CONDITION_REQUIRED RESULT is also preserved durable & isolated;
        // a third independent command still flushes cleanly.
        String cmdMissing = "11111111-1111-4111-8111-111111111111";
        String cmd400 = "22222222-2222-4222-8222-222222222222";
        String cmdOk = "33333333-3333-4333-8333-333333333333";

        InMemoryResultStore store = new InMemoryResultStore();
        store.pending.put(cmdMissing, new JSONObject()
                .put("command_id", cmdMissing).put("stage", "RESULT").put("command_type", "RECALL_LOAN")
                .put("status", "EXECUTED").put("outcome", "EXECUTED").put("lock_level", "NONE"));
        store.pending.put(cmd400, V2Commands.resultPayload(
                cmd400, "RECALL_LOAN", true, "", LockController.NONE,
                new JSONObject().put("session", "").put("revision", 26L), true, false));
        store.pending.put(cmdOk, V2Commands.resultPayload(
                cmdOk, "UNLOCK", true, "", LockController.NONE,
                new JSONObject().put("session", "").put("revision", 26L), null, null));

        java.util.List<String> sentIds = new java.util.ArrayList<>();
        V2Commands.Transport transport = (action, body) -> {
            String id = body.getString("command_id");
            sentIds.add(id);
            if (cmd400.equals(id)) {
                throw new ManagedRelay.Rejected(400, BorrowErrorMapper.COMMAND_CONDITION_REQUIRED,
                        -1L, -1L, BorrowErrorMapper.PHASE_PRE_SYNC, "cid-400-test", "none");
            }
            if (cmdOk.equals(id)) {
                return new JSONObject().put("command_id", cmdOk).put("state", "EXECUTED").put("duplicate", false);
            }
            throw new AssertionError("Should not have sent missing-observed payload: " + id);
        };

        assertTrue(V2Commands.flushPendingResults(store, transport));
        assertEquals(java.util.Arrays.asList(cmd400, cmdOk), sentIds);
        // Preserved durable, NOT tombstoned
        assertTrue(store.pending.containsKey(cmdMissing));
        assertFalse(store.tombstones.contains(cmdMissing));
        assertTrue(store.pending.containsKey(cmd400));
        assertFalse(store.tombstones.contains(cmd400));
        // Independent command succeeded and tombstoned
        assertTrue(store.tombstones.contains(cmdOk));
        assertFalse(store.pending.containsKey(cmdOk));
        // Diagnostics are sanitized and never contain raw session IDs
        assertEquals(2, store.diagnostics.size());
        assertTrue(store.diagnostics.get(0).contains("code=MISSING_OBSERVED_CONDITION"));
        assertTrue(store.diagnostics.get(0).contains("session=missing"));
        assertTrue(store.diagnostics.get(0).contains("recovery=isolated"));
        assertTrue(store.diagnostics.get(1).contains("code=COMMAND_CONDITION_REQUIRED"));
        assertTrue(store.diagnostics.get(1).contains("cid=cid-400-test"));
        assertTrue(store.diagnostics.get(1).contains("rev=26"));
        assertTrue(store.diagnostics.get(1).contains("session=empty"));
        assertTrue(store.diagnostics.get(1).contains("recovery=isolated"));

        // Sanitized user message for COMMAND_CONDITION_REQUIRED
        String uiMsg = BorrowErrorMapper.userMessage(BorrowErrorMapper.PHASE_PRE_SYNC, 400, BorrowErrorMapper.COMMAND_CONDITION_REQUIRED);
        assertFalse(uiMsg.contains("COMMAND_CONDITION_REQUIRED"));
        assertFalse(uiMsg.contains("400"));
        assertTrue(uiMsg.contains("đồng bộ"));
    }
}
