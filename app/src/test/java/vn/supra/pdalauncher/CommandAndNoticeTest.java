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
}
