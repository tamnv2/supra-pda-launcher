package vn.supra.pdalauncher;

import org.json.JSONObject;
import org.junit.Test;

import static org.junit.Assert.assertEquals;

/**
 * 1A P0 unit tests for TimedLock.classifyIncoming:
 * verifies rejected/expired replacement commands never trigger unlock of an active prior lock,
 * while explicit unlocks and legacy Backend #1070 payloads keep exact behavior.
 */
public class TimedLockReplacementTest {

    @Test
    public void rejectedReplacementWithActiveR1_settlesCommandWithoutUnlocking() throws Exception {
        JSONObject serverAfterReject = new JSONObject()
                .put("revision", 2)
                .put("received_revision", 2)
                .put("applied_revision", 1)
                .put("desired_state", "LOCKED")
                .put("mode", "TIMED")
                .put("remaining_ms", 480_000)
                .put("status", "LOCKED")
                .put("command_status", "REJECTED")
                .put("command_mode", "INDEFINITE")
                .put("command_reason", "NO_ACTIVE_RECOVERY_KEY")
                .put("active_lock", true)
                .put("active_revision", 1)
                .put("active_mode", "TIMED")
                .put("active_remaining_ms", 480_000);

        assertEquals(
                TimedLock.IncomingAction.SETTLE_FAILED_COMMAND,
                TimedLock.classifyIncoming(serverAfterReject, 1L, 0L));
    }

    @Test
    public void defensive_evenLegacyBrokenRejectedUnlockedPayloadNeverUnlocksActiveR1() throws Exception {
        // Exact pre-fix P0 payload from 20d6a39a8: desired_state=UNLOCKED, mode=NONE, remaining_ms=0, status=REJECTED
        JSONObject brokenPayload = new JSONObject()
                .put("revision", 2)
                .put("desired_state", "UNLOCKED")
                .put("mode", "NONE")
                .put("remaining_ms", 0)
                .put("status", "REJECTED");

        assertEquals(
                TimedLock.IncomingAction.SETTLE_FAILED_COMMAND,
                TimedLock.classifyIncoming(brokenPayload, 1L, 0L));
    }

    @Test
    public void expiredReplacementOverIndefiniteR1_settlesCommandWithoutUnlocking() throws Exception {
        JSONObject expiredPayload = new JSONObject()
                .put("revision", 2)
                .put("desired_state", "LOCKED")
                .put("mode", "INDEFINITE")
                .put("status", "LOCKED")
                .put("command_status", "EXPIRED")
                .put("active_lock", true)
                .put("active_revision", 1)
                .put("active_mode", "INDEFINITE");

        assertEquals(
                TimedLock.IncomingAction.SETTLE_FAILED_COMMAND,
                TimedLock.classifyIncoming(expiredPayload, 1L, 0L));
    }

    @Test
    public void explicitManagerUnlockAndLegacy1070Unlock_alwaysUnlock() throws Exception {
        JSONObject v2Unlock = new JSONObject()
                .put("revision", 3)
                .put("desired_state", "UNLOCKED")
                .put("mode", "NONE")
                .put("remaining_ms", 0)
                .put("status", "UNLOCK_QUEUED")
                .put("command_status", "UNLOCK_QUEUED")
                .put("active_lock", false);
        assertEquals(
                TimedLock.IncomingAction.UNLOCK,
                TimedLock.classifyIncoming(v2Unlock, 1L, 0L));

        // Legacy Backend #1070 has no mode/desired_state/status/command_status
        JSONObject legacy1070Lock = new JSONObject()
                .put("revision", 1)
                .put("remaining_ms", 300_000);
        assertEquals(
                TimedLock.IncomingAction.APPLY_TIMED,
                TimedLock.classifyIncoming(legacy1070Lock, 0L, 0L));

        JSONObject legacy1070Unlock = new JSONObject()
                .put("revision", 2)
                .put("remaining_ms", 0);
        assertEquals(
                TimedLock.IncomingAction.UNLOCK,
                TimedLock.classifyIncoming(legacy1070Unlock, 1L, 0L));
    }

    @Test
    public void pendingIndefiniteReplacement_attemptsApplyIndefiniteSoDeviceEvaluatesPrereq() throws Exception {
        JSONObject pendingIndef = new JSONObject()
                .put("revision", 2)
                .put("desired_state", "LOCKED")
                .put("mode", "INDEFINITE")
                .put("remaining_ms", 0)
                .put("status", "PENDING_DELIVERY")
                .put("command_status", "PENDING_DELIVERY")
                .put("active_lock", true)
                .put("active_revision", 1)
                .put("active_mode", "TIMED");
        assertEquals(
                TimedLock.IncomingAction.APPLY_INDEFINITE,
                TimedLock.classifyIncoming(pendingIndef, 1L, 0L));
    }
}
