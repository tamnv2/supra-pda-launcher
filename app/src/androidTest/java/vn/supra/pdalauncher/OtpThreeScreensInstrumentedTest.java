package vn.supra.pdalauncher;

import android.app.AlertDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.content.SharedPreferences;
import android.util.Base64;
import android.widget.EditText;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.Arrays;
import java.util.BitSet;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.*;

/**
 * PACK5 4A end-to-end instrumented tests for all three OTP screens:
 *   1) Thoát MNV (EXIT_SESSION -> OfflineSessionJournal.confirmOfflineExit)
 *   2) Quản trị (ADMIN -> DeviceOtpV21.verifyPurposeRecovery)
 *   3) Mở khóa nghiệp vụ (ADMIN -> TimedLock.unlockWithOtp)
 *
 * All expected 6-digit OTP responses come from the Rust Manager contract vectors
 * (contracts/pda-v21/otp-vectors.json, verified by Rust Cmd::V21OtpIssue) rather than
 * being computed by Java helpers inside this test.
 */
@RunWith(AndroidJUnit4.class)
public class OtpThreeScreensInstrumentedTest {
    private static final String DK1 = "000000000000000000000000000000000000000000000000000000000000000b";
    private static final String KEY1_HEX = "488dbee59a593d2a3074e3a7b00b223dca221aa1052fa2bec5c801230e0a8800";
    private static final String SERIAL1 = "SN-V21-001";
    // Rust Manager Cmd::V21OtpIssue outputs for (DK1, SERIAL1, ver=1, challenge="0001"):
    private static final String RUST_EXIT_DK1_0001 = "856565";
    private static final String RUST_ADMIN_DK1_0001 = "512536";
    private static final String LEGACY_UNSCOPED_REC4_DK1_0001 = "088380";

    private static final String DK2 = "000000000000000000000000000000000000000000000000000000000000000c";
    private static final String KEY2_HEX = "161b20252a2f34393e43484d52575c61666b70757a7f84898e93989da2a7acb1";
    private static final String SERIAL2 = "SN-V21-002";
    // Rust Manager Cmd::V21OtpIssue outputs for (DK2, SERIAL2, ver=2, challenge="0042"):
    private static final String RUST_EXIT_DK2_0042 = "952950";
    private static final String RUST_ADMIN_DK2_0042 = "364123";

    private Context c;

    @Before
    public void resetState() throws Exception {
        c = InstrumentationRegistry.getInstrumentation().getTargetContext();
        cleanupAll();
    }

    @After
    public void tearDown() throws Exception {
        cleanupAll();
    }

    private void cleanupAll() throws Exception {
        DeviceOtpV21.clearForDeletion(c);
        AdminOtp.clearForDeletion(c);
        c.getSharedPreferences("managed_revocation_v1", Context.MODE_PRIVATE).edit().clear().commit();
        OfflineSessionJournal.wipeForRevocation(c);
        c.getSharedPreferences("managed_timed_lock", Context.MODE_PRIVATE).edit().clear().commit();
    }

    private static JSONObject remote(String deviceKey, String serial, String session, long loanRev, boolean returning, long otpVer, String otpState) throws Exception {
        return new JSONObject()
                .put("device_key", deviceKey)
                .put("serial", serial)
                .put("session", session)
                .put("employee_code", session.isEmpty() ? "" : "NV001")
                .put("loan_rev", loanRev)
                .put("return_pending", returning)
                .put("policy_rev", 0)
                .put("policy", new JSONArray())
                .put("otp_key_version", otpVer)
                .put("otp_key_state", otpState)
                .put("server_now_ms", System.currentTimeMillis());
    }

    private byte[] enrollAndProvisionOtp(String dk, String serial, String keyHex, long ver) throws Exception {
        Prefs.markRegistrySuccess(c, dk, "synthetic", 1, 1L);
        ManagedCredential.store(c, dk, "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd");
        byte[] pairingKey = new byte[32];
        Arrays.fill(pairingKey, (byte) 0x55);
        OfflineSessionJournal.provisionVerified(c, dk, pairingKey.clone(), remote(dk, serial, "", 0, false, ver, "PROVISIONED"), new JSONArray());

        JSONObject syncReply = remote(dk, serial, "", 0, false, ver, "PROVISIONED");
        DeviceOtpV21.syncProvisioning(c, syncReply, (action, body) -> {
            if ("otp-provision".equals(action)) {
                return new JSONObject()
                        .put("device_key", dk)
                        .put("serial", serial)
                        .put("otp_key_version", ver)
                        .put("state", "PROVISIONED")
                        .put("device_otp_key_hex", keyHex)
                        .put("server_now_ms", System.currentTimeMillis());
            }
            if ("otp-provision-ack".equals(action)) {
                return new JSONObject()
                        .put("ok", true)
                        .put("otp_key_version", ver)
                        .put("server_now_ms", System.currentTimeMillis());
            }
            throw new IllegalStateException("Unexpected action: " + action);
        });
        assertTrue("DeviceOtpV21 must be ACTIVE after zero-touch provision + ACK", DeviceOtpV21.available(c));
        assertEquals(ver, DeviceOtpV21.version(c));
        assertEquals(DeviceOtpV21.KeyState.ACTIVE, DeviceOtpV21.state(c));
        return pairingKey;
    }

    private OfflineSessionState borrowOffline(byte[] pairingKey, String dk, String employee) throws Exception {
        OfflineSessionState req = OfflineSessionJournal.request(c, employee);
        return OfflineSessionJournal.verify(c, OfflineUnlockCode.response(pairingKey, dk, req.challenge, employee));
    }

    /**
     * Restrict the production challenge BitSet so recoveryChallengeForPurpose naturally
     * draws the exact leading-zero challenge whose response was pre-issued by Rust Manager.
     */
    private void pinNextChallenge(DeviceOtpV21.Purpose purpose, int challengeIndex) {
        String suf = purpose == DeviceOtpV21.Purpose.EXIT_SESSION ? "_exit" : "_admin";
        BitSet used = new BitSet(10_000);
        used.set(0, 10_000);
        used.clear(challengeIndex);
        SharedPreferences p = c.getSharedPreferences("managed_device_otp_v21", Context.MODE_PRIVATE);
        assertTrue(p.edit()
                .putString("used_challenges" + suf, Base64.encodeToString(used.toByteArray(), Base64.NO_WRAP))
                .remove("challenge" + suf)
                .remove("challenge_session" + suf)
                .remove("challenge_key_ver" + suf)
                .commit());
    }

    @Test
    public void screen1_exitSession_realHandler_offlineJournal_reconnectIdempotency_andCrossPurposeReject() throws Exception {
        byte[] pairingKey = enrollAndProvisionOtp(DK1, SERIAL1, KEY1_HEX, 1L);

        // Start active loan session 1 offline
        OfflineSessionState loan1 = borrowOffline(pairingKey, DK1, "NV001");
        assertTrue(loan1.active());
        assertTrue(OfflineSessionJournal.active(c));

        // Prepare real exit challenge + leading-zero REC4P EXIT_SESSION challenge "0001"
        String exit16 = OfflineSessionJournal.exitChallenge(c);
        assertTrue(exit16.matches("[0-9]{16}"));
        pinNextChallenge(DeviceOtpV21.Purpose.EXIT_SESSION, 1);
        String ch4 = DeviceOtpV21.recoveryChallengeForPurpose(c, DeviceOtpV21.Purpose.EXIT_SESSION);
        assertEquals("0001", ch4);
        // Reopening dialog in same session retains the same challenge
        assertEquals("0001", DeviceOtpV21.recoveryChallengeForPurpose(c, DeviceOtpV21.Purpose.EXIT_SESSION));

        // Negative checks via real production handler:
        // 1) Cross-purpose ADMIN code from Rust Manager MUST be rejected
        assertFalse("ADMIN code must never exit session", OfflineSessionJournal.confirmOfflineExit(c, RUST_ADMIN_DK1_0001));
        assertTrue("Loan must remain active after cross-purpose reject", OfflineSessionJournal.active(c));
        // 2) Legacy unscoped REC4 code MUST be rejected
        assertFalse("Unscoped REC4 must never exit session", OfflineSessionJournal.confirmOfflineExit(c, LEGACY_UNSCOPED_REC4_DK1_0001));
        assertTrue(OfflineSessionJournal.active(c));

        // Positive check: Rust Manager EXIT_SESSION code succeeds through real handler!
        assertTrue("Rust Manager EXIT_SESSION code must confirm offline exit",
                OfflineSessionJournal.confirmOfflineExit(c, RUST_EXIT_DK1_0001));
        assertFalse("Loan must be cleared after confirmed exit", OfflineSessionJournal.active(c));

        // Verify durable v2_journal has EXIT entry for loan1 with otp_verified=true
        JSONArray journal = OfflineSessionJournal.syncState(c).optJSONArray("v2_journal");
        assertNotNull("v2_journal must exist", journal);
        boolean foundExit = false;
        for (int i = 0; i < journal.length(); i++) {
            JSONObject e = journal.getJSONObject(i);
            if ("EXIT".equals(e.optString("entry_type")) && loan1.session.equals(e.optString("session"))) {
                assertTrue(e.optBoolean("otp_verified", false));
                assertEquals("OTP", e.optString("auth_method"));
                foundExit = true;
            }
        }
        assertTrue("v2_journal must record EXIT entry for loan1", foundExit);

        // Start a brand-new loan session 2; replaying loan1's OTP must fail and not clobber session 2
        OfflineSessionState loan2 = borrowOffline(pairingKey, DK1, "NV002");
        assertTrue(loan2.active());
        assertNotEquals(loan1.session, loan2.session);
        OfflineSessionJournal.exitChallenge(c);
        assertFalse("Replayed EXIT_SESSION OTP must be rejected on new session",
                OfflineSessionJournal.confirmOfflineExit(c, RUST_EXIT_DK1_0001));
        assertTrue("Session 2 must remain intact", OfflineSessionJournal.active(c));
        assertEquals(loan2.session, OfflineSessionJournal.current(c).session);
    }

    @Test
    public void screen2_admin_realHandler_preservesLoanAndTimedLock_andRejectsExitCode() throws Exception {
        byte[] pairingKey = enrollAndProvisionOtp(DK1, SERIAL1, KEY1_HEX, 1L);

        OfflineSessionState loan = borrowOffline(pairingKey, DK1, "NV001");
        assertTrue(loan.active());
        TimedLock.accept(c, new JSONObject().put("revision", 10).put("remaining_ms", 60_000));
        assertTrue(TimedLock.active(c));

        pinNextChallenge(DeviceOtpV21.Purpose.ADMIN, 1);
        String ch4 = DeviceOtpV21.recoveryChallengeForPurpose(c, DeviceOtpV21.Purpose.ADMIN);
        assertEquals("0001", ch4);

        // Cross-purpose EXIT_SESSION code and unscoped REC4 must be rejected
        assertFalse("EXIT_SESSION code must be rejected on Admin screen",
                DeviceOtpV21.verifyPurposeRecovery(c, DeviceOtpV21.Purpose.ADMIN, RUST_EXIT_DK1_0001));
        assertFalse("Unscoped REC4 must be rejected on Admin screen",
                DeviceOtpV21.verifyPurposeRecovery(c, DeviceOtpV21.Purpose.ADMIN, LEGACY_UNSCOPED_REC4_DK1_0001));

        // Positive check: Rust Manager ADMIN code unlocks Admin screen
        assertTrue("Rust Manager ADMIN code must succeed on Admin screen",
                DeviceOtpV21.verifyPurposeRecovery(c, DeviceOtpV21.Purpose.ADMIN, RUST_ADMIN_DK1_0001));

        // Business side-effect invariants: Admin OTP MUST NOT exit MNV and MUST NOT clear TimedLock!
        assertTrue("Admin OTP must NOT exit active loan", OfflineSessionJournal.active(c));
        assertEquals(loan.session, OfflineSessionJournal.current(c).session);
        assertTrue("Admin OTP on Admin screen must NOT clear TimedLock", TimedLock.active(c));
        assertEquals(10L, TimedLock.revision(c));

        // Replay of the exact same ADMIN code must be rejected (challenge consumed)
        assertFalse("Replayed ADMIN code must be rejected",
                DeviceOtpV21.verifyPurposeRecovery(c, DeviceOtpV21.Purpose.ADMIN, RUST_ADMIN_DK1_0001));
    }

    @Test
    public void screen2_admin_mainActivityRealHandler_invokesCallbackOnce_changesAdminState_andPreservesLoanAndLock() throws Exception {
        byte[] pairingKey = enrollAndProvisionOtp(DK1, SERIAL1, KEY1_HEX, 1L);
        OfflineSessionState loan = borrowOffline(pairingKey, DK1, "NV001");
        assertTrue(loan.active());
        TimedLock.accept(c, new JSONObject().put("revision", 12).put("remaining_ms", 60_000));
        assertTrue(TimedLock.active(c));
        Prefs.clearGuardPause(c);
        assertFalse(Prefs.isGuardPaused(c));

        pinNextChallenge(DeviceOtpV21.Purpose.ADMIN, 1);
        AtomicInteger callbackCount = new AtomicInteger(0);
        AtomicReference<AlertDialog> dialogRef = new AtomicReference<>();

        try (ActivityScenario<MainActivity> scenario = ActivityScenario.launch(MainActivity.class)) {
            scenario.onActivity(activity -> {
                AlertDialog dlg = activity.showFleetAdminOtpDialog("Quản trị (OTP)", () -> {
                    callbackCount.incrementAndGet();
                    Prefs.beginGuardPause(activity);
                });
                dialogRef.set(dlg);
                assertNotNull(dlg);
                assertTrue("Admin OTP dialog must be shown", dlg.isShowing());
            });
            // Dialog.show() posts OnShowListener asynchronously to Main Looper; drain before clicking.
            InstrumentationRegistry.getInstrumentation().waitForIdleSync();

            scenario.onActivity(activity -> {
                AlertDialog dlg = dialogRef.get();
                EditText input = dlg.findViewById(android.R.id.edit);
                assertNotNull("Admin OTP dialog must contain EditText", input);

                // 1) Cross-purpose EXIT_SESSION code -> callback must not fire, admin state unchanged
                input.setText(RUST_EXIT_DK1_0001);
                dlg.getButton(DialogInterface.BUTTON_POSITIVE).performClick();
                assertEquals(0, callbackCount.get());
                assertFalse(Prefs.isGuardPaused(activity));
                assertTrue(dlg.isShowing());

                // 2) Unscoped legacy REC4 code -> callback must not fire (keep under 3-attempt lockout)
                input.setText(LEGACY_UNSCOPED_REC4_DK1_0001);
                dlg.getButton(DialogInterface.BUTTON_POSITIVE).performClick();
                assertEquals(0, callbackCount.get());
                assertFalse(Prefs.isGuardPaused(activity));
                assertTrue(dlg.isShowing());

                // 3) Valid Rust ADMIN code -> callback fires exactly once, admin state changes
                input.setText(RUST_ADMIN_DK1_0001);
                dlg.getButton(DialogInterface.BUTTON_POSITIVE).performClick();
                assertEquals("Callback must fire exactly once", 1, callbackCount.get());
                assertTrue("Real admin state (guard pause) must change", Prefs.isGuardPaused(activity));
                assertFalse("Dialog must dismiss on success", dlg.isShowing());

                // 4) Reopen dialog to test replay rejection
                AlertDialog dlg2 = activity.showFleetAdminOtpDialog("Quản trị (OTP)", callbackCount::incrementAndGet);
                dialogRef.set(dlg2);
            });
            InstrumentationRegistry.getInstrumentation().waitForIdleSync();

            scenario.onActivity(activity -> {
                AlertDialog dlg2 = dialogRef.get();
                EditText input2 = dlg2.findViewById(android.R.id.edit);
                input2.setText(RUST_ADMIN_DK1_0001);
                dlg2.getButton(DialogInterface.BUTTON_POSITIVE).performClick();
                assertEquals("Replayed ADMIN code must not invoke callback again", 1, callbackCount.get());
                assertTrue(dlg2.isShowing());
                dlg2.dismiss();
            });
        }

        // Active MNV and TimedLock must remain intact
        assertTrue("Active MNV must be preserved", OfflineSessionJournal.active(c));
        assertEquals(loan.session, OfflineSessionJournal.current(c).session);
        assertTrue("Active TimedLock must be preserved", TimedLock.active(c));
        assertEquals(12L, TimedLock.revision(c));
        Prefs.clearGuardPause(c);
    }

    @Test
    public void screen3_timedLockUnlock_realHandler_preservesLoan_preventsResurrection_andRespectsNewRevision() throws Exception {
        byte[] pairingKey = enrollAndProvisionOtp(DK2, SERIAL2, KEY2_HEX, 2L);

        OfflineSessionState loan = borrowOffline(pairingKey, DK2, "NV001");
        assertTrue(loan.active());
        TimedLock.accept(c, new JSONObject().put("revision", 20).put("remaining_ms", 60_000));
        assertTrue(TimedLock.active(c));

        pinNextChallenge(DeviceOtpV21.Purpose.ADMIN, 42);
        String ch4 = DeviceOtpV21.recoveryChallengeForPurpose(c, DeviceOtpV21.Purpose.ADMIN);
        assertEquals("0042", ch4);

        // Negative checks via real TimedLock.unlockWithOtp handler:
        // 1) Cross-purpose EXIT_SESSION code rejected
        assertFalse("EXIT_SESSION code must be rejected on TimedLock unlock",
                TimedLock.unlockWithOtp(c, 20L, RUST_EXIT_DK2_0042, true));
        assertTrue(TimedLock.active(c));
        // 2) Wrong expected revision rejected without consuming challenge
        assertFalse("Stale revision must be rejected",
                TimedLock.unlockWithOtp(c, 19L, RUST_ADMIN_DK2_0042, true));
        assertTrue(TimedLock.active(c));

        // Positive check: Rust Manager ADMIN code clears rev 20 via real TimedLock handler!
        assertTrue("Rust Manager ADMIN code must unlock TimedLock rev 20",
                TimedLock.unlockWithOtp(c, 20L, RUST_ADMIN_DK2_0042, true));
        assertFalse("TimedLock must be inactive after unlock", TimedLock.active(c));
        assertEquals(20L, TimedLock.localUnlockRevision(c));
        assertTrue("TimedLock unlock must preserve active loan", OfflineSessionJournal.active(c));
        assertEquals(loan.session, OfflineSessionJournal.current(c).session);

        // Reconnect / resync with same rev 20 MUST NOT resurrect cleared lock!
        TimedLock.accept(c, new JSONObject().put("revision", 20).put("remaining_ms", 60_000));
        assertFalse("Same revision 20 must not resurrect after local unlock", TimedLock.active(c));

        // Newer lock revision 21 MUST take effect, and old OTP MUST NOT unlock it!
        TimedLock.accept(c, new JSONObject().put("revision", 21).put("remaining_ms", 60_000));
        assertTrue("Newer revision 21 must lock device", TimedLock.active(c));
        assertFalse("Old OTP must never unlock newer revision 21",
                TimedLock.unlockWithOtp(c, 21L, RUST_ADMIN_DK2_0042, true));
        assertTrue(TimedLock.active(c));
    }

    @Test
    public void screen3_indefiniteLock_requiresRecoveryPrereq_andUnlocksViaAdminOtpPreservingLoan() throws Exception {
        // 1) Without recovery key provisioned, indefinite lock MUST refuse safely (no hard-lock!)
        TimedLock.accept(c, new JSONObject()
                .put("revision", 30)
                .put("mode", "INDEFINITE")
                .put("desired_state", "LOCKED")
                .put("remaining_ms", 0));
        assertFalse("Indefinite lock without recovery key must NOT hard-lock", TimedLock.active(c));
        assertFalse(TimedLock.isIndefinite(c));
        assertEquals(30L, TimedLock.rejectedRevision(c));
        assertEquals("NO_ACTIVE_RECOVERY_KEY", TimedLock.rejectedReason(c));

        // 2) Provision active REC4P + active MNV -> indefinite lock succeeds
        byte[] pairingKey = enrollAndProvisionOtp(DK2, SERIAL2, KEY2_HEX, 2L);
        OfflineSessionState loan = borrowOffline(pairingKey, DK2, "NV001");
        assertTrue(loan.active());
        TimedLock.accept(c, new JSONObject()
                .put("revision", 31)
                .put("mode", "INDEFINITE")
                .put("desired_state", "LOCKED")
                .put("remaining_ms", 0));
        assertTrue("Indefinite lock must be active", TimedLock.active(c));
        assertTrue("Indefinite flag must be set", TimedLock.isIndefinite(c));
        assertEquals(0L, TimedLock.remaining(c));
        assertEquals(0L, TimedLock.rejectedRevision(c));

        // 3) EXIT_SESSION code must NOT unlock indefinite lock; Rust ADMIN code unlocks & preserves MNV
        pinNextChallenge(DeviceOtpV21.Purpose.ADMIN, 42);
        assertEquals("0042", DeviceOtpV21.recoveryChallengeForPurpose(c, DeviceOtpV21.Purpose.ADMIN));
        assertFalse(TimedLock.unlockWithOtp(c, 31L, RUST_EXIT_DK2_0042, true));
        assertTrue(TimedLock.isIndefinite(c));
        assertTrue(TimedLock.unlockWithOtp(c, 31L, RUST_ADMIN_DK2_0042, true));
        assertFalse(TimedLock.active(c));
        assertFalse(TimedLock.isIndefinite(c));
        assertTrue("MNV must remain active after indefinite unlock", OfflineSessionJournal.active(c));
        assertEquals(loan.session, OfflineSessionJournal.current(c).session);

        // 4) Same revision 31 snapshot after reconnect must NOT resurrect indefinite lock
        TimedLock.accept(c, new JSONObject()
                .put("revision", 31)
                .put("mode", "INDEFINITE")
                .put("desired_state", "LOCKED")
                .put("remaining_ms", 0));
        assertFalse("Same revision must not resurrect after local OTP unlock", TimedLock.active(c));
    }

    @Test
    public void screen3_p0_rejectedIndefiniteReplacementPreservesActiveTimedLockAndExplicitUnlockClearsIt() throws Exception {
        // 1) Active TIMED lock r1 = 10 min (without recovery key provisioned so r2 INDEFINITE rejects)
        TimedLock.accept(c, new JSONObject()
                .put("revision", 40)
                .put("mode", "TIMED")
                .put("desired_state", "LOCKED")
                .put("status", "PENDING_DELIVERY")
                .put("command_status", "PENDING_DELIVERY")
                .put("remaining_ms", 600_000));
        assertTrue("r1 TIMED lock must be active", TimedLock.active(c));
        assertFalse(TimedLock.isIndefinite(c));
        assertEquals(40L, TimedLock.revision(c));
        long remBeforeReject = TimedLock.remaining(c);
        assertTrue("r1 must have ~10m remaining", remBeforeReject > 500_000L && remBeforeReject <= 600_000L);

        // 2) Replacement r2 (INDEFINITE) arrives while recovery key is missing -> PDA rejects r2, keeps r1!
        TimedLock.accept(c, new JSONObject()
                .put("revision", 41)
                .put("mode", "INDEFINITE")
                .put("desired_state", "LOCKED")
                .put("status", "PENDING_DELIVERY")
                .put("command_status", "PENDING_DELIVERY")
                .put("remaining_ms", 0)
                .put("active_lock", true)
                .put("active_revision", 40)
                .put("active_mode", "TIMED"));
        assertTrue("r1 MUST stay active after rejecting r2", TimedLock.active(c));
        assertFalse(TimedLock.isIndefinite(c));
        assertEquals(40L, TimedLock.revision(c));
        assertEquals(41L, TimedLock.rejectedRevision(c));
        assertEquals("NO_ACTIVE_RECOVERY_KEY", TimedLock.rejectedReason(c));

        // 3) Server confirms r2 REJECTED while preserving active r1 -> clears pending rejection, keeps r1 intact!
        TimedLock.accept(c, new JSONObject()
                .put("revision", 41)
                .put("received_revision", 41)
                .put("applied_revision", 40)
                .put("desired_state", "LOCKED")
                .put("mode", "TIMED")
                .put("status", "LOCKED")
                .put("command_status", "REJECTED")
                .put("command_reason", "NO_ACTIVE_RECOVERY_KEY")
                .put("remaining_ms", 480_000)
                .put("active_lock", true)
                .put("active_revision", 40)
                .put("active_mode", "TIMED")
                .put("active_remaining_ms", 480_000));
        assertTrue("r1 MUST remain active after server REJECTED response", TimedLock.active(c));
        assertEquals(40L, TimedLock.revision(c));
        assertEquals(41L, TimedLock.commandRevision(c));
        assertEquals(0L, TimedLock.rejectedRevision(c));

        // 4) Even if a broken/old response sends status=REJECTED + desired_state=UNLOCKED + remaining_ms=0, r1 stays active
        TimedLock.accept(c, new JSONObject()
                .put("revision", 42)
                .put("desired_state", "UNLOCKED")
                .put("mode", "NONE")
                .put("remaining_ms", 0)
                .put("status", "REJECTED"));
        assertTrue("Defensive: REJECTED must never clear active r1", TimedLock.active(c));
        assertEquals(40L, TimedLock.revision(c));

        // 5) Explicit Manager UNLOCK (r43) cleanly clears r1
        TimedLock.accept(c, new JSONObject()
                .put("revision", 43)
                .put("desired_state", "UNLOCKED")
                .put("mode", "NONE")
                .put("remaining_ms", 0)
                .put("status", "UNLOCK_QUEUED")
                .put("command_status", "UNLOCK_QUEUED")
                .put("active_lock", false));
        assertFalse("Explicit Manager UNLOCK must clear active r1", TimedLock.active(c));
        assertEquals(43L, TimedLock.revision(c));
    }

    @Test
    public void canonicalIdSerial_keyRotationInvalidatesOldKey_andLockoutAfterThreeFailures() throws Exception {
        enrollAndProvisionOtp(DK1, "ID:DEADBEEF01", KEY1_HEX, 1L);

        // Rotate key from v1 -> v2 via zero-touch syncProvisioning
        JSONObject rotateSync = remote(DK1, "ID:DEADBEEF01", "", 0, false, 2L, "PROVISIONED");
        DeviceOtpV21.syncProvisioning(c, rotateSync, (action, body) -> {
            if ("otp-provision".equals(action)) {
                return new JSONObject()
                        .put("device_key", DK1)
                        .put("serial", "ID:DEADBEEF01")
                        .put("otp_key_version", 2L)
                        .put("state", "PROVISIONED")
                        .put("device_otp_key_hex", KEY2_HEX)
                        .put("server_now_ms", System.currentTimeMillis());
            }
            return new JSONObject().put("ok", true).put("otp_key_version", 2L).put("server_now_ms", System.currentTimeMillis());
        });
        assertEquals(2L, DeviceOtpV21.version(c));

        // Generate challenge under v2 and verify 3 wrong attempts trigger temporary lockout
        pinNextChallenge(DeviceOtpV21.Purpose.ADMIN, 1);
        assertEquals("0001", DeviceOtpV21.recoveryChallengeForPurpose(c, DeviceOtpV21.Purpose.ADMIN));
        assertFalse(DeviceOtpV21.verifyPurposeRecovery(c, DeviceOtpV21.Purpose.ADMIN, "111111"));
        assertFalse(DeviceOtpV21.verifyPurposeRecovery(c, DeviceOtpV21.Purpose.ADMIN, "222222"));
        assertFalse(DeviceOtpV21.verifyPurposeRecovery(c, DeviceOtpV21.Purpose.ADMIN, "333333"));
        // 4th attempt is locked out even if challenge matches
        assertFalse("Old v1 code and locked-out attempts must be rejected",
                DeviceOtpV21.verifyPurposeRecovery(c, DeviceOtpV21.Purpose.ADMIN, RUST_ADMIN_DK1_0001));
    }
}
