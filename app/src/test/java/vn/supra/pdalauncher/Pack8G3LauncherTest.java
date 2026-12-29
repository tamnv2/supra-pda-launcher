package vn.supra.pdalauncher;

import android.content.pm.PackageManager;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * PACK8 G3 unit test suite covering:
 * - Task 2 (B2 immediate MNV close & durable ACK)
 * - Task 3 (Dim/suspended app reconciliation & readback)
 * - Task 4 (A1 offline Bluetooth export lease & redaction)
 * - Task 5 (C1 unified OTP verifier)
 * - Task 6 (Notice explicit READ semantics)
 */
public class Pack8G3LauncherTest {
    private static final String DEVICE_KEY =
            "1111111111111111111111111111111111111111111111111111111111111111";
    private static final String DEVICE_KEY_2 =
            "2222222222222222222222222222222222222222222222222222222222222222";

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    // =========================================================================
    // TASK 2: B2 immediate MNV close & durable ACK
    // =========================================================================

    private JSONObject activeJournal(String session, String emp, long sessionRev, long loanRev) throws Exception {
        return new JSONObject()
                .put("device", DEVICE_KEY)
                .put("employee", emp)
                .put("challenge", "")
                .put("session", session)
                .put("failures", 0)
                .put("blocked", 0L)
                .put("elapsed", 100L)
                .put("session_revision", sessionRev)
                .put("loan_rev", loanRev)
                .put("pending", new JSONArray())
                .put("v2_journal", new JSONArray());
    }

    @Test
    public void b2ImmediateServerCloseClearsActiveLoanAndPersistsExactClosureAck() throws Exception {
        JSONObject j = activeJournal("sess-100", "NV101", 1L, 1L);
        j.put("shift_state", new JSONObject().put("session", "sess-100").put("shift", "S1"));
        JSONObject remote = new JSONObject()
                .put("session", "")
                .put("session_revision", 2L)
                .put("session_synced_revision", 1L)
                .put("last_returned_session", "sess-100")
                .put("loan_rev", 2L);

        boolean closed = OfflineSessionJournal.applyServerClosureToJournal(j, remote);
        assertTrue("Authoritative server closure must apply immediately", closed);
        assertEquals("", j.optString("session", ""));
        assertFalse("Shift state cleared on closure", j.has("shift_state"));
        assertEquals(2L, j.getLong("session_revision"));

        JSONObject ack = j.optJSONObject("pending_closure_ack");
        assertNotNull("Exact closure ACK persisted atomically", ack);
        assertEquals(2L, ack.getLong("revision"));
        assertEquals("sess-100", ack.getString("session"));

        // Server confirms session_synced_revision=2 -> pending ACK retired cleanly
        JSONObject ackedRemote = new JSONObject()
                .put("session", "")
                .put("session_revision", 2L)
                .put("session_synced_revision", 2L)
                .put("last_returned_session", "sess-100");
        OfflineSessionJournal.applyServerClosureToJournal(j, ackedRemote);
        assertNull("Pending closure ACK retired after server confirms sync", j.optJSONObject("pending_closure_ack"));
    }

    @Test
    public void b2NeverFabricatesAckFromUnrelatedIdleSnapshotOrClobbersNewerOfflineLoan() throws Exception {
        // Case 1: Fresh idle device sees unrelated last_returned_session -> no fabricated ACK
        JSONObject idleJ = activeJournal("", "", 1L, 1L);
        JSONObject remote = new JSONObject()
                .put("session", "")
                .put("session_revision", 2L)
                .put("session_synced_revision", 1L)
                .put("last_returned_session", "unrelated-old-sess");
        assertFalse(OfflineSessionJournal.applyServerClosureToJournal(idleJ, remote));
        assertNull("Must never fabricate ACK from unrelated idle snapshot", idleJ.optJSONObject("pending_closure_ack"));

        // Case 2: Device already borrowed newer offline session sess-200 while server closed sess-100
        JSONObject newerJ = activeJournal("sess-200", "NV101", 1L, 1L);
        newerJ.put("v2_journal", new JSONArray()
                .put(new JSONObject().put("entry_type", "EXIT").put("session", "sess-100"))
                .put(new JSONObject().put("entry_type", "BORROW").put("session", "sess-200")));
        JSONObject closeOld = new JSONObject()
                .put("session", "")
                .put("session_revision", 2L)
                .put("session_synced_revision", 1L)
                .put("last_returned_session", "sess-100");
        OfflineSessionJournal.applyServerClosureToJournal(newerJ, closeOld);
        assertEquals("Newer offline loan sess-200 must NOT be silently logged out",
                "sess-200", newerJ.optString("session", ""));
        assertNull("Must NOT send idle closure ACK while newer loan is active",
                newerJ.optJSONObject("pending_closure_ack"));
        assertEquals("Stale EXIT(sess-100) pruned while BORROW(sess-200) preserved",
                1, newerJ.getJSONArray("v2_journal").length());
        assertEquals("sess-200", newerJ.getJSONArray("v2_journal").getJSONObject(0).getString("session"));
    }

    @Test
    public void b2PreservesConditionalHoldAndPendingResults() throws Exception {
        JSONObject j = activeJournal("sess-100", "NV101", 1L, 1L);
        j.put("conditional_holds", new JSONArray().put(new JSONObject().put("command_id", "cmd-1")));
        JSONObject remote = new JSONObject()
                .put("session", "")
                .put("session_revision", 2L)
                .put("session_synced_revision", 1L)
                .put("last_returned_session", "sess-100");
        assertFalse("Conditional hold must block premature closure wipe",
                OfflineSessionJournal.applyServerClosureToJournal(j, remote));
        assertEquals("sess-100", j.optString("session"));

        j.put("conditional_holds", new JSONArray());
        j.put("v2_results", new JSONObject().put("cmd-1", new JSONObject().put("status", "OK")));
        assertFalse("Pending command RESULT must block premature closure wipe",
                OfflineSessionJournal.applyServerClosureToJournal(j, remote));
    }

    // =========================================================================
    // TASK 3: Dim/suspended app reconciliation & readback
    // =========================================================================

    @Test
    public void ownerReconcileUnsuspendsUntrackedAllowedPackageAndVerifiesReadback() {
        Map<String, Boolean> actualSuspended = new HashMap<>();
        actualSuspended.put("com.example.allowed_untracked", true);
        actualSuspended.put("com.example.external_locked", true);
        actualSuspended.put("com.example.blocked_app", false);
        actualSuspended.put("com.android.settings", true); // protected

        Set<String> eligible = new HashSet<>(Arrays.asList(
                "com.example.allowed_untracked",
                "com.example.external_locked",
                "com.example.blocked_app",
                "com.android.settings"));
        Set<String> desiredSuspend = new HashSet<>(Collections.singletonList("com.example.blocked_app"));
        Set<String> initialTracked = new HashSet<>(); // Lost tracking!

        EnterprisePolicy.ReconcileOps ops = new EnterprisePolicy.ReconcileOps() {
            @Override public boolean isOwner() { return true; }
            @Override public boolean isPackageInstalled(String pkg) { return actualSuspended.containsKey(pkg); }
            @Override public boolean isPackageSuspended(String pkg) throws PackageManager.NameNotFoundException {
                Boolean v = actualSuspended.get(pkg);
                if (v == null) throw new PackageManager.NameNotFoundException(pkg);
                return v;
            }
            @Override public boolean setPackageSuspended(String pkg, boolean suspended) {
                if ("com.example.external_locked".equals(pkg) && !suspended) {
                    // DPM call succeeds for our admin, but external admin keeps it suspended!
                    return true;
                }
                actualSuspended.put(pkg, suspended);
                return true;
            }
            @Override public void saveTracked(Set<String> tracked) { }
            @Override public void saveDiagnostics(Set<String> f, Set<String> e, boolean err) { }
            @Override public void recordEvent(String event, String detail) { }
            @Override public long currentEpoch() { return 42L; }
        };

        EnterprisePolicy.ReconcileResult res = EnterprisePolicy.reconcileCore(
                42L, eligible, desiredSuspend, initialTracked, false, ops);

        assertFalse(res.abortedStaleEpoch);
        assertTrue("Untracked allowed package must be unsuspended & recovered",
                res.recoveredUntracked.contains("com.example.allowed_untracked"));
        assertFalse(actualSuspended.get("com.example.allowed_untracked"));
        assertTrue("Still-suspended package after owner unsuspend marked verified external",
                res.externalSuspended.contains("com.example.external_locked"));
        assertTrue("Blocked package suspended and tracked",
                res.tracked.contains("com.example.blocked_app") && actualSuspended.get("com.example.blocked_app"));
        assertTrue("Protected package untouched", actualSuspended.get("com.android.settings"));
    }

    @Test
    public void staleEpochAndNonOwnerDoNotMutatePackagesAndUiDistinguishesSuspensionSources() {
        Map<String, Boolean> actualSuspended = new HashMap<>();
        actualSuspended.put("com.example.app", true);
        int[] dpmCalls = {0};

        EnterprisePolicy.ReconcileOps staleOps = new EnterprisePolicy.ReconcileOps() {
            @Override public boolean isOwner() { return true; }
            @Override public boolean isPackageInstalled(String pkg) { return true; }
            @Override public boolean isPackageSuspended(String pkg) { return true; }
            @Override public boolean setPackageSuspended(String pkg, boolean suspended) { dpmCalls[0]++; return true; }
            @Override public void saveTracked(Set<String> tracked) { }
            @Override public void saveDiagnostics(Set<String> f, Set<String> e, boolean err) { }
            @Override public void recordEvent(String event, String detail) { }
            @Override public long currentEpoch() { return 99L; } // Advanced!
        };
        EnterprisePolicy.ReconcileResult staleRes = EnterprisePolicy.reconcileCore(
                42L, Collections.singleton("com.example.app"), Collections.emptySet(),
                Collections.emptySet(), false, staleOps);
        assertTrue("Stale epoch callback must abort immediately", staleRes.abortedStaleEpoch);
        assertEquals(0, dpmCalls[0]);

        // Non-owner must never call DPM
        EnterprisePolicy.ReconcileOps nonOwnerOps = new EnterprisePolicy.ReconcileOps() {
            @Override public boolean isOwner() { return false; }
            @Override public boolean isPackageInstalled(String pkg) { return true; }
            @Override public boolean isPackageSuspended(String pkg) { return true; }
            @Override public boolean setPackageSuspended(String pkg, boolean suspended) { dpmCalls[0]++; return true; }
            @Override public void saveTracked(Set<String> tracked) { }
            @Override public void saveDiagnostics(Set<String> f, Set<String> e, boolean err) { }
            @Override public void recordEvent(String event, String detail) { }
            @Override public long currentEpoch() { return 42L; }
        };
        EnterprisePolicy.reconcileCore(42L, Collections.singleton("com.example.app"),
                Collections.emptySet(), Collections.emptySet(), false, nonOwnerOps);
        assertEquals(0, dpmCalls[0]);

        // UI decisions distinguish own failed/tracked vs verified external vs unknown source
        LauncherUiDecisions.LaunchDecision own = LauncherUiDecisions.classifyLaunchDecision(
                "com.example.app", true, true, false, false, false,
                LauncherUiDecisions.LAUNCH_STATE_SUSPENDED, true, false, true, Collections.emptySet(), false);
        assertEquals(LauncherUiDecisions.LaunchBlockCode.ANDROID_SUSPENDED_BY_LAUNCHER, own.code);

        LauncherUiDecisions.LaunchDecision verifiedExt = LauncherUiDecisions.classifyLaunchDecision(
                "com.example.app", true, true, false, false, false,
                LauncherUiDecisions.LAUNCH_STATE_SUSPENDED, false, true, true, Collections.emptySet(), false);
        assertEquals(LauncherUiDecisions.LaunchBlockCode.ANDROID_SUSPENDED_EXTERNAL, verifiedExt.code);

        LauncherUiDecisions.LaunchDecision unknown = LauncherUiDecisions.classifyLaunchDecision(
                "com.example.app", true, true, false, false, false,
                LauncherUiDecisions.LAUNCH_STATE_SUSPENDED, false, false, true, Collections.emptySet(), false);
        assertEquals(LauncherUiDecisions.LaunchBlockCode.ANDROID_SUSPENDED_UNKNOWN, unknown.code);
    }

    // =========================================================================
    // TASK 4: A1 offline Bluetooth export lease & redaction
    // =========================================================================

    @Test
    public void bluetoothExportLeaseFailsClosedOnExpiryRebootLogoutRevoke() {
        BluetoothDiagnosticExport.LeaseState lease = new BluetoothDiagnosticExport.LeaseState(
                true, "lease-1", 10_000L, 10_000L + BluetoothDiagnosticExport.MAX_LEASE_MS,
                5, "proc-A", DEVICE_KEY, "/tmp/x.zip", "content://x");

        assertTrue(BluetoothDiagnosticExport.isLeaseValid(
                lease, 20_000L, 5, "proc-A", DEVICE_KEY, true, false, false));
        // Expired
        assertFalse(BluetoothDiagnosticExport.isLeaseValid(
                lease, 10_000L + BluetoothDiagnosticExport.MAX_LEASE_MS, 5, "proc-A", DEVICE_KEY, true, false, false));
        // Rebooted
        assertFalse(BluetoothDiagnosticExport.isLeaseValid(
                lease, 20_000L, 6, "proc-A", DEVICE_KEY, true, false, false));
        // Process died/restarted
        assertFalse(BluetoothDiagnosticExport.isLeaseValid(
                lease, 20_000L, 5, "proc-B", DEVICE_KEY, true, false, false));
        // Admin logged out
        assertFalse(BluetoothDiagnosticExport.isLeaseValid(
                lease, 20_000L, 5, "proc-A", DEVICE_KEY, false, false, false));
        // Security revoked
        assertFalse(BluetoothDiagnosticExport.isLeaseValid(
                lease, 20_000L, 5, "proc-A", DEVICE_KEY, true, true, false));
    }

    @Test
    public void bluetoothExportZipReScrubsSecretsAndPreservesLocalSource() throws Exception {
        File logDir = tmp.newFolder("btLogs");
        File outDir = tmp.newFolder("btOut");
        File log1 = new File(logDir, "launcher-log-2026-12-28-s1230.jsonl");
        String sensitiveContent =
                "{\"ts\":\"2026-12-28T05:30:00Z\",\"event\":\"test\",\"data\":{\"otp\":\"123456\",\"token\":\"Bearer secret_abc_12345678\",\"employee\":\"NV999\",\"note\":\"MNV12345 ok\"}}\n"
                        + "BROKEN_LINE otp=654321 Bearer secret_xyz_99999999\n";
        try (FileOutputStream fos = new FileOutputStream(log1)) {
            fos.write(sensitiveContent.getBytes(StandardCharsets.UTF_8));
        }

        File zipOut = new File(outDir, "export.zip");
        int count = BluetoothDiagnosticExport.buildRedactedExportZip(
                logDir, zipOut, DEVICE_KEY, "0.4.22", 422, 1798400000000L);
        assertEquals(1, count);
        assertTrue("Local source log must NEVER be deleted by Bluetooth export", log1.exists());

        try (ZipFile zf = new ZipFile(zipOut)) {
            ZipEntry manifestEntry = zf.getEntry("manifest.json");
            assertNotNull(manifestEntry);
            String manifestStr = new String(zf.getInputStream(manifestEntry).readAllBytes(), StandardCharsets.UTF_8);
            JSONObject manifest = new JSONObject(manifestStr);
            assertFalse("Bluetooth export must NOT claim drive_archived=true", manifest.getBoolean("drive_archived"));
            assertFalse("Must not leak full 64-hex device key", manifestStr.contains(DEVICE_KEY));

            ZipEntry logEntry = zf.getEntry("logs/" + log1.getName());
            assertNotNull(logEntry);
            String exportedLog = new String(zf.getInputStream(logEntry).readAllBytes(), StandardCharsets.UTF_8);
            assertFalse("OTP must be redacted", exportedLog.contains("123456"));
            assertFalse("Broken-line OTP must be redacted", exportedLog.contains("654321"));
            assertFalse("Bearer token must be redacted", exportedLog.contains("secret_abc"));
            assertFalse("Broken-line Bearer must be redacted", exportedLog.contains("secret_xyz"));
            assertFalse("MNV must be redacted", exportedLog.contains("MNV12345"));
            assertFalse("Employee field must be redacted", exportedLog.contains("NV999"));
        }
    }

    // =========================================================================
    // TASK 5: C1 unified OTP verifier
    // =========================================================================

    private SecretKey key32(byte fill) {
        byte[] b = new byte[32];
        Arrays.fill(b, fill);
        return new SecretKeySpec(b, "HmacSHA256");
    }

    @Test
    public void c1AcceptsManagerAndGoogleAuthTotpForBothAdminAndExitWithoutInflatingOtherCounters() throws Exception {
        SecretKey deviceKey = key32((byte) 0x11);
        SecretKey fleetKey = key32((byte) 0x22);
        long trustedMs = 1798400100000L;
        long step = trustedMs / UnifiedOtpVerifier.STEP_MS;

        String v21Totp = DeviceOtpV21.deviceTotp(deviceKey, DEVICE_KEY, 3L, step);
        String fleetTotp = AdminOtp.totp(fleetKey, step);
        String gaTotp = AdminOtp.authenticatorTotp(fleetKey, step);

        // 1. Business GA TOTP works on FIRST attempt for EXIT_SESSION even when DeviceOtpV21 is active!
        UnifiedOtpVerifier.EvalInput inExitGa = new UnifiedOtpVerifier.EvalInput();
        inExitGa.purpose = UnifiedOtpVerifier.Purpose.EXIT_SESSION;
        inExitGa.supplied = gaTotp;
        inExitGa.trustedTimeMs = trustedMs;
        inExitGa.deviceV21Available = true;
        inExitGa.deviceV21Key = deviceKey;
        inExitGa.deviceKeyVersion = 3L;
        inExitGa.deviceKey = DEVICE_KEY;
        inExitGa.fleetAvailable = true;
        inExitGa.fleetKey = fleetKey;
        inExitGa.fleetKeyVersion = 2L;

        UnifiedOtpVerifier.EvalOutcome outExitGa = UnifiedOtpVerifier.evaluatePure(inExitGa);
        assertTrue("GA TOTP must succeed on first attempt for EXIT_SESSION", outExitGa.result.valid);
        assertEquals(UnifiedOtpVerifier.Status.VALID_GA_TOTP, outExitGa.result.status);
        assertEquals(0, outExitGa.nextFailures);

        // 2. Same-device replay at same step across purpose (ADMIN) is blocked!
        UnifiedOtpVerifier.EvalInput inReplayAdmin = new UnifiedOtpVerifier.EvalInput();
        inReplayAdmin.purpose = UnifiedOtpVerifier.Purpose.ADMIN;
        inReplayAdmin.supplied = gaTotp;
        inReplayAdmin.trustedTimeMs = trustedMs;
        inReplayAdmin.deviceV21Available = true;
        inReplayAdmin.deviceV21Key = deviceKey;
        inReplayAdmin.deviceKeyVersion = 3L;
        inReplayAdmin.deviceKey = DEVICE_KEY;
        inReplayAdmin.fleetAvailable = true;
        inReplayAdmin.fleetKey = fleetKey;
        inReplayAdmin.fleetKeyVersion = 2L;
        inReplayAdmin.usedDigests.add(outExitGa.newReplayDigest);

        UnifiedOtpVerifier.EvalOutcome outReplay = UnifiedOtpVerifier.evaluatePure(inReplayAdmin);
        assertFalse("Same-device cross-purpose replay at same step must fail", outReplay.result.valid);
        assertEquals(UnifiedOtpVerifier.Status.REPLAY, outReplay.result.status);
        assertEquals("Wrong/replay increments failure counter by exactly +1", 1, outReplay.nextFailures);

        // 3. Legitimate cross-device GA TOTP at same step succeeds on DEVICE_KEY_2!
        UnifiedOtpVerifier.EvalInput inOtherDevice = new UnifiedOtpVerifier.EvalInput();
        inOtherDevice.purpose = UnifiedOtpVerifier.Purpose.ADMIN;
        inOtherDevice.supplied = gaTotp;
        inOtherDevice.trustedTimeMs = trustedMs;
        inOtherDevice.deviceKey = DEVICE_KEY_2;
        inOtherDevice.fleetAvailable = true;
        inOtherDevice.fleetKey = fleetKey;
        inOtherDevice.fleetKeyVersion = 2L;
        inOtherDevice.usedDigests.add(outExitGa.newReplayDigest); // digest from DEVICE_KEY_1
        assertTrue("Cross-device GA TOTP must remain valid",
                UnifiedOtpVerifier.evaluatePure(inOtherDevice).result.valid);

        // 4. Manager Fleet TOTP & Device V2.1 TOTP both work for ADMIN and EXIT_SESSION
        UnifiedOtpVerifier.EvalInput inFleetAdmin = new UnifiedOtpVerifier.EvalInput();
        inFleetAdmin.purpose = UnifiedOtpVerifier.Purpose.ADMIN;
        inFleetAdmin.supplied = fleetTotp;
        inFleetAdmin.trustedTimeMs = trustedMs;
        inFleetAdmin.deviceKey = DEVICE_KEY;
        inFleetAdmin.fleetAvailable = true;
        inFleetAdmin.fleetKey = fleetKey;
        inFleetAdmin.fleetKeyVersion = 2L;
        assertEquals(UnifiedOtpVerifier.Status.VALID_FLEET_TOTP,
                UnifiedOtpVerifier.evaluatePure(inFleetAdmin).result.status);

        UnifiedOtpVerifier.EvalInput inV21Exit = new UnifiedOtpVerifier.EvalInput();
        inV21Exit.purpose = UnifiedOtpVerifier.Purpose.EXIT_SESSION;
        inV21Exit.supplied = v21Totp;
        inV21Exit.trustedTimeMs = trustedMs;
        inV21Exit.deviceV21Available = true;
        inV21Exit.deviceV21Key = deviceKey;
        inV21Exit.deviceKeyVersion = 3L;
        inV21Exit.deviceKey = DEVICE_KEY;
        assertEquals(UnifiedOtpVerifier.Status.VALID_DEVICE_TOTP,
                UnifiedOtpVerifier.evaluatePure(inV21Exit).result.status);
    }

    @Test
    public void c1Rec4pPurposeIsolationFormatNoPenaltyLockoutAnd8DigitExePreserved() throws Exception {
        SecretKey deviceKey = key32((byte) 0x33);
        SecretKey exeKey = key32((byte) 0x44);

        // Format error must NOT mutate failure counter
        UnifiedOtpVerifier.EvalInput badFmt = new UnifiedOtpVerifier.EvalInput();
        badFmt.purpose = UnifiedOtpVerifier.Purpose.ADMIN;
        badFmt.supplied = "12ab";
        UnifiedOtpVerifier.EvalOutcome fmtOut = UnifiedOtpVerifier.evaluatePure(badFmt);
        assertEquals(UnifiedOtpVerifier.Status.FORMAT_ERROR, fmtOut.result.status);
        assertFalse(fmtOut.shouldMutateState);

        // Untrusted clock: ADMIN REC4P must NOT be accepted for EXIT_SESSION!
        String adminRecCode = DeviceOtpV21.recoveryPurpose4To6(
                deviceKey, DeviceOtpV21.Purpose.ADMIN, DEVICE_KEY, "SN12345", 4L, "0427");
        String exitRecCode = DeviceOtpV21.recoveryPurpose4To6(
                deviceKey, DeviceOtpV21.Purpose.EXIT_SESSION, DEVICE_KEY, "SN12345", 4L, "0427");

        UnifiedOtpVerifier.EvalInput wrongPurpose = new UnifiedOtpVerifier.EvalInput();
        wrongPurpose.purpose = UnifiedOtpVerifier.Purpose.EXIT_SESSION;
        wrongPurpose.supplied = adminRecCode;
        wrongPurpose.recoveryMode = true;
        wrongPurpose.trustedTimeMs = null;
        wrongPurpose.nowElapsed = 50_000L;
        wrongPurpose.deviceV21Available = true;
        wrongPurpose.deviceV21Key = deviceKey;
        wrongPurpose.deviceKeyVersion = 4L;
        wrongPurpose.deviceKey = DEVICE_KEY;
        wrongPurpose.serial = "SN12345";
        wrongPurpose.activeSession = "sess-1";
        wrongPurpose.recoveryChallenge = "0427";
        wrongPurpose.recoveryChallengeSession = "sess-1";
        wrongPurpose.recoveryChallengeKeyVer = 4L;
        wrongPurpose.recoveryChallengeBoot = 1;
        wrongPurpose.recoveryChallengeElapsed = 40_000L;

        UnifiedOtpVerifier.EvalOutcome wpOut = UnifiedOtpVerifier.evaluatePure(wrongPurpose);
        assertFalse("ADMIN REC4P must never unlock EXIT_SESSION", wpOut.result.valid);
        assertEquals(UnifiedOtpVerifier.Status.WRONG_CODE, wpOut.result.status);
        assertEquals(1, wpOut.nextFailures);

        // Exact EXIT_SESSION REC4P succeeds
        wrongPurpose.supplied = exitRecCode;
        UnifiedOtpVerifier.EvalOutcome okRec = UnifiedOtpVerifier.evaluatePure(wrongPurpose);
        assertTrue(okRec.result.valid);
        assertEquals(UnifiedOtpVerifier.Status.VALID_REC4P, okRec.result.status);
        assertTrue(okRec.consumeRecoveryChallenge);

        // 8-digit EXE challenge response preserved for EXIT_SESSION
        String exeCode = OfflineUnlockCode.response(exeKey, DEVICE_KEY, "1234567890123456", "NV101");
        UnifiedOtpVerifier.EvalInput exeIn = new UnifiedOtpVerifier.EvalInput();
        exeIn.purpose = UnifiedOtpVerifier.Purpose.EXIT_SESSION;
        exeIn.supplied = exeCode;
        exeIn.deviceKey = DEVICE_KEY;
        exeIn.activeSession = "sess-1";
        exeIn.activeEmployee = "NV101";
        exeIn.exeChallenge = "1234567890123456";
        exeIn.exeDeviceKey = exeKey;
        UnifiedOtpVerifier.EvalOutcome exeOut = UnifiedOtpVerifier.evaluatePure(exeIn);
        assertTrue(exeOut.result.valid);
        assertEquals(UnifiedOtpVerifier.Status.VALID_EXE_CHALLENGE, exeOut.result.status);
    }

    @Test
    public void g4OtpExeKeyAliasWiringAndRustVectorCompatibility() throws Exception {
        // Verify production key lookup seam uses OfflineSessionJournal's real alias (supra_pda_manager_hmac_v1)
        assertEquals("supra_pda_manager_hmac_v1", OfflineSessionJournal.offlineExitKeyAlias());
        byte[] rustKeyBytes = new byte[32];
        for (int i = 0; i < 32; i++) rustKeyBytes[i] = (byte) i;
        SecretKey rustKey = new SecretKeySpec(rustKeyBytes, "HmacSHA256");

        String[] observedAlias = new String[1];
        UnifiedOtpVerifier.setExeKeyLoaderForTest(alias -> {
            observedAlias[0] = alias;
            return "supra_pda_manager_hmac_v1".equals(alias) ? rustKey : null;
        });
        try {
            SecretKey loaded = UnifiedOtpVerifier.loadExeDeviceKey();
            assertEquals("supra_pda_manager_hmac_v1", observedAlias[0]);
            assertNotNull(loaded);

            // Cross-language vector from manager/src/offline_otp.rs: exit_response_matches_launcher_java_vector
            String devA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
            UnifiedOtpVerifier.EvalInput in = new UnifiedOtpVerifier.EvalInput();
            in.purpose = UnifiedOtpVerifier.Purpose.EXIT_SESSION;
            in.supplied = "00370867";
            in.deviceKey = devA;
            in.activeSession = "sess-rust-1";
            in.activeEmployee = "NV001";
            in.exeChallenge = "0123456789012345";
            in.exeDeviceKey = loaded;

            UnifiedOtpVerifier.EvalOutcome out = UnifiedOtpVerifier.evaluatePure(in);
            assertTrue("Manager Rust 8-digit EXE vector must verify via production alias", out.result.valid);
            assertEquals(UnifiedOtpVerifier.Status.VALID_EXE_CHALLENGE, out.result.status);
        } finally {
            UnifiedOtpVerifier.setExeKeyLoaderForTest(null);
        }
    }

    @Test
    public void g4OtpLegacyCrossPurposeAndJournalLockoutMigrationAndV21KeyFailNoLegacyFallback() throws Exception {
        // 1. Cross-purpose legacy lockout (e.g., failures_admin locked while submitting EXIT_SESSION,
        //    or legacy journal exit_failures/exit_blocked_until active while submitting ADMIN)
        UnifiedOtpVerifier.LockoutState fromJournal = UnifiedOtpVerifier.mergeStrongestLockout(
                5, 100_000L,
                new UnifiedOtpVerifier.LockoutSource(0, 0L, 5, 0L, true),
                new UnifiedOtpVerifier.LockoutSource(3, 350_000L, 5, 100_000L, false) // journal exit_blocked_until
        );
        assertEquals(3, fromJournal.failures);
        assertEquals(350_000L, fromJournal.blockedUntilElapsed);

        // Reboot while legacy failures_exit was locked rearms lockout instead of resetting
        UnifiedOtpVerifier.LockoutState afterReboot = UnifiedOtpVerifier.mergeStrongestLockout(
                6, 10_000L,
                new UnifiedOtpVerifier.LockoutSource(0, 0L, 6, 0L, true),
                new UnifiedOtpVerifier.LockoutSource(3, 500_000L, 5, 200_000L, true)
        );
        assertTrue(afterReboot.failures >= UnifiedOtpVerifier.MAX_FAILURES);
        assertEquals(5, afterReboot.failureBoot);

        // 2. Device V2.1 provisioned but key load fails (deviceV21Available=true, deviceV21Key=null):
        //    - Untrusted recovery MUST return KEY_MISSING (never silently fall back to legacy unscoped recovery)
        //    - Trusted time MUST still accept Fleet / Business GA TOTP
        SecretKey fleetKey = key32((byte) 0x55);
        long trustedMs = 1798400100000L;
        long step = trustedMs / UnifiedOtpVerifier.STEP_MS;
        String legacyRec = AdminOtp.recovery(fleetKey, DEVICE_KEY, "0427");
        String gaTotp = AdminOtp.authenticatorTotp(fleetKey, step);

        UnifiedOtpVerifier.EvalInput untrustedFail = new UnifiedOtpVerifier.EvalInput();
        untrustedFail.purpose = UnifiedOtpVerifier.Purpose.ADMIN;
        untrustedFail.supplied = legacyRec;
        untrustedFail.recoveryMode = true;
        untrustedFail.trustedTimeMs = null;
        untrustedFail.nowElapsed = 50_000L;
        untrustedFail.deviceV21Available = true;
        untrustedFail.deviceV21Key = null; // Keystore load failed!
        untrustedFail.deviceKeyVersion = 4L;
        untrustedFail.deviceKey = DEVICE_KEY;
        untrustedFail.fleetAvailable = true;
        untrustedFail.fleetKey = fleetKey;
        untrustedFail.fleetKeyVersion = 2L;
        untrustedFail.recoveryChallenge = "0427";
        untrustedFail.recoveryChallengeBoot = 1;
        untrustedFail.recoveryChallengeElapsed = 40_000L;

        UnifiedOtpVerifier.EvalOutcome recOut = UnifiedOtpVerifier.evaluatePure(untrustedFail);
        assertFalse("Must NOT silently fall back to legacy unscoped recovery when V2.1 key fails", recOut.result.valid);
        assertEquals(UnifiedOtpVerifier.Status.KEY_MISSING, recOut.result.status);

        UnifiedOtpVerifier.EvalInput trustedFleetOk = new UnifiedOtpVerifier.EvalInput();
        trustedFleetOk.purpose = UnifiedOtpVerifier.Purpose.EXIT_SESSION;
        trustedFleetOk.supplied = gaTotp;
        trustedFleetOk.trustedTimeMs = trustedMs;
        trustedFleetOk.deviceV21Available = true;
        trustedFleetOk.deviceV21Key = null; // V2.1 key missing, but trusted-time fleet/GA still works
        trustedFleetOk.deviceKeyVersion = 4L;
        trustedFleetOk.deviceKey = DEVICE_KEY;
        trustedFleetOk.fleetAvailable = true;
        trustedFleetOk.fleetKey = fleetKey;
        trustedFleetOk.fleetKeyVersion = 2L;

        UnifiedOtpVerifier.EvalOutcome fleetOut = UnifiedOtpVerifier.evaluatePure(trustedFleetOk);
        assertTrue("Trusted-time Business GA TOTP must still be accepted", fleetOut.result.valid);
        assertEquals(UnifiedOtpVerifier.Status.VALID_GA_TOTP, fleetOut.result.status);
    }

    // =========================================================================
    // TASK 6: Notice explicit READ semantics
    // =========================================================================

    @Test
    public void noticeDismissedSentOnlyOnExplicitUserReadNotDisplayedRevokedOrExpired() throws Exception {
        String id1 = "11111111-1111-4111-8111-111111111101";
        String id2 = "11111111-1111-4111-8111-111111111102";
        String id3 = "11111111-1111-4111-8111-111111111103";

        JSONArray rows = new JSONArray()
                .put(new JSONObject().put("message_id", id1).put("stage", 1).put("ack", 1)
                        .put("boot", 2).put("deadline", 50_000L))
                .put(new JSONObject().put("message_id", id2).put("stage", 1).put("ack", 1)
                        .put("boot", 2).put("deadline", 50_000L))
                .put(new JSONObject().put("message_id", id3).put("stage", 1).put("ack", 1)
                        .put("boot", 2).put("deadline", 10_000L)); // expired at now=20_000

        Set<String> dismissed = new HashSet<>();
        Set<String> revoked = new HashSet<>(Collections.singletonList(id2));

        // Displayed alone must NEVER send dismissed
        assertFalse(NoticeInbox.shouldSendDismissedAck(rows.getJSONObject(0), revoked));

        // Revoked notice cannot be marked explicit READ and must never send dismissed
        assertFalse(NoticeInbox.applyExplicitUserReadToState(rows, dismissed, revoked, id2, 20_000L, 2));
        assertFalse(NoticeInbox.shouldSendDismissedAck(rows.getJSONObject(1), revoked));

        // Expired notice cannot be marked explicit READ
        assertFalse(NoticeInbox.applyExplicitUserReadToState(rows, dismissed, revoked, id3, 20_000L, 2));
        assertFalse(NoticeInbox.shouldSendDismissedAck(rows.getJSONObject(2), revoked));

        // Live non-revoked notice explicitly clicked by user -> marks READ and queues durable dismissed ACK
        assertTrue(NoticeInbox.applyExplicitUserReadToState(rows, dismissed, revoked, id1, 20_000L, 2));
        assertTrue(dismissed.contains(id1));
        assertTrue(NoticeInbox.shouldSendDismissedAck(rows.getJSONObject(0), revoked));
    }
}
