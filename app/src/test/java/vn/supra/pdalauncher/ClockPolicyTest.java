package vn.supra.pdalauncher;

import org.json.JSONObject;
import org.junit.Test;

import static org.junit.Assert.*;

public class ClockPolicyTest {
    private static final long REAL_EPOCH_MS = 1798140000000L; // 2026-12-24T19:20:00Z

    private static final class FakeEnv implements ClockPolicy.ClockEnv {
        int sdk = 36;
        boolean owner = true;
        boolean maintenanceOrRevoked = false;
        boolean networkValidated = true;
        long wallMs = REAL_EPOCH_MS;
        long elapsedMs = 10_000L;
        int bootCount = 10;
        String zoneId = "Asia/Ho_Chi_Minh";

        @Override public int sdkInt() { return sdk; }
        @Override public boolean isDeviceOwner() { return owner; }
        @Override public boolean isMaintenanceOrRevoked() { return maintenanceOrRevoked; }
        @Override public boolean isNetworkValidated() { return networkValidated; }
        @Override public long wallTimeMs() { return wallMs; }
        @Override public long elapsedRealtimeMs() { return elapsedMs; }
        @Override public int bootCount() { return bootCount; }
        @Override public String systemZoneId() { return zoneId; }
    }

    private static final class FakeDpm implements ClockPolicy.PolicyController {
        final FakeEnv env;
        boolean autoTime = true;
        boolean autoTz = true;
        boolean autoTimeRequired = true;
        boolean throwOnMutate = false;
        int setAutoTimeCalls = 0;
        int setAutoTzCalls = 0;
        int setTimeCalls = 0;
        int setTimeZoneCalls = 0;

        FakeDpm(FakeEnv env) { this.env = env; }

        @Override public boolean getAutoTimeEnabled() { return autoTime; }
        @Override public void setAutoTimeEnabled(boolean enabled) {
            setAutoTimeCalls++;
            if (throwOnMutate) throw new SecurityException("OEM rejected");
            autoTime = enabled;
        }
        @Override public boolean getAutoTimeZoneEnabled() { return autoTz; }
        @Override public void setAutoTimeZoneEnabled(boolean enabled) {
            setAutoTzCalls++;
            if (throwOnMutate) throw new SecurityException("OEM rejected");
            autoTz = enabled;
        }
        @Override public boolean getAutoTimeRequired() { return autoTimeRequired; }
        @Override public void setAutoTimeRequired(boolean required) {
            setAutoTimeCalls++;
            if (throwOnMutate) throw new SecurityException("OEM rejected");
            autoTimeRequired = required;
        }
        @Override public boolean setTime(long epochMs) {
            setTimeCalls++;
            if (autoTime) return false; // Android DPM contract: only works when auto-time is off
            if (throwOnMutate) throw new SecurityException("OEM rejected");
            env.wallMs = epochMs;
            return true;
        }
        @Override public boolean setTimeZone(String zoneId) {
            setTimeZoneCalls++;
            if (autoTz) return false; // Android DPM contract: only works when auto-tz is off
            if (throwOnMutate) throw new SecurityException("OEM rejected");
            env.zoneId = zoneId;
            return true;
        }
    }

    private static final class FakeStore implements ClockPolicy.RecoveryStore {
        boolean pendingAutoTime = false;
        boolean pendingAutoTz = false;
        long anchorEpoch = 0L;
        long anchorElapsed = -1L;
        int anchorBoot = -2;

        @Override public boolean isPendingAutoTimeRestore() { return pendingAutoTime; }
        @Override public void setPendingAutoTimeRestore(boolean pending) { pendingAutoTime = pending; }
        @Override public boolean isPendingAutoTzRestore() { return pendingAutoTz; }
        @Override public void setPendingAutoTzRestore(boolean pending) { pendingAutoTz = pending; }
        @Override public long anchorEpochMs() { return anchorEpoch; }
        @Override public long anchorElapsedMs() { return anchorElapsed; }
        @Override public int anchorBootCount() { return anchorBoot; }
        @Override public void saveAnchor(long epochMs, long elapsedMs, int bootCount) {
            anchorEpoch = epochMs;
            anchorElapsed = elapsedMs;
            anchorBoot = bootCount;
        }
    }

    @Test
    public void api36OwnerBatterySwapBackwardAndForwardJumpCorrectsAndRestoresAuto() {
        // Backward jump (e.g. battery swap reset to 2020)
        FakeEnv env = new FakeEnv();
        env.sdk = 36;
        env.wallMs = 1577836800000L; // 2020-01-01
        FakeDpm dpm = new FakeDpm(env);
        FakeStore store = new FakeStore();
        long[] selfTz = new long[]{0L};

        ClockPolicy.ReconcileReport r = ClockPolicy.reconcile(
                env, dpm, store,
                () -> ClockPolicy.TimeSampleResult.success(REAL_EPOCH_MS, 200L, 0),
                9_500L, selfTz);
        assertTrue(r.appTrustedAcquired);
        assertTrue(r.systemTimeCorrected);
        assertTrue(r.systemTimeVerified);
        assertTrue(dpm.autoTime);
        assertFalse(store.pendingAutoTime);
        assertEquals(500L, r.msToAppTrusted);
        assertTrue(r.msToSystemVerified >= 0L);

        // Forward jump (e.g. 2030)
        env.wallMs = 1893456000000L;
        env.elapsedMs = 20_000L;
        ClockPolicy.ReconcileReport r2 = ClockPolicy.reconcile(
                env, dpm, store,
                () -> ClockPolicy.TimeSampleResult.success(REAL_EPOCH_MS + 10_000L, 100L, 0),
                19_000L, selfTz);
        assertTrue(r2.systemTimeCorrected);
        assertTrue(r2.systemTimeVerified);
        assertTrue(dpm.autoTime);
    }

    @Test
    public void api29OwnerAndNormalModeNeverCallUnsupportedDpmSetTime() {
        // API 29 Owner: sets autoTimeRequired=true, never calls setTime, uses in-app trusted time
        FakeEnv env29 = new FakeEnv();
        env29.sdk = 29;
        env29.wallMs = 1577836800000L;
        FakeDpm dpm29 = new FakeDpm(env29);
        dpm29.autoTimeRequired = false;
        FakeStore store29 = new FakeStore();

        ClockPolicy.ReconcileReport r29 = ClockPolicy.reconcile(
                env29, dpm29, store29,
                () -> ClockPolicy.TimeSampleResult.success(REAL_EPOCH_MS, 100L, 0),
                9_000L, new long[]{0L});
        assertTrue(dpm29.autoTimeRequired);
        assertEquals(0, dpm29.setTimeCalls);
        assertTrue(r29.appTrustedAcquired);
        assertEquals("app_trusted_api29", r29.outcome);

        // Normal mode (not Device Owner): never touches DPM, still gets in-app trusted time + VN display fallback on invalid zone
        FakeEnv envNormal = new FakeEnv();
        envNormal.owner = false;
        envNormal.zoneId = "Etc/Unknown";
        FakeDpm dpmNormal = new FakeDpm(envNormal);
        FakeStore storeNormal = new FakeStore();

        ClockPolicy.ReconcileReport rNormal = ClockPolicy.reconcile(
                envNormal, dpmNormal, storeNormal,
                () -> ClockPolicy.TimeSampleResult.success(REAL_EPOCH_MS, 100L, 0),
                9_000L, new long[]{0L});
        assertEquals(0, dpmNormal.setAutoTimeCalls);
        assertEquals(0, dpmNormal.setTimeCalls);
        assertEquals(0, dpmNormal.setTimeZoneCalls);
        assertTrue(rNormal.appTrustedAcquired);
        assertTrue(rNormal.displayZone.usingFallback);
        assertEquals("Asia/Ho_Chi_Minh", rNormal.displayZone.zoneId);
    }

    @Test
    public void crashMidCorrectionRestoresAutoTimeAndAutoTzOnNextRun() {
        FakeEnv env = new FakeEnv();
        FakeDpm dpm = new FakeDpm(env);
        dpm.autoTime = false;
        dpm.autoTz = false;
        FakeStore store = new FakeStore();
        store.pendingAutoTime = true;
        store.pendingAutoTz = true;

        ClockPolicy.ReconcileReport r = ClockPolicy.reconcile(
                env, dpm, store,
                () -> ClockPolicy.TimeSampleResult.success(REAL_EPOCH_MS, 50L, 0),
                9_000L, new long[]{0L});
        assertTrue(r.crashRecoveredAutoTime);
        assertTrue(r.crashRecoveredAutoTz);
        assertTrue(dpm.autoTime);
        assertTrue(dpm.autoTz);
        assertFalse(store.pendingAutoTime);
        assertFalse(store.pendingAutoTz);
    }

    @Test
    public void rebootInvalidatesOldAnchorAndOfflineOrTlsFailNeverBypassesTrust() {
        FakeEnv env = new FakeEnv();
        FakeDpm dpm = new FakeDpm(env);
        FakeStore store = new FakeStore();
        store.saveAnchor(REAL_EPOCH_MS, 5_000L, 9); // previous boot_count = 9, now = 10

        // Unvalidated Wi-Fi / offline -> does not fetch, old anchor invalidated
        env.networkValidated = false;
        int[] fetchCount = {0};
        ClockPolicy.ReconcileReport offline = ClockPolicy.reconcile(
                env, dpm, store,
                () -> { fetchCount[0]++; return ClockPolicy.TimeSampleResult.success(REAL_EPOCH_MS, 50L, 0); },
                -1L, new long[]{0L});
        assertEquals(0, fetchCount[0]);
        assertFalse(offline.appTrustedAcquired);
        assertEquals("awaiting_network", offline.outcome);
        assertNull(ClockPolicy.computeAppTrustedTimeMs(store, env.elapsedMs, env.bootCount));

        // TLS failure -> never trusts unauthenticated time, sets tlsSkewSuspected
        env.networkValidated = true;
        ClockPolicy.ReconcileReport tlsFail = ClockPolicy.reconcile(
                env, dpm, store,
                ClockPolicy.TimeSampleResult::tlsFailure,
                9_000L, new long[]{0L});
        assertTrue(tlsFail.tlsSkewSuspected);
        assertFalse(tlsFail.appTrustedAcquired);
        assertEquals("tls_skew_suspected", tlsFail.outcome);
        assertNull(ClockPolicy.computeAppTrustedTimeMs(store, env.elapsedMs, env.bootCount));
    }

    @Test
    public void dpmRejectionMaintenanceAndAutoAlreadyOnAreHandledSafely() {
        // When auto-time and auto-tz are already ON and clock is accurate, DPM setters are NOT repeatedly called
        FakeEnv env = new FakeEnv();
        FakeDpm dpm = new FakeDpm(env);
        FakeStore store = new FakeStore();
        ClockPolicy.reconcile(env, dpm, store,
                () -> ClockPolicy.TimeSampleResult.success(REAL_EPOCH_MS, 100L, 0),
                9_000L, new long[]{0L});
        assertEquals(0, dpm.setAutoTimeCalls);
        assertEquals(0, dpm.setAutoTzCalls);
        assertEquals(0, dpm.setTimeCalls);

        // DPM rejection does not crash
        env.wallMs = 1577836800000L;
        dpm.throwOnMutate = true;
        ClockPolicy.ReconcileReport rejected = ClockPolicy.reconcile(
                env, dpm, store,
                () -> ClockPolicy.TimeSampleResult.success(REAL_EPOCH_MS, 100L, 0),
                9_000L, new long[]{0L});
        assertTrue(rejected.policyRejected);

        // Maintenance/revoked skips completely
        env.maintenanceOrRevoked = true;
        ClockPolicy.ReconcileReport skipped = ClockPolicy.reconcile(
                env, dpm, store,
                () -> ClockPolicy.TimeSampleResult.success(REAL_EPOCH_MS, 100L, 0),
                9_000L, new long[]{0L});
        assertEquals("skipped_maintenance_or_revoked", skipped.outcome);
    }

    @Test
    public void threeATimezoneFallbackHonorsValidNonVietnamZonesAndNeverShiftsEpochOrOtp() throws Exception {
        // Valid international AND valid UTC/GMT/offset-0 zones MUST be honored (never overridden with Asia/Ho_Chi_Minh)
        for (String validZone : new String[]{
                "Asia/Tokyo", "Europe/London", "America/New_York", "Atlantic/Reykjavik", "Asia/Ho_Chi_Minh",
                "UTC", "GMT", "Etc/UTC", "Etc/GMT", "GMT+00:00", "GMT-00:00", "UTC+00:00", "GMT0", "UCT"
        }) {
            assertFalse("Valid zone must not be indeterminate: " + validZone, ClockPolicy.isIndeterminateZoneId(validZone));
            ClockPolicy.DisplayZoneDecision d = ClockPolicy.resolveDisplayZone(validZone);
            assertFalse("Must not use fallback for " + validZone, d.usingFallback);
            assertEquals(validZone, d.zoneId);
            assertEquals("system", d.source);
        }

        // Only missing, Etc/Unknown, or invalid IDs that Java TimeZone silently maps to GMT are indeterminate
        for (String badZone : new String[]{null, "", "   ", "Etc/Unknown", "Invalid/Zone", "Mars/Phobos"}) {
            assertTrue("Bad zone must be indeterminate: " + badZone, ClockPolicy.isIndeterminateZoneId(badZone));
            ClockPolicy.DisplayZoneDecision d = ClockPolicy.resolveDisplayZone(badZone);
            assertTrue("Must use fallback for " + badZone, d.usingFallback);
            assertEquals("Asia/Ho_Chi_Minh", d.zoneId);
            assertEquals("fallback_vn", d.source);
        }

        // DO API 36 with valid UTC/GMT MUST keep system timezone untouched
        FakeEnv utcEnv = new FakeEnv();
        utcEnv.zoneId = "Etc/UTC";
        FakeDpm utcDpm = new FakeDpm(utcEnv);
        FakeStore utcStore = new FakeStore();
        ClockPolicy.ReconcileReport utcReport = ClockPolicy.reconcile(
                utcEnv, utcDpm, utcStore,
                () -> ClockPolicy.TimeSampleResult.success(REAL_EPOCH_MS, 50L, 0),
                9_000L, new long[]{0L});
        assertFalse(utcReport.systemZoneFallbackApplied);
        assertFalse(utcReport.displayZone.usingFallback);
        assertEquals("Etc/UTC", utcEnv.zoneId);
        assertEquals(0, utcDpm.setTimeZoneCalls);

        // DO API 36: indeterminate zone applies temporary system fallback AND restores autoTimeZone=true
        // AND sets self-event suppression marker; when Android later switches to Asia/Tokyo, fallback is dropped.
        FakeEnv env = new FakeEnv();
        env.zoneId = "Etc/Unknown";
        FakeDpm dpm = new FakeDpm(env);
        FakeStore store = new FakeStore();
        long[] selfTz = new long[]{0L};

        ClockPolicy.ReconcileReport fb = ClockPolicy.reconcile(
                env, dpm, store,
                () -> ClockPolicy.TimeSampleResult.success(REAL_EPOCH_MS, 50L, 0),
                9_000L, selfTz);
        assertTrue(fb.systemZoneFallbackApplied);
        assertTrue(dpm.autoTz);
        assertFalse(store.pendingAutoTz);
        assertEquals("Asia/Ho_Chi_Minh", env.zoneId);
        assertTrue(ClockPolicy.shouldIgnoreSelfZoneBroadcast(selfTz[0], env.elapsedMs + 1_000L));
        assertFalse(ClockPolicy.shouldIgnoreSelfZoneBroadcast(selfTz[0], env.elapsedMs + 6_000L));

        // Later, Android automatic timezone resolves to Asia/Tokyo -> fallback dropped, autoTz remains on
        env.zoneId = "Asia/Tokyo";
        ClockPolicy.DisplayZoneDecision recovered = ClockPolicy.resolveDisplayZone(env.zoneId);
        assertFalse(recovered.usingFallback);
        assertEquals("Asia/Tokyo", recovered.zoneId);

        // Epoch / journal timestamp is NEVER shifted by +7h when timezone fallback is active
        JSONObject entry = new JSONObject().put("entry_type", "EXIT");
        TrustedServerClock.stampJournalEntry(entry, REAL_EPOCH_MS, REAL_EPOCH_MS);
        assertEquals(REAL_EPOCH_MS, entry.getLong("at"));
        assertTrue(entry.getBoolean("trusted"));

        // Bounded backoff never overflows or storms
        assertEquals(5_000L, ClockPolicy.backoffMs(1));
        assertEquals(15_000L, ClockPolicy.backoffMs(2));
        assertEquals(30_000L, ClockPolicy.backoffMs(3));
        assertEquals(60_000L, ClockPolicy.backoffMs(4));
        assertEquals(120_000L, ClockPolicy.backoffMs(5));
        assertEquals(120_000L, ClockPolicy.backoffMs(99));
    }
}
