package vn.supra.pdalauncher;

import org.junit.Test;

import static org.junit.Assert.*;

public class Pack5S6RecoveryPolicyTest {

    @Test
    public void otaRetryScheduler_offlineThenNetwork_dnsFailureThenSuccess_boundedBackoff() {
        UpdateManager.OtaRetryScheduler sched = new UpdateManager.OtaRetryScheduler();
        long t = 1_000L;

        // 1) Boot offline: marks pending without burning 1h window
        sched.markPendingOffline();
        assertTrue(sched.isPendingOnNetwork());
        assertEquals(0, sched.consecutiveFailures());

        // 2) Network arrives: triggers exactly one coalesced check
        assertTrue(sched.shouldTriggerOnNetworkRestored(t));
        assertFalse("Duplicate network callback must not re-trigger", sched.shouldTriggerOnNetworkRestored(t));

        // 3) DNS failure -> bounded backoff (15s + jitter) and marks pending
        long wait1 = sched.onFailure(t, 2_000L);
        assertEquals(17_000L, wait1);
        assertFalse("Must respect monotonic backoff before wait1 elapses", sched.allowAutoAttempt(t + 16_999L));
        assertTrue("Must allow retry after backoff elapses", sched.allowAutoAttempt(t + 17_000L));

        // 4) Second failure -> 30s + capped jitter (<= 6s)
        long wait2 = sched.onFailure(t + 17_000L, 99_999L);
        assertEquals(36_000L, wait2);
        assertEquals(2, sched.consecutiveFailures());

        // 5) Success resets backoff & pending
        sched.onSuccess();
        assertFalse(sched.isPendingOnNetwork());
        assertEquals(0, sched.consecutiveFailures());
        assertTrue(sched.allowAutoAttempt(t + 55_000L));
    }

    @Test
    public void clockPolicy_distinguishesWrongYearTlsFromNonClockTls_andNeverFakesNonOwnerSetTime() {
        ClockPolicy.ClockEnv wrongYearEnv = new ClockPolicy.ClockEnv() {
            @Override public int sdkInt() { return 30; }
            @Override public boolean isDeviceOwner() { return false; }
            @Override public boolean isMaintenanceOrRevoked() { return false; }
            @Override public boolean isNetworkValidated() { return true; }
            @Override public long wallTimeMs() { return 1_640_995_200_000L; } // 2022-01-01 (invalid year)
            @Override public long elapsedRealtimeMs() { return 50_000L; }
            @Override public int bootCount() { return 1; }
            @Override public String systemZoneId() { return "Asia/Ho_Chi_Minh"; }
        };

        // 1) Year 2022 + TLS error -> tlsSkewSuspected = true, non-owner never claims systemTimeCorrected
        ClockPolicy.ReconcileReport rSkew = ClockPolicy.reconcile(
                wrongYearEnv, null, null,
                () -> ClockPolicy.TimeSampleResult.tlsFailure(true),
                40_000L, new long[]{0L});
        assertTrue(rSkew.tlsSkewSuspected);
        assertFalse(rSkew.tlsNonClockError);
        assertFalse(rSkew.systemTimeCorrected);
        assertEquals("tls_skew_suspected", rSkew.outcome);

        // 2) Valid year 2026 + non-time TLS error (e.g. bad cert/MITM) -> NOT blamed on clock!
        ClockPolicy.ClockEnv validYearEnv = new ClockPolicy.ClockEnv() {
            @Override public int sdkInt() { return 30; }
            @Override public boolean isDeviceOwner() { return false; }
            @Override public boolean isMaintenanceOrRevoked() { return false; }
            @Override public boolean isNetworkValidated() { return true; }
            @Override public long wallTimeMs() { return 1_780_000_000_000L; } // 2026 (valid year)
            @Override public long elapsedRealtimeMs() { return 50_000L; }
            @Override public int bootCount() { return 1; }
            @Override public String systemZoneId() { return "Asia/Ho_Chi_Minh"; }
        };
        ClockPolicy.ReconcileReport rNonClock = ClockPolicy.reconcile(
                validYearEnv, null, null,
                () -> ClockPolicy.TimeSampleResult.tlsFailure(false),
                40_000L, new long[]{0L});
        assertFalse("Valid-year non-time TLS error must NOT be blamed on clock", rNonClock.tlsSkewSuspected);
        assertTrue(rNonClock.tlsNonClockError);
        assertEquals("tls_error_non_clock", rNonClock.outcome);
    }
}
