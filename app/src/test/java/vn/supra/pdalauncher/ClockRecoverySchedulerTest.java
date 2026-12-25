package vn.supra.pdalauncher;

import org.junit.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.*;

/**
 * Deterministic tests for ClockPolicy.ClockRecoveryCoordinator using fake monotonic
 * time and a fake scheduler (processing time = 0) through the production dispatch path.
 */
public class ClockRecoverySchedulerTest {
    private static final class ScheduledTask {
        final long dueMs;
        final long seq;
        final Runnable task;
        boolean cancelled;

        ScheduledTask(long dueMs, long seq, Runnable task) {
            this.dueMs = dueMs;
            this.seq = seq;
            this.task = task;
        }
    }

    private static final class FakeScheduler implements ClockPolicy.ClockRecoveryScheduler {
        long nowMs = 0L;
        long nextSeq = 1L;
        final List<ScheduledTask> scheduled = new ArrayList<>();
        final List<Runnable> immediate = new ArrayList<>();
        boolean autoRunImmediate = true;

        @Override
        public ClockPolicy.Cancellable schedule(long delayMs, Runnable task) {
            ScheduledTask item = new ScheduledTask(nowMs + Math.max(0L, delayMs), nextSeq++, task);
            scheduled.add(item);
            return () -> item.cancelled = true;
        }

        @Override
        public void execute(Runnable task) {
            if (autoRunImmediate) {
                task.run();
            } else {
                immediate.add(task);
            }
        }

        void drainImmediate() {
            while (!immediate.isEmpty()) {
                Runnable r = immediate.remove(0);
                r.run();
            }
        }

        int activeScheduledCount() {
            int n = 0;
            for (ScheduledTask t : scheduled) {
                if (!t.cancelled) n++;
            }
            return n;
        }

        ScheduledTask nextActive() {
            ScheduledTask best = null;
            for (ScheduledTask t : scheduled) {
                if (t.cancelled) continue;
                if (best == null || t.dueMs < best.dueMs || (t.dueMs == best.dueMs && t.seq < best.seq)) {
                    best = t;
                }
            }
            return best;
        }

        boolean runNextScheduled() {
            ScheduledTask next = nextActive();
            if (next == null) return false;
            nowMs = next.dueMs;
            next.cancelled = true;
            next.task.run();
            return true;
        }
    }

    private static ClockPolicy.RecoveryOutcome failOutcome(boolean networkValidated) {
        ClockPolicy.ReconcileReport report = new ClockPolicy.ReconcileReport();
        report.appTrustedAcquired = false;
        report.systemTimeVerified = false;
        report.outcome = networkValidated ? "sample_unavailable" : "awaiting_network";
        return new ClockPolicy.RecoveryOutcome(report, networkValidated);
    }

    private static ClockPolicy.RecoveryOutcome successOutcome(boolean systemVerified) {
        ClockPolicy.ReconcileReport report = new ClockPolicy.ReconcileReport();
        report.appTrustedAcquired = true;
        report.systemTimeVerified = systemVerified;
        report.outcome = systemVerified ? "verified" : "app_trusted_only";
        return new ClockPolicy.RecoveryOutcome(report, true);
    }

    @Test
    public void retriesAtExactBackoffTimestampsThenFallsBackToPeriodicAfterFiveRetries() {
        FakeScheduler scheduler = new FakeScheduler();
        List<Long> callTimes = new ArrayList<>();
        boolean[] revoked = {false};
        ClockPolicy.ClockRecoveryCoordinator coord = new ClockPolicy.ClockRecoveryCoordinator(
                () -> scheduler.nowMs,
                scheduler,
                () -> revoked[0],
                trigger -> {
                    callTimes.add(scheduler.nowMs);
                    return failOutcome(true);
                },
                15 * 60_000L);

        // Initial attempt at t = 0 fails while network stays validated; no resume/Wi-Fi/manifest events follow.
        coord.triggerRecovery("network_validated");
        assertEquals(1, callTimes.size());
        assertEquals(Long.valueOf(0L), callTimes.get(0));
        assertEquals(1, scheduler.activeScheduledCount());

        // Drain all scheduled retries: 5s, +15s (20s), +30s (50s), +60s (110s), +120s (230s).
        for (int i = 0; i < 10; i++) {
            if (!scheduler.runNextScheduled()) break;
        }

        assertEquals("Initial call + 5 retries = 6 total calls", 6, callTimes.size());
        assertEquals(Long.valueOf(0L), callTimes.get(0));
        assertEquals(Long.valueOf(5_000L), callTimes.get(1));
        assertEquals(Long.valueOf(20_000L), callTimes.get(2));
        assertEquals(Long.valueOf(50_000L), callTimes.get(3));
        assertEquals(Long.valueOf(110_000L), callTimes.get(4));
        assertEquals(Long.valueOf(230_000L), callTimes.get(5));
        assertEquals("Exhausted episode must stop scheduling retries", 0, scheduler.activeScheduledCount());

        // Periodic maintenance before 15m since the last run (t = 230s) is ignored; at 230s + 15m it runs once.
        scheduler.nowMs = 230_000L + 14 * 60_000L;
        coord.maintain(false);
        assertEquals(6, callTimes.size());
        scheduler.nowMs = 230_000L + 15 * 60_000L;
        coord.maintain(false);
        assertEquals(7, callTimes.size());
    }

    @Test
    public void successMidEpisodeCancelsRemainingRetriesAndResumeDoesNotResetBudget() {
        FakeScheduler scheduler = new FakeScheduler();
        AtomicInteger calls = new AtomicInteger();
        ClockPolicy.ClockRecoveryCoordinator coord = new ClockPolicy.ClockRecoveryCoordinator(
                () -> scheduler.nowMs,
                scheduler,
                () -> false,
                trigger -> {
                    int n = calls.incrementAndGet();
                    // Fail attempts 1 and 2, succeed with appTrustedAcquired only on attempt 3 (t = 20s).
                    return n < 3 ? failOutcome(true) : successOutcome(false);
                },
                15 * 60_000L);

        coord.triggerRecovery("network_validated");
        assertEquals(1, calls.get());
        assertEquals(1, scheduler.activeScheduledCount());

        // Repeated resume while waiting for retry MUST NOT reset backoff or spawn duplicate retries.
        scheduler.nowMs = 2_000L;
        coord.triggerRecovery("resume");
        assertEquals(1, calls.get());
        assertEquals(1, scheduler.activeScheduledCount());
        assertEquals(5_000L, scheduler.nextActive().dueMs);

        // Retry 1 at t = 5s fails -> schedules retry 2 at t = 20s.
        assertTrue(scheduler.runNextScheduled());
        assertEquals(2, calls.get());
        assertEquals(1, scheduler.activeScheduledCount());
        assertEquals(20_000L, scheduler.nextActive().dueMs);

        // Retry 2 at t = 20s succeeds -> cancels remaining retries.
        assertTrue(scheduler.runNextScheduled());
        assertEquals(3, calls.get());
        assertEquals(0, scheduler.activeScheduledCount());
    }

    @Test
    public void networkLostCancelsPendingRetryAndGenuineRecoveryStartsFreshEpisode() {
        FakeScheduler scheduler = new FakeScheduler();
        AtomicInteger calls = new AtomicInteger();
        ClockPolicy.ClockRecoveryCoordinator coord = new ClockPolicy.ClockRecoveryCoordinator(
                () -> scheduler.nowMs,
                scheduler,
                () -> false,
                trigger -> {
                    calls.incrementAndGet();
                    return failOutcome(true);
                },
                15 * 60_000L);

        coord.triggerRecovery("network_validated");
        assertEquals(1, calls.get());
        assertEquals(1, scheduler.activeScheduledCount());

        // Duplicate network_validated while still validated does NOT reset retry budget.
        scheduler.nowMs = 1_000L;
        coord.triggerRecovery("network_validated");
        assertEquals(1, calls.get());
        assertEquals(1, scheduler.activeScheduledCount());

        // Losing network cancels the pending retry.
        scheduler.nowMs = 3_000L;
        coord.onNetworkLost();
        assertEquals(0, scheduler.activeScheduledCount());
        assertFalse(scheduler.runNextScheduled());

        // Genuine network recovery starts a brand-new episode with fresh 5s backoff.
        scheduler.nowMs = 10_000L;
        coord.triggerRecovery("network_validated");
        assertEquals(2, calls.get());
        assertEquals(1, scheduler.activeScheduledCount());
        assertEquals(15_000L, scheduler.nextActive().dueMs);
    }

    @Test
    public void revokedMaintenanceAndFreshSampleCancelPendingRetriesAndIgnoreStaleCallbacks() {
        FakeScheduler scheduler = new FakeScheduler();
        scheduler.autoRunImmediate = false;
        boolean[] revoked = {false};
        AtomicInteger calls = new AtomicInteger();
        ClockPolicy.ClockRecoveryCoordinator coord = new ClockPolicy.ClockRecoveryCoordinator(
                () -> scheduler.nowMs,
                scheduler,
                () -> revoked[0],
                trigger -> {
                    calls.incrementAndGet();
                    return failOutcome(true);
                },
                15 * 60_000L);

        // First call fails and schedules retry at 5s.
        coord.triggerRecovery("network_validated");
        scheduler.drainImmediate();
        assertEquals(1, calls.get());
        assertEquals(1, scheduler.activeScheduledCount());

        // Fresh sample arrives (e.g. manifest HTTPS Date header) -> cancels pending retry.
        coord.onTrustedSampleObserved();
        assertEquals(0, scheduler.activeScheduledCount());

        // Start a new failure episode after network loss, then revoke -> cancels retry and ignores stale scheduled callback.
        coord.onNetworkLost();
        coord.triggerRecovery("network_validated");
        scheduler.drainImmediate();
        assertEquals(2, calls.get());
        assertEquals(1, scheduler.activeScheduledCount());

        ScheduledTask stale = scheduler.nextActive();
        revoked[0] = true;
        coord.cancelPending("revoked");
        assertEquals(0, scheduler.activeScheduledCount());

        // Even if the stale runnable is invoked directly, it must be a no-op.
        stale.task.run();
        scheduler.drainImmediate();
        assertEquals(2, calls.get());
    }

    @Test
    public void busyAndDirtyGuardPreventsOverlappingExecutionAndStaleStateOverwrite() {
        FakeScheduler scheduler = new FakeScheduler();
        scheduler.autoRunImmediate = false;
        AtomicInteger calls = new AtomicInteger();
        ClockPolicy.ClockRecoveryCoordinator[] coordRef = new ClockPolicy.ClockRecoveryCoordinator[1];
        ClockPolicy.ClockRecoveryCoordinator coord = new ClockPolicy.ClockRecoveryCoordinator(
                () -> scheduler.nowMs,
                scheduler,
                () -> false,
                trigger -> {
                    calls.incrementAndGet();
                    // Simulate re-entrant trigger arriving while BUSY.
                    if (calls.get() == 1) {
                        coordRef[0].triggerRecovery("system_time_change");
                    }
                    return failOutcome(true);
                },
                15 * 60_000L);
        coordRef[0] = coord;

        coord.triggerRecovery("network_validated");
        assertEquals("Only one task queued while idle", 1, scheduler.immediate.size());
        scheduler.drainImmediate();
        assertEquals("Re-entrant trigger ran once after first completed", 2, calls.get());
        assertEquals("Only one scheduled retry handle may remain active", 1, scheduler.activeScheduledCount());
    }
}
