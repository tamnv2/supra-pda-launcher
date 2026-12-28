package vn.supra.pdalauncher;

import org.junit.Test;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.*;

/**
 * Deterministic JVM concurrency tests for G2C using the real production
 * {@link LeaseTransitionCoordinator} and {@link DeviceSettingsPolicy}.
 * No sleeps for ordering, finite timeouts, daemon threads, full cleanup in finally.
 */
public class Pack6G2CConcurrencyTest {
    private static final long MAX_DURATION_MS = MaintenanceLease.MAX_DURATION_MS;
    private static final String DEVICE_A = "dev-a";
    private static final String PROC_1 = "proc-1";
    private static final int BOOT_7 = 7;

    private static final class InMemoryLeaseStore implements LeaseTransitionCoordinator.Store {
        private volatile LeaseTransitionCoordinator.LeaseInfo current;

        @Override
        public LeaseTransitionCoordinator.LeaseInfo readLease() {
            return current;
        }

        @Override
        public void writeLease(LeaseTransitionCoordinator.LeaseInfo info) {
            current = info;
        }

        @Override
        public void clearLease() {
            current = null;
        }
    }

    private static ExecutorService newDaemonPool(String prefix) {
        AtomicInteger seq = new AtomicInteger(1);
        return Executors.newFixedThreadPool(2, r -> {
            Thread t = new Thread(r, prefix + "-" + seq.getAndIncrement());
            t.setDaemon(true);
            return t;
        });
    }

    private static void awaitOrFail(CountDownLatch latch, long timeoutSec, String what, ExecutorService pool) throws Exception {
        if (!latch.await(timeoutSec, TimeUnit.SECONDS)) {
            StringBuilder stacks = new StringBuilder();
            for (Thread t : Thread.getAllStackTraces().keySet()) {
                if (t.getName().startsWith("g2c-")) {
                    stacks.append('\n').append(t.getName()).append(": ").append(t.getState());
                    for (StackTraceElement el : t.getStackTrace()) {
                        stacks.append("\n  at ").append(el);
                    }
                }
            }
            pool.shutdownNow();
            fail("Timed out waiting for: " + what + stacks);
        }
    }

    @Test(timeout = 10_000L)
    public void caseA_concurrentRemainingAndTickOnExpiredLease_commitsExactlyOnceAndNoRecommit() throws Exception {
        LeaseTransitionCoordinator coord = new LeaseTransitionCoordinator();
        InMemoryLeaseStore store = new InMemoryLeaseStore();
        AtomicLong clock = new AtomicLong(0L);
        DeviceSettingsPolicy.Snapshot pre = new DeviceSettingsPolicy.Snapshot(
                DeviceSettingsPolicy.RingerKind.NORMAL, true, false);
        pre.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, false);
        pre.toggles.put(DeviceSettingsPolicy.Toggle.BATTERY_SAVER, false);

        LeaseTransitionCoordinator.LeaseInfo lease1 = coord.beginIfInactive(
                store, DEVICE_A, 0L, 300_000L, MAX_DURATION_MS, BOOT_7, PROC_1);
        assertNotNull(lease1);

        DeviceSettingsPolicy.LeaseRecord rec = new DeviceSettingsPolicy.LeaseRecord();
        rec.start(1L, DEVICE_A, lease1.startedElapsed, lease1.expiresElapsed, BOOT_7, PROC_1, pre);
        DeviceSettingsPolicy.Snapshot inLease = pre.copy();
        inLease.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, true);
        assertTrue(rec.observeAt(inLease, 299_000L, 299_999L, BOOT_7, PROC_1, DEVICE_A, false));

        DeviceSettingsPolicy.Exceptions exceptions = new DeviceSettingsPolicy.Exceptions();
        AtomicInteger commitCount = new AtomicInteger(0);
        AtomicInteger runnerEntries = new AtomicInteger(0);
        AtomicInteger reentrantCheckDuringTransition = new AtomicInteger(0);

        LeaseTransitionCoordinator.TransitionRunner runner = ticket -> {
            runnerEntries.incrementAndGet();
            // Simulate re-entrant checkRemaining (like enforce -> isActive -> remainingMs) while transition is running
            long reRem = coord.checkRemaining(store, clock.get(), BOOT_7, PROC_1, DEVICE_A, MAX_DURATION_MS,
                    nested -> fail("Re-entrant call must NOT trigger nested transition!"));
            assertEquals(0L, reRem);
            reentrantCheckDuringTransition.incrementAndGet();

            DeviceSettingsPolicy.Snapshot postExpiryNoise = pre.copy();
            postExpiryNoise.toggles.put(DeviceSettingsPolicy.Toggle.BATTERY_SAVER, true);

            coord.applyIfCurrent(ticket, () -> {
                if (rec.commitAt(false, postExpiryNoise, 305_000L, 305_001L, BOOT_7, PROC_1, DEVICE_A, false, exceptions)) {
                    commitCount.incrementAndGet();
                }
            });
        };

        // Advance clock past expiry so both threads race on the exact same expired lease
        clock.set(300_500L);
        CyclicBarrier startGate = new CyclicBarrier(2);
        ExecutorService pool = newDaemonPool("g2c-caseA");
        try {
            Future<Long> bg = pool.submit(() -> {
                startGate.await(3, TimeUnit.SECONDS);
                return coord.checkRemaining(store, clock.get(), BOOT_7, PROC_1, DEVICE_A, MAX_DURATION_MS, runner);
            });
            Future<Long> ui = pool.submit(() -> {
                startGate.await(3, TimeUnit.SECONDS);
                return coord.checkRemaining(store, clock.get(), BOOT_7, PROC_1, DEVICE_A, MAX_DURATION_MS, runner);
            });

            assertEquals(Long.valueOf(0L), bg.get(5, TimeUnit.SECONDS));
            assertEquals(Long.valueOf(0L), ui.get(5, TimeUnit.SECONDS));
            assertEquals("Only one thread may claim the expired transition", 1, runnerEntries.get());
            assertEquals("Exceptions must be committed exactly once", 1, commitCount.get());
            assertEquals(1, reentrantCheckDuringTransition.get());
            assertFalse("Transition flag must be cleared cleanly", coord.isTransitionInFlight());
            assertNull("Lease store must be empty after expiry", store.readLease());
            assertTrue("In-lease BT must be committed", exceptions.isToggleAllowed(DeviceSettingsPolicy.Toggle.BLUETOOTH));
            assertFalse("Post-expiry Battery Saver must NOT become exception", exceptions.isToggleAllowed(DeviceSettingsPolicy.Toggle.BATTERY_SAVER));

            // Subsequent enforce/checkRemaining must be a clean no-op
            assertEquals(0L, coord.checkRemaining(store, 310_000L, BOOT_7, PROC_1, DEVICE_A, MAX_DURATION_MS, runner));
            assertEquals(1, runnerEntries.get());
            assertEquals(1, commitCount.get());
        } finally {
            pool.shutdownNow();
        }
    }

    @Test(timeout = 10_000L)
    public void caseB_earlyStopRacingExpiry_yieldsSingleValidOutcomeAndPostExpirySampleBlocked() throws Exception {
        LeaseTransitionCoordinator coord = new LeaseTransitionCoordinator();
        InMemoryLeaseStore store = new InMemoryLeaseStore();
        AtomicLong clock = new AtomicLong(1_000L);

        DeviceSettingsPolicy.Snapshot pre = new DeviceSettingsPolicy.Snapshot(
                DeviceSettingsPolicy.RingerKind.NORMAL, true, false);
        pre.maxVolumes.put(DeviceSettingsPolicy.AudioStream.RING, 10);
        pre.volumes.put(DeviceSettingsPolicy.AudioStream.RING, 10);
        pre.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, false);

        LeaseTransitionCoordinator.LeaseInfo lease = coord.beginIfInactive(
                store, DEVICE_A, 1_000L, 300_000L, MAX_DURATION_MS, BOOT_7, PROC_1);
        assertNotNull(lease);

        DeviceSettingsPolicy.LeaseRecord rec = new DeviceSettingsPolicy.LeaseRecord();
        rec.start(2L, DEVICE_A, lease.startedElapsed, lease.expiresElapsed, BOOT_7, PROC_1, pre);

        // In-lease change: RING lowered to 60% (6/10) at t=200_000ms
        DeviceSettingsPolicy.Snapshot inLease60 = pre.copy();
        inLease60.volumes.put(DeviceSettingsPolicy.AudioStream.RING, 6);
        assertTrue(rec.observeAt(inLease60, 200_000L, 200_010L, BOOT_7, PROC_1, DEVICE_A, false));

        // Attempt early stop while another thread races with expiry check at boundary
        DeviceSettingsPolicy.Exceptions exceptions = new DeviceSettingsPolicy.Exceptions();
        AtomicInteger claimedCount = new AtomicInteger(0);
        AtomicReference<LeaseTransitionCoordinator.OutcomeKind> wonKind = new AtomicReference<>();

        LeaseTransitionCoordinator.TransitionRunner runner = ticket -> {
            claimedCount.incrementAndGet();
            wonKind.set(ticket.kind);
            boolean early = ticket.kind == LeaseTransitionCoordinator.OutcomeKind.EARLY_STOP;
            // Even if live snapshot shows 20% at/after 301_000ms, it MUST NOT lower the 60% floor!
            DeviceSettingsPolicy.Snapshot postExpiry20 = pre.copy();
            postExpiry20.volumes.put(DeviceSettingsPolicy.AudioStream.RING, 2);
            postExpiry20.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, true);
            long now = clock.get();
            coord.applyIfCurrent(ticket, () ->
                    rec.commitAt(early, postExpiry20, now, now + 1L, BOOT_7, PROC_1, DEVICE_A, false, exceptions));
        };

        CyclicBarrier gate = new CyclicBarrier(2);
        clock.set(301_000L); // Exact expiry boundary
        ExecutorService pool = newDaemonPool("g2c-caseB");
        try {
            Future<Void> stopper = pool.submit(() -> {
                gate.await(3, TimeUnit.SECONDS);
                LeaseTransitionCoordinator.TransitionTicket t = coord.claimEnd(
                        store, clock.get(), BOOT_7, PROC_1, DEVICE_A, MAX_DURATION_MS);
                coord.runTransitionOutsideLock(t, runner);
                return null;
            });
            Future<Long> expirator = pool.submit(() -> {
                gate.await(3, TimeUnit.SECONDS);
                return coord.checkRemaining(store, clock.get(), BOOT_7, PROC_1, DEVICE_A, MAX_DURATION_MS, runner);
            });

            stopper.get(5, TimeUnit.SECONDS);
            assertEquals(Long.valueOf(0L), expirator.get(5, TimeUnit.SECONDS));
            assertEquals("Exactly one transition winner", 1, claimedCount.get());
            assertEquals(LeaseTransitionCoordinator.OutcomeKind.EXPIRED_CLEAN, wonKind.get());
            assertEquals("Post-expiry 20% MUST NOT lower in-lease 60% floor", 6, exceptions.volumeFloor(DeviceSettingsPolicy.AudioStream.RING));
            assertFalse("Post-expiry BT toggle MUST NOT create exception", exceptions.isToggleAllowed(DeviceSettingsPolicy.Toggle.BLUETOOTH));
            assertFalse(coord.isTransitionInFlight());
        } finally {
            pool.shutdownNow();
        }
    }

    @Test(timeout = 10_000L)
    public void caseC_revokeRacingClaimedTransition_blocksOldCommitAndProtectsNewLease() throws Exception {
        LeaseTransitionCoordinator coord = new LeaseTransitionCoordinator();
        InMemoryLeaseStore store = new InMemoryLeaseStore();

        DeviceSettingsPolicy.Snapshot pre = new DeviceSettingsPolicy.Snapshot(
                DeviceSettingsPolicy.RingerKind.NORMAL, true, false);
        pre.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, false);

        LeaseTransitionCoordinator.LeaseInfo lease1 = coord.beginIfInactive(
                store, DEVICE_A, 0L, 300_000L, MAX_DURATION_MS, BOOT_7, PROC_1);
        assertNotNull(lease1);

        DeviceSettingsPolicy.LeaseRecord rec1 = new DeviceSettingsPolicy.LeaseRecord();
        rec1.start(1L, DEVICE_A, lease1.startedElapsed, lease1.expiresElapsed, BOOT_7, PROC_1, pre);
        DeviceSettingsPolicy.Snapshot btOn = pre.copy();
        btOn.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, true);
        assertTrue(rec1.observeAt(btOn, 10_000L, 10_010L, BOOT_7, PROC_1, DEVICE_A, false));

        CountDownLatch tickClaimed = new CountDownLatch(1);
        CountDownLatch revokeDone = new CountDownLatch(1);
        AtomicReference<LeaseTransitionCoordinator.TransitionTicket> staleTicketRef = new AtomicReference<>();
        AtomicInteger committedForRevoked = new AtomicInteger(0);
        DeviceSettingsPolicy.Exceptions exceptions = new DeviceSettingsPolicy.Exceptions();

        ExecutorService pool = newDaemonPool("g2c-caseC");
        try {
            // Thread 1: claims expiry ticket, then pauses OUTSIDE coordinator lock before applyIfCurrent
            Future<Void> tickThread = pool.submit(() -> {
                coord.checkRemaining(store, 301_000L, BOOT_7, PROC_1, DEVICE_A, MAX_DURATION_MS, ticket -> {
                    staleTicketRef.set(ticket);
                    tickClaimed.countDown();
                    try {
                        if (!revokeDone.await(5, TimeUnit.SECONDS)) {
                            throw new RuntimeException("Timed out waiting for revokeDone");
                        }
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        throw new RuntimeException(ie);
                    }
                    // Attempt late commit after revoke already executed
                    boolean applied = coord.applyIfCurrent(ticket, () -> {
                        if (rec1.commitAt(false, btOn, 301_000L, 301_001L, BOOT_7, PROC_1, DEVICE_A, false, exceptions)) {
                            committedForRevoked.incrementAndGet();
                        }
                    });
                    assertFalse("Revoked lease ticket MUST NOT be allowed to commit", applied);
                });
                return null;
            });

            awaitOrFail(tickClaimed, 5, "tickClaimed", pool);

            // Thread 2: revokeOnBoot executes while tick is outside coordinator lock
            coord.revoke(store);
            assertFalse("Revoke clears in-flight transition ownership", coord.isTransitionInFlight());
            assertNull(store.readLease());

            // Start brand-new lease2 right after revoke
            LeaseTransitionCoordinator.LeaseInfo lease2 = coord.beginIfInactive(
                    store, DEVICE_A, 302_000L, 300_000L, MAX_DURATION_MS, BOOT_7, PROC_1);
            assertNotNull(lease2);
            assertNotEquals("Each lease must have a distinct UUID", lease1.leaseId, lease2.leaseId);

            // Let stale tick resume and finish
            revokeDone.countDown();
            tickThread.get(5, TimeUnit.SECONDS);

            assertEquals("Revoked lease MUST commit zero exceptions", 0, committedForRevoked.get());
            assertFalse(exceptions.isToggleAllowed(DeviceSettingsPolicy.Toggle.BLUETOOTH));

            // Replay stale finishTransition / applyIfCurrent against active lease2 -> MUST NOT harm lease2!
            LeaseTransitionCoordinator.TransitionTicket stale = staleTicketRef.get();
            assertNotNull(stale);
            assertFalse(coord.applyIfCurrent(stale, () -> fail("Stale ticket must not run against lease2")));
            coord.finishTransition(stale);
            LeaseTransitionCoordinator.LeaseInfo stillLease2 = store.readLease();
            assertNotNull("New lease2 must remain completely intact", stillLease2);
            assertEquals(lease2.leaseId, stillLease2.leaseId);
            assertTrue(coord.isRevokedOrSettled(lease1.leaseId));
            assertFalse(coord.isRevokedOrSettled(lease2.leaseId));
        } finally {
            pool.shutdownNow();
        }
    }

    @Test(timeout = 10_000L)
    public void transitionExceptionAlwaysClearsInFlightFlag_andNoStaticSynchronizedRemains() {
        LeaseTransitionCoordinator coord = new LeaseTransitionCoordinator();
        InMemoryLeaseStore store = new InMemoryLeaseStore();
        coord.beginIfInactive(store, DEVICE_A, 0L, 300_000L, MAX_DURATION_MS, BOOT_7, PROC_1);
        try {
            coord.checkRemaining(store, 301_000L, BOOT_7, PROC_1, DEVICE_A, MAX_DURATION_MS, ticket -> {
                throw new IllegalStateException("simulated failure");
            });
            fail("Expected simulated exception");
        } catch (IllegalStateException expected) {
            // expected
        }
        assertFalse("In-flight transition flag MUST clear even when runner throws", coord.isTransitionInFlight());

        // Structural verification: zero static synchronized methods on MaintenanceLease or DeviceSettingsEnforcer
        for (Class<?> cls : new Class<?>[]{MaintenanceLease.class, DeviceSettingsEnforcer.class}) {
            for (Method m : cls.getDeclaredMethods()) {
                int mods = m.getModifiers();
                if (Modifier.isStatic(mods) && Modifier.isSynchronized(mods)) {
                    fail("Forbidden static synchronized method remains: " + cls.getSimpleName() + "." + m.getName());
                }
            }
        }
    }

    @Test(timeout = 10_000L)
    public void staleLeaseCallback_blocksFinalEnforcementInBothGaps_andAllowsNormalSinglePass() throws Exception {
        // Phase 1: A expired, paused BEFORE applyIfCurrent. B opens, then A resumes -> 0 enforcements, B intact.
        {
            LeaseTransitionCoordinator coord = new LeaseTransitionCoordinator();
            InMemoryLeaseStore store = new InMemoryLeaseStore();
            DeviceSettingsPolicy.Exceptions ex = new DeviceSettingsPolicy.Exceptions();
            DeviceSettingsPolicy.Snapshot pre = new DeviceSettingsPolicy.Snapshot(
                    DeviceSettingsPolicy.RingerKind.NORMAL, true, false);
            pre.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, false);

            LeaseTransitionCoordinator.LeaseInfo leaseA = coord.beginIfInactive(
                    store, DEVICE_A, 0L, 300_000L, MAX_DURATION_MS, BOOT_7, PROC_1);
            assertNotNull(leaseA);
            DeviceSettingsPolicy.LeaseRecord recA = new DeviceSettingsPolicy.LeaseRecord();
            recA.start(1L, DEVICE_A, leaseA.startedElapsed, leaseA.expiresElapsed, BOOT_7, PROC_1, pre);

            CountDownLatch aPausedBeforeApply = new CountDownLatch(1);
            CountDownLatch bStarted = new CountDownLatch(1);
            AtomicInteger aEnforceCalls = new AtomicInteger(0);
            AtomicReference<LeaseTransitionCoordinator.LeaseInfo> leaseBRef = new AtomicReference<>();

            ExecutorService pool = newDaemonPool("g2d-p1");
            try {
                Future<Void> threadA = pool.submit(() -> {
                    coord.checkRemaining(store, 301_000L, BOOT_7, PROC_1, DEVICE_A, MAX_DURATION_MS, ticket -> {
                        aPausedBeforeApply.countDown();
                        try {
                            if (!bStarted.await(5, TimeUnit.SECONDS)) {
                                throw new RuntimeException("Timed out waiting for B");
                            }
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            throw new RuntimeException(ie);
                        }
                        boolean applied = coord.applyIfCurrent(ticket, () ->
                                recA.commitAt(false, null, 301_000L, 301_001L, BOOT_7, PROC_1, DEVICE_A, false, ex));
                        assertFalse("Stale A must not apply after B opened", applied);
                        boolean enforced = coord.runFinalEnforceIfCurrent(ticket, store, aEnforceCalls::incrementAndGet);
                        assertFalse("Stale A must not run final enforce after B opened", enforced);
                    });
                    return null;
                });

                awaitOrFail(aPausedBeforeApply, 5, "aPausedBeforeApply", pool);
                LeaseTransitionCoordinator.LeaseInfo leaseB = coord.beginIfInactive(
                        store, DEVICE_A, 302_000L, 300_000L, MAX_DURATION_MS, BOOT_7, PROC_1);
                assertNotNull(leaseB);
                leaseBRef.set(leaseB);
                bStarted.countDown();
                threadA.get(5, TimeUnit.SECONDS);

                assertEquals("Phase 1: stale A enforce count must be 0", 0, aEnforceCalls.get());
                assertNotNull(store.readLease());
                assertEquals(leaseBRef.get().leaseId, store.readLease().leaseId);
                assertEquals(leaseBRef.get().expiresElapsed, store.readLease().expiresElapsed);
            } finally {
                pool.shutdownNow();
            }
        }

        // Phase 2: Independent fixture. A ALREADY applied exceptions successfully, pauses in the gap
        // BEFORE final enforcement. B opens (changing epoch), then A resumes -> 0 enforcements, B intact.
        {
            LeaseTransitionCoordinator coord = new LeaseTransitionCoordinator();
            InMemoryLeaseStore store = new InMemoryLeaseStore();
            DeviceSettingsPolicy.Exceptions ex = new DeviceSettingsPolicy.Exceptions();
            DeviceSettingsPolicy.Snapshot pre = new DeviceSettingsPolicy.Snapshot(
                    DeviceSettingsPolicy.RingerKind.NORMAL, true, false);
            pre.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, false);

            LeaseTransitionCoordinator.LeaseInfo leaseA = coord.beginIfInactive(
                    store, DEVICE_A, 0L, 300_000L, MAX_DURATION_MS, BOOT_7, PROC_1);
            assertNotNull(leaseA);
            DeviceSettingsPolicy.LeaseRecord recA = new DeviceSettingsPolicy.LeaseRecord();
            recA.start(2L, DEVICE_A, leaseA.startedElapsed, leaseA.expiresElapsed, BOOT_7, PROC_1, pre);
            DeviceSettingsPolicy.Snapshot btOn = pre.copy();
            btOn.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, true);
            assertTrue(recA.observeAt(btOn, 10_000L, 10_010L, BOOT_7, PROC_1, DEVICE_A, false));

            CountDownLatch aApplied = new CountDownLatch(1);
            CountDownLatch bStarted = new CountDownLatch(1);
            AtomicInteger aEnforceCalls = new AtomicInteger(0);
            AtomicReference<LeaseTransitionCoordinator.LeaseInfo> leaseBRef = new AtomicReference<>();

            ExecutorService pool = newDaemonPool("g2d-p2");
            try {
                Future<Void> threadA = pool.submit(() -> {
                    coord.checkRemaining(store, 301_000L, BOOT_7, PROC_1, DEVICE_A, MAX_DURATION_MS, ticket -> {
                        boolean applied = coord.applyIfCurrent(ticket, () ->
                                recA.commitAt(false, null, 301_000L, 301_001L, BOOT_7, PROC_1, DEVICE_A, false, ex));
                        assertTrue("A legitimately committed before B started", applied);
                        aApplied.countDown();
                        try {
                            if (!bStarted.await(5, TimeUnit.SECONDS)) {
                                throw new RuntimeException("Timed out waiting for B in phase 2");
                            }
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            throw new RuntimeException(ie);
                        }
                        boolean enforced = coord.runFinalEnforceIfCurrent(ticket, store, aEnforceCalls::incrementAndGet);
                        assertFalse("Stale A MUST NOT enforce after B started in the gap!", enforced);
                    });
                    return null;
                });

                awaitOrFail(aApplied, 5, "aApplied", pool);
                LeaseTransitionCoordinator.LeaseInfo leaseB = coord.beginIfInactive(
                        store, DEVICE_A, 302_000L, 300_000L, MAX_DURATION_MS, BOOT_7, PROC_1);
                assertNotNull(leaseB);
                leaseBRef.set(leaseB);
                bStarted.countDown();
                threadA.get(5, TimeUnit.SECONDS);

                assertEquals("Phase 2: stale A enforce count must be 0", 0, aEnforceCalls.get());
                assertTrue("A's legitimate pre-B exception remains preserved", ex.isToggleAllowed(DeviceSettingsPolicy.Toggle.BLUETOOTH));
                assertNotNull("B must remain intact", store.readLease());
                assertEquals(leaseBRef.get().leaseId, store.readLease().leaseId);
                assertEquals(leaseBRef.get().expiresElapsed, store.readLease().expiresElapsed);
            } finally {
                pool.shutdownNow();
            }
        }

        // Phase 3 (control): Current valid lease ends normally -> enforces EXACTLY 1 time;
        // replaying stale ticket does NOT increment count. Also verifies B cannot start while A is in final enforce.
        {
            LeaseTransitionCoordinator coord = new LeaseTransitionCoordinator();
            InMemoryLeaseStore store = new InMemoryLeaseStore();
            DeviceSettingsPolicy.Exceptions ex = new DeviceSettingsPolicy.Exceptions();
            LeaseTransitionCoordinator.LeaseInfo leaseA = coord.beginIfInactive(
                    store, DEVICE_A, 0L, 300_000L, MAX_DURATION_MS, BOOT_7, PROC_1);
            assertNotNull(leaseA);

            AtomicInteger enforceCalls = new AtomicInteger(0);
            AtomicReference<LeaseTransitionCoordinator.TransitionTicket> ticketRef = new AtomicReference<>();
            AtomicReference<LeaseTransitionCoordinator.LeaseInfo> blockedBRef = new AtomicReference<>();

            coord.checkRemaining(store, 301_000L, BOOT_7, PROC_1, DEVICE_A, MAX_DURATION_MS, ticket -> {
                ticketRef.set(ticket);
                assertTrue(coord.applyIfCurrent(ticket, () -> ex.setToggleAllowed(DeviceSettingsPolicy.Toggle.AUTO_ROTATE, true)));
                boolean ran = coord.runFinalEnforceIfCurrent(ticket, store, () -> {
                    enforceCalls.incrementAndGet();
                    // While A is inside its final enforcement pass, B MUST NOT be published active!
                    blockedBRef.set(coord.beginIfInactive(
                            store, DEVICE_A, 301_500L, 300_000L, MAX_DURATION_MS, BOOT_7, PROC_1));
                });
                assertTrue("Current valid lease must execute final enforce once", ran);
            });

            assertEquals("Phase 3: valid A enforce count must be exactly 1", 1, enforceCalls.get());
            assertNull("B must not be published while A holds final-enforce slot", blockedBRef.get());
            assertFalse("finalEnforceActive must clear after completion", coord.isTransitionInFlight());

            // Replay stale ticket A -> must be rejected (count stays 1)
            assertFalse(coord.runFinalEnforceIfCurrent(ticketRef.get(), store, enforceCalls::incrementAndGet));
            assertEquals("Replayed ticket must not increase enforce count", 1, enforceCalls.get());

            // Now that A finished, B can start cleanly!
            LeaseTransitionCoordinator.LeaseInfo leaseB = coord.beginIfInactive(
                    store, DEVICE_A, 302_000L, 300_000L, MAX_DURATION_MS, BOOT_7, PROC_1);
            assertNotNull("B must start cleanly after A finishes final enforce", leaseB);
        }
    }
}
