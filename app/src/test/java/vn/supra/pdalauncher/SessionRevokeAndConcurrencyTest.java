package vn.supra.pdalauncher;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class SessionRevokeAndConcurrencyTest {

    @Test
    public void revokeHandoffDispatchesToInstalledAndSkipsMissingSafely() {
        SessionRevokeHandoff.RevokeSignal signal = new SessionRevokeHandoff.RevokeSignal(
                "RECALL_LOAN", "loan-123", "NV001", "cmd-1", 1735000000000L, true);
        List<String> sentTo = new ArrayList<>();

        Map<String, SessionRevokeHandoff.DispatchStatus> results = SessionRevokeHandoff.dispatch(
                signal,
                Arrays.asList(SessionRevokeHandoff.PICKER_PACKAGE_BETA, SessionLinkQa.PACKAGE),
                SessionRevokeHandoff.PICKER_PACKAGE_BETA::equals,
                (pkg, sig) -> sentTo.add(pkg + ":" + sig.reason + ":" + sig.loanSessionId));

        assertEquals(SessionRevokeHandoff.DispatchStatus.SENT,
                results.get(SessionRevokeHandoff.PICKER_PACKAGE_BETA));
        assertEquals(SessionRevokeHandoff.DispatchStatus.SKIPPED_NOT_INSTALLED,
                results.get(SessionLinkQa.PACKAGE));
        assertEquals(Collections.singletonList("cd.cc.supra.inventory.beta:RECALL_LOAN:loan-123"), sentTo);
    }

    @Test
    public void revokeHandoffIsolatesSenderFailureAndRejectsUnsupportedReason() {
        SessionRevokeHandoff.RevokeSignal reassign = new SessionRevokeHandoff.RevokeSignal(
                "REASSIGN_REVOKE_LOCK", "loan-456", "NV002", "cmd-2", 1735000000000L, false);
        Map<String, SessionRevokeHandoff.DispatchStatus> failSafe = SessionRevokeHandoff.dispatch(
                reassign,
                Arrays.asList(SessionRevokeHandoff.PICKER_PACKAGE_BETA, SessionLinkQa.PACKAGE),
                pkg -> true,
                (pkg, sig) -> {
                    if (SessionRevokeHandoff.PICKER_PACKAGE_BETA.equals(pkg)) {
                        throw new SecurityException("target stopped");
                    }
                });
        assertEquals(SessionRevokeHandoff.DispatchStatus.FAILED_SAFE,
                failSafe.get(SessionRevokeHandoff.PICKER_PACKAGE_BETA));
        assertEquals(SessionRevokeHandoff.DispatchStatus.SENT,
                failSafe.get(SessionLinkQa.PACKAGE));

        SessionRevokeHandoff.RevokeSignal invalid = new SessionRevokeHandoff.RevokeSignal(
                "LOCK", "loan-456", "NV002", "cmd-3", 1735000000000L, true);
        Map<String, SessionRevokeHandoff.DispatchStatus> rejected = SessionRevokeHandoff.dispatch(
                invalid,
                Collections.singletonList(SessionRevokeHandoff.PICKER_PACKAGE_BETA),
                pkg -> true,
                (pkg, sig) -> { throw new AssertionError("Should not dispatch"); });
        assertEquals(SessionRevokeHandoff.DispatchStatus.INVALID_SIGNAL,
                rejected.get(SessionRevokeHandoff.PICKER_PACKAGE_BETA));
    }

    @Test
    public void singleFlightSerializesConcurrentCallsAndCoalescesDirtyTriggers() throws Exception {
        ExecutorService worker = Executors.newSingleThreadExecutor();
        try {
            SingleFlightCoordinator coordinator = new SingleFlightCoordinator(worker);
            AtomicInteger active = new AtomicInteger();
            AtomicInteger maxActive = new AtomicInteger();
            AtomicInteger executions = new AtomicInteger();
            AtomicInteger callbacks = new AtomicInteger();

            CountDownLatch firstStarted = new CountDownLatch(1);
            CountDownLatch releaseFirst = new CountDownLatch(1);
            CountDownLatch allCallbacksDone = new CountDownLatch(11);

            SingleFlightCoordinator.Task task = () -> {
                int now = active.incrementAndGet();
                maxActive.accumulateAndGet(now, Math::max);
                int runNum = executions.incrementAndGet();
                if (runNum == 1) {
                    firstStarted.countDown();
                    try {
                        assertTrue(releaseFirst.await(5, TimeUnit.SECONDS));
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                active.decrementAndGet();
                return true;
            };

            assertTrue(coordinator.submit(true, false, task, ok -> {
                callbacks.incrementAndGet();
                allCallbacksDone.countDown();
            }));
            assertTrue(firstStarted.await(5, TimeUnit.SECONDS));
            assertTrue(coordinator.isRunning());

            // Burst 10 concurrent dirty triggers while first run is in flight.
            for (int i = 0; i < 10; i++) {
                assertFalse(coordinator.submit(true, false, task, ok -> {
                    callbacks.incrementAndGet();
                    allCallbacksDone.countDown();
                }));
            }

            releaseFirst.countDown();
            assertTrue(allCallbacksDone.await(5, TimeUnit.SECONDS));

            // Strictly single-flight and coalesced into exactly 2 runs (initial + 1 follow-up).
            assertEquals(1, maxActive.get());
            assertEquals(2, executions.get());
            assertEquals(11, callbacks.get());
            assertFalse(coordinator.isRunning());
        } finally {
            worker.shutdownNow();
        }
    }

    @Test
    public void singleFlightDoesNotInfiniteLoopOnFailure() throws Exception {
        ExecutorService worker = Executors.newSingleThreadExecutor();
        try {
            SingleFlightCoordinator coordinator = new SingleFlightCoordinator(worker);
            AtomicInteger executions = new AtomicInteger();
            CountDownLatch firstStarted = new CountDownLatch(1);
            CountDownLatch releaseFirst = new CountDownLatch(1);
            CountDownLatch callbacksDone = new CountDownLatch(2);
            AtomicInteger failedCallbacks = new AtomicInteger();

            SingleFlightCoordinator.Task failingTask = () -> {
                executions.incrementAndGet();
                firstStarted.countDown();
                try {
                    assertTrue(releaseFirst.await(5, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return false;
            };

            assertTrue(coordinator.submit(true, false, failingTask, ok -> {
                if (!ok) failedCallbacks.incrementAndGet();
                callbacksDone.countDown();
            }));
            assertTrue(firstStarted.await(5, TimeUnit.SECONDS));
            assertFalse(coordinator.submit(true, false, failingTask, ok -> {
                if (!ok) failedCallbacks.incrementAndGet();
                callbacksDone.countDown();
            }));

            releaseFirst.countDown();
            assertTrue(callbacksDone.await(5, TimeUnit.SECONDS));
            assertEquals(1, executions.get());
            assertEquals(2, failedCallbacks.get());
            assertFalse(coordinator.isRunning());
        } finally {
            worker.shutdownNow();
        }
    }
}
