package vn.supra.pdalauncher;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executor;

/**
 * V2.1 L9 Tier-1 single-flight coordinator.
 * Serializes concurrent sync/command triggers (periodic tick, realtime WS hint,
 * manual user action) so at most one worker runs at a time, concurrent triggers
 * coalesce cleanly into at most one follow-up run, and callers on the UI thread
 * never block or deadlock.
 */
final class SingleFlightCoordinator {
    interface Task {
        boolean run();
    }

    interface Callback {
        void onComplete(boolean success);
    }

    private final Executor executor;
    private final Object lock = new Object();
    private boolean running;
    private boolean dirtyWhileRunning;
    private boolean rerunOnFailure;
    private final List<Callback> currentCallbacks = new ArrayList<>();
    private final List<Callback> nextCallbacks = new ArrayList<>();

    SingleFlightCoordinator(Executor executor) {
        if (executor == null) throw new IllegalArgumentException("Executor required");
        this.executor = executor;
    }

    boolean isRunning() {
        synchronized (lock) {
            return running;
        }
    }

    void resetDirty() {
        synchronized (lock) {
            dirtyWhileRunning = false;
            rerunOnFailure = false;
        }
    }

    /**
     * Request execution of `task`.
     * - If idle: starts immediately on `executor` and returns true.
     * - If already running: when `coalesceIfRunning` is true, marks a single pending
     *   follow-up run (attaching `callback` to that run) and returns false; otherwise
     *   attaches `callback` to the in-flight run (if non-null) and returns false.
     */
    boolean submit(boolean coalesceIfRunning, boolean forceRerunEvenOnFailure, Task task, Callback callback) {
        if (task == null) return false;
        synchronized (lock) {
            if (running) {
                if (coalesceIfRunning) {
                    dirtyWhileRunning = true;
                    if (forceRerunEvenOnFailure) rerunOnFailure = true;
                    if (callback != null) nextCallbacks.add(callback);
                } else if (callback != null) {
                    currentCallbacks.add(callback);
                }
                return false;
            }
            running = true;
            dirtyWhileRunning = false;
            rerunOnFailure = false;
            if (callback != null) currentCallbacks.add(callback);
        }
        dispatch(task);
        return true;
    }

    private void dispatch(final Task task) {
        executor.execute(() -> {
            boolean ok = false;
            try {
                ok = task.run();
            } finally {
                List<Callback> toNotify;
                boolean shouldRerun;
                synchronized (lock) {
                    toNotify = new ArrayList<>(currentCallbacks);
                    currentCallbacks.clear();
                    shouldRerun = dirtyWhileRunning && (ok || rerunOnFailure);
                    dirtyWhileRunning = false;
                    rerunOnFailure = false;
                    if (shouldRerun) {
                        currentCallbacks.addAll(nextCallbacks);
                        nextCallbacks.clear();
                    } else {
                        toNotify.addAll(nextCallbacks);
                        nextCallbacks.clear();
                        running = false;
                    }
                }
                for (Callback cb : toNotify) {
                    try {
                        cb.onComplete(ok);
                    } catch (Throwable ignored) { }
                }
                if (shouldRerun) {
                    dispatch(task);
                }
            }
        });
    }
}
