package vn.supra.pdalauncher;

import java.util.LinkedHashSet;
import java.util.Set;
import java.util.UUID;

/**
 * Pure-Java single-monitor coordinator for lease lifecycle and transition ownership.
 *
 * Lock contract:
 * - {@link #lock} is a strict leaf lock over lease metadata and transition tickets ONLY.
 * - Never calls audio/DPM/camera/Binder/RingerPolicy/EnterprisePolicy/LocateController
 *   while holding {@link #lock}.
 * - Guarantees at-most-once commit per leaseId, immediate cancellation on revoke/boot,
 *   rejection of stale callbacks from prior leases, and gap-free enforcement blocking
 *   while a claimed transition is finalizing (always cleared in finally).
 */
final class LeaseTransitionCoordinator {
    private static final int MAX_TRACKED_IDS = 32;

    enum OutcomeKind {
        NONE,
        ACTIVE,
        EARLY_STOP,
        EXPIRED_CLEAN,
        INVALID_OR_REBOOT
    }

    static final class LeaseInfo {
        final String leaseId;
        final String deviceKey;
        final long startedElapsed;
        final long expiresElapsed;
        final int bootCount;
        final String processToken;

        LeaseInfo(String leaseId, String deviceKey, long startedElapsed, long expiresElapsed,
                  int bootCount, String processToken) {
            this.leaseId = leaseId == null ? "" : leaseId;
            this.deviceKey = deviceKey == null ? "" : deviceKey;
            this.startedElapsed = startedElapsed;
            this.expiresElapsed = expiresElapsed;
            this.bootCount = bootCount;
            this.processToken = processToken == null ? "" : processToken;
        }

        boolean sameIdentity(LeaseInfo other) {
            if (other == null) return false;
            if (!leaseId.isEmpty() && !other.leaseId.isEmpty()) {
                return leaseId.equals(other.leaseId);
            }
            return startedElapsed == other.startedElapsed
                    && expiresElapsed == other.expiresElapsed
                    && bootCount == other.bootCount
                    && processToken.equals(other.processToken);
        }
    }

    static final class TransitionTicket {
        final LeaseInfo lease;
        final OutcomeKind kind;
        final long epoch;
        final long observedNowElapsed;
        final int observedBoot;

        TransitionTicket(LeaseInfo lease, OutcomeKind kind, long epoch,
                         long observedNowElapsed, int observedBoot) {
            this.lease = lease;
            this.kind = kind;
            this.epoch = epoch;
            this.observedNowElapsed = observedNowElapsed;
            this.observedBoot = observedBoot;
        }

        boolean shouldCommitExceptions() {
            return kind == OutcomeKind.EARLY_STOP || kind == OutcomeKind.EXPIRED_CLEAN;
        }
    }

    interface Store {
        LeaseInfo readLease();
        void writeLease(LeaseInfo info);
        void clearLease();
    }

    interface TransitionRunner {
        /**
         * Invoked with {@link #lock} RELEASED.
         * Implementations must call {@link #applyIfCurrent(TransitionTicket, Runnable)}
         * immediately around the exception-commit write so a concurrent revoke or newer
         * lease cannot be overwritten by a late callback.
         */
        void execute(TransitionTicket ticket);
    }

    private final Object lock = new Object();
    private long epoch = 0L;
    private String activeTransitionLeaseId = null;
    private long activeTransitionEpoch = -1L;
    private boolean finalEnforceActive = false;
    private long finalEnforceEpoch = -1L;
    private final Set<String> settledLeaseIds = new LinkedHashSet<>();
    private final Set<String> revokedLeaseIds = new LinkedHashSet<>();
    private final Set<String> finalizedLeaseIds = new LinkedHashSet<>();

    static String newLeaseId() {
        return UUID.randomUUID().toString();
    }

    private static void addBounded(Set<String> set, String id) {
        if (id == null || id.isEmpty()) return;
        set.add(id);
        while (set.size() > MAX_TRACKED_IDS) {
            String first = set.iterator().next();
            set.remove(first);
        }
    }

    static OutcomeKind classifyLease(LeaseInfo info, long nowElapsed, int currentBoot,
                                     String currentToken, String currentDevice, long maxDurationMs) {
        if (info == null || info.expiresElapsed <= info.startedElapsed) {
            return OutcomeKind.INVALID_OR_REBOOT;
        }
        if (nowElapsed < info.startedElapsed) {
            return OutcomeKind.INVALID_OR_REBOOT;
        }
        if (!info.deviceKey.isEmpty() && currentDevice != null && !currentDevice.isEmpty()
                && !info.deviceKey.equals(currentDevice)) {
            return OutcomeKind.INVALID_OR_REBOOT;
        }
        if (info.bootCount >= 0 && currentBoot >= 0) {
            if (info.bootCount != currentBoot) return OutcomeKind.INVALID_OR_REBOOT;
        } else {
            String tok = currentToken == null ? "" : currentToken;
            if (tok.isEmpty() || !tok.equals(info.processToken)) {
                return OutcomeKind.INVALID_OR_REBOOT;
            }
        }
        long rem = info.expiresElapsed - nowElapsed;
        if (rem > maxDurationMs) return OutcomeKind.INVALID_OR_REBOOT;
        return rem > 0L ? OutcomeKind.ACTIVE : OutcomeKind.EXPIRED_CLEAN;
    }

    /** Returns true while a transition commit or its final enforcement pass is in-flight. */
    boolean isTransitionInFlight() {
        synchronized (lock) {
            return activeTransitionLeaseId != null || finalEnforceActive;
        }
    }

    /** Read-only snapshot without clearing or triggering cross-class callbacks. */
    LeaseInfo snapshot(Store store) {
        synchronized (lock) {
            return store == null ? null : store.readLease();
        }
    }

    /**
     * Starts a new lease ONLY if no lease is currently active AND no prior lease's final
     * enforcement pass is currently executing (prevents B from being published mid-write).
     * Never extends an active lease and never blocks waiting on Android/Binder I/O.
     */
    LeaseInfo beginIfInactive(Store store, String deviceKey, long nowElapsed, long durationMs,
                              long maxDurationMs, int bootCount, String processToken) {
        synchronized (lock) {
            if (finalEnforceActive) {
                return null;
            }
            LeaseInfo existing = store.readLease();
            if (existing != null && classifyLease(existing, nowElapsed, bootCount, processToken, deviceKey, maxDurationMs) == OutcomeKind.ACTIVE) {
                return null;
            }
            epoch++;
            LeaseInfo created = new LeaseInfo(
                    newLeaseId(), deviceKey, Math.max(0L, nowElapsed),
                    Math.max(0L, nowElapsed) + durationMs, bootCount, processToken);
            store.writeLease(created);
            return created;
        }
    }

    /**
     * Checks remaining active duration under {@link #lock}.
     * If expired/invalid, atomically clears the lease store AND claims a single
     * {@link TransitionTicket} BEFORE releasing {@link #lock}, then invokes {@code runner}
     * strictly outside {@link #lock}.
     */
    long checkRemaining(Store store, long nowElapsed, int bootCount, String processToken,
                        String deviceKey, long maxDurationMs, TransitionRunner runner) {
        TransitionTicket ticket = null;
        synchronized (lock) {
            LeaseInfo info = store.readLease();
            if (info == null) return 0L;
            OutcomeKind status = classifyLease(info, nowElapsed, bootCount, processToken, deviceKey, maxDurationMs);
            if (status == OutcomeKind.ACTIVE) {
                long rem = info.expiresElapsed - nowElapsed;
                return (rem > 0L && rem <= maxDurationMs) ? rem : 0L;
            }
            ticket = claimLocked(store, info, status, nowElapsed, bootCount);
        }
        runTransitionOutsideLock(ticket, runner);
        return 0L;
    }

    /** Early stop or explicit end: claims EARLY_STOP if still ACTIVE, EXPIRED_CLEAN if expired, else INVALID. */
    TransitionTicket claimEnd(Store store, long nowElapsed, int bootCount, String processToken,
                              String deviceKey, long maxDurationMs) {
        synchronized (lock) {
            LeaseInfo info = store.readLease();
            if (info == null) return null;
            OutcomeKind status = classifyLease(info, nowElapsed, bootCount, processToken, deviceKey, maxDurationMs);
            OutcomeKind kind = (status == OutcomeKind.ACTIVE) ? OutcomeKind.EARLY_STOP : status;
            return claimLocked(store, info, kind, nowElapsed, bootCount);
        }
    }

    /**
     * Immediate cancellation (boot/revoke/maintenance/deletion).
     * Marks both any stored lease and any in-flight transition as revoked so late
     * callbacks cannot commit exceptions or touch a subsequent lease.
     */
    void revoke(Store store) {
        synchronized (lock) {
            epoch++;
            if (activeTransitionLeaseId != null) {
                addBounded(revokedLeaseIds, activeTransitionLeaseId);
                activeTransitionLeaseId = null;
                activeTransitionEpoch = -1L;
            }
            LeaseInfo info = store == null ? null : store.readLease();
            if (info != null) {
                addBounded(revokedLeaseIds, info.leaseId);
                addBounded(settledLeaseIds, info.leaseId);
            }
            if (store != null) store.clearLease();
        }
    }

    /**
     * Guards the critical exception-commit write performed by {@code runner}.
     * Returns true ONLY if this exact ticket is still the current non-revoked transition.
     */
    boolean applyIfCurrent(TransitionTicket ticket, Runnable commitAction) {
        if (ticket == null || ticket.lease == null) return false;
        synchronized (lock) {
            if (ticket.epoch != epoch) return false;
            if (revokedLeaseIds.contains(ticket.lease.leaseId)) return false;
            if (!ticket.lease.leaseId.equals(activeTransitionLeaseId)) return false;
            if (commitAction != null) commitAction.run();
            return true;
        }
    }

    void runTransitionOutsideLock(TransitionTicket ticket, TransitionRunner runner) {
        if (ticket == null) return;
        try {
            if (runner != null) runner.execute(ticket);
        } finally {
            finishTransition(ticket);
        }
    }

    /**
     * Atomically verifies that {@code ticket} is STILL the current non-revoked transition,
     * no new lease has been published (or opened and closed), and this lease has not already
     * run its final enforcement pass. Transfers ownership from transition-commit to
     * final-enforce with ZERO gap, releases {@link #lock}, then executes {@code enforceAction}.
     *
     * Returns true ONLY if {@code enforceAction} actually executed.
     */
    boolean runFinalEnforceIfCurrent(TransitionTicket ticket, Store store, Runnable enforceAction) {
        if (ticket == null || ticket.lease == null || store == null) return false;
        final long enforceEpoch;
        synchronized (lock) {
            String id = ticket.lease.leaseId;
            if (ticket.epoch != epoch) return false;
            if (revokedLeaseIds.contains(id) || finalizedLeaseIds.contains(id)) return false;
            if (!id.equals(activeTransitionLeaseId) || ticket.epoch != activeTransitionEpoch) return false;
            if (store.readLease() != null) return false;
            if (finalEnforceActive) return false;
            // Atomically hand off ownership from transition-commit to final-enforce (no gap).
            addBounded(finalizedLeaseIds, id);
            activeTransitionLeaseId = null;
            activeTransitionEpoch = -1L;
            finalEnforceActive = true;
            finalEnforceEpoch = ticket.epoch;
            enforceEpoch = ticket.epoch;
        }
        try {
            if (enforceAction != null) enforceAction.run();
            return true;
        } finally {
            synchronized (lock) {
                if (finalEnforceActive && finalEnforceEpoch == enforceEpoch) {
                    finalEnforceActive = false;
                    finalEnforceEpoch = -1L;
                }
            }
        }
    }

    void finishTransition(TransitionTicket ticket) {
        if (ticket == null || ticket.lease == null) return;
        synchronized (lock) {
            if (ticket.lease.leaseId.equals(activeTransitionLeaseId)
                    && ticket.epoch == activeTransitionEpoch) {
                activeTransitionLeaseId = null;
                activeTransitionEpoch = -1L;
            }
        }
    }

    private TransitionTicket claimLocked(Store store, LeaseInfo info, OutcomeKind kind,
                                         long nowElapsed, int bootCount) {
        store.clearLease();
        if (settledLeaseIds.contains(info.leaseId) || revokedLeaseIds.contains(info.leaseId)) {
            return null;
        }
        addBounded(settledLeaseIds, info.leaseId);
        epoch++;
        long claimedEpoch = epoch;
        activeTransitionLeaseId = info.leaseId;
        activeTransitionEpoch = claimedEpoch;
        return new TransitionTicket(info, kind, claimedEpoch, nowElapsed, bootCount);
    }

    /** Allows unit tests to verify single-shot identity rules deterministically. */
    boolean isRevokedOrSettled(String leaseId) {
        if (leaseId == null || leaseId.isEmpty()) return false;
        synchronized (lock) {
            return settledLeaseIds.contains(leaseId) || revokedLeaseIds.contains(leaseId);
        }
    }
}
