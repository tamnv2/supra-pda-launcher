package vn.supra.pdalauncher;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;
import android.provider.Settings;
import java.util.Locale;
import java.util.UUID;

/**
 * Monotonic, boot-bound maintenance lease unlocked via Offline OTP (L6 / AdminOtp).
 * Auto-locks safely when expired, when monotonic time regresses, or after device reboot.
 * Never trusts wall-clock time so changing Android date/time cannot extend the lease.
 */
final class MaintenanceLease {
    static final long DEFAULT_DURATION_MS = 5L * 60_000L;
    static final long MIN_DURATION_MS = 60_000L;
    static final long MAX_DURATION_MS = 15L * 60_000L;

    private static final String PREF = "managed_maintenance_lease_v1";
    private static final String KEY_STARTED = "started_elapsed";
    private static final String KEY_EXPIRES = "expires_elapsed";
    private static final String KEY_BOOT = "boot_count";
    private static final String KEY_PROCESS = "process_token";
    private static final String KEY_LEASE_ID = "lease_id";
    private static final String PROCESS_TOKEN = UUID.randomUUID().toString();
    private static final LeaseTransitionCoordinator COORDINATOR = new LeaseTransitionCoordinator();

    enum LeaseStatus {
        ACTIVE,
        EXPIRED_CLEAN,
        INVALID_OR_MISSING
    }

    static final class State {
        final String leaseId;
        final long startedAtElapsed;
        final long expiresAtElapsed;
        final int bootCount;
        final String processToken;

        State(long startedAtElapsed, long expiresAtElapsed, int bootCount, String processToken) {
            this("", startedAtElapsed, expiresAtElapsed, bootCount, processToken);
        }

        State(String leaseId, long startedAtElapsed, long expiresAtElapsed, int bootCount, String processToken) {
            this.leaseId = (leaseId == null || leaseId.isEmpty())
                    ? (startedAtElapsed + ":" + expiresAtElapsed + ":" + bootCount + ":" + (processToken == null ? "" : processToken))
                    : leaseId;
            this.startedAtElapsed = startedAtElapsed;
            this.expiresAtElapsed = expiresAtElapsed;
            this.bootCount = bootCount;
            this.processToken = processToken == null ? "" : processToken;
        }

        LeaseTransitionCoordinator.LeaseInfo toInfo(String deviceKey) {
            return new LeaseTransitionCoordinator.LeaseInfo(
                    leaseId, deviceKey, startedAtElapsed, expiresAtElapsed, bootCount, processToken);
        }

        static State fromInfo(LeaseTransitionCoordinator.LeaseInfo info) {
            if (info == null) return null;
            return new State(info.leaseId, info.startedElapsed, info.expiresElapsed, info.bootCount, info.processToken);
        }
    }

    private MaintenanceLease() {}

    static long clampDuration(long durationMs) {
        if (durationMs < MIN_DURATION_MS) return MIN_DURATION_MS;
        if (durationMs > MAX_DURATION_MS) return MAX_DURATION_MS;
        return durationMs;
    }

    static State create(long nowElapsed, long durationMs, int bootCount, String processToken) {
        long safeDuration = clampDuration(durationMs);
        long safeStart = Math.max(0L, nowElapsed);
        return new State(safeStart, safeStart + safeDuration, bootCount, processToken);
    }

    static LeaseStatus classify(State state, long nowElapsed, int currentBoot, String currentProcessToken) {
        if (state == null || state.expiresAtElapsed <= state.startedAtElapsed) {
            return LeaseStatus.INVALID_OR_MISSING;
        }
        if (nowElapsed < state.startedAtElapsed) {
            return LeaseStatus.INVALID_OR_MISSING;
        }
        if (state.bootCount >= 0 && currentBoot >= 0) {
            if (state.bootCount != currentBoot) return LeaseStatus.INVALID_OR_MISSING;
        } else {
            String token = currentProcessToken == null ? "" : currentProcessToken;
            if (token.isEmpty() || !token.equals(state.processToken)) {
                return LeaseStatus.INVALID_OR_MISSING;
            }
        }
        long remaining = state.expiresAtElapsed - nowElapsed;
        if (remaining > MAX_DURATION_MS) return LeaseStatus.INVALID_OR_MISSING;
        return remaining > 0L ? LeaseStatus.ACTIVE : LeaseStatus.EXPIRED_CLEAN;
    }

    static long remainingMs(State state, long nowElapsed, int currentBoot, String currentProcessToken) {
        if (classify(state, nowElapsed, currentBoot, currentProcessToken) != LeaseStatus.ACTIVE) {
            return 0L;
        }
        long remaining = state.expiresAtElapsed - nowElapsed;
        return (remaining > 0L && remaining <= MAX_DURATION_MS) ? remaining : 0L;
    }

    static boolean isActive(State state, long nowElapsed, int currentBoot, String currentProcessToken) {
        return remainingMs(state, nowElapsed, currentBoot, currentProcessToken) > 0L;
    }

    static String formatRemaining(long remainingMs) {
        if (remainingMs <= 0L) return "00:00";
        long totalSec = (remainingMs + 999L) / 1000L;
        return String.format(Locale.ROOT, "%02d:%02d", totalSec / 60L, totalSec % 60L);
    }

    private static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences(PREF, Context.MODE_PRIVATE);
    }

    private static int bootCount(Context c) {
        try {
            return Settings.Global.getInt(c.getContentResolver(), Settings.Global.BOOT_COUNT, -1);
        } catch (RuntimeException ignored) {
            return -1;
        }
    }

    static String processToken() {
        return PROCESS_TOKEN;
    }

    static int currentBootCount(Context c) {
        return bootCount(c);
    }

    static LeaseTransitionCoordinator coordinator() {
        return COORDINATOR;
    }

    static LeaseTransitionCoordinator.Store storeFor(Context c) {
        final Context app = c.getApplicationContext();
        return new LeaseTransitionCoordinator.Store() {
            @Override
            public LeaseTransitionCoordinator.LeaseInfo readLease() {
                SharedPreferences p = prefs(app);
                long expires = p.getLong(KEY_EXPIRES, 0L);
                if (expires <= 0L) return null;
                long started = p.getLong(KEY_STARTED, 0L);
                int boot = p.getInt(KEY_BOOT, -1);
                String proc = p.getString(KEY_PROCESS, "");
                String id = p.getString(KEY_LEASE_ID, "");
                if (id == null || id.isEmpty()) {
                    id = started + ":" + expires + ":" + boot + ":" + proc;
                }
                return new LeaseTransitionCoordinator.LeaseInfo(
                        id, Prefs.getRegistryDeviceKey(app), started, expires, boot, proc);
            }

            @Override
            public void writeLease(LeaseTransitionCoordinator.LeaseInfo info) {
                if (info == null) return;
                prefs(app).edit()
                        .putString(KEY_LEASE_ID, info.leaseId)
                        .putLong(KEY_STARTED, info.startedElapsed)
                        .putLong(KEY_EXPIRES, info.expiresElapsed)
                        .putInt(KEY_BOOT, info.bootCount)
                        .putString(KEY_PROCESS, info.processToken)
                        .commit();
            }

            @Override
            public void clearLease() {
                prefs(app).edit().clear().commit();
            }
        };
    }

    /** Single-monitor snapshot; never clears state or calls DeviceSettingsEnforcer under lock. */
    static State snapshotState(Context c) {
        if (c == null) return null;
        return State.fromInfo(COORDINATOR.snapshot(storeFor(c)));
    }

    static State beginAndReturn(Context c, long durationMs) {
        if (c == null) return null;
        long safeDuration = clampDuration(durationMs);
        LeaseTransitionCoordinator.LeaseInfo created = COORDINATOR.beginIfInactive(
                storeFor(c),
                Prefs.getRegistryDeviceKey(c),
                SystemClock.elapsedRealtime(),
                safeDuration,
                MAX_DURATION_MS,
                bootCount(c),
                PROCESS_TOKEN);
        return State.fromInfo(created);
    }

    static void begin(Context c, long durationMs) {
        beginAndReturn(c, durationMs);
    }

    /**
     * Deadlock-free remaining check:
     * releases coordinator lock BEFORE invoking DeviceSettingsEnforcer transition/enforce.
     */
    static long remainingMs(Context c) {
        if (c == null) return 0L;
        final Context app = c.getApplicationContext();
        return COORDINATOR.checkRemaining(
                storeFor(app),
                SystemClock.elapsedRealtime(),
                bootCount(app),
                PROCESS_TOKEN,
                Prefs.getRegistryDeviceKey(app),
                MAX_DURATION_MS,
                ticket -> DeviceSettingsEnforcer.handleClaimedTransition(app, ticket));
    }

    static boolean isActive(Context c) {
        return remainingMs(c) > 0L;
    }

    static boolean isTransitionInFlight() {
        return COORDINATOR.isTransitionInFlight();
    }

    /** Early stop: claims transition atomically under coordinator lock, runs commit outside lock. */
    static void stopAndCommit(Context c) {
        if (c == null) return;
        final Context app = c.getApplicationContext();
        LeaseTransitionCoordinator.TransitionTicket ticket = COORDINATOR.claimEnd(
                storeFor(app),
                SystemClock.elapsedRealtime(),
                bootCount(app),
                PROCESS_TOKEN,
                Prefs.getRegistryDeviceKey(app),
                MAX_DURATION_MS);
        if (ticket != null) {
            COORDINATOR.runTransitionOutsideLock(ticket,
                    t -> DeviceSettingsEnforcer.handleClaimedTransition(app, t));
        }
    }

    static void clear(Context c) {
        if (c == null) return;
        COORDINATOR.revoke(storeFor(c));
    }

    /** Always revoke any active maintenance lease after device reboot without committing exceptions. */
    static void revokeOnBoot(Context c) {
        if (c == null) return;
        COORDINATOR.revoke(storeFor(c));
        DeviceSettingsEnforcer.discardLeaseWithoutCommit(c);
    }
}
