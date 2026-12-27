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
    private static final String PROCESS_TOKEN = UUID.randomUUID().toString();

    enum LeaseStatus {
        ACTIVE,
        EXPIRED_CLEAN,
        INVALID_OR_MISSING
    }

    static final class State {
        final long startedAtElapsed;
        final long expiresAtElapsed;
        final int bootCount;
        final String processToken;

        State(long startedAtElapsed, long expiresAtElapsed, int bootCount, String processToken) {
            this.startedAtElapsed = startedAtElapsed;
            this.expiresAtElapsed = expiresAtElapsed;
            this.bootCount = bootCount;
            this.processToken = processToken == null ? "" : processToken;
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

    static synchronized State snapshotState(Context c) {
        SharedPreferences p = prefs(c);
        long expires = p.getLong(KEY_EXPIRES, 0L);
        if (expires <= 0L) return null;
        return new State(
                p.getLong(KEY_STARTED, 0L),
                expires,
                p.getInt(KEY_BOOT, -1),
                p.getString(KEY_PROCESS, ""));
    }

    static synchronized State beginAndReturn(Context c, long durationMs) {
        State state = create(SystemClock.elapsedRealtime(), durationMs, bootCount(c), PROCESS_TOKEN);
        prefs(c).edit()
                .putLong(KEY_STARTED, state.startedAtElapsed)
                .putLong(KEY_EXPIRES, state.expiresAtElapsed)
                .putInt(KEY_BOOT, state.bootCount)
                .putString(KEY_PROCESS, state.processToken)
                .commit();
        return state;
    }

    static synchronized void begin(Context c, long durationMs) {
        beginAndReturn(c, durationMs);
    }

    static synchronized long remainingMs(Context c) {
        State state = snapshotState(c);
        if (state == null) return 0L;
        long now = SystemClock.elapsedRealtime();
        int boot = bootCount(c);
        LeaseStatus status = classify(state, now, boot, PROCESS_TOKEN);
        if (status != LeaseStatus.ACTIVE) {
            // Preserve strict timing semantics: notify settings enforcer BEFORE clearing lease state.
            DeviceSettingsEnforcer.onLeaseTransition(c, state, status == LeaseStatus.EXPIRED_CLEAN, false, now, boot);
            clear(c);
            return 0L;
        }
        return remainingMs(state, now, boot, PROCESS_TOKEN);
    }

    static boolean isActive(Context c) {
        return remainingMs(c) > 0L;
    }

    static synchronized void clear(Context c) {
        prefs(c).edit().clear().commit();
    }

    /** Always revoke any active maintenance lease after device reboot without committing exceptions. */
    static synchronized void revokeOnBoot(Context c) {
        clear(c);
        DeviceSettingsEnforcer.discardLeaseWithoutCommit(c);
    }
}
