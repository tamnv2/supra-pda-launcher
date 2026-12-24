package vn.supra.pdalauncher;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;
import android.provider.Settings;
import org.json.JSONObject;

/**
 * V2.1 L7 trusted server time anchor and offline-journal timestamping.
 * Anchors server epoch to monotonic elapsedRealtime + boot_count so wall-clock
 * manipulation or reboot invalidates trust cleanly.
 */
final class TrustedServerClock {
    private static final String PREF = "managed_trusted_clock_v21";
    static final long MIN_VALID_EPOCH_MS = 1704067200000L; // 2024-01-01T00:00:00Z
    static final long MAX_VALID_EPOCH_MS = 4102444800000L; // 2100-01-01T00:00:00Z
    static final long MAX_ANCHOR_AGE_MS = 7L * 24L * 60L * 60L * 1000L;

    static final class StampedTime {
        final long atMs;
        final boolean trusted;

        StampedTime(long atMs, boolean trusted) {
            this.atMs = atMs;
            this.trusted = trusted;
        }
    }

    private TrustedServerClock() {}

    /**
     * Extract trusted server epoch ms from V2.1 `trusted_server_time` (object or number)
     * or legacy `server_now_ms`. Returns 0 if absent or out of valid range.
     */
    static long extractServerEpochMs(JSONObject remote) {
        if (remote == null) return 0L;
        long candidate = 0L;
        Object tst = remote.opt("trusted_server_time");
        if (tst instanceof JSONObject) {
            JSONObject obj = (JSONObject) tst;
            if (obj.has("trusted") && !obj.optBoolean("trusted", true)) {
                return 0L;
            }
            candidate = obj.optLong("server_now_ms",
                    obj.optLong("now_ms",
                            obj.optLong("epoch_ms", 0L)));
        } else if (tst instanceof Number) {
            candidate = ((Number) tst).longValue();
        }
        if (candidate <= 0L) {
            candidate = remote.optLong("server_now_ms", 0L);
        }
        return isValidEpochMs(candidate) ? candidate : 0L;
    }

    static boolean isValidEpochMs(long epochMs) {
        return epochMs >= MIN_VALID_EPOCH_MS && epochMs <= MAX_VALID_EPOCH_MS;
    }

    /** Pure computation of trusted time from a persisted anchor; null when untrusted. */
    static Long computeTrustedTimeMs(
            long anchorEpochMs,
            long anchorElapsedMs,
            int anchorBoot,
            long currentElapsedMs,
            int currentBoot) {
        if (currentBoot < 0 || anchorBoot != currentBoot) return null;
        if (!isValidEpochMs(anchorEpochMs) || anchorElapsedMs < 0L) return null;
        long delta = currentElapsedMs - anchorElapsedMs;
        if (delta < 0L || delta > MAX_ANCHOR_AGE_MS) return null;
        return anchorEpochMs + delta;
    }

    static StampedTime resolveTimestamp(Long trustedNowMs, long fallbackWallMs) {
        if (trustedNowMs != null && isValidEpochMs(trustedNowMs)) {
            return new StampedTime(trustedNowMs, true);
        }
        return new StampedTime(fallbackWallMs, false);
    }

    static JSONObject stampJournalEntry(JSONObject entry, Long trustedNowMs, long fallbackWallMs) throws Exception {
        if (entry == null) throw new IllegalArgumentException("Missing journal entry");
        StampedTime stamped = resolveTimestamp(trustedNowMs, fallbackWallMs);
        entry.put("at", stamped.atMs);
        entry.put("trusted", stamped.trusted);
        return entry;
    }

    private static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences(PREF, Context.MODE_PRIVATE);
    }

    private static int bootCount(Context c) {
        return Settings.Global.getInt(c.getContentResolver(), Settings.Global.BOOT_COUNT, -1);
    }

    static synchronized boolean observe(Context c, JSONObject remote) {
        return observeEpoch(c, extractServerEpochMs(remote));
    }

    /** Anchor a verified server epoch (e.g. authenticated HTTPS Date or relay sync) to this boot. */
    static synchronized boolean observeEpoch(Context c, long epoch) {
        int boot = bootCount(c);
        if (!isValidEpochMs(epoch) || boot < 0) return false;
        return prefs(c).edit()
                .putLong("anchor_epoch", epoch)
                .putLong("anchor_elapsed", SystemClock.elapsedRealtime())
                .putInt("anchor_boot", boot)
                .commit();
    }

    static Long trustedTimeMs(Context c) {
        SharedPreferences p = prefs(c);
        Long direct = computeTrustedTimeMs(
                p.getLong("anchor_epoch", 0L),
                p.getLong("anchor_elapsed", -1L),
                p.getInt("anchor_boot", -2),
                SystemClock.elapsedRealtime(),
                bootCount(c));
        if (direct != null) return direct;
        // Fallback to DeviceOtpV21 / AdminOtp anchors if already synced prior to upgrade.
        Long otpAnchor = DeviceOtpV21.trustedTimeMs(c);
        if (otpAnchor != null) return otpAnchor;
        return AdminOtp.trustedTimeMs(c);
    }

    static void stampEntry(Context c, JSONObject entry) throws Exception {
        stampJournalEntry(entry, trustedTimeMs(c), System.currentTimeMillis());
    }

    static synchronized void clearForDeletion(Context c) {
        prefs(c).edit().clear().apply();
    }
}
