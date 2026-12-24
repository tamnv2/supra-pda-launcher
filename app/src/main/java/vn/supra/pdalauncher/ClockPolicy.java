package vn.supra.pdalauncher;

import java.util.Locale;
import java.util.TimeZone;

/**
 * Pure clock & timezone recovery policy for post-battery-swap / reboot handling (PACK3 C + 3A).
 * Separates Android system clock, in-app trusted time, and display timezone.
 * Never bypasses TLS, never adds +7h to epoch, and never locks out automatic timezone detection.
 */
final class ClockPolicy {
    static final String FALLBACK_ZONE_ID = "Asia/Ho_Chi_Minh";
    /** 30s drift threshold avoids fighting normal NTP jitter while catching real skew before 30s TOTP step. */
    static final long DRIFT_CORRECTION_THRESHOLD_MS = 30_000L;
    static final long VERIFIED_TOLERANCE_MS = 5_000L;
    static final long MAX_SAMPLE_RTT_MS = 2_000L;
    static final long MAX_SAMPLE_AGE_MS = 2L * 60L * 60L * 1000L;
    static final long SELF_EVENT_SUPPRESS_MS = 5_000L;
    static final int MAX_BACKOFF_ATTEMPTS = 5;
    private static final long[] BACKOFF_MS = {5_000L, 15_000L, 30_000L, 60_000L, 120_000L};

    interface ClockEnv {
        int sdkInt();
        boolean isDeviceOwner();
        boolean isMaintenanceOrRevoked();
        boolean isNetworkValidated();
        long wallTimeMs();
        long elapsedRealtimeMs();
        int bootCount();
        String systemZoneId();
    }

    interface PolicyController {
        boolean getAutoTimeEnabled();
        void setAutoTimeEnabled(boolean enabled);
        boolean getAutoTimeZoneEnabled();
        void setAutoTimeZoneEnabled(boolean enabled);
        boolean getAutoTimeRequired();
        void setAutoTimeRequired(boolean required);
        boolean setTime(long epochMs);
        boolean setTimeZone(String zoneId);
    }

    interface RecoveryStore {
        boolean isPendingAutoTimeRestore();
        void setPendingAutoTimeRestore(boolean pending);
        boolean isPendingAutoTzRestore();
        void setPendingAutoTzRestore(boolean pending);
        long anchorEpochMs();
        long anchorElapsedMs();
        int anchorBootCount();
        void saveAnchor(long epochMs, long elapsedMs, int bootCount);
    }

    static final class TimeSampleResult {
        final boolean ok;
        final boolean tlsError;
        final long serverEpochMs;
        final long rttMs;
        final int ageSeconds;

        private TimeSampleResult(boolean ok, boolean tlsError, long serverEpochMs, long rttMs, int ageSeconds) {
            this.ok = ok;
            this.tlsError = tlsError;
            this.serverEpochMs = serverEpochMs;
            this.rttMs = rttMs;
            this.ageSeconds = ageSeconds;
        }

        static TimeSampleResult success(long serverEpochMs, long rttMs, int ageSeconds) {
            return new TimeSampleResult(true, false, serverEpochMs, rttMs, ageSeconds);
        }

        static TimeSampleResult tlsFailure() {
            return new TimeSampleResult(false, true, 0L, 0L, 0);
        }

        static TimeSampleResult networkFailure() {
            return new TimeSampleResult(false, false, 0L, 0L, 0);
        }
    }

    interface TimeSampleFetcher {
        TimeSampleResult fetch();
    }

    static final class DisplayZoneDecision {
        final String zoneId;
        final boolean usingFallback;
        final String source;

        DisplayZoneDecision(String zoneId, boolean usingFallback, String source) {
            this.zoneId = zoneId;
            this.usingFallback = usingFallback;
            this.source = source;
        }
    }

    static final class ReconcileReport {
        boolean autoTimeEnabled;
        boolean autoTimeZoneEnabled;
        boolean crashRecoveredAutoTime;
        boolean crashRecoveredAutoTz;
        boolean appTrustedAcquired;
        boolean systemTimeCorrected;
        boolean systemTimeVerified;
        boolean systemZoneFallbackApplied;
        boolean tlsSkewSuspected;
        boolean policyRejected;
        long msToAppTrusted = -1L;
        long msToSystemVerified = -1L;
        DisplayZoneDecision displayZone;
        String outcome = "idle";
    }

    private ClockPolicy() {}

    /**
     * 3A strict indeterminate check: only null/empty, Etc/Unknown, or Android's
     * uninitialized generic GMT/UTC placeholder is treated as indeterminate.
     * Any valid IANA region zone (e.g. Asia/Tokyo, Europe/London, America/New_York)
     * is honored as a valid automatic timezone — never inferred as error from != UTC+7.
     */
    static boolean isIndeterminateZoneId(String zoneId) {
        if (zoneId == null) return true;
        String z = zoneId.trim();
        if (z.isEmpty()) return true;
        String upper = z.toUpperCase(Locale.ROOT);
        if ("GMT".equals(upper) || "UTC".equals(upper)
                || "ETC/GMT".equals(upper) || "ETC/UTC".equals(upper)
                || "ETC/UNKNOWN".equals(upper) || "GMT+00:00".equals(upper)
                || "GMT-00:00".equals(upper) || "UTC+00:00".equals(upper)
                || "GMT0".equals(upper) || "UCT".equals(upper)) {
            return true;
        }
        // Reject unknown IDs that Java TimeZone silently maps back to GMT.
        TimeZone tz = TimeZone.getTimeZone(z);
        return "GMT".equals(tz.getID()) && !"GMT".equalsIgnoreCase(z);
    }

    static DisplayZoneDecision resolveDisplayZone(String systemZoneId) {
        if (!isIndeterminateZoneId(systemZoneId)) {
            return new DisplayZoneDecision(systemZoneId.trim(), false, "system");
        }
        return new DisplayZoneDecision(FALLBACK_ZONE_ID, true, "fallback_vn");
    }

    static long backoffMs(int consecutiveFailures) {
        if (consecutiveFailures <= 0) return BACKOFF_MS[0];
        int idx = Math.min(consecutiveFailures - 1, BACKOFF_MS.length - 1);
        return BACKOFF_MS[idx];
    }

    static boolean shouldIgnoreSelfZoneBroadcast(long lastSelfZoneChangeElapsed, long nowElapsed) {
        if (lastSelfZoneChangeElapsed <= 0L) return false;
        long delta = nowElapsed - lastSelfZoneChangeElapsed;
        return delta >= 0L && delta < SELF_EVENT_SUPPRESS_MS;
    }

    static Long computeAppTrustedTimeMs(RecoveryStore store, long elapsedMs, int bootCount) {
        if (store == null) return null;
        long anchorEpoch = store.anchorEpochMs();
        long anchorElapsed = store.anchorElapsedMs();
        int anchorBoot = store.anchorBootCount();
        Long trusted = TrustedServerClock.computeTrustedTimeMs(
                anchorEpoch, anchorElapsed, anchorBoot, elapsedMs, bootCount);
        if (trusted == null) return null;
        long age = elapsedMs - anchorElapsed;
        return (age >= 0L && age <= MAX_SAMPLE_AGE_MS) ? trusted : null;
    }

    static ReconcileReport reconcile(
            ClockEnv env,
            PolicyController dpm,
            RecoveryStore store,
            TimeSampleFetcher fetcher,
            long networkValidatedAtElapsed,
            long[] selfZoneChangeElapsedHolder) {
        ReconcileReport report = new ReconcileReport();
        report.displayZone = resolveDisplayZone(env.systemZoneId());

        if (env.isMaintenanceOrRevoked()) {
            report.outcome = "skipped_maintenance_or_revoked";
            return report;
        }

        boolean isOwner = env.isDeviceOwner() && dpm != null;
        int sdk = env.sdkInt();

        // 1. Crash recovery: restore auto-time / auto-timezone if a prior run crashed mid-correction.
        if (isOwner && sdk >= 30 && store != null) {
            if (store.isPendingAutoTimeRestore()) {
                try {
                    dpm.setAutoTimeEnabled(true);
                    if (dpm.getAutoTimeEnabled()) {
                        store.setPendingAutoTimeRestore(false);
                        report.crashRecoveredAutoTime = true;
                    }
                } catch (RuntimeException e) {
                    report.policyRejected = true;
                }
            }
            if (store.isPendingAutoTzRestore()) {
                try {
                    dpm.setAutoTimeZoneEnabled(true);
                    if (dpm.getAutoTimeZoneEnabled()) {
                        store.setPendingAutoTzRestore(false);
                        report.crashRecoveredAutoTz = true;
                    }
                } catch (RuntimeException e) {
                    report.policyRejected = true;
                }
            }
        }

        // 2. Ensure automatic time & timezone policy is enabled when DO (without repeating if already on).
        if (isOwner) {
            try {
                if (sdk >= 30) {
                    if (!dpm.getAutoTimeEnabled()) {
                        dpm.setAutoTimeEnabled(true);
                    }
                    report.autoTimeEnabled = dpm.getAutoTimeEnabled();
                    if (!dpm.getAutoTimeZoneEnabled()) {
                        dpm.setAutoTimeZoneEnabled(true);
                    }
                    report.autoTimeZoneEnabled = dpm.getAutoTimeZoneEnabled();
                } else if (sdk >= 29) {
                    if (!dpm.getAutoTimeRequired()) {
                        dpm.setAutoTimeRequired(true);
                    }
                    report.autoTimeEnabled = dpm.getAutoTimeRequired();
                }
            } catch (RuntimeException e) {
                report.policyRejected = true;
            }
        }

        // 3. Acquire or verify in-app trusted time (independent of business ACK).
        Long trustedNow = computeAppTrustedTimeMs(store, env.elapsedRealtimeMs(), env.bootCount());
        boolean needSample = trustedNow == null
                || Math.abs(trustedNow - env.wallTimeMs()) > DRIFT_CORRECTION_THRESHOLD_MS;
        if (needSample && env.isNetworkValidated() && fetcher != null) {
            TimeSampleResult sample = fetcher.fetch();
            if (sample != null && sample.ok
                    && sample.rttMs >= 0L && sample.rttMs <= MAX_SAMPLE_RTT_MS
                    && sample.ageSeconds <= 0
                    && TrustedServerClock.isValidEpochMs(sample.serverEpochMs)) {
                long estimated = sample.serverEpochMs + sample.rttMs / 2L + 500L;
                long sampleElapsed = env.elapsedRealtimeMs();
                if (store != null) {
                    store.saveAnchor(estimated, sampleElapsed, env.bootCount());
                }
                trustedNow = estimated;
                report.appTrustedAcquired = true;
                if (networkValidatedAtElapsed >= 0L && sampleElapsed >= networkValidatedAtElapsed) {
                    report.msToAppTrusted = sampleElapsed - networkValidatedAtElapsed;
                }
            } else if (sample != null && sample.tlsError) {
                // Never bypass TLS or trust unauthenticated time for OTP.
                report.tlsSkewSuspected = true;
            }
        } else if (trustedNow != null) {
            report.appTrustedAcquired = true;
        }

        // 4. Rapid system clock correction ONLY when DO + API 30+ + trusted sample + real drift > 30s.
        if (trustedNow != null) {
            long drift = Math.abs(trustedNow - env.wallTimeMs());
            if (drift <= VERIFIED_TOLERANCE_MS) {
                report.systemTimeVerified = true;
                if (networkValidatedAtElapsed >= 0L && env.elapsedRealtimeMs() >= networkValidatedAtElapsed) {
                    report.msToSystemVerified = env.elapsedRealtimeMs() - networkValidatedAtElapsed;
                }
            } else if (drift > DRIFT_CORRECTION_THRESHOLD_MS && isOwner && sdk >= 30 && store != null) {
                try {
                    store.setPendingAutoTimeRestore(true);
                    dpm.setAutoTimeEnabled(false);
                    Long fresh = computeAppTrustedTimeMs(store, env.elapsedRealtimeMs(), env.bootCount());
                    if (fresh != null) {
                        report.systemTimeCorrected = dpm.setTime(fresh);
                    }
                } catch (RuntimeException e) {
                    report.policyRejected = true;
                } finally {
                    try {
                        dpm.setAutoTimeEnabled(true);
                        report.autoTimeEnabled = dpm.getAutoTimeEnabled();
                        if (report.autoTimeEnabled) {
                            store.setPendingAutoTimeRestore(false);
                        }
                    } catch (RuntimeException e) {
                        report.policyRejected = true;
                    }
                }
                Long post = computeAppTrustedTimeMs(store, env.elapsedRealtimeMs(), env.bootCount());
                if (post != null && Math.abs(post - env.wallTimeMs()) <= VERIFIED_TOLERANCE_MS) {
                    report.systemTimeVerified = true;
                    if (networkValidatedAtElapsed >= 0L && env.elapsedRealtimeMs() >= networkValidatedAtElapsed) {
                        report.msToSystemVerified = env.elapsedRealtimeMs() - networkValidatedAtElapsed;
                    }
                }
            }
        }

        // 5. 3A temporary system timezone fallback ONLY when indeterminate + DO + API 30+ + safe auto-restore.
        if (report.displayZone.usingFallback && isOwner && sdk >= 30 && store != null) {
            try {
                store.setPendingAutoTzRestore(true);
                if (selfZoneChangeElapsedHolder != null && selfZoneChangeElapsedHolder.length > 0) {
                    selfZoneChangeElapsedHolder[0] = env.elapsedRealtimeMs();
                }
                dpm.setAutoTimeZoneEnabled(false);
                report.systemZoneFallbackApplied = dpm.setTimeZone(FALLBACK_ZONE_ID);
            } catch (RuntimeException e) {
                report.policyRejected = true;
            } finally {
                try {
                    dpm.setAutoTimeZoneEnabled(true);
                    report.autoTimeZoneEnabled = dpm.getAutoTimeZoneEnabled();
                    if (report.autoTimeZoneEnabled) {
                        store.setPendingAutoTzRestore(false);
                    }
                } catch (RuntimeException e) {
                    report.policyRejected = true;
                }
            }
            // Re-evaluate display zone after attempting system fallback.
            report.displayZone = resolveDisplayZone(env.systemZoneId());
        }

        if (report.tlsSkewSuspected) {
            report.outcome = "tls_skew_suspected";
        } else if (report.systemTimeCorrected && report.systemTimeVerified) {
            report.outcome = "corrected_verified";
        } else if (report.systemTimeVerified) {
            report.outcome = "verified";
        } else if (report.appTrustedAcquired) {
            report.outcome = isOwner && sdk < 30 ? "app_trusted_api29" : "app_trusted_only";
        } else {
            report.outcome = env.isNetworkValidated() ? "sample_unavailable" : "awaiting_network";
        }
        return report;
    }
}
