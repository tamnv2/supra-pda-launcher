package vn.supra.pdalauncher;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.SystemClock;
import android.provider.Settings;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.TimeZone;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.HttpsURLConnection;

/** Use verified HTTPS requests as clock samples; coalesced monotonic recovery without bypassing TLS. */
final class ManagedNetworkPolicy {
    private static final String PROBE_URL = "https://inventory.supra.cc.cd/downloads/launcher/manifest";
    private static final String RECOVERY_PREF = "managed_clock_recovery_v1";
    private static final long PERIOD = 15 * 60_000L;
    private static final ScheduledExecutorService IO = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "pda-network-policy");
        t.setDaemon(true);
        return t;
    });
    private static volatile Context appContext;
    private static volatile long networkValidatedAt = -1L;
    private static volatile boolean tlsSkewSuspected = false;
    private static volatile boolean lastClockTrusted = false;
    private static volatile String lastProbeKind = "";
    private static volatile int lastProbeHttp = 0;
    private static final NetworkDiagnostics.RateLimiter LOG_LIMIT = new NetworkDiagnostics.RateLimiter(30_000L, 16);
    private static final long[] SELF_ZONE_CHANGE_ELAPSED = new long[]{0L};
    private static volatile Sample sample;
    private static final ClockPolicy.ClockRecoveryCoordinator COORDINATOR =
            new ClockPolicy.ClockRecoveryCoordinator(
                    SystemClock::elapsedRealtime,
                    new ClockPolicy.ClockRecoveryScheduler() {
                        @Override
                        public ClockPolicy.Cancellable schedule(long delayMs, Runnable task) {
                            ScheduledFuture<?> future = IO.schedule(task, Math.max(0L, delayMs), TimeUnit.MILLISECONDS);
                            return () -> future.cancel(false);
                        }

                        @Override
                        public void execute(Runnable task) {
                            IO.execute(task);
                        }
                    },
                    () -> {
                        Context c = appContext;
                        return c == null || OfflineSessionJournal.revoked(c) || OfflineSessionJournal.maintenanceLocked(c);
                    },
                    trigger -> {
                        Context c = appContext;
                        if (c == null) {
                            return new ClockPolicy.RecoveryOutcome(new ClockPolicy.ReconcileReport(), false);
                        }
                        return apply(c, trigger);
                    },
                    PERIOD);

    private static final class Sample {
        final long epoch, elapsed;
        Sample(long epoch, long elapsed) { this.epoch = epoch; this.elapsed = elapsed; }
    }

    private ManagedNetworkPolicy() {}

    static boolean isTlsSkewSuspected() {
        return tlsSkewSuspected;
    }

    static boolean shouldIgnoreSelfZoneBroadcast() {
        return ClockPolicy.shouldIgnoreSelfZoneBroadcast(
                SELF_ZONE_CHANGE_ELAPSED[0], SystemClock.elapsedRealtime());
    }

    static ClockPolicy.DisplayZoneDecision resolveDisplayZone() {
        try {
            return ClockPolicy.resolveDisplayZone(TimeZone.getDefault().getID());
        } catch (RuntimeException ignored) {
            return ClockPolicy.resolveDisplayZone("");
        }
    }

    static void observeManifest(Context c, HttpURLConnection connection, long startedElapsed) {
        long received = SystemClock.elapsedRealtime(), rtt = received - startedElapsed;
        if (!(connection instanceof HttpsURLConnection)
                || !"inventory.supra.cc.cd".equalsIgnoreCase(connection.getURL().getHost())
                || rtt < 0 || rtt > ClockPolicy.MAX_SAMPLE_RTT_MS
                || connection.getHeaderFieldInt("Age", 0) > 0) return;
        long date = connection.getDate();
        if (!TrustedServerClock.isValidEpochMs(date)) return;
        long estimated = date + rtt / 2L + 500L;
        boolean prevTrusted = lastClockTrusted;
        sample = new Sample(estimated, received);
        tlsSkewSuspected = false;
        lastClockTrusted = true;
        TrustedServerClock.observeEpoch(c, estimated);
        appContext = c.getApplicationContext();
        COORDINATOR.onTrustedSampleObserved();
        if (NetworkDiagnostics.shouldWakeAfterClockRecovery(prevTrusted, true)) {
            LauncherDiagnostics.recordOperationalEvent(c, "managed_clock",
                    "recovered;ver=" + BuildConfig.VERSION_CODE + ";src=manifest");
            ManagedSync.onClockRecovered(c);
            UpdateManager.onClockRecovered();
        }
        maintain(c, true);
    }

    static Long trustedNow() {
        Sample s = sample;
        if (s == null) return null;
        long delta = SystemClock.elapsedRealtime() - s.elapsed;
        return delta < 0 || delta > ClockPolicy.MAX_SAMPLE_AGE_MS ? null : s.epoch + delta;
    }

    static void onNetworkLost() {
        networkValidatedAt = -1L;
        COORDINATOR.onNetworkLost();
    }

    static void onTimezoneOrTimeChanged(Context context) {
        if (shouldIgnoreSelfZoneBroadcast()) return;
        triggerRecovery(context, "system_time_change");
    }

    /** Coalesced lightweight background recovery triggered on boot, resume, or validated network. */
    static void triggerRecovery(Context context, String trigger) {
        if (context == null) return;
        Context c = context.getApplicationContext();
        appContext = c;
        if (OfflineSessionJournal.revoked(c) || OfflineSessionJournal.maintenanceLocked(c)) {
            COORDINATOR.cancelPending("revoked_or_maintenance");
            return;
        }
        if ("network_validated".equals(trigger) && networkValidatedAt < 0L) {
            networkValidatedAt = SystemClock.elapsedRealtime();
        }
        COORDINATOR.triggerRecovery(trigger);
    }

    static void maintain(Context context, boolean freshSample) {
        if (context == null) return;
        Context c = context.getApplicationContext();
        appContext = c;
        if (OfflineSessionJournal.revoked(c) || OfflineSessionJournal.maintenanceLocked(c)) {
            COORDINATOR.cancelPending("revoked_or_maintenance");
            return;
        }
        COORDINATOR.maintain(freshSample);
    }

    private static boolean isNetworkValidated(Context c) {
        try {
            ConnectivityManager cm = (ConnectivityManager) c.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return false;
            Network active = cm.getActiveNetwork();
            if (active == null) return false;
            NetworkCapabilities caps = cm.getNetworkCapabilities(active);
            return caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private static ClockPolicy.TimeSampleResult probeTrustedHttpsTime() {
        HttpsURLConnection conn = null;
        long started = SystemClock.elapsedRealtime();
        try {
            conn = (HttpsURLConnection) new URL(PROBE_URL).openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setUseCaches(false);
            conn.setConnectTimeout(5_000);
            conn.setReadTimeout(5_000);
            conn.setRequestMethod("GET");
            conn.setRequestProperty("Accept", "application/json");
            conn.setRequestProperty("User-Agent", "SUPRA-PDA-Launcher/" + BuildConfig.VERSION_NAME);
            int code = conn.getResponseCode();
            long rtt = SystemClock.elapsedRealtime() - started;
            if (code != 200 || !"inventory.supra.cc.cd".equalsIgnoreCase(conn.getURL().getHost())) {
                lastProbeKind = NetworkDiagnostics.KIND_HTTP;
                lastProbeHttp = code;
                return ClockPolicy.TimeSampleResult.networkFailure();
            }
            long date = conn.getDate();
            int age = conn.getHeaderFieldInt("Age", 0);
            if (!TrustedServerClock.isValidEpochMs(date)) {
                lastProbeKind = NetworkDiagnostics.KIND_UNKNOWN;
                lastProbeHttp = code;
                return ClockPolicy.TimeSampleResult.networkFailure();
            }
            lastProbeKind = "";
            lastProbeHttp = 200;
            return ClockPolicy.TimeSampleResult.success(date, rtt, age);
        } catch (Exception e) {
            NetworkDiagnostics.FailureInfo info = NetworkDiagnostics.classifyFailure(e, System.currentTimeMillis());
            lastProbeKind = info.kind;
            lastProbeHttp = info.httpStatus;
            if (info.isTls()) return ClockPolicy.TimeSampleResult.tlsFailure(info.certTimeError);
            return ClockPolicy.TimeSampleResult.networkFailure();
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static ClockPolicy.RecoveryOutcome apply(Context c, String trigger) {
        if (OfflineSessionJournal.revoked(c) || OfflineSessionJournal.maintenanceLocked(c)) {
            return new ClockPolicy.RecoveryOutcome(new ClockPolicy.ReconcileReport(), false);
        }
        if (EnterprisePolicy.enabled(c) && OfflineSessionJournal.enrolled(c)) {
            try {
                WifiManager wifi = (WifiManager) c.getSystemService(Context.WIFI_SERVICE);
                if (wifi != null && !wifi.isWifiEnabled() && !wifi.setWifiEnabled(true)) {
                    LauncherDiagnostics.recordOperationalEvent(c, "managed_wifi", "enable_rejected");
                }
            } catch (RuntimeException e) {
                LauncherDiagnostics.recordOperationalEvent(c, "managed_wifi", "unsupported");
            }
        }

        DevicePolicyManager dpm = (DevicePolicyManager) c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        ComponentName admin = new ComponentName(c, LauncherAdminReceiver.class);
        boolean isOwner = EnterprisePolicy.isOwner(c) && dpm != null;

        SharedPreferences recPrefs = c.getSharedPreferences(RECOVERY_PREF, Context.MODE_PRIVATE);
        SharedPreferences clockPrefs = c.getSharedPreferences("managed_trusted_clock_v21", Context.MODE_PRIVATE);

        ClockPolicy.ClockEnv env = new ClockPolicy.ClockEnv() {
            @Override public int sdkInt() { return Build.VERSION.SDK_INT; }
            @Override public boolean isDeviceOwner() { return isOwner; }
            @Override public boolean isMaintenanceOrRevoked() {
                return OfflineSessionJournal.maintenanceLocked(c) || OfflineSessionJournal.revoked(c);
            }
            @Override public boolean isNetworkValidated() { return ManagedNetworkPolicy.isNetworkValidated(c); }
            @Override public long wallTimeMs() { return System.currentTimeMillis(); }
            @Override public long elapsedRealtimeMs() { return SystemClock.elapsedRealtime(); }
            @Override public int bootCount() {
                return Settings.Global.getInt(c.getContentResolver(), Settings.Global.BOOT_COUNT, -1);
            }
            @Override public String systemZoneId() {
                try { return TimeZone.getDefault().getID(); } catch (RuntimeException ignored) { return ""; }
            }
        };

        ClockPolicy.PolicyController controller = !isOwner ? null : new ClockPolicy.PolicyController() {
            @Override public boolean getAutoTimeEnabled() {
                return Build.VERSION.SDK_INT >= 30 && dpm.getAutoTimeEnabled(admin);
            }
            @Override public void setAutoTimeEnabled(boolean enabled) {
                if (Build.VERSION.SDK_INT >= 30) dpm.setAutoTimeEnabled(admin, enabled);
            }
            @Override public boolean getAutoTimeZoneEnabled() {
                return Build.VERSION.SDK_INT >= 30 && dpm.getAutoTimeZoneEnabled(admin);
            }
            @Override public void setAutoTimeZoneEnabled(boolean enabled) {
                if (Build.VERSION.SDK_INT >= 30) dpm.setAutoTimeZoneEnabled(admin, enabled);
            }
            @Override public boolean getAutoTimeRequired() {
                return dpm.getAutoTimeRequired();
            }
            @Override public void setAutoTimeRequired(boolean required) {
                dpm.setAutoTimeRequired(admin, required);
            }
            @Override public boolean setTime(long epochMs) {
                return Build.VERSION.SDK_INT >= 28 && dpm.setTime(admin, epochMs);
            }
            @Override public boolean setTimeZone(String zoneId) {
                return Build.VERSION.SDK_INT >= 28 && dpm.setTimeZone(admin, zoneId);
            }
        };

        ClockPolicy.RecoveryStore store = new ClockPolicy.RecoveryStore() {
            @Override public boolean isPendingAutoTimeRestore() {
                return recPrefs.getBoolean("pending_auto_time_restore", false);
            }
            @Override public void setPendingAutoTimeRestore(boolean pending) {
                recPrefs.edit().putBoolean("pending_auto_time_restore", pending).commit();
            }
            @Override public boolean isPendingAutoTzRestore() {
                return recPrefs.getBoolean("pending_auto_tz_restore", false);
            }
            @Override public void setPendingAutoTzRestore(boolean pending) {
                recPrefs.edit().putBoolean("pending_auto_tz_restore", pending).commit();
            }
            @Override public long anchorEpochMs() { return clockPrefs.getLong("anchor_epoch", 0L); }
            @Override public long anchorElapsedMs() { return clockPrefs.getLong("anchor_elapsed", -1L); }
            @Override public int anchorBootCount() { return clockPrefs.getInt("anchor_boot", -2); }
            @Override public void saveAnchor(long epochMs, long elapsedMs, int bootCount) {
                sample = new Sample(epochMs, elapsedMs);
                TrustedServerClock.observeEpoch(c, epochMs);
            }
        };

        ClockPolicy.ReconcileReport report = ClockPolicy.reconcile(
                env, controller, store, ManagedNetworkPolicy::probeTrustedHttpsTime,
                networkValidatedAt, SELF_ZONE_CHANGE_ELAPSED);

        boolean validated = env.isNetworkValidated();
        boolean prevTrusted = lastClockTrusted;
        boolean nowTrusted = report.appTrustedAcquired || report.systemTimeVerified;
        tlsSkewSuspected = report.tlsSkewSuspected;
        lastClockTrusted = nowTrusted;
        report.failureKind = lastProbeKind;
        report.httpStatus = lastProbeHttp;

        if (NetworkDiagnostics.shouldWakeAfterClockRecovery(prevTrusted, nowTrusted)) {
            LauncherDiagnostics.recordOperationalEvent(c, "managed_clock",
                    "recovered;trigger=" + trigger + ";ver=" + BuildConfig.VERSION_CODE
                            + ";sys=" + report.systemTimeVerified);
            ManagedSync.onClockRecovered(c);
            UpdateManager.onClockRecovered();
        } else if (report.systemTimeCorrected || report.systemZoneFallbackApplied
                || report.crashRecoveredAutoTime || report.crashRecoveredAutoTz
                || report.tlsSkewSuspected || report.tlsNonClockError || report.policyRejected) {
            String rateKey = trigger + ":" + report.outcome + ":" + report.failureKind;
            if (LOG_LIMIT.allow(rateKey, SystemClock.elapsedRealtime())) {
                LauncherDiagnostics.recordOperationalEvent(c, "managed_clock",
                        "trigger=" + trigger + ";outcome=" + report.outcome
                                + ";kind=" + (report.failureKind.isEmpty() ? "none" : report.failureKind)
                                + (report.httpStatus > 0 ? ";http=" + report.httpStatus : "")
                                + ";ver=" + BuildConfig.VERSION_CODE
                                + ";tz_fb=" + report.displayZone.usingFallback
                                + ";app_ms=" + report.msToAppTrusted
                                + ";sys_ms=" + report.msToSystemVerified);
            }
        }
        return new ClockPolicy.RecoveryOutcome(report, validated);
    }
}
