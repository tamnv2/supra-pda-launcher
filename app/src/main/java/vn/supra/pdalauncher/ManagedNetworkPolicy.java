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
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.HttpsURLConnection;

/** Use verified HTTPS requests as clock samples; coalesced recovery without bypassing TLS. */
final class ManagedNetworkPolicy {
    private static final String PROBE_URL = "https://inventory.supra.cc.cd/downloads/launcher/manifest";
    private static final String RECOVERY_PREF = "managed_clock_recovery_v1";
    private static final long PERIOD = 15 * 60_000L;
    private static final AtomicBoolean BUSY = new AtomicBoolean();
    private static final AtomicBoolean DIRTY = new AtomicBoolean();
    private static final ExecutorService IO = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "pda-network-policy");
        t.setDaemon(true);
        return t;
    });
    private static volatile long last = -PERIOD;
    private static volatile long nextRetryAt = 0L;
    private static volatile int consecutiveFailures = 0;
    private static volatile long networkValidatedAt = -1L;
    private static volatile boolean tlsSkewSuspected = false;
    private static final long[] SELF_ZONE_CHANGE_ELAPSED = new long[]{0L};
    private static volatile Sample sample;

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
        sample = new Sample(estimated, received);
        tlsSkewSuspected = false;
        consecutiveFailures = 0;
        nextRetryAt = 0L;
        TrustedServerClock.observeEpoch(c, estimated);
        maintain(c, true);
    }

    static Long trustedNow() {
        Sample s = sample;
        if (s == null) return null;
        long delta = SystemClock.elapsedRealtime() - s.elapsed;
        return delta < 0 || delta > ClockPolicy.MAX_SAMPLE_AGE_MS ? null : s.epoch + delta;
    }

    static void onTimezoneOrTimeChanged(Context context) {
        if (shouldIgnoreSelfZoneBroadcast()) return;
        consecutiveFailures = 0;
        nextRetryAt = 0L;
        triggerRecovery(context, "system_time_change");
    }

    /** Coalesced lightweight background recovery triggered on boot, resume, or validated network. */
    static void triggerRecovery(Context context, String trigger) {
        if (context == null) return;
        Context c = context.getApplicationContext();
        if (OfflineSessionJournal.revoked(c) || OfflineSessionJournal.maintenanceLocked(c)) return;
        long now = SystemClock.elapsedRealtime();
        if ("network_validated".equals(trigger)) {
            networkValidatedAt = now;
            consecutiveFailures = 0;
            nextRetryAt = 0L;
        } else if ("resume".equals(trigger) || "boot".equals(trigger)) {
            if (nextRetryAt > now && consecutiveFailures >= ClockPolicy.MAX_BACKOFF_ATTEMPTS) return;
        }
        submit(c, true, trigger);
    }

    static void maintain(Context context, boolean freshSample) {
        Context c = context.getApplicationContext();
        if (OfflineSessionJournal.revoked(c) || OfflineSessionJournal.maintenanceLocked(c)) return;
        long now = SystemClock.elapsedRealtime();
        if (!freshSample && now - last >= 0 && now - last < PERIOD) return;
        if (!freshSample && nextRetryAt > now) return;
        submit(c, freshSample, freshSample ? "fresh_sample" : "periodic");
    }

    private static void submit(Context c, boolean force, String trigger) {
        if (!BUSY.compareAndSet(false, true)) {
            if (force) DIRTY.set(true);
            return;
        }
        last = SystemClock.elapsedRealtime();
        IO.execute(() -> {
            try {
                apply(c, trigger);
            } finally {
                BUSY.set(false);
                if (DIRTY.compareAndSet(true, false)) {
                    submit(c, false, "coalesced");
                }
            }
        });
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
                return ClockPolicy.TimeSampleResult.networkFailure();
            }
            long date = conn.getDate();
            int age = conn.getHeaderFieldInt("Age", 0);
            if (!TrustedServerClock.isValidEpochMs(date)) {
                return ClockPolicy.TimeSampleResult.networkFailure();
            }
            return ClockPolicy.TimeSampleResult.success(date, rtt, age);
        } catch (Exception e) {
            Throwable cursor = e;
            for (int i = 0; cursor != null && i < 6; i++) {
                if (cursor instanceof javax.net.ssl.SSLException
                        || cursor instanceof java.security.cert.CertificateException) {
                    return ClockPolicy.TimeSampleResult.tlsFailure();
                }
                cursor = cursor.getCause();
            }
            return ClockPolicy.TimeSampleResult.networkFailure();
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static void apply(Context c, String trigger) {
        if (OfflineSessionJournal.revoked(c) || OfflineSessionJournal.maintenanceLocked(c)) return;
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

        tlsSkewSuspected = report.tlsSkewSuspected;
        if (report.appTrustedAcquired || report.systemTimeVerified) {
            consecutiveFailures = 0;
            nextRetryAt = 0L;
        } else if (env.isNetworkValidated()) {
            consecutiveFailures = Math.min(consecutiveFailures + 1, ClockPolicy.MAX_BACKOFF_ATTEMPTS);
            nextRetryAt = SystemClock.elapsedRealtime() + ClockPolicy.backoffMs(consecutiveFailures);
        }

        if (report.systemTimeCorrected || report.systemZoneFallbackApplied
                || report.crashRecoveredAutoTime || report.crashRecoveredAutoTz
                || report.tlsSkewSuspected || report.policyRejected) {
            LauncherDiagnostics.recordOperationalEvent(c, "managed_clock",
                    "trigger=" + trigger + ";outcome=" + report.outcome
                            + ";tz_fb=" + report.displayZone.usingFallback
                            + ";app_ms=" + report.msToAppTrusted
                            + ";sys_ms=" + report.msToSystemVerified);
        }
    }
}
