package vn.supra.pdalauncher;

import android.app.ActivityManager;
import android.app.AlarmManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.BroadcastReceiver;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Environment;
import android.os.StatFs;
import android.os.SystemClock;
import android.provider.Settings;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Map;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;
import java.util.concurrent.TimeUnit;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

final class LauncherDiagnostics {
    private static final String API_URL =
            "https://inventory.supra.cc.cd/api/pda/launcher/logs";
    // Production default only; package-private so the JUnit HTTP boundary test
    // can run the real uploadFile/status code against a local test server.
    static volatile String apiBaseUrl = API_URL;
    private static final String PREFS = "launcher_diagnostics";
    private static final String LOG_DIR = "launcher_diagnostics";
    private static final String FILE_PREFIX = "launcher-log-";
    private static final String FILE_SUFFIX = ".jsonl";
    private static final String LATE_SUFFIX = "-late.jsonl";
    private static final long SAMPLE_INTERVAL_MS = 15L * 60L * 1000L;
    private static final long DT50_FULL_SAMPLE_INTERVAL_MS = 3L * 60L * 60L * 1000L;
    private static final long MAX_REGULAR_LOG_BYTES = 118_000L;
    private static final long MAX_CRITICAL_LOG_BYTES = 138_000L;
    private static final int MAX_UPLOAD_EVENTS = 180;
    // Bound each archived segment under the server's 180-event limit.
    private static final int MAX_SEGMENT_EVENTS = 140;
    private static final long MAX_SEGMENT_BYTES = 70_000L;
    private static final Map<String, Integer> SEGMENT_COUNTS = new HashMap<>();
    private static final int JOB_ID = 12910323;
    private static final int UPLOAD_JOB_ID = 12910330;
    private static final int DRAIN_JOB_ID = 12910331;
    static final int UPLOAD_FAILED = 0;
    static final int UPLOAD_BUFFERED = 1;
    static final int UPLOAD_DRIVE_SYNCED = 2;
    static final int RECEIPT_MISSING = 3;
    static final int UPLOAD_CONFLICT = 4;
    static final int UPLOAD_LOCAL_INVALID = 5;
    static final int UPLOAD_TRANSPORT_ERROR = 6;
    static final int UPLOAD_CONTENT_MISMATCH = 7;
    static final int RECEIPT_UNVERIFIED = 8;
    static final int UPLOAD_RATE_LIMITED = 9;
    static final int UPLOAD_SERVICE_UNAVAILABLE = 10;
    static final int RECEIPT_MISSING_STORED_HASH = 11;
    static final int UPLOAD_ARCHIVE_SYNCED = 12;
    static final int UPLOAD_QUIET_HOURS = 13;
    private static final long JOB_INTERVAL_MS = 3L * 60L * 60L * 1000L;
    private static final long RATE_LIMIT_DEFAULT_MS = 30_000L;
    private static final long RATE_LIMIT_MAX_MS = 300_000L;
    private static final long POST_PACING_MS = 32_000L;
    private static final long MAX_RETRY_BACKOFF_MS = 60L * 60L * 1000L;
    private static final long[] RETRY_BACKOFF_MS = new long[] {
            30_000L,
            60_000L,
            2L * 60_000L,
            5L * 60_000L,
            15L * 60_000L,
            30L * 60_000L,
            60L * 60_000L
    };
    private static final long[] BUFFERED_RECHECK_MS = new long[] {
            60_000L,
            2L * 60_000L,
            5L * 60_000L,
            15L * 60_000L,
            30L * 60_000L
    };
    private static final int WINDOW_1_START_MIN = 12 * 60 + 30; // 12:30 VN
    private static final int WINDOW_1_END_MIN = 13 * 60;        // 13:00 VN
    private static final int WINDOW_2_START_MIN = 20 * 60 + 30; // 20:30 VN
    private static final int WINDOW_2_END_MIN = 21 * 60;        // 21:00 VN
    private static final int WINDOW_SPAN_MIN = 30;
    private static final java.util.regex.Pattern SENSITIVE_LOG_KEY = java.util.regex.Pattern.compile(
            "(?i)(authorization|bearer|token|password|passwd|otp|pin|passcode|totp|secret|private|credential|api.?key|refresh|cookie|signing|keystore|employee|full_name|display_name|contractor|mnv|imei|meid|serial|ssid|bssid|ip_address)");
    private static final TimeZone VN_TZ = TimeZone.getTimeZone("Asia/Ho_Chi_Minh");
    private static final long[] RETRY_DELAYS_MS = new long[] {
            15L * 60L * 1000L,
            30L * 60L * 1000L,
            60L * 60L * 1000L,
            2L * 60L * 60L * 1000L,
            6L * 60L * 60L * 1000L
    };

    private static final Object FILE_LOCK = new Object();
    private static final AtomicBoolean INITIALIZED = new AtomicBoolean(false);
    private static final AtomicBoolean UPLOAD_IN_FLIGHT = new AtomicBoolean(false);
    private static final ExecutorService IO = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "supra-launcher-diagnostics");
        t.setDaemon(true);
        return t;
    });

    private static volatile long lastForegroundLogCheckElapsedAt;
    private static volatile long lastBatterySignalAt;
    private static volatile int lastBatteryLevel = Integer.MIN_VALUE;
    private static volatile int lastBatteryStatus = Integer.MIN_VALUE;
    private static volatile int lastBatteryPlugged = Integer.MIN_VALUE;

    private LauncherDiagnostics() {}

    static void initialize(Context context) {
        final Context app = context.getApplicationContext();
        scheduleJob(app);
        scheduleLogAlarms(app);
        installCrashHandler(app);

        if (INITIALIZED.compareAndSet(false, true)) {
            IO.execute(() -> {
                try {
                    JSONObject data = captureSystemSnapshot(app, isDt50());
                    appendEventSync(app, "process_start", data, true);
                    cleanupOldFiles(app);
                    maintenanceSync(app, false, false);
                    scheduleResumeIfDue(app);
                } catch (Throwable ignored) { }
            });
        }
    }

    // The clock UI is already updated once per minute. No minute-based log polling.
    static void tick(Context context) { }

    static void onLauncherForeground(Context context) {
        final Context app = context.getApplicationContext();
        long now = SystemClock.elapsedRealtime();
        if (now - lastForegroundLogCheckElapsedAt < 60_000L) return;
        lastForegroundLogCheckElapsedAt = now;
        IO.execute(() -> scheduleResumeIfDue(app));
    }

    static void onScheduledLogAlarm(Context context) {
        Context app = context.getApplicationContext();
        scheduleLogAlarms(app);
        scheduleUploadJob(app);
    }

    static void onSystemClockOrBoot(Context context) {
        Context app = context.getApplicationContext();
        scheduleLogAlarms(app);
        IO.execute(() -> scheduleResumeIfDue(app));
    }

    static void onNetworkRestored(Context context) {
        final Context app = context.getApplicationContext();
        IO.execute(() -> scheduleResumeIfDue(app));
    }

    static void onClockRecovered(Context context) {
        final Context app = context.getApplicationContext();
        scheduleLogAlarms(app);
        IO.execute(() -> scheduleResumeIfDue(app));
    }

    private static void scheduleResumeIfDue(Context app) {
        try {
            if (OwnerMaintenance.handedOver(app)) return;
            String deviceKey = Prefs.getRegistryDeviceKey(app);
            if (deviceKey == null || !deviceKey.matches("[a-fA-F0-9]{64}")) return;
            Long trustedNow = TrustedServerClock.trustedTimeMs(app);
            long nowMs = trustedNow != null ? trustedNow : System.currentTimeMillis();
            boolean clockTrusted = trustedNow != null;
            long earliestDue = findEarliestDueDelayMs(logDir(app), deviceKey, nowMs, clockTrusted);
            if (earliestDue == Long.MAX_VALUE) return;
            if (earliestDue <= 0L) {
                if (networkUsable(app)) {
                    scheduleUploadJob(app);
                } else {
                    scheduleDeferredDrain(app, 60_000L);
                }
            } else {
                scheduleDeferredDrain(app, earliestDue);
            }
        } catch (Throwable ignored) { }
    }

    static int slotMinute(String deviceKey, String date, int windowStartMinutes) {
        // Deterministic stagger inside the 30-minute window [windowStart, windowStart + 29]
        // per device and day so fleet uploads spread cleanly inside 12:30-13:00 / 20:30-21:00 VN.
        try {
            String digest = sha256Hex(deviceKey + "|" + date + "|" + windowStartMinutes);
            int value = (int) Long.parseLong(digest.substring(0, 7), 16);
            return windowStartMinutes + (value % WINDOW_SPAN_MIN);
        } catch (Throwable ignored) {
            return windowStartMinutes;
        }
    }

    static String activeScheduledWindowId(int minuteOfDayVn) {
        if (minuteOfDayVn >= WINDOW_1_START_MIN && minuteOfDayVn < WINDOW_1_END_MIN) return "w1230";
        if (minuteOfDayVn >= WINDOW_2_START_MIN && minuteOfDayVn < WINDOW_2_END_MIN) return "w2030";
        return "";
    }

    private static void scheduleLogAlarms(Context context) {
        try {
            AlarmManager alarms = (AlarmManager) context.getSystemService(Context.ALARM_SERVICE);
            if (alarms == null) return;
            String key = Prefs.getRegistryDeviceKey(context);
            if (key == null || !key.matches("[a-fA-F0-9]{64}")) {
                key = "unregistered-" + android.os.Build.MODEL;
            }
            for (int slot : new int[] { WINDOW_1_START_MIN, WINDOW_2_START_MIN }) {
                Calendar when = Calendar.getInstance(VN_TZ);
                String date = dateKey(when.getTime());
                int offsetMinutes = slotMinute(key, date, slot);
                when.set(Calendar.HOUR_OF_DAY, offsetMinutes / 60);
                when.set(Calendar.MINUTE, offsetMinutes % 60);
                when.set(Calendar.SECOND, 0);
                when.set(Calendar.MILLISECOND, 0);
                if (when.getTimeInMillis() <= System.currentTimeMillis()) {
                    when.add(Calendar.DAY_OF_YEAR, 1);
                    date = dateKey(when.getTime());
                    offsetMinutes = slotMinute(key, date, slot);
                    when.set(Calendar.HOUR_OF_DAY, offsetMinutes / 60);
                    when.set(Calendar.MINUTE, offsetMinutes % 60);
                }
                Intent intent = new Intent(context, LauncherLogAlarmReceiver.class);
                intent.setAction("vn.supra.pdalauncher.LOG_UPLOAD_" + slot);
                PendingIntent pending = PendingIntent.getBroadcast(context, slot, intent,
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
                if (android.os.Build.VERSION.SDK_INT >= 31 && !alarms.canScheduleExactAlarms()) {
                    alarms.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, when.getTimeInMillis(), pending);
                } else {
                    alarms.setExactAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, when.getTimeInMillis(), pending);
                }
            }
        } catch (Throwable error) {
            recordOperationalEvent(context, "log_alarm_schedule_error", error.getClass().getSimpleName());
        }
    }

    private static void scheduleUploadJob(Context context) {
        try {
            JobScheduler scheduler = (JobScheduler) context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if (scheduler == null) return;
            JobInfo job = new JobInfo.Builder(UPLOAD_JOB_ID,
                    new ComponentName(context, LauncherDiagnosticJobService.class))
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPersisted(true)
                    .setOverrideDeadline(15L * 60L * 1000L)
                    .build();
            int res = scheduler.schedule(job);
            if (res != JobScheduler.RESULT_SUCCESS) {
                noteUploadStatus(context, 0, "SCHEDULE_UPLOAD_JOB_REJECTED");
                recordOperationalEvent(context, "upload_job_schedule_error", "result_" + res);
            }
        } catch (Throwable error) {
            noteUploadStatus(context, 0, "SCHEDULE_UPLOAD_JOB_ERROR");
            recordOperationalEvent(context, "upload_job_schedule_error", error.getClass().getSimpleName());
        }
    }

    private static void scheduleDeferredDrain(Context context, long delayMs) {
        try {
            JobScheduler scheduler = (JobScheduler) context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if (scheduler == null) return;
            long clamped = Math.max(30_000L, Math.min(delayMs, MAX_RETRY_BACKOFF_MS));
            JobInfo job = new JobInfo.Builder(DRAIN_JOB_ID,
                    new ComponentName(context, LauncherDiagnosticJobService.class))
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPersisted(true)
                    .setMinimumLatency(clamped)
                    .setOverrideDeadline(clamped + 15L * 60L * 1000L)
                    .build();
            int res = scheduler.schedule(job);
            if (res != JobScheduler.RESULT_SUCCESS) {
                noteUploadStatus(context, 0, "SCHEDULE_DEFERRED_DRAIN_REJECTED");
                recordOperationalEvent(context, "deferred_drain_schedule_error", "result_" + res);
            }
        } catch (Throwable error) {
            noteUploadStatus(context, 0, "SCHEDULE_DEFERRED_DRAIN_ERROR");
            recordOperationalEvent(context, "deferred_drain_schedule_error", error.getClass().getSimpleName());
        }
    }

    static void runScheduledUpload(Context context) {
        final Context app = context.getApplicationContext();
        try {
            JSONObject event = new JSONObject();
            event.put("scheduled_window", "12:30-13:00/20:30-21:00 Asia/Ho_Chi_Minh");
            event.put("activated_at", isoNow());
            appendEventSync(app, "scheduled_upload_wakeup", event, true);
        } catch (Throwable ignored) { }
        maintenanceSync(app, true, true);
    }

    private static String dateKey(Date date) {
        SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd", Locale.US);
        f.setTimeZone(VN_TZ);
        return f.format(date);
    }

    static void runPeriodicMaintenance(Context context) {
        maintenanceSync(context.getApplicationContext(), true, false);
    }

    static void onBatteryChanged(Context context, Intent batteryIntent) {
        if (batteryIntent == null || !isDt50()) return;
        int level = batteryIntent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
        int scale = batteryIntent.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
        int percent = level >= 0 && scale > 0 ? Math.round(level * 100f / scale) : -1;
        int status = batteryIntent.getIntExtra(
                BatteryManager.EXTRA_STATUS, BatteryManager.BATTERY_STATUS_UNKNOWN);
        int plugged = batteryIntent.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0);

        long now = System.currentTimeMillis();
        boolean chargingTransition =
                status != lastBatteryStatus || plugged != lastBatteryPlugged;
        boolean levelChanged = percent >= 0 && percent != lastBatteryLevel;
        boolean enoughTime = now - lastBatterySignalAt >= 5L * 60L * 1000L;

        lastBatteryLevel = percent;
        lastBatteryStatus = status;
        lastBatteryPlugged = plugged;

        if (!chargingTransition && !(levelChanged && enoughTime)) return;
        lastBatterySignalAt = now;

        final Context app = context.getApplicationContext();
        final Intent copy = new Intent(batteryIntent);
        IO.execute(() -> {
            try {
                JSONObject data = new JSONObject();
                data.put("reason", chargingTransition
                        ? "charging_state_changed" : "reported_level_changed");
                data.put("battery", captureBattery(app, copy, false));
                appendEventSync(app, "battery_signal", data, false);
            } catch (Throwable ignored) { }
        });
    }

    static void recordAppLaunch(Context context, String packageName) {
        final Context app = context.getApplicationContext();
        final String safePackage = safeText(packageName, 120);
        IO.execute(() -> {
            try {
                JSONObject data = new JSONObject();
                data.put("package", safePackage);
                appendEventSync(app, "app_launch", data, false);
            } catch (Throwable ignored) { }
        });
    }

    static void recordSecurityEvent(Context context, String event, boolean success) {
        final Context app = context.getApplicationContext();
        final String safeEvent = safeText(event, 80);
        IO.execute(() -> {
            try {
                JSONObject data = new JSONObject();
                data.put("action", safeEvent);
                data.put("success", success);
                appendEventSync(app, "security_event", data, true);
            } catch (Throwable ignored) { }
        });
    }

    static void recordUpdateEvent(Context context, String event, String detail) {
        final Context app = context.getApplicationContext();
        final String safeEvent = safeText(event, 80);
        final String safeDetail = safeText(detail, 120);
        IO.execute(() -> {
            try {
                JSONObject data = new JSONObject();
                data.put("action", safeEvent);
                if (!safeDetail.isEmpty()) data.put("detail", safeDetail);
                appendEventSync(app, "update_event", data, true);
            } catch (Throwable ignored) { }
        });
    }

    static void recordOperationalEvent(Context context, String event, String detail) {
        final Context app = context.getApplicationContext();
        final String safeEvent = safeText(event, 80);
        final String safeDetail = safeText(detail, 120);
        IO.execute(() -> {
            try {
                JSONObject data = new JSONObject();
                data.put("action", safeEvent);
                if (!safeDetail.isEmpty()) data.put("detail", safeDetail);
                appendEventSync(app, "operational_event", data, true);
            } catch (Throwable ignored) { }
        });
    }

    private static void maintenanceSync(Context context, boolean allowSample, boolean allowUpload) {
        try {
            if (allowSample && isDt50() && isOperationalSamplingWindow()) {
                SharedPreferences prefs = diagPrefs(context);
                long now = System.currentTimeMillis();
                long lastSample = prefs.getLong("last_sample_at", 0L);
                if (lastSample <= 0L || now - lastSample >= SAMPLE_INTERVAL_MS) {
                    long lastFull = prefs.getLong("last_full_sample_at", 0L);
                    long fullInterval = DT50_FULL_SAMPLE_INTERVAL_MS;
                    boolean full = lastFull <= 0L || now - lastFull >= fullInterval;
                    JSONObject data = new JSONObject();
                    JSONObject batterySample = captureBattery(context, null, full);
                    data.put("battery", batterySample);
                    if (isDt50()) {
                        data.put("battery_trend", trackDt50BatteryTrend(context, batterySample, now));
                    }
                    if (full) {
                        data.put("system", captureSystemSnapshot(context, false));
                    }
                    appendEventSync(context, full ? "battery_sample_full" : "battery_sample", data, true);
                    SharedPreferences.Editor editor = prefs.edit()
                            .putLong("last_sample_at", now);
                    if (full) editor.putLong("last_full_sample_at", now);
                    editor.apply();
                }
            }
            cleanupOldFiles(context);
            if (allowUpload) uploadPendingSync(context);
        } catch (Throwable ignored) { }
    }

    private static boolean isOperationalSamplingWindow() {
        Calendar calendar = Calendar.getInstance(VN_TZ);
        int hour = calendar.get(Calendar.HOUR_OF_DAY);
        int minute = calendar.get(Calendar.MINUTE);
        int minutes = hour * 60 + minute;
        return minutes >= 5 * 60 + 30 && minutes <= 22 * 60 + 5;
    }

    private static JSONObject captureSystemSnapshot(Context context, boolean includeBattery)
            throws Exception {
        JSONObject result = new JSONObject();
        JSONObject build = new JSONObject();
        build.put("manufacturer", safeText(Build.MANUFACTURER, 80));
        build.put("brand", safeText(Build.BRAND, 80));
        build.put("model", safeText(Build.MODEL, 100));
        build.put("device", safeText(Build.DEVICE, 100));
        build.put("product", safeText(Build.PRODUCT, 100));
        build.put("hardware", safeText(Build.HARDWARE, 100));
        build.put("sdk_int", Build.VERSION.SDK_INT);
        build.put("android_version", safeText(Build.VERSION.RELEASE, 40));
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            build.put("security_patch", safeText(Build.VERSION.SECURITY_PATCH, 40));
        }
        if (isDt50()) {
            // Identify firmware variants without logging IMEI, serial or MEID.
            build.put("build_id", safeText(Build.ID, 80));
            build.put("firmware_display", safeText(Build.DISPLAY, 120));
            build.put("firmware_incremental", safeText(Build.VERSION.INCREMENTAL, 120));
            build.put("board", safeText(Build.BOARD, 80));
        }
        result.put("build", build);

        JSONObject launcher = new JSONObject();
        launcher.put("version_name", BuildConfig.VERSION_NAME);
        launcher.put("version_code", BuildConfig.VERSION_CODE);
        launcher.put("uptime_ms", SystemClock.elapsedRealtime());
        launcher.put("required_update_code",
                Prefs.getRequiredUpdateCode(context));
        launcher.put("guard_paused", Prefs.isGuardPaused(context));
        result.put("launcher", launcher);

        ActivityManager am =
                (ActivityManager) context.getSystemService(Context.ACTIVITY_SERVICE);
        if (am != null) {
            ActivityManager.MemoryInfo info = new ActivityManager.MemoryInfo();
            am.getMemoryInfo(info);
            JSONObject memory = new JSONObject();
            memory.put("avail_mb", info.availMem / (1024L * 1024L));
            memory.put("total_mb", info.totalMem / (1024L * 1024L));
            memory.put("low_memory", info.lowMemory);
            memory.put("threshold_mb", info.threshold / (1024L * 1024L));
            result.put("memory", memory);
        }

        try {
            StatFs stat = new StatFs(Environment.getDataDirectory().getAbsolutePath());
            JSONObject storage = new JSONObject();
            storage.put("available_mb", stat.getAvailableBytes() / (1024L * 1024L));
            storage.put("total_mb", stat.getTotalBytes() / (1024L * 1024L));
            result.put("storage", storage);
        } catch (Throwable ignored) { }

        JSONObject clock = new JSONObject();
        clock.put("auto_time", readGlobalFlag(context, Settings.Global.AUTO_TIME));
        clock.put("auto_time_zone", readGlobalFlag(context, Settings.Global.AUTO_TIME_ZONE));
        clock.put("timezone", TimeZone.getDefault().getID());
        result.put("clock", clock);

        result.put("network", captureNetwork(context));
        if (includeBattery && isDt50()) result.put("battery", captureBattery(context, null, true));
        return result;
    }

    private static JSONObject captureNetwork(Context context) throws Exception {
        JSONObject out = new JSONObject();
        ConnectivityManager cm =
                (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) {
            out.put("connected", false);
            return out;
        }

        Network network = cm.getActiveNetwork();
        NetworkCapabilities caps = network == null ? null : cm.getNetworkCapabilities(network);
        if (caps == null) {
            out.put("connected", false);
            return out;
        }
        out.put("connected", true);
        out.put("wifi", caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI));
        out.put("cellular", caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR));
        out.put("ethernet", caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET));
        out.put("vpn", caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
        out.put("validated", caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED));
        out.put("metered", cm.isActiveNetworkMetered());
        return out;
    }

    private static JSONObject captureBattery(Context context, Intent supplied, boolean full)
            throws Exception {
        Intent battery = supplied;
        if (battery == null) {
            try {
                battery = context.registerReceiver(
                        null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            } catch (Throwable ignored) { }
        }

        JSONObject out = new JSONObject();
        out.put("capture_uptime_ms", SystemClock.elapsedRealtime());
        if (isDt50()) out.put("diagnostic_schema", "dt50-battery-v2");
        if (battery != null) {
            int level = battery.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
            int scale = battery.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
            int percent = level >= 0 && scale > 0 ? Math.round(level * 100f / scale) : -1;

            JSONObject broadcast = new JSONObject();
            broadcast.put("level", level);
            broadcast.put("scale", scale);
            broadcast.put("percent", percent);
            broadcast.put("status", battery.getIntExtra(
                    BatteryManager.EXTRA_STATUS, BatteryManager.BATTERY_STATUS_UNKNOWN));
            broadcast.put("health", battery.getIntExtra(
                    BatteryManager.EXTRA_HEALTH, BatteryManager.BATTERY_HEALTH_UNKNOWN));
            broadcast.put("plugged", battery.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0));
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                broadcast.put("battery_low_flag",
                        battery.getBooleanExtra(BatteryManager.EXTRA_BATTERY_LOW, false));
            }
            broadcast.put("present",
                    battery.getBooleanExtra(BatteryManager.EXTRA_PRESENT, true));
            broadcast.put("temperature_tenths_c",
                    battery.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, Integer.MIN_VALUE));
            broadcast.put("voltage_mv",
                    battery.getIntExtra(BatteryManager.EXTRA_VOLTAGE, Integer.MIN_VALUE));
            broadcast.put("technology",
                    safeText(battery.getStringExtra(BatteryManager.EXTRA_TECHNOLOGY), 40));
            out.put("broadcast", broadcast);
        }

        BatteryManager manager =
                (BatteryManager) context.getSystemService(Context.BATTERY_SERVICE);
        if (manager != null) {
            JSONObject properties = new JSONObject();
            putIntProperty(properties, "capacity_percent", manager,
                    BatteryManager.BATTERY_PROPERTY_CAPACITY);
            putIntProperty(properties, "charge_counter_uah", manager,
                    BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER);
            putIntProperty(properties, "current_now_ua", manager,
                    BatteryManager.BATTERY_PROPERTY_CURRENT_NOW);
            putIntProperty(properties, "current_average_ua", manager,
                    BatteryManager.BATTERY_PROPERTY_CURRENT_AVERAGE);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                putIntProperty(properties, "status",
                        manager, BatteryManager.BATTERY_PROPERTY_STATUS);
            }
            try {
                properties.put("is_charging", manager.isCharging());
            } catch (Throwable ignored) { }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                try {
                    long remainingMs = manager.computeChargeTimeRemaining();
                    if (remainingMs >= 0L) {
                        properties.put("charge_time_remaining_ms", remainingMs);
                    }
                } catch (Throwable ignored) { }
            }
            try {
                long energy = manager.getLongProperty(BatteryManager.BATTERY_PROPERTY_ENERGY_COUNTER);
                if (energy != Long.MIN_VALUE) properties.put("energy_counter_nwh", energy);
            } catch (Throwable ignored) { }
            out.put("properties", properties);
        }

        if (full && isDt50()) {
            out.put("power_supply", readPowerSupplySysfs());
            String dumpsys = readCommand(
                    new String[] { "/system/bin/dumpsys", "battery" }, 5000);
            if (!dumpsys.isEmpty()) out.put("dumpsys_battery", dumpsys);
            out.put("dumpsys_battery_available", !dumpsys.isEmpty());
        }
        // Lightweight local-only probe on DT50. No new HTTP requests or polling jobs.
        // Sysfs opens are costly on vendor firmware. Probe only in the
        // 3-hour full DT50 sample; keep charging events broadcast-only.
        if (full && isDt50()) out.put("dt50_sysfs_probe", readDt50BatteryProbe());
        out.put("source_comparison", compareBatterySources(out));
        return out;
    }

    private static void putIntProperty(
            JSONObject target, String key, BatteryManager manager, int propertyId) {
        try {
            int value = manager.getIntProperty(propertyId);
            if (value != Integer.MIN_VALUE) target.put(key, value);
        } catch (Throwable ignored) { }
    }

    private static JSONObject readPowerSupplySysfs() throws Exception {
        JSONObject result = new JSONObject();
        File root = new File("/sys/class/power_supply");
        File[] supplies = root.listFiles();
        if (supplies == null) return result;

        Arrays.sort(supplies, Comparator.comparing(File::getName));
        String[] fields = new String[] {
                "type", "status", "present", "online", "health", "technology",
                "capacity", "voltage_now", "current_now", "current_avg",
                "charge_counter", "charge_now", "charge_full", "charge_full_design",
                "energy_now", "energy_full", "energy_full_design",
                "voltage_avg", "voltage_ocv", "voltage_min_design",
                "voltage_max_design", "capacity_level", "charge_type",
                "time_to_empty_now", "time_to_full_now",
                "temp", "cycle_count"
        };

        int count = 0;
        for (File supply : supplies) {
            if (!supply.isDirectory() || count >= 12) continue;
            JSONObject values = new JSONObject();
            for (String field : fields) {
                String value = readSmallFile(new File(supply, field), 160);
                if (!value.isEmpty()) values.put(field, value);
            }
            if (values.length() > 0) {
                result.put(safeText(supply.getName(), 48), values);
                count++;
            }
        }
        return result;
    }


    static boolean isDt50Device() { return isDt50(); }

    private static boolean isDt50() {
        String identity = (Build.MANUFACTURER + " " + Build.MODEL + " "
                + Build.DEVICE + " " + Build.PRODUCT).toUpperCase(Locale.US);
        return identity.contains("DT50");
    }

    // Battery-only sysfs probe is DT50-specific. Scheduled samples are
    // at most every three hours; power-state transitions may add event samples.
    private static JSONObject readDt50BatteryProbe() throws Exception {
        JSONObject result = new JSONObject();
        File[] supplies = new File("/sys/class/power_supply").listFiles();
        if (supplies == null) {
            result.put("_state", "unavailable_or_denied");
            return result;
        }
        Arrays.sort(supplies, Comparator.comparing(File::getName));
        int found = 0;
        int readable = 0;
        String[] fields = new String[] {
                "type", "capacity", "capacity_level", "status", "health",
                "present", "online", "voltage_now", "voltage_avg",
                "voltage_ocv", "voltage_min_design", "voltage_max_design",
                "current_now", "current_avg", "charge_now", "charge_full",
                "charge_full_design", "charge_counter", "energy_now",
                "energy_full", "energy_full_design", "cycle_count",
                "charge_type", "temp", "time_to_empty_now", "time_to_full_now"
        };
        for (File supply : supplies) {
            if (!supply.isDirectory()) continue;
            String name = supply.getName();
            String lower = name.toLowerCase(Locale.US);
            String type = readSmallFile(new File(supply, "type"), 32);
            if (!"battery".equalsIgnoreCase(type)
                    && !lower.contains("battery") && !lower.contains("bms")) {
                continue;
            }
            found++;
            if (found > 3) break;
            JSONObject values = new JSONObject();
            for (String field : fields) {
                String value = readSmallFile(new File(supply, field), 48);
                if (!value.isEmpty()) values.put(field, value);
            }
            if (values.length() > 0) {
                result.put(safeText(name, 48), values);
                readable++;
            }
        }
        result.put("_battery_supplies_found", found);
        result.put("_readable_supplies", readable);
        return result;
    }

    private static JSONObject compareBatterySources(JSONObject sample) throws Exception {
        JSONObject comparison = new JSONObject();
        JSONObject broadcast = sample.optJSONObject("broadcast");
        JSONObject properties = sample.optJSONObject("properties");
        int broadcastPercent = broadcast == null ? -1 : broadcast.optInt("percent", -1);
        int managerPercent = properties == null ? -1
                : properties.optInt("capacity_percent", -1);
        if (broadcastPercent >= 0 && broadcastPercent <= 100) {
            comparison.put("broadcast_percent", broadcastPercent);
        }
        if (managerPercent >= 0 && managerPercent <= 100) {
            comparison.put("manager_percent", managerPercent);
        }
        int sysfsPercent = -1;
        String sysfsName = "";
        JSONObject probe = sample.optJSONObject("dt50_sysfs_probe");
        if (probe != null) {
            JSONArray names = probe.names();
            if (names != null) {
                for (int i = 0; i < names.length(); i++) {
                    String name = names.optString(i);
                    JSONObject supply = probe.optJSONObject(name);
                    if (supply == null) continue;
                    try {
                        int level = Integer.parseInt(supply.optString("capacity", "").trim());
                        if (level >= 0 && level <= 100) {
                            sysfsPercent = level;
                            sysfsName = name;
                            break;
                        }
                    } catch (NumberFormatException ignored) { }
                }
            }
        }
        if (sysfsPercent >= 0) {
            comparison.put("sysfs_percent", sysfsPercent);
            comparison.put("sysfs_supply", sysfsName);
        }
        boolean disagreement = (broadcastPercent >= 0 && managerPercent >= 0
                && Math.abs(broadcastPercent - managerPercent) > 2)
                || (broadcastPercent >= 0 && sysfsPercent >= 0
                && Math.abs(broadcastPercent - sysfsPercent) > 2)
                || (managerPercent >= 0 && sysfsPercent >= 0
                && Math.abs(managerPercent - sysfsPercent) > 2);
        comparison.put("sources_disagree", disagreement);
        comparison.put("independent_accuracy_verified", false);
        return comparison;
    }

    private static JSONObject trackDt50BatteryTrend(
            Context context, JSONObject sample, long now) throws Exception {
        JSONObject trend = new JSONObject();
        JSONObject broadcast = sample.optJSONObject("broadcast");
        if (broadcast == null) {
            trend.put("state", "broadcast_unavailable");
            return trend;
        }
        int level = broadcast.optInt("percent", -1);
        int voltage = broadcast.optInt("voltage_mv", -1);
        int plugged = broadcast.optInt("plugged", -1);
        if (level < 0 || level > 100) {
            trend.put("state", "level_unavailable");
            return trend;
        }
        SharedPreferences prefs = diagPrefs(context);
        int priorLevel = prefs.getInt("dt50_probe_level", -1);
        long since = prefs.getLong("dt50_probe_since", 0L);
        int firstVoltage = prefs.getInt("dt50_probe_voltage_mv", -1);
        int voltageMin = prefs.getInt("dt50_probe_voltage_min_mv", -1);
        int voltageMax = prefs.getInt("dt50_probe_voltage_max_mv", -1);
        JSONObject properties = sample.optJSONObject("properties");
        int counter = properties == null ? -1
                : properties.optInt("charge_counter_uah", -1);
        int firstCounter = prefs.getInt("dt50_probe_counter_uah", -1);
        int firstPlugged = prefs.getInt("dt50_probe_plugged", -1);
        boolean plugChanged = prefs.getBoolean("dt50_probe_plug_changed", false);
        if (level != priorLevel || since <= 0L || since > now) {
            since = now;
            firstVoltage = voltage;
            voltageMin = voltage;
            voltageMax = voltage;
            firstCounter = counter;
            firstPlugged = plugged;
            plugChanged = false;
        } else if (plugged >= 0 && firstPlugged >= 0 && plugged != firstPlugged) {
            plugChanged = true;
        }
        if (voltage > 0) {
            voltageMin = voltageMin > 0 ? Math.min(voltageMin, voltage) : voltage;
            voltageMax = voltageMax > 0 ? Math.max(voltageMax, voltage) : voltage;
        }
        prefs.edit().putInt("dt50_probe_level", level)
                .putLong("dt50_probe_since", since)
                .putInt("dt50_probe_voltage_mv", firstVoltage)
                .putInt("dt50_probe_voltage_min_mv", voltageMin)
                .putInt("dt50_probe_voltage_max_mv", voltageMax)
                .putInt("dt50_probe_counter_uah", firstCounter)
                .putInt("dt50_probe_plugged", firstPlugged)
                .putBoolean("dt50_probe_plug_changed", plugChanged)
                .apply();

        long unchangedMinutes = Math.max(0L, (now - since) / 60000L);
        trend.put("reported_level_percent", level);
        trend.put("reported_52_percent", level == 52);
        trend.put("unchanged_minutes", unchangedMinutes);
        if (voltageMin > 0 && voltageMax >= voltageMin) {
            trend.put("voltage_min_mv", voltageMin);
            trend.put("voltage_max_mv", voltageMax);
            trend.put("voltage_span_mv", voltageMax - voltageMin);
        }
        if (counter >= 0 && firstCounter >= 0) {
            trend.put("charge_counter_delta_uah", (long) counter - firstCounter);
        }
        trend.put("plug_state_changed_while_level_unchanged", plugChanged);
        int voltageDelta = voltage > 0 && firstVoltage > 0
                ? voltage - firstVoltage : Integer.MIN_VALUE;
        if (voltageDelta != Integer.MIN_VALUE) {
            trend.put("voltage_delta_mv", voltageDelta);
        }
        boolean suspicious = unchangedMinutes >= 60
                && (plugChanged || (voltageMin > 0 && voltageMax > 0
                && voltageMax - voltageMin >= 150)
                || (counter >= 0 && firstCounter >= 0
                && Math.abs((long) counter - firstCounter) >= 50000));
        trend.put("possible_stale_percentage", suspicious);
        trend.put("estimated_actual_percentage", JSONObject.NULL);
        return trend;
    }

    private static String readSmallFile(File file, int max) {
        if (file == null || !file.isFile() || !file.canRead()) return "";
        try (FileInputStream input = new FileInputStream(file)) {
            byte[] buffer = new byte[Math.max(32, Math.min(max, 512))];
            int read = input.read(buffer);
            if (read <= 0) return "";
            return safeText(new String(buffer, 0, read, StandardCharsets.UTF_8), max);
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static String readCommand(String[] command, int maxChars) {
        // Limit diagnostics so a vendor command cannot block the upload queue forever.
        Process process = null;
        try {
            process = new ProcessBuilder(command).redirectErrorStream(true).start();
            boolean completed = process.waitFor(1800, TimeUnit.MILLISECONDS);
            if (!completed) {
                process.destroyForcibly();
                return "";
            }
            StringBuilder out = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                    process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while (out.length() < maxChars && (line = reader.readLine()) != null) {
                    if (line.toLowerCase(Locale.US).contains("serial")) continue;
                    out.append(line).append('\n');
                }
            }
            return safeText(out.toString(), maxChars);
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            return "";
        } catch (Throwable ignored) {
            return "";
        } finally {
            if (process != null) process.destroy();
        }
    }

    private static boolean readGlobalFlag(Context context, String key) {
        try {
            return Settings.Global.getInt(context.getContentResolver(), key, 0) == 1;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void appendEventSync(
            Context context, String event, JSONObject data, boolean critical) {
        synchronized (FILE_LOCK) {
            try {
                Long trustedNow = TrustedServerClock.trustedTimeMs(context);
                boolean clockVerified = trustedNow != null;
                long nowMs = clockVerified ? trustedNow : System.currentTimeMillis();
                File file = activeLogFile(context, nowMs);
                long limit = critical ? MAX_CRITICAL_LOG_BYTES : MAX_REGULAR_LOG_BYTES;
                if (file.length() >= limit) {
                    incrementDropped(context, critical ? "critical" : "sample");
                    return;
                }

                JSONObject line = new JSONObject();
                line.put("ts", isoAt(nowMs));
                line.put("uptime_ms", SystemClock.elapsedRealtime());
                line.put("event", safeText(event, 80));
                line.put("clock_verified", clockVerified);
                line.put("data", sanitizeDiagnosticJson(data));

                File parent = file.getParentFile();
                if (parent != null && !parent.exists()) parent.mkdirs();
                try (FileOutputStream stream = new FileOutputStream(file, true);
                     BufferedWriter writer = new BufferedWriter(
                             new OutputStreamWriter(stream, StandardCharsets.UTF_8))) {
                    writer.write(line.toString());
                    writer.newLine();
                    writer.flush();
                    if (critical) stream.getFD().sync();
                    String path = file.getAbsolutePath();
                    SEGMENT_COUNTS.put(path, SEGMENT_COUNTS.containsKey(path)
                            ? SEGMENT_COUNTS.get(path) + 1 : 1);
                }
            } catch (Throwable ignored) { }
        }
    }

    private static File activeLogFile(Context context, long nowMs) {
        // The same clock-time segmentation as the upload alarm, but split
        // busy periods into <=140-line parts. Never archive only the first
        // 180 lines and then delete a log containing untransmitted events.
        Calendar clock = Calendar.getInstance(VN_TZ);
        clock.setTimeInMillis(nowMs);
        String today = dateKey(clock.getTime());
        String key = Prefs.getRegistryDeviceKey(context);
        if (key == null || key.isEmpty()) key = "unregistered-" + Build.MODEL;
        int minute = clock.get(Calendar.HOUR_OF_DAY) * 60 + clock.get(Calendar.MINUTE);
        String slot;
        String date = today;
        if (minute < slotMinute(key, today, WINDOW_1_START_MIN)) {
            slot = "s1230";
        } else if (minute < slotMinute(key, today, WINDOW_2_START_MIN)) {
            slot = "s2030";
        } else {
            clock.add(Calendar.DAY_OF_YEAR, 1);
            date = dateKey(clock.getTime());
            slot = "s1230";
        }
        File dir = logDir(context);
        SharedPreferences prefs = diagPrefs(context);
        String hwmKey = "part_hwm_" + date + "_" + slot;
        int startPart = Math.max(0, prefs.getInt(hwmKey, 0));
        for (int part = startPart; part < 10000; part++) {
            String suffix = String.format(Locale.US, "-%s-p%03d%s", slot, part, FILE_SUFFIX);
            File file = new File(dir, FILE_PREFIX + date + suffix);
            if (closedMarker(file).exists() || sentMarker(file).exists()
                    || metaMarker(file).exists() || bufferedMarker(file).exists()
                    || conflictMarker(file).exists() || failedMarker(file).exists()) {
                if (part >= startPart) {
                    prefs.edit().putInt(hwmKey, part + 1).apply();
                    startPart = part + 1;
                }
                continue;
            }
            if (file.length() >= MAX_SEGMENT_BYTES || logLineCount(file) >= MAX_SEGMENT_EVENTS) {
                closeForUpload(file);
                prefs.edit().putInt(hwmKey, part + 1).apply();
                continue;
            }
            return file;
        }
        // Never overwrite/append a completed segment on an overloaded PDA.
        throw new IllegalStateException("LAUNCHER_LOG_SEGMENT_CAP_REACHED");
    }

    private static int logLineCount(File file) {
        String path = file.getAbsolutePath();
        Integer cached = SEGMENT_COUNTS.get(path);
        if (cached != null) return cached;
        int count = 0;
        if (file.isFile()) {
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8))) {
                while (reader.readLine() != null) count++;
            } catch (Throwable ignored) { }
        }
        SEGMENT_COUNTS.put(path, count);
        return count;
    }

    private static void incrementDropped(Context context, String kind) {
        SharedPreferences prefs = diagPrefs(context);
        String key = "dropped_" + vietnamDateKey() + "_" + kind;
        prefs.edit().putInt(key, prefs.getInt(key, 0) + 1).apply();
    }

    private static void maybeUploadPending(Context context) {
        IO.execute(() -> uploadPendingSync(context));
    }

    // Local-only diagnostic state: never stores payloads, identifiers or credentials.
    private static void noteUploadStatus(Context context, int httpStatus, String code) {
        try {
            diagPrefs(context).edit()
                    .putLong("upload_last_attempt_at", System.currentTimeMillis())
                    .putInt("upload_last_http_status", httpStatus)
                    .putString("upload_last_result", safeText(code, 80))
                    .apply();
        } catch (Throwable ignored) { }
    }

    static String uploadStatusText(Context context) {
        SharedPreferences prefs = diagPrefs(context);
        File[] pending = logDir(context).listFiles((dir, name) ->
                name.startsWith(FILE_PREFIX) && name.endsWith(FILE_SUFFIX));
        int queued = 0;
        int buffered = 0;
        int blocked = 0;
        long nextRetryAt = Long.MAX_VALUE;
        if (pending != null) {
            for (File file : pending) {
                JSONObject meta = readMeta(file);
                String st = meta != null ? meta.optString("state", "") : "";
                if ("INVALID".equals(st) || "BLOCKED".equals(st)
                        || (meta == null && (conflictMarker(file).exists() || failedMarker(file).exists()))) {
                    blocked++;
                } else if ("BUFFERED".equals(st) || (meta == null && bufferedMarker(file).exists())) {
                    buffered++;
                    long due = meta != null ? meta.optLong("next_due_at", 0L) : 0L;
                    if (due > 0L && due < nextRetryAt) nextRetryAt = due;
                } else {
                    queued++;
                    long due = meta != null ? meta.optLong("next_due_at", 0L) : 0L;
                    if (due > 0L && due < nextRetryAt) nextRetryAt = due;
                }
            }
        }
        long globalNext = prefs.getLong("upload_next_retry_at", 0L);
        if (globalNext > System.currentTimeMillis() && globalNext < nextRetryAt) {
            nextRetryAt = globalNext;
        }
        int verified = prefs.getInt("verified_archive_count", 0);
        String key = Prefs.getRegistryDeviceKey(context);
        boolean validKey = key != null && key.matches("[a-fA-F0-9]{64}");
        long last = prefs.getLong("upload_last_attempt_at", 0L);
        SimpleDateFormat timeFormat = new SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.US);
        timeFormat.setTimeZone(VN_TZ);
        String stamp = last <= 0 ? "Chưa có lần thử" : timeFormat.format(new Date(last));
        String nextRetryStr = nextRetryAt == Long.MAX_VALUE
                ? ((queued + buffered) > 0 ? "Sẵn sàng gửi ở lượt kế tiếp" : "Không có")
                : timeFormat.format(new Date(nextRetryAt));
        Long trustedNow = TrustedServerClock.trustedTimeMs(context);
        boolean clockTrusted = trustedNow != null;
        return "Định danh: " + (validKey ? "Đã có DeviceKey" : "Thiếu DeviceKey") +
                "\nGiờ tin cậy: " + (clockTrusted ? "Đã xác minh" : "Chưa xác minh (gắn cờ unverified khi gửi)") +
                "\nĐang chờ gửi (queued): " + queued +
                "\nĐang chờ Drive xác nhận (buffered): " + buffered +
                "\nĐã lưu Drive xác minh (verified): " + verified +
                "\nBị chặn/lỗi cục bộ (blocked): " + blocked +
                "\nThử lại tiếp theo: " + nextRetryStr +
                "\nLần thử gần nhất: " + stamp +
                "\nHTTP: " + prefs.getInt("upload_last_http_status", 0) +
                "\nKết quả: " + prefs.getString("upload_last_result", "Chưa có dữ liệu") +
                "\nLịch tự động: 12:30–13:00 và 20:30–21:00 (giờ VN), tiếp tục xả backlog tới khi hoàn tất." +
                "\nChỉ xoá log cục bộ khi GET /status xác nhận DRIVE_SYNCED + content_verified.";
    }

    static void uploadManualNow(Context context, Runnable onDone) {
        final Context app = context.getApplicationContext();
        IO.execute(() -> {
            try {
                uploadPendingSync(app, true);
            } finally {
                if (onDone != null) onDone.run();
            }
        });
    }

    private static void uploadPendingSync(Context context) {
        uploadPendingSync(context, false);
    }

    static JSONObject sanitizeDiagnosticJson(JSONObject src) {
        if (src == null) return new JSONObject();
        JSONObject out = new JSONObject();
        java.util.Iterator<String> keys = src.keys();
        while (keys.hasNext()) {
            String key = keys.next();
            Object val = src.opt(key);
            try {
                if (SENSITIVE_LOG_KEY.matcher(key).find()) {
                    out.put(key, "[REDACTED]");
                } else if (val instanceof JSONObject) {
                    out.put(key, sanitizeDiagnosticJson((JSONObject) val));
                } else if (val instanceof JSONArray) {
                    JSONArray arr = (JSONArray) val;
                    JSONArray clean = new JSONArray();
                    for (int i = 0; i < arr.length(); i++) {
                        Object item = arr.opt(i);
                        if (item instanceof JSONObject) clean.put(sanitizeDiagnosticJson((JSONObject) item));
                        else if (item instanceof String) clean.put(scrubLogString((String) item));
                        else clean.put(item);
                    }
                    out.put(key, clean);
                } else if (val instanceof String) {
                    out.put(key, scrubLogString((String) val));
                } else {
                    out.put(key, val);
                }
            } catch (Throwable ignored) { }
        }
        return out;
    }

    static String scrubLogString(String value) {
        if (value == null) return "";
        String s = value.replaceAll("-----BEGIN [A-Z0-9 ]+-----[\\s\\S]*?-----END [A-Z0-9 ]+-----", "[REDACTED_KEY]");
        s = s.replaceAll("(?i)Bearer\\s+[A-Za-z0-9._~+/=-]{8,}", "Bearer [REDACTED]");
        s = s.replaceAll("\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b", "[REDACTED_JWT]");
        s = s.replaceAll("\\b[a-fA-F0-9]{64}\\b", "[REDACTED_HEX]");
        s = s.replaceAll("(?i)\\b(otp|totp|pin|passcode|password|passwd|secret|token|credential|api[_-]?key|mnv|employee[_-]?code|full[_-]?name|display[_-]?name|contractor)\\s*[:=]\\s*[^\\s,;\"'}]+", "$1=[REDACTED]");
        s = s.replaceAll("(?i)(?:mật khẩu|mat khau|họ tên|ho ten|mã otp|ma otp)\\s*[:=]?\\s*[^\\s,;\"'}]+", "[REDACTED]");
        s = s.replaceAll("\\b(?:MNV|NV|EMP)[A-Za-z0-9_-]{2,16}\\b", "[REDACTED_MNV]");
        s = s.replaceAll("(?i)\\b(otp|code|pin)\\s+\\d{4,8}\\b", "$1 [REDACTED]");
        return s.length() > 2000 ? s.substring(0, 2000) : s;
    }

    static JSONObject sanitizeEventLine(JSONObject event) {
        if (event == null) return new JSONObject();
        JSONObject out = new JSONObject();
        try {
            if (event.has("ts")) out.put("ts", safeText(event.optString("ts", ""), 40));
            if (event.has("uptime_ms")) out.put("uptime_ms", event.optLong("uptime_ms", 0L));
            if (event.has("event")) out.put("event", safeText(scrubLogString(event.optString("event", "")), 80));
            if (event.has("clock_verified")) out.put("clock_verified", event.optBoolean("clock_verified", false));
            if (event.has("data")) {
                Object d = event.opt("data");
                if (d instanceof JSONObject) out.put("data", sanitizeDiagnosticJson((JSONObject) d));
                else if (d instanceof String) out.put("data", scrubLogString((String) d));
            }
        } catch (Throwable ignored) { }
        return out;
    }

    private static void uploadPendingSync(Context context, boolean manual) {
        // Respect retirement/maintenance handoff, but never let normal idle/night pause strand due logs.
        if (OwnerMaintenance.handedOver(context)) return;
        if (!UPLOAD_IN_FLIGHT.compareAndSet(false, true)) return;
        try {
            String deviceKey = Prefs.getRegistryDeviceKey(context);
            if (deviceKey == null || !deviceKey.matches("[a-fA-F0-9]{64}")) {
                noteUploadStatus(context, 0, "DEVICE_KEY_NOT_READY");
                return;
            }
            if (!networkUsable(context)) {
                noteUploadStatus(context, 0, "NETWORK_NOT_READY");
                scheduleDeferredDrain(context, 60_000L);
                return;
            }
            Long trustedNow = TrustedServerClock.trustedTimeMs(context);
            boolean clockTrusted = trustedNow != null;
            long nowMs = clockTrusted ? trustedNow : System.currentTimeMillis();

            QueueSummary summary = processUploadQueue(
                    logDir(context),
                    deviceKey.toLowerCase(Locale.US),
                    nowMs,
                    clockTrusted,
                    manual,
                    new UploadTransport() {
                        @Override
                        public PostResult postBundle(
                                File file, String dk, String date, boolean isManual,
                                String bundleId, String contentSha256) {
                            return uploadFile(context, file, dk, date, isManual, bundleId, contentSha256);
                        }

                        @Override
                        public ReceiptResult checkReceipt(
                                File file, String dk, String bundleId, String contentSha256) {
                            return checkDriveArchiveReceipt(file, dk, bundleId, contentSha256);
                        }
                    },
                    (httpCode, status) -> noteUploadStatus(context, httpCode, status));

            SharedPreferences prefs = diagPrefs(context);
            SharedPreferences.Editor ed = prefs.edit();
            if (summary.verifiedInPass > 0) {
                ed.putInt("verified_archive_count",
                        prefs.getInt("verified_archive_count", 0) + summary.verifiedInPass);
            }
            if (summary.nextWakeupDelayMs > 0L && summary.nextWakeupDelayMs < Long.MAX_VALUE) {
                ed.putLong("upload_next_retry_at", System.currentTimeMillis() + summary.nextWakeupDelayMs);
                ed.apply();
                scheduleDeferredDrain(context, summary.nextWakeupDelayMs);
            } else {
                ed.putLong("upload_next_retry_at", 0L);
                ed.apply();
            }
        } finally {
            UPLOAD_IN_FLIGHT.set(false);
        }
    }

    static final class PostResult {
        final int status;
        final int httpCode;
        final long retryAfterMs;
        final String reason;

        PostResult(int status, int httpCode, long retryAfterMs, String reason) {
            this.status = status;
            this.httpCode = httpCode;
            this.retryAfterMs = retryAfterMs;
            this.reason = reason == null ? "" : reason;
        }

        static PostResult of(int status) {
            return new PostResult(status, 0, 0L, "");
        }
    }

    static final class ReceiptResult {
        final int status;
        final int httpCode;
        final String contentHashState;
        final String driveEvidence;

        ReceiptResult(int status, int httpCode, String contentHashState, String driveEvidence) {
            this.status = status;
            this.httpCode = httpCode;
            this.contentHashState = contentHashState == null ? "" : contentHashState;
            this.driveEvidence = driveEvidence == null ? "" : driveEvidence;
        }

        static ReceiptResult of(int status) {
            return new ReceiptResult(status, 0, "", "");
        }
    }

    static final class ReceiptEnvelope {
        final String bundleId;
        final String contentSha256;
        final String body;

        ReceiptEnvelope(String bundleId, String contentSha256, String body) {
            this.bundleId = bundleId;
            this.contentSha256 = contentSha256;
            this.body = body;
        }
    }

    static final class QueueSummary {
        int queued;
        int buffered;
        int verifiedInPass;
        int blocked;
        int postAttempts;
        boolean rateLimited;
        long nextWakeupDelayMs = Long.MAX_VALUE;
    }

    interface UploadTransport {
        PostResult postBundle(File file, String deviceKey, String date, boolean manual, String bundleId, String contentSha256);
        ReceiptResult checkReceipt(File file, String deviceKey, String bundleId, String contentSha256);
    }

    interface StatusRecorder {
        void record(int httpCode, String status);
    }

    static QueueSummary processUploadQueue(
            File dir,
            String deviceKey,
            long nowMs,
            boolean clockTrusted,
            boolean manual,
            UploadTransport transport,
            StatusRecorder recorder) {
        return processUploadQueue(dir, deviceKey, nowMs, clockTrusted, manual, false, transport, recorder);
    }

    static QueueSummary processUploadQueue(
            File dir,
            String deviceKey,
            long nowMs,
            boolean clockTrusted,
            boolean manual,
            boolean drainWithoutPacingPause,
            UploadTransport transport,
            StatusRecorder recorder) {
        QueueSummary summary = new QueueSummary();
        String normDeviceKey = deviceKey == null ? "" : deviceKey.toLowerCase(Locale.US);
        File[] initial = dir.listFiles((d, name) ->
                name.startsWith(FILE_PREFIX) && name.endsWith(FILE_SUFFIX));
        if (initial == null || initial.length == 0) {
            recorder.record(0, "NO_LOCAL_LOGS");
            return summary;
        }
        Arrays.sort(initial, Comparator.comparing(File::getName));

        // Phase 1: Reconcile oversized/legacy segments safely before ordering.
        for (File file : initial) {
            String date = dateFromFile(file);
            if (date.isEmpty()) continue;
            if (!manual && !isUploadDue(normDeviceKey, file, nowMs, clockTrusted)) continue;
            closeForUpload(file);
            splitOversizedSegmentIfNeeded(file, normDeviceKey, date, nowMs);
        }

        File[] files = dir.listFiles((d, name) ->
                name.startsWith(FILE_PREFIX) && name.endsWith(FILE_SUFFIX));
        if (files == null || files.length == 0) {
            recorder.record(0, "NO_LOCAL_LOGS");
            return summary;
        }
        Arrays.sort(files, Comparator.comparing(File::getName));

        // Phase 2: Fair newest + backlog interleaving so neither fresh logs nor old backlog starve.
        List<File> ordered = interleaveNewestAndBacklog(files);
        boolean postConsumedInPass = false;

        for (File file : ordered) {
            try {
            if (!file.isFile()) continue;
            String date = dateFromFile(file);
            if (date.isEmpty()) continue;
            if (!manual && !isUploadDue(normDeviceKey, file, nowMs, clockTrusted)) continue;

            closeForUpload(file);
            JSONObject meta = reconcileSegmentMeta(file, normDeviceKey, date, nowMs);
            if (meta == null) {
                summary.blocked++;
                continue;
            }

            String state = meta.optString("state", "QUEUED");
            if ("INVALID".equals(state)) {
                if (manual && fileChangedSinceMeta(file, meta)) {
                    meta.put("state", "QUEUED");
                    meta.put("attempts", 0);
                    meta.put("next_due_at", 0L);
                    writeMetaAtomic(file, meta);
                    state = "QUEUED";
                } else {
                    summary.blocked++;
                    continue;
                }
            }
            if ("BLOCKED".equals(state)) {
                summary.blocked++;
                continue;
            }

            long nextDue = meta.optLong("next_due_at", 0L);
            if (!manual && nextDue > nowMs) {
                long waitMs = nextDue - nowMs;
                if (waitMs < summary.nextWakeupDelayMs) summary.nextWakeupDelayMs = waitMs;
                if ("BUFFERED".equals(state)) summary.buffered++;
                else summary.queued++;
                continue;
            }

            ReceiptEnvelope storedReceipt = readReceiptEnvelope(file);
            String contentSha256 = storedReceipt == null
                    ? meta.optString("content_sha256", "") : storedReceipt.contentSha256;
            String canonicalId = storedReceipt == null
                    ? meta.optString("bundle_id", "") : storedReceipt.bundleId;
            String legacyId = meta.optString("legacy_bundle_id", "");
            boolean legacyProbed = meta.optBoolean("legacy_probed", true);
            boolean hadLegacySent = meta.optBoolean("had_legacy_sent", false);

            // Phase 3: Legacy migration probe (GET /status with legacy 32-hex ID + exact content_sha256 first).
            if (storedReceipt == null && !legacyProbed && legacyId.matches("[0-9a-f]{32,64}")) {
                ReceiptResult receipt = transport.checkReceipt(file, normDeviceKey, legacyId, contentSha256);
                if (receipt.status == UPLOAD_ARCHIVE_SYNCED) {
                    deleteAfterArchiveReceipt(file);
                    summary.verifiedInPass++;
                    recorder.record(200, receipt.status == UPLOAD_ARCHIVE_SYNCED
                            ? "ARCHIVE_SYNCED_LEGACY_VERIFIED" : "DRIVE_SYNCED_LEGACY_VERIFIED");
                    continue;
                }
                if (receipt.status == UPLOAD_BUFFERED) {
                    int att = meta.optInt("attempts", 0);
                    long delay = bufferedDelayWithJitter(att, canonicalId);
                    meta.put("state", "BUFFERED");
                    meta.put("attempts", att + 1);
                    meta.put("next_due_at", nowMs + delay);
                    meta.put("last_error", "LEGACY_BUFFERED_RECHECK");
                    writeMetaAtomic(file, meta);
                    if (delay < summary.nextWakeupDelayMs) summary.nextWakeupDelayMs = delay;
                    summary.buffered++;
                    recorder.record(202, "SERVER_BUFFERED_LEGACY");
                    continue;
                }
                if (receipt.status == UPLOAD_SERVICE_UNAVAILABLE
                        || receipt.status == UPLOAD_TRANSPORT_ERROR
                        || receipt.status == UPLOAD_FAILED) {
                    // 503/timeout: retry SAME legacy ID, NEVER treat as NOT_FOUND!
                    int att = meta.optInt("attempts", 0);
                    long delay = retryDelayWithJitter(att, canonicalId);
                    meta.put("attempts", att + 1);
                    meta.put("next_due_at", nowMs + delay);
                    meta.put("last_error", receipt.status == UPLOAD_SERVICE_UNAVAILABLE
                            ? "RECEIPT_503_RETRY_SAME_ID" : "RECEIPT_RETRY_SAME_ID");
                    writeMetaAtomic(file, meta);
                    if (delay < summary.nextWakeupDelayMs) summary.nextWakeupDelayMs = delay;
                    summary.queued++;
                    recorder.record(receipt.httpCode, meta.optString("last_error"));
                    continue;
                }
                if (receipt.status == RECEIPT_MISSING_STORED_HASH || receipt.status == RECEIPT_UNVERIFIED) {
                    // Missing stored hash: exact idempotent POST replay with SAME legacy ID to prove content.
                    if (postConsumedInPass && !drainWithoutPacingPause) {
                        long pace = POST_PACING_MS + deterministicJitterMs(canonicalId, 3000);
                        if (pace < summary.nextWakeupDelayMs) summary.nextWakeupDelayMs = pace;
                        summary.queued++;
                        continue;
                    }
                    PostResult replay = transport.postBundle(file, normDeviceKey, date, manual, legacyId, contentSha256);
                    ReceiptEnvelope postedReceipt = readReceiptEnvelope(file);
                    if (postedReceipt != null) contentSha256 = postedReceipt.contentSha256;
                    summary.postAttempts++;
                    postConsumedInPass = true;
                    if (replay.status == UPLOAD_QUIET_HOURS) {
                        // Withheld, not failed: keep the segment byte-identical, leave
                        // attempts/next_due_at untouched and end this pass so nothing is
                        // replayed or flushed inside the window.
                        postConsumedInPass = false;
                        summary.queued++;
                        recorder.record(0, "QUIET_HOURS_WITHHELD");
                        break;
                    } else if (replay.status == UPLOAD_RATE_LIMITED) {
                        long waitMs = clampRetryAfterMs(replay.retryAfterMs) + deterministicJitterMs(canonicalId, 3000);
                        meta.put("next_due_at", nowMs + waitMs);
                        meta.put("last_error", "HTTP_429_RATE_LIMITED");
                        writeMetaAtomic(file, meta);
                        summary.rateLimited = true;
                        summary.nextWakeupDelayMs = Math.min(summary.nextWakeupDelayMs, waitMs);
                        summary.queued++;
                        recorder.record(429, "HTTP_429_LAUNCHER_LOG_RATE_LIMITED");
                        break;
                    } else if (replay.status == UPLOAD_CONFLICT) {
                        // True conflict on legacy ID -> transition ONCE to canonical 64-hex ID.
                        transitionLegacyOnce(file, meta, "LEGACY_HASH_CONFLICT_MIGRATED");
                        // Will be uploaded on next turn/pass under canonical 64-hex ID.
                        long pace = POST_PACING_MS + deterministicJitterMs(canonicalId, 3000);
                        if (pace < summary.nextWakeupDelayMs) summary.nextWakeupDelayMs = pace;
                        summary.queued++;
                        continue;
                    } else if (replay.status == UPLOAD_ARCHIVE_SYNCED || replay.status == UPLOAD_DRIVE_SYNCED || replay.status == UPLOAD_BUFFERED) {
                        // Never delete on POST alone: verify via GET /status with legacyId + contentSha256.
                        String receiptBundleId = postedReceipt == null ? legacyId : postedReceipt.bundleId;
                        ReceiptResult verify = transport.checkReceipt(file, normDeviceKey, receiptBundleId, contentSha256);
                        if (verify.status == UPLOAD_ARCHIVE_SYNCED) {
                            deleteAfterArchiveReceipt(file);
                            summary.verifiedInPass++;
                            recorder.record(200, verify.status == UPLOAD_ARCHIVE_SYNCED
                                    ? "ARCHIVE_SYNCED_RECEIPT" : "DRIVE_SYNCED_RECEIPT");
                            continue;
                        }
                        int att = meta.optInt("attempts", 0);
                        long delay = bufferedDelayWithJitter(att, canonicalId);
                        meta.put("state", "BUFFERED");
                        meta.put("attempts", att + 1);
                        meta.put("next_due_at", nowMs + delay);
                        meta.put("last_error", "LEGACY_REPLAY_AWAITING_DRIVE_RECEIPT");
                        writeMetaAtomic(file, meta);
                        if (delay < summary.nextWakeupDelayMs) summary.nextWakeupDelayMs = delay;
                        summary.buffered++;
                        recorder.record(202, "SERVER_BUFFERED_NOT_DRIVE");
                        continue;
                    } else if (replay.status == UPLOAD_LOCAL_INVALID) {
                        markInvalidMeta(file, meta, replay.reason.isEmpty() ? "LOCAL_VALIDATION_FAILED" : replay.reason);
                        summary.blocked++;
                        continue;
                    } else {
                        int att = meta.optInt("attempts", 0);
                        long delay = retryDelayWithJitter(att, canonicalId);
                        meta.put("attempts", att + 1);
                        meta.put("next_due_at", nowMs + delay);
                        meta.put("last_error", "LEGACY_REPLAY_RETRY");
                        writeMetaAtomic(file, meta);
                        if (delay < summary.nextWakeupDelayMs) summary.nextWakeupDelayMs = delay;
                        summary.queued++;
                        continue;
                    }
                }
                if (receipt.status == RECEIPT_MISSING || receipt.status == UPLOAD_CONTENT_MISMATCH) {
                    // Safe single transition to canonical 64-hex ID.
                    String reason = (hadLegacySent && receipt.status == RECEIPT_MISSING)
                            ? "LEGACY_RECEIPT_EXPIRED_REQUEUED"
                            : (receipt.status == UPLOAD_CONTENT_MISMATCH
                            ? "LEGACY_MISMATCH_MIGRATED" : "LEGACY_NOT_FOUND_MIGRATED");
                    transitionLegacyOnce(file, meta, reason);
                    // Proceed below to upload with canonical 64-hex ID!
                }
            }

            // Phase 4: Active canonical 64-hex bundle processing.
            String activeBundleId = storedReceipt == null
                    ? meta.optString("bundle_id", canonicalId) : storedReceipt.bundleId;
            if ("BUFFERED".equals(meta.optString("state", ""))) {
                ReceiptResult receipt = transport.checkReceipt(file, normDeviceKey, activeBundleId, contentSha256);
                if (receipt.status == UPLOAD_ARCHIVE_SYNCED) {
                    deleteAfterArchiveReceipt(file);
                    summary.verifiedInPass++;
                    recorder.record(200, receipt.status == UPLOAD_ARCHIVE_SYNCED
                            ? "ARCHIVE_SYNCED_RECEIPT" : "DRIVE_SYNCED_RECEIPT");
                    continue;
                } else if (receipt.status == UPLOAD_BUFFERED) {
                    int att = meta.optInt("attempts", 0);
                    long delay = bufferedDelayWithJitter(att, activeBundleId);
                    meta.put("attempts", att + 1);
                    meta.put("next_due_at", nowMs + delay);
                    meta.put("last_error", "SERVER_BUFFERED_NOT_DRIVE");
                    writeMetaAtomic(file, meta);
                    if (delay < summary.nextWakeupDelayMs) summary.nextWakeupDelayMs = delay;
                    summary.buffered++;
                    recorder.record(202, "SERVER_BUFFERED_NOT_DRIVE");
                    continue;
                } else if (receipt.status == UPLOAD_CONTENT_MISMATCH) {
                    markBlockedMeta(file, meta, "CANONICAL_CONTENT_MISMATCH");
                    summary.blocked++;
                    recorder.record(409, "HTTP_409_LAUNCHER_LOG_CONTENT_MISMATCH");
                    continue;
                } else if (receipt.status == UPLOAD_SERVICE_UNAVAILABLE
                        || receipt.status == UPLOAD_TRANSPORT_ERROR
                        || receipt.status == UPLOAD_FAILED) {
                    int att = meta.optInt("attempts", 0);
                    long delay = retryDelayWithJitter(att, activeBundleId);
                    meta.put("attempts", att + 1);
                    meta.put("next_due_at", nowMs + delay);
                    meta.put("last_error", receipt.status == UPLOAD_SERVICE_UNAVAILABLE
                            ? "RECEIPT_503_RETRY" : "RECEIPT_CHECK_FAILED");
                    writeMetaAtomic(file, meta);
                    if (delay < summary.nextWakeupDelayMs) summary.nextWakeupDelayMs = delay;
                    summary.buffered++;
                    recorder.record(receipt.httpCode, meta.optString("last_error"));
                    continue;
                } else if (receipt.status == RECEIPT_MISSING || receipt.status == RECEIPT_UNVERIFIED
                        || receipt.status == RECEIPT_MISSING_STORED_HASH) {
                    // Not yet recorded or missing stored hash: fall through to idempotent POST with SAME activeBundleId.
                    bufferedMarker(file).delete();
                    meta.put("state", "QUEUED");
                    writeMetaAtomic(file, meta);
                }
            }

            // Pace POSTs to honor server 30s per-device limit without unnecessary 429s.
            if (postConsumedInPass && !drainWithoutPacingPause) {
                long pace = POST_PACING_MS + deterministicJitterMs(activeBundleId, 3000);
                if (pace < summary.nextWakeupDelayMs) summary.nextWakeupDelayMs = pace;
                summary.queued++;
                continue;
            }

            PostResult result = transport.postBundle(file, normDeviceKey, date, manual, activeBundleId, contentSha256);
            ReceiptEnvelope postedReceipt = readReceiptEnvelope(file);
            if (postedReceipt != null) contentSha256 = postedReceipt.contentSha256;
            summary.postAttempts++;
            postConsumedInPass = true;

            if (result.status == UPLOAD_QUIET_HOURS) {
                // Withheld, not failed: keep the segment byte-identical, leave
                // attempts/next_due_at untouched and end this pass so nothing is
                // replayed or flushed inside the window.
                postConsumedInPass = false;
                summary.queued++;
                recorder.record(0, "QUIET_HOURS_WITHHELD");
                break;
            } else if (result.status == UPLOAD_RATE_LIMITED) {
                long waitMs = clampRetryAfterMs(result.retryAfterMs) + deterministicJitterMs(activeBundleId, 3000);
                meta.put("next_due_at", nowMs + waitMs);
                meta.put("last_error", "HTTP_429_RATE_LIMITED");
                writeMetaAtomic(file, meta);
                summary.rateLimited = true;
                summary.nextWakeupDelayMs = Math.min(summary.nextWakeupDelayMs, waitMs);
                summary.queued++;
                recorder.record(429, "HTTP_429_LAUNCHER_LOG_RATE_LIMITED");
                break;
            } else if (result.status == UPLOAD_ARCHIVE_SYNCED || result.status == UPLOAD_DRIVE_SYNCED || result.status == UPLOAD_BUFFERED) {
                // Strict rule: POST 200 or BUFFERED alone is insufficient. Confirm via GET /status!
                String receiptBundleId = postedReceipt == null ? activeBundleId : postedReceipt.bundleId;
                ReceiptResult verify = transport.checkReceipt(file, normDeviceKey, receiptBundleId, contentSha256);
                if (verify.status == UPLOAD_ARCHIVE_SYNCED) {
                    deleteAfterArchiveReceipt(file);
                    summary.verifiedInPass++;
                    recorder.record(200, verify.status == UPLOAD_ARCHIVE_SYNCED
                            ? "ARCHIVE_SYNCED_RECEIPT" : "DRIVE_SYNCED_RECEIPT");
                } else if (verify.status == UPLOAD_CONTENT_MISMATCH) {
                    markBlockedMeta(file, meta, "POST_RECEIPT_CONTENT_MISMATCH");
                    summary.blocked++;
                    recorder.record(409, "HTTP_409_LAUNCHER_LOG_CONTENT_MISMATCH");
                } else {
                    int att = meta.optInt("attempts", 0);
                    long delay = bufferedDelayWithJitter(att, activeBundleId);
                    markBuffered(file, activeBundleId);
                    meta.put("state", "BUFFERED");
                    meta.put("attempts", att + 1);
                    meta.put("next_due_at", nowMs + delay);
                    meta.put("last_error", "AWAITING_VERIFIED_DRIVE_RECEIPT");
                    writeMetaAtomic(file, meta);
                    if (delay < summary.nextWakeupDelayMs) summary.nextWakeupDelayMs = delay;
                    summary.buffered++;
                    recorder.record(202, "SERVER_BUFFERED_NOT_DRIVE");
                }
            } else if (result.status == UPLOAD_LOCAL_INVALID) {
                markInvalidMeta(file, meta, result.reason.isEmpty() ? "LOCAL_VALIDATION_FAILED" : result.reason);
                summary.blocked++;
                postConsumedInPass = false; // Local validation failed before hitting network.
                continue;
            } else if (result.status == UPLOAD_CONFLICT) {
                // True 409 on canonical 64-hex ID: quarantine permanently without deleting or blocking other segments.
                markBlockedMeta(file, meta, "HTTP_409_LAUNCHER_LOG_BUNDLE_CONFLICT");
                markConflict(file, activeBundleId);
                summary.blocked++;
                recorder.record(409, "HTTP_409_LAUNCHER_LOG_BUNDLE_CONFLICT");
                continue;
           } else if (result.status == UPLOAD_TRANSPORT_ERROR) {
                // Lost response after commit: check the identity persisted before POST.
                String receiptBundleId = postedReceipt == null ? activeBundleId : postedReceipt.bundleId;
                ReceiptResult receipt = transport.checkReceipt(file, normDeviceKey, receiptBundleId, contentSha256);
                if (receipt.status == UPLOAD_ARCHIVE_SYNCED) {
                    deleteAfterArchiveReceipt(file);
                    summary.verifiedInPass++;
                    recorder.record(200, receipt.status == UPLOAD_ARCHIVE_SYNCED
                            ? "ARCHIVE_SYNCED_RECOVERED" : "DRIVE_SYNCED_RECOVERED");
                } else if (receipt.status == UPLOAD_BUFFERED) {
                    int att = meta.optInt("attempts", 0);
                    long delay = bufferedDelayWithJitter(att, activeBundleId);
                    markBuffered(file, activeBundleId);
                    meta.put("state", "BUFFERED");
                    meta.put("attempts", att + 1);
                    meta.put("next_due_at", nowMs + delay);
                    meta.put("last_error", "SERVER_BUFFERED_RECOVERED");
                    writeMetaAtomic(file, meta);
                    if (delay < summary.nextWakeupDelayMs) summary.nextWakeupDelayMs = delay;
                    summary.buffered++;
                    recorder.record(202, "SERVER_BUFFERED_RECOVERED");
                } else if (receipt.status == UPLOAD_CONTENT_MISMATCH) {
                    markBlockedMeta(file, meta, "RECOVERED_CONTENT_MISMATCH");
                    markConflict(file, activeBundleId);
                    summary.blocked++;
                    recorder.record(409, "HTTP_409_LAUNCHER_LOG_CONTENT_MISMATCH");
                } else {
                    int att = meta.optInt("attempts", 0);
                    long delay = retryDelayWithJitter(att, activeBundleId);
                    meta.put("attempts", att + 1);
                    meta.put("next_due_at", nowMs + delay);
                    meta.put("last_error", "UPLOAD_TRANSPORT_RETRY");
                    writeMetaAtomic(file, meta);
                    if (delay < summary.nextWakeupDelayMs) summary.nextWakeupDelayMs = delay;
                    summary.queued++;
                    recorder.record(0, "UPLOAD_TRANSPORT_RETRY");
                }
            } else {
                int att = meta.optInt("attempts", 0);
                long delay = retryDelayWithJitter(att, activeBundleId);
                meta.put("attempts", att + 1);
                meta.put("next_due_at", nowMs + delay);
                meta.put("last_error", result.reason.isEmpty() ? "UPLOAD_FAILED_RETRY" : safeText(result.reason, 60));
                writeMetaAtomic(file, meta);
                if (delay < summary.nextWakeupDelayMs) summary.nextWakeupDelayMs = delay;
                summary.queued++;
                recorder.record(result.httpCode, meta.optString("last_error"));
            }
            } catch (Throwable ignored) {
                summary.blocked++;
            }
        }
        return summary;
    }

    static List<File> interleaveNewestAndBacklog(File[] sortedAsc) {
        List<File> out = new ArrayList<>(sortedAsc.length);
        int lo = 0;
        int hi = sortedAsc.length - 1;
        boolean pickNewest = true;
        while (lo <= hi) {
            if (pickNewest) {
                out.add(sortedAsc[hi--]);
            } else {
                out.add(sortedAsc[lo++]);
            }
            pickNewest = !pickNewest;
        }
        return out;
    }

    static int classifyHttpError(int code, String apiError) {
        if (code == 429) return UPLOAD_RATE_LIMITED;
        if (code == 409 && "LAUNCHER_LOG_BUNDLE_CONFLICT".equals(apiError)) {
            return UPLOAD_CONFLICT;
        }
        if (code == 503 || code >= 500) return UPLOAD_SERVICE_UNAVAILABLE;
        return UPLOAD_FAILED;
    }

    static int parseReceiptResponse(int code, String bodyJson) {
        return parseReceiptResult(code, bodyJson).status;
    }

    static ReceiptResult parseReceiptResult(int code, String bodyJson) {
        if (code == 404) return new ReceiptResult(RECEIPT_MISSING, 404, "NOT_FOUND", "");
        if (code == 409) return new ReceiptResult(UPLOAD_CONTENT_MISMATCH, 409, "MISMATCH", "");
        if (code == 503 || code >= 500) return new ReceiptResult(UPLOAD_SERVICE_UNAVAILABLE, code, "", "");
        if (code != 200) return new ReceiptResult(UPLOAD_FAILED, code, "", "");
        try {
            JSONObject receipt = new JSONObject(bodyJson == null ? "" : bodyJson);
            String hashState = receipt.optString("content_hash_state", "");
            String driveEv = receipt.optString("drive_evidence", "");
            if ("MISMATCH".equals(hashState)) {
                return new ReceiptResult(UPLOAD_CONTENT_MISMATCH, 200, hashState, driveEv);
            }
            if ("MISSING_STORED_HASH".equals(hashState)) {
                return new ReceiptResult(RECEIPT_MISSING_STORED_HASH, 200, hashState, driveEv);
            }
            if (!receipt.optBoolean("content_verified", false)) {
                return new ReceiptResult(RECEIPT_UNVERIFIED, 200, hashState, driveEv);
            }
            if (receipt.optBoolean("archived", false)
                    && "DRIVE_SYNCED".equals(receipt.optString("status", ""))
                    && (driveEv.isEmpty() || "DRIVE_SYNCED".equals(driveEv))) {
                return new ReceiptResult(UPLOAD_DRIVE_SYNCED, 200, hashState, driveEv);
            }
            if ("BUFFERED".equals(receipt.optString("status", ""))) {
                return new ReceiptResult(UPLOAD_BUFFERED, 200, hashState, driveEv);
            }
            return new ReceiptResult(UPLOAD_FAILED, 200, hashState, driveEv);
        } catch (Throwable ignored) {
            return new ReceiptResult(UPLOAD_FAILED, 200, "", "");
        }
    }

    /** Receipt v2 is terminal only when it binds this exact immutable bundle and Drive archive. */
    static ReceiptResult parseReceiptV2Result(
            int code, String bodyJson, String expectedBundleId, String expectedContentSha256) {
        if (code == 404 || code == 409 || code == 503 || code >= 500) {
            return parseReceiptResult(code, bodyJson);
        }
        if (code < 200 || code >= 300) return new ReceiptResult(UPLOAD_FAILED, code, "", "");
        try {
            JSONObject receipt = new JSONObject(bodyJson == null ? "" : bodyJson);
            if ("BUFFERED".equals(receipt.optString("status", ""))
                    || "CORE_STAGED".equals(receipt.optString("status", ""))
                    || "PENDING".equals(receipt.optString("status", ""))) {
                return new ReceiptResult(UPLOAD_BUFFERED, code, "", "");
            }
            if (!"ARCHIVE_SYNCED".equals(receipt.optString("status", ""))) {
                return new ReceiptResult(RECEIPT_UNVERIFIED, code, "", "");
            }
            if (!expectedBundleId.equals(receipt.optString("bundle_id", ""))
                    || !expectedContentSha256.equals(receipt.optString("content_sha256", ""))) {
                return new ReceiptResult(UPLOAD_CONTENT_MISMATCH, code, "MISMATCH", "");
            }
            if (receipt.optInt("receipt_version", 0) != 2
                    || !"ARCHIVE_SYNCED".equals(receipt.optString("status", ""))
                    || !receipt.optBoolean("durable", false)
                    || !receipt.optBoolean("archived", false)
                    || !receipt.optBoolean("content_verified", false)
                    || receipt.optString("receipt_id", "").trim().isEmpty()
                    || !receipt.optString("stored_at", "").matches("\\d{4}-\\d{2}-\\d{2}T.+")) {
                return new ReceiptResult(RECEIPT_UNVERIFIED, code, "", "");
            }
            return new ReceiptResult(UPLOAD_ARCHIVE_SYNCED, code, "MATCHED", "ARCHIVE_SYNCED");
        } catch (Throwable ignored) {
            return new ReceiptResult(RECEIPT_UNVERIFIED, code, "", "");
        }
    }

    static String contentSha256For(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] buf = new byte[4096];
        try (FileInputStream in = new FileInputStream(file)) {
            int n;
            while ((n = in.read(buf)) > 0) {
                digest.update(buf, 0, n);
            }
        }
        byte[] hash = digest.digest();
        StringBuilder out = new StringBuilder(hash.length * 2);
        for (byte value : hash) {
            out.append(String.format(Locale.US, "%02x", value & 0xff));
        }
        return out.toString();
    }

    static PostResult uploadFile(
            Context context, File file, String deviceKey, String date, boolean manual,
            String bundleId, String contentSha256) {
        // R3 quiet window: last responsible moment before the POST, so every trigger
        // path is covered. The JSONL segment is already recorded on disk and the
        // GET /status receipt below is never gated.
        if (LogUploadQuietHours.isWithinWindow(LogUploadQuietHours.nowMs())) {
            return new PostResult(UPLOAD_QUIET_HOURS, 0, 0L, "QUIET_HOURS");
        }
        HttpURLConnection connection = null;
        try {
            JSONArray events = new JSONArray();
            int totalLines = 0;
            int invalidLines = 0;
            boolean allEventsClockVerified = true;
            String firstTs = "";
            String lastTs = "";

            synchronized (FILE_LOCK) {
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        totalLines++;
                        try {
                            JSONObject event = new JSONObject(line);
                            if (!event.has("clock_verified") || !event.optBoolean("clock_verified", false)) {
                                allEventsClockVerified = false;
                            }
                            String ts = event.optString("ts", "");
                            if (firstTs.isEmpty()) firstTs = ts;
                            lastTs = ts;
                            if (events.length() >= MAX_UPLOAD_EVENTS) {
                                // Never silently archive a partial segment and
                                // delete its untransmitted records.
                                noteUploadStatus(context, 0, "LOG_SEGMENT_OVER_180_EVENTS");
                                return new PostResult(UPLOAD_LOCAL_INVALID, 0, 0L, "LOG_SEGMENT_OVER_180_EVENTS");
                            }
                            events.put(sanitizeEventLine(event));
                        } catch (Throwable ignored) {
                            invalidLines++;
                        }
                    }
                }
            }

            if (invalidLines > 0 || events.length() != totalLines) {
                // Invalid JSONL remains on-device for repair/manual analysis.
                noteUploadStatus(context, 0, "INVALID_LOCAL_JSONL");
                return new PostResult(UPLOAD_LOCAL_INVALID, 0, 0L, "INVALID_LOCAL_JSONL");
            }
            if (events.length() == 0) {
                // Even a damaged/non-parsable log must be retained until
                // its contents can be inspected or repaired.
                noteUploadStatus(context, 0, "EMPTY_LOCAL_JSONL");
                return new PostResult(UPLOAD_LOCAL_INVALID, 0, 0L, "EMPTY_LOCAL_JSONL");
            }

            String suffix = segmentIdFor(file);
            JSONObject summary = new JSONObject();
            summary.put("event_count_uploaded", events.length());
            summary.put("event_count_total", totalLines);
            summary.put("event_count_omitted", Math.max(0, totalLines - invalidLines - events.length()));
            summary.put("invalid_line_count", invalidLines);
            summary.put("first_event_at", firstTs);
            summary.put("last_event_at", lastTs);
            summary.put("local_file_bytes", file.length());
            summary.put("dropped_sample_count", diagInt(context, "dropped_" + date + "_sample"));
            summary.put("dropped_critical_count", diagInt(context, "dropped_" + date + "_critical"));

            boolean clockTrusted = allEventsClockVerified && events.length() > 0;
            JSONObject payload = new JSONObject();
            payload.put("date", date);
            payload.put("clock_verified", clockTrusted);
            payload.put("event_time_unverified", !clockTrusted);
            payload.put("upload_window", manual ? "manual" : uploadWindow(deviceKey, date, suffix));
            payload.put("summary", sanitizeDiagnosticJson(summary));
            payload.put("events", events);

            JSONObject device = new JSONObject();
            device.put("device_key", deviceKey.toLowerCase(Locale.US));
            device.put("manufacturer", safeText(Build.MANUFACTURER, 80));
            device.put("brand", safeText(Build.BRAND, 80));
            device.put("model", safeText(Build.MODEL, 100));
            device.put("device", safeText(Build.DEVICE, 100));
            device.put("product", safeText(Build.PRODUCT, 100));
            device.put("hardware", safeText(Build.HARDWARE, 100));
            device.put("sdk_int", Build.VERSION.SDK_INT);
            device.put("android_version", safeText(Build.VERSION.RELEASE, 40));
            device.put("package", BuildConfig.APPLICATION_ID);
            device.put("version_name", BuildConfig.VERSION_NAME);
            device.put("version_code", BuildConfig.VERSION_CODE);

            JSONObject body = new JSONObject();
            body.put("schema", "supra-launcher-log-v1");
            body.put("generated_at", lastTs.isEmpty() ? isoNow() : lastTs);
            body.put("severity", "INFO");
            body.put("reason", manual
                    ? "manual_diagnostic_upload"
                    : suffix.equals("late")
                    ? "launcher_daily_diagnostic_late"
                    : "launcher_daily_diagnostic");
           ReceiptEnvelope storedReceipt = readReceiptEnvelope(file);
           String resolvedContentSha256;
           String resolvedBundleId;
            String serializedBody;
           if (storedReceipt != null) {
               body = new JSONObject(storedReceipt.body);
               resolvedContentSha256 = storedReceipt.contentSha256;
               resolvedBundleId = storedReceipt.bundleId;
                serializedBody = storedReceipt.body;
           } else {
               resolvedContentSha256 = sha256Hex(payload.toString());
                resolvedBundleId = receiptBundleId(bundleId, deviceKey, date, suffix, resolvedContentSha256);
               body.put("bundle_id", resolvedBundleId);
                body.put("content_sha256", resolvedContentSha256);
                body.put("receipt_capabilities", new JSONArray().put("archive_receipt_v2"));
                body.put("boundary_id",
                        "launcher:" + deviceKey.substring(0, 16).toLowerCase(Locale.US)
                                + ":" + date + ":" + suffix);
               body.put("trace_id", "launcher-" + date + "-" + suffix);
               body.put("device", device);
               body.put("payload", payload);
                serializedBody = body.toString();
                if (persistReceiptEnvelope(file, resolvedBundleId, resolvedContentSha256, serializedBody) == null) {
                   return new PostResult(UPLOAD_FAILED, 0, 0L, "RECEIPT_ENVELOPE_PERSIST_FAILED");
               }
           }

            byte[] bytes = serializedBody.getBytes(StandardCharsets.UTF_8);
            if (bytes.length > 155_000) {
                noteUploadStatus(context, 0, "LOG_PAYLOAD_TOO_LARGE");
                return new PostResult(UPLOAD_LOCAL_INVALID, 0, 0L, "LOG_PAYLOAD_TOO_LARGE");
            }

            connection = (HttpURLConnection) new URL(apiBaseUrl).openConnection();
            connection.setRequestMethod("POST");
            connection.setConnectTimeout(8000);
            connection.setReadTimeout(15000);
            connection.setDoOutput(true);
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            connection.setRequestProperty("x-supra-launcher-log-version", "2");
            connection.setRequestProperty(
                    "User-Agent", "SUPRA-PDA-Launcher/" + BuildConfig.VERSION_NAME);
            connection.setFixedLengthStreamingMode(bytes.length);

            try (OutputStream output = connection.getOutputStream()) {
                output.write(bytes);
                output.flush();
            }

            int code = connection.getResponseCode();
            if (code != 200 && code != 202) {
                String reason = "HTTP_" + code;
                String apiError = "";
                long retryAfterMs = parseRetryAfterHeaderMs(connection.getHeaderField("Retry-After"));
                try (java.io.InputStream errorStream = connection.getErrorStream()) {
                    if (errorStream != null) {
                        byte[] raw = new byte[512];
                        int length = errorStream.read(raw);
                        if (length > 0) {
                            String value = new String(raw, 0, length, StandardCharsets.UTF_8);
                            JSONObject errJson = new JSONObject(value);
                            String error = errJson.optString("error", "");
                            if (error.matches("[A-Z0-9_]{3,70}")) {
                                apiError = error;
                                reason += "_" + error;
                            }
                            if (retryAfterMs <= 0L) {
                                long bodySec = errJson.optLong("retry_after_seconds", 0L);
                                if (bodySec > 0L) retryAfterMs = bodySec * 1000L;
                            }
                        }
                    }
                } catch (Throwable ignored) { }
                if (code == 429 && retryAfterMs <= 0L) retryAfterMs = RATE_LIMIT_DEFAULT_MS;
                noteUploadStatus(context, code, reason);
                return new PostResult(classifyHttpError(code, apiError), code, retryAfterMs, reason);
            }
            JSONObject reply;
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(connection.getInputStream(), StandardCharsets.UTF_8))) {
                StringBuilder data = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null && data.length() < 4096) data.append(line);
                reply = new JSONObject(data.toString());
            }
            if (parseReceiptV2Result(code, reply.toString(), resolvedBundleId, resolvedContentSha256).status
                    == UPLOAD_ARCHIVE_SYNCED) {
                noteUploadStatus(context, code, "POST_ARCHIVE_SYNCED_PENDING_VERIFY");
                return new PostResult(UPLOAD_ARCHIVE_SYNCED, code, 0L, "ARCHIVE_SYNCED");
            }

            if (reply.optBoolean("archived", false)
                    && "DRIVE_SYNCED".equals(reply.optString("archive_status", ""))) {
                noteUploadStatus(context, code, "POST_DRIVE_SYNCED_PENDING_VERIFY");
                return new PostResult(UPLOAD_DRIVE_SYNCED, code, 0L, "DRIVE_SYNCED");
            }
            if ("BUFFERED".equals(reply.optString("status", ""))) {
                noteUploadStatus(context, code, "SERVER_BUFFERED_NOT_DRIVE");
                return new PostResult(UPLOAD_BUFFERED, code, 0L, "BUFFERED");
            }
            noteUploadStatus(context, code, "INVALID_SERVER_RECEIPT");
            return new PostResult(UPLOAD_FAILED, code, 0L, "INVALID_SERVER_RECEIPT");
        } catch (java.io.IOException error) {
            noteUploadStatus(context, 0, "UPLOAD_EXCEPTION_" + error.getClass().getSimpleName());
            return new PostResult(UPLOAD_TRANSPORT_ERROR, 0, 0L, error.getClass().getSimpleName());
        } catch (Throwable error) {
            noteUploadStatus(context, 0, "UPLOAD_EXCEPTION_" + error.getClass().getSimpleName());
            return new PostResult(UPLOAD_FAILED, 0, 0L, error.getClass().getSimpleName());
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    static String segmentIdFor(File file) {
        String name = file.getName();
        if (name.startsWith(FILE_PREFIX) && name.endsWith(FILE_SUFFIX)
                && name.length() >= FILE_PREFIX.length() + 10 + FILE_SUFFIX.length()) {
            String rest = name.substring(FILE_PREFIX.length() + 10, name.length() - FILE_SUFFIX.length());
            if (rest.startsWith("-")) rest = rest.substring(1);
            if (!rest.isEmpty()) return rest;
        }
        return "main";
    }

    static String canonicalBundleId(
            String deviceKey, String dateVn, String segmentId, String contentSha256) throws Exception {
        String dk = deviceKey == null ? "" : deviceKey.trim().toLowerCase(Locale.US);
        String sha = contentSha256 == null ? "" : contentSha256.trim().toLowerCase(Locale.US);
        String seg = (segmentId == null || segmentId.trim().isEmpty()) ? "main" : segmentId.trim();
        return sha256Hex(dk + "|" + dateVn + "|" + seg + "|" + sha);
    }

    static String receiptBundleId(
            String suppliedBundleId, String deviceKey, String dateVn, String segmentId, String payloadSha256) throws Exception {
        // Preserve any existing 32-hex legacy UUID or 64-hex canonical id.
        // Installed v0.4.23 clients bound 64-hex ids to the raw JSONL file hash;
        // recomputing from the new payload hash would upload the same segment
        // again under a second bundle id.
        return suppliedBundleId != null && suppliedBundleId.matches("[0-9a-f]{32}|[0-9a-f]{64}")
                ? suppliedBundleId : canonicalBundleId(deviceKey, dateVn, segmentId, payloadSha256);
    }

    static String bundleIdFor(File file, String deviceKey, String date) throws Exception {
        return canonicalBundleId(deviceKey, date, segmentIdFor(file), contentSha256For(file));
    }

    static String legacyBundleIdFor(File file, String deviceKey, String date) throws Exception {
        String name = file.getName();
        String suffix = name.contains("-s1230") ? "s1230"
                : name.contains("-s2030") ? "s2030"
                : name.contains("-s1330") ? "s1330"
                : name.contains("-s2130") ? "s2130"
                : name.contains("-late") ? "late" : "main";
        String unique = file.getName().matches(".*-p[0-9]{3}\\.jsonl$")
                ? file.getName() : suffix;
        return sha256Hex(deviceKey + "|" + date + "|" + unique + "|" + file.length())
                .substring(0, 32);
    }

    static long parseRetryAfterHeaderMs(String header) {
        if (header == null) return 0L;
        String trimmed = header.trim();
        if (trimmed.matches("\\d{1,5}")) {
            try {
                return Long.parseLong(trimmed) * 1000L;
            } catch (Throwable ignored) { }
        }
        return 0L;
    }

    static long clampRetryAfterMs(long rawMs) {
        if (rawMs <= 0L) return RATE_LIMIT_DEFAULT_MS;
        return Math.max(1000L, Math.min(rawMs, RATE_LIMIT_MAX_MS));
    }

    static long deterministicJitterMs(String seed, int maxJitterMs) {
        if (maxJitterMs <= 0) return 0L;
        int h = (seed == null ? 0 : seed.hashCode()) & 0x7fffffff;
        return h % maxJitterMs;
    }

    static long retryDelayWithJitter(int attempt, String seed) {
        int idx = Math.min(Math.max(0, attempt), RETRY_BACKOFF_MS.length - 1);
        long base = RETRY_BACKOFF_MS[idx];
        return Math.min(MAX_RETRY_BACKOFF_MS, base + deterministicJitterMs(seed + ":" + attempt, 5000));
    }

    static long bufferedDelayWithJitter(int attempt, String seed) {
        int idx = Math.min(Math.max(0, attempt), BUFFERED_RECHECK_MS.length - 1);
        long base = BUFFERED_RECHECK_MS[idx];
        return Math.min(MAX_RETRY_BACKOFF_MS, base + deterministicJitterMs(seed + ":b:" + attempt, 5000));
    }

    static File metaMarker(File file) {
        return new File(file.getParentFile(), file.getName() + ".meta");
    }

    static JSONObject readMeta(File file) {
        File mf = metaMarker(file);
        if (!mf.isFile()) return null;
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(new FileInputStream(mf), StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = r.readLine()) != null && sb.length() < 8192) sb.append(line);
            return new JSONObject(sb.toString());
        } catch (Throwable ignored) {
            return null;
        }
    }

    static void writeMetaAtomic(File file, JSONObject meta) {
        synchronized (FILE_LOCK) {
            File mf = metaMarker(file);
            File tmp = new File(file.getParentFile(), file.getName() + ".meta.tmp");
            try {
                try (FileOutputStream fos = new FileOutputStream(tmp, false);
                     BufferedWriter w = new BufferedWriter(new OutputStreamWriter(fos, StandardCharsets.UTF_8))) {
                    w.write(meta.toString());
                    w.flush();
                    fos.getFD().sync();
                }
                if (!tmp.renameTo(mf)) {
                    try (FileOutputStream fos = new FileOutputStream(mf, false)) {
                        fos.write(meta.toString().getBytes(StandardCharsets.UTF_8));
                        fos.getFD().sync();
                    }
                    tmp.delete();
                }
            } catch (Throwable ignored) {
                tmp.delete();
            }
        }
    }

    private static boolean fileChangedSinceMeta(File file, JSONObject meta) {
        return file.length() != meta.optLong("file_length", -1L)
                || file.lastModified() != meta.optLong("file_mtime", -1L);
    }

    static ReceiptEnvelope readReceiptEnvelope(File file) {
        File marker = receiptEnvelopeMarker(file);
        if (!marker.isFile()) return null;
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(marker), StandardCharsets.UTF_8))) {
            StringBuilder raw = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null && raw.length() < 200_000) raw.append(line);
            JSONObject envelope = new JSONObject(raw.toString());
            String bundleId = envelope.optString("bundle_id", "");
            String contentSha256 = envelope.optString("content_sha256", "");
            String body = envelope.optString("body", "");
            if (!bundleId.matches("[0-9a-f]{32}|[0-9a-f]{64}") || !contentSha256.matches("[0-9a-f]{64}")) return null;
           JSONObject parsedBody = new JSONObject(body);
           if (!bundleId.equals(parsedBody.optString("bundle_id", ""))
                   || !contentSha256.equals(parsedBody.optString("content_sha256", ""))
                   || !contentSha256.equals(sha256Hex(parsedBody.getJSONObject("payload").toString()))) return null;
            if (bundleId.length() == 64) {
                JSONObject device = parsedBody.getJSONObject("device");
                String date = parsedBody.getJSONObject("payload").optString("date", "");
                String segment = parsedBody.optString("boundary_id", "").replaceFirst("^.*:", "");
                // New bodies use the payload-hash canonical id. A bundle id
                // preserved from v0.4.23 instead binds the raw JSONL file hash.
                String payloadCanonical = canonicalBundleId(
                        device.optString("device_key", ""), date, segment, contentSha256);
                String fileCanonical = canonicalBundleId(
                        device.optString("device_key", ""), date, segment, contentSha256For(file));
                if (!payloadCanonical.equals(bundleId) && !fileCanonical.equals(bundleId)) return null;
            }
           return new ReceiptEnvelope(bundleId, contentSha256, body);
        } catch (Throwable ignored) {
            return null;
        }
    }

    static ReceiptEnvelope persistReceiptEnvelope(
            File file, String bundleId, String contentSha256, String body) {
        if (!bundleId.matches("[0-9a-f]{32}|[0-9a-f]{64}") || !contentSha256.matches("[0-9a-f]{64}")) return null;
       synchronized (FILE_LOCK) {
           ReceiptEnvelope existing = readReceiptEnvelope(file);
           if (existing != null) return existing;
           File marker = receiptEnvelopeMarker(file);
            if (marker.exists() && !marker.delete()) return null;
           File temp = new File(file.getParentFile(), marker.getName() + ".tmp");
            try (FileOutputStream output = new FileOutputStream(temp, false);
                 BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(output, StandardCharsets.UTF_8))) {
                JSONObject envelope = new JSONObject();
                envelope.put("bundle_id", bundleId);
                envelope.put("content_sha256", contentSha256);
                envelope.put("body", body);
                writer.write(envelope.toString());
                writer.flush();
                output.getFD().sync();
            } catch (Throwable ignored) {
                temp.delete();
                return null;
            }
           if (!temp.renameTo(marker)) {
                try (FileOutputStream output = new FileOutputStream(marker, false)) {
                    JSONObject envelope = new JSONObject();
                    envelope.put("bundle_id", bundleId);
                    envelope.put("content_sha256", contentSha256);
                    envelope.put("body", body);
                    output.write(envelope.toString().getBytes(StandardCharsets.UTF_8));
                    output.getFD().sync();
                } catch (Throwable ignored) {
                    temp.delete();
                    return null;
                }
                temp.delete();
           }
            return readReceiptEnvelope(file);
        }
    }

    private static String readMarkerLine(File marker) {
        if (!marker.isFile()) return "";
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(new FileInputStream(marker), StandardCharsets.UTF_8))) {
            String line = r.readLine();
            return line == null ? "" : line.trim();
        } catch (Throwable ignored) {
            return "";
        }
    }

    static JSONObject reconcileSegmentMeta(File file, String deviceKey, String date, long nowMs) {
        synchronized (FILE_LOCK) {
            try {
                String contentSha = contentSha256For(file);
                String segId = segmentIdFor(file);
                String canonicalId = canonicalBundleId(deviceKey, date, segId, contentSha);
                JSONObject existing = readMeta(file);
               if (existing != null
                       && contentSha.equals(existing.optString("content_sha256", ""))
                       && canonicalId.equals(existing.optString("bundle_id", ""))) {
                   return existing;
               }
                if (existing != null) receiptEnvelopeMarker(file).delete();

               // Fresh sealed segment or migrating legacy segment after OTA.
                JSONObject meta = new JSONObject();
                meta.put("bundle_id", canonicalId);
                meta.put("content_sha256", contentSha);
                meta.put("segment_id", segId);
                meta.put("file_length", file.length());
                meta.put("file_mtime", file.lastModified());
                meta.put("sealed_at", nowMs);
                meta.put("attempts", 0);
                meta.put("next_due_at", 0L);
                meta.put("last_error", "");

                boolean hasBuffered = bufferedMarker(file).isFile();
                boolean hasConflict = conflictMarker(file).isFile();
                boolean hasSent = sentMarker(file).isFile();
                boolean hasFailed = failedMarker(file).isFile();
                boolean hasRetry = retryMarker(file).isFile();

                String persistedLegacyId = "";
                if (hasBuffered) {
                    String raw = readMarkerLine(bufferedMarker(file));
                    if (raw.matches("[0-9a-f]{32,64}")) persistedLegacyId = raw;
                }
                if (persistedLegacyId.isEmpty() && hasConflict) {
                    String raw = readMarkerLine(conflictMarker(file));
                    if (raw.matches("[0-9a-f]{32,64}")) persistedLegacyId = raw;
                }

                boolean isLegacyCandidate = hasBuffered || hasConflict || hasSent || hasFailed || hasRetry;
                if (persistedLegacyId.isEmpty() && isLegacyCandidate) {
                    persistedLegacyId = legacyBundleIdFor(file, deviceKey, date);
                }

                if (!persistedLegacyId.isEmpty() && !persistedLegacyId.equals(canonicalId)) {
                    meta.put("legacy_bundle_id", persistedLegacyId);
                    meta.put("legacy_probed", false);
                    meta.put("migrated_from_legacy", false);
                    meta.put("had_legacy_sent", hasSent);
                } else {
                    meta.put("legacy_bundle_id", "");
                    meta.put("legacy_probed", true);
                    meta.put("migrated_from_legacy", false);
                    meta.put("had_legacy_sent", false);
                }

                meta.put("state", hasBuffered && persistedLegacyId.equals(canonicalId) ? "BUFFERED" : "QUEUED");
                writeMetaAtomic(file, meta);
                return meta;
            } catch (Throwable ignored) {
                return null;
            }
        }
    }

    private static void transitionLegacyOnce(File file, JSONObject meta, String reason) {
        synchronized (FILE_LOCK) {
            try {
                meta.put("legacy_probed", true);
                meta.put("migrated_from_legacy", true);
                meta.put("state", "QUEUED");
                meta.put("attempts", 0);
                meta.put("next_due_at", 0L);
                meta.put("last_error", safeText(reason, 60));
                writeMetaAtomic(file, meta);
                bufferedMarker(file).delete();
                conflictMarker(file).delete();
                failedMarker(file).delete();
                sentMarker(file).delete();
                retryMarker(file).delete();
            } catch (Throwable ignored) { }
        }
    }

    private static void markInvalidMeta(File file, JSONObject meta, String reason) {
        synchronized (FILE_LOCK) {
            try {
                meta.put("state", "INVALID");
                meta.put("last_error", safeText(reason, 60));
                meta.put("file_length", file.length());
                meta.put("file_mtime", file.lastModified());
                writeMetaAtomic(file, meta);
                markFailed(file, reason);
            } catch (Throwable ignored) { }
        }
    }

    private static void markBlockedMeta(File file, JSONObject meta, String reason) {
        synchronized (FILE_LOCK) {
            try {
                meta.put("state", "BLOCKED");
                meta.put("last_error", safeText(reason, 60));
                writeMetaAtomic(file, meta);
            } catch (Throwable ignored) { }
        }
    }

    static boolean splitOversizedSegmentIfNeeded(File file, String deviceKey, String date, long nowMs) {
        synchronized (FILE_LOCK) {
            if (!file.isFile()) return false;
            List<String> lines = new ArrayList<>();
            long totalBytes = 0L;
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    new JSONObject(line); // Validate JSON integrity before splitting
                    lines.add(line);
                    totalBytes += line.getBytes(StandardCharsets.UTF_8).length + 1L;
                }
            } catch (Throwable invalid) {
                // Invalid JSONL: never drop lines, leave intact for repair/Bluetooth export.
                return false;
            }
            if (lines.size() <= MAX_UPLOAD_EVENTS && totalBytes <= 140_000L) {
                return false;
            }
            if (lines.size() <= 1) {
                return false;
            }

            // Deterministically partition into <= MAX_SEGMENT_EVENTS and <= MAX_SEGMENT_BYTES chunks.
            String baseName = file.getName().substring(0, file.getName().length() - FILE_SUFFIX.length());
            File dir = file.getParentFile();
            List<File> createdParts = new ArrayList<>();
            int idx = 0;
            int partNum = 0;
            while (idx < lines.size()) {
                List<String> chunk = new ArrayList<>();
                long chunkBytes = 0L;
                while (idx < lines.size() && chunk.size() < MAX_SEGMENT_EVENTS) {
                    String candidate = lines.get(idx);
                    long cBytes = candidate.getBytes(StandardCharsets.UTF_8).length + 1L;
                    if (!chunk.isEmpty() && chunkBytes + cBytes > MAX_SEGMENT_BYTES) break;
                    chunk.add(candidate);
                    chunkBytes += cBytes;
                    idx++;
                }
                File partFile = new File(dir, String.format(Locale.US, "%s-sp%03d%s", baseName, partNum, FILE_SUFFIX));
                File tmpPart = new File(dir, partFile.getName() + ".tmp");
                try {
                    try (FileOutputStream fos = new FileOutputStream(tmpPart, false);
                         BufferedWriter w = new BufferedWriter(new OutputStreamWriter(fos, StandardCharsets.UTF_8))) {
                        for (String l : chunk) {
                            w.write(l);
                            w.write('\n');
                        }
                        w.flush();
                        fos.getFD().sync();
                    }
                    if (partFile.exists()) partFile.delete();
                    if (!tmpPart.renameTo(partFile)) {
                        tmpPart.delete();
                        return false;
                    }
                    closeForUpload(partFile);
                    reconcileSegmentMeta(partFile, deviceKey, date, nowMs);
                    createdParts.add(partFile);
                } catch (Throwable err) {
                    tmpPart.delete();
                    return false;
                }
                partNum++;
            }

            // Verify all child parts exist and preserve exact total line count before removing parent.
            int verifiedLines = 0;
            for (File part : createdParts) {
                if (!part.isFile() || part.length() <= 0L) return false;
                try (BufferedReader r = new BufferedReader(
                        new InputStreamReader(new FileInputStream(part), StandardCharsets.UTF_8))) {
                    while (r.readLine() != null) verifiedLines++;
                } catch (Throwable err) {
                    return false;
                }
            }
            if (verifiedLines != lines.size()) return false;

            // All child parts durably sealed and verified -> clean up parent safely.
            if (file.delete() || !file.exists()) {
                SEGMENT_COUNTS.remove(file.getAbsolutePath());
                clearRetry(file);
                closedMarker(file).delete();
                bufferedMarker(file).delete();
                conflictMarker(file).delete();
                failedMarker(file).delete();
                sentMarker(file).delete();
                receiptEnvelopeMarker(file).delete();
                metaMarker(file).delete();
                return true;
            }
            return false;
        }
    }

    static long findEarliestDueDelayMs(File dir, String deviceKey, long nowMs, boolean clockTrusted) {
        File[] files = dir.listFiles((d, name) ->
                name.startsWith(FILE_PREFIX) && name.endsWith(FILE_SUFFIX));
        if (files == null || files.length == 0) return Long.MAX_VALUE;
        String normDk = deviceKey == null ? "" : deviceKey.toLowerCase(Locale.US);
        long earliest = Long.MAX_VALUE;
        for (File file : files) {
            String date = dateFromFile(file);
            if (date.isEmpty()) continue;
            if (!isUploadDue(normDk, file, nowMs, clockTrusted)) continue;
            JSONObject meta = readMeta(file);
            if (meta != null) {
                String st = meta.optString("state", "QUEUED");
                if ("INVALID".equals(st) || "BLOCKED".equals(st)) continue;
                long due = meta.optLong("next_due_at", 0L);
                long delta = Math.max(0L, due - nowMs);
                if (delta < earliest) earliest = delta;
            } else {
                return 0L;
            }
        }
        return earliest;
    }

    private static void scheduleNextQueuedFile(
            Context context, File[] files, File completed, String deviceKey) {
        Long trustedNow = TrustedServerClock.trustedTimeMs(context);
        if (trustedNow == null) return;
        for (File candidate : files) {
            if (!candidate.equals(completed)
                    && !sentMarker(candidate).exists()
                    && isUploadDue(deviceKey, candidate, trustedNow)) {
                // Keep server's existing 30-second device throttle intact.
                scheduleDeferredDrain(context, 45_000L);
                return;
            }
        }
    }

    private static File bufferedMarker(File file) {
        return new File(file.getParentFile(), file.getName() + ".buffered");
    }

    private static File receiptEnvelopeMarker(File file) {
        return new File(file.getParentFile(), file.getName() + ".receipt-v2");
    }

    private static File conflictMarker(File file) {
        return new File(file.getParentFile(), file.getName() + ".conflict");
    }

    private static File failedMarker(File file) {
        return new File(file.getParentFile(), file.getName() + ".failed");
    }

    private static void markBuffered(File file, String bundleId) {
        synchronized (FILE_LOCK) {
            try (BufferedWriter writer = new BufferedWriter(new FileWriter(bufferedMarker(file), false))) {
                writer.write(bundleId);
            } catch (Throwable ignored) { }
        }
    }

    private static void markConflict(File file, String bundleId) {
        synchronized (FILE_LOCK) {
            try (BufferedWriter writer = new BufferedWriter(new FileWriter(conflictMarker(file), false))) {
                writer.write(bundleId == null ? "" : bundleId);
            } catch (Throwable ignored) { }
        }
    }

    private static void markFailed(File file, String reason) {
        synchronized (FILE_LOCK) {
            try (BufferedWriter writer = new BufferedWriter(new FileWriter(failedMarker(file), false))) {
                writer.write(file.length() + ":" + file.lastModified() + ":" + (reason == null ? "FAILED" : reason));
            } catch (Throwable ignored) { }
        }
    }

    private static boolean shouldSkipFailed(File file, boolean manual) {
        File marker = failedMarker(file);
        if (!marker.exists()) return false;
        if (manual) {
            marker.delete();
            return false;
        }
        String currentSig = file.length() + ":" + file.lastModified() + ":";
        try (BufferedReader reader = new BufferedReader(new FileReader(marker))) {
            String stored = reader.readLine();
            if (stored != null && stored.startsWith(currentSig)) {
                return true;
            }
        } catch (Throwable ignored) { }
        // File changed/repaired since failure; clear stale .failed marker so it can retry.
        marker.delete();
        return false;
    }

    static ReceiptResult checkDriveArchiveReceipt(
            File file, String deviceKey, String explicitBundleId, String contentSha256) {
        HttpURLConnection connection = null;
        try {
            String bundleId = explicitBundleId;
            if (bundleId == null || bundleId.isEmpty()) {
                bundleId = readMarkerLine(bufferedMarker(file));
            }
            if (bundleId == null || !bundleId.matches("[0-9a-f]{32}|[0-9a-f]{64}")) {
                return new ReceiptResult(RECEIPT_MISSING, 404, "NOT_FOUND", "");
            }
            String url = apiBaseUrl + "/status?device_key=" + deviceKey.toLowerCase(Locale.US)
                    + "&bundle_id=" + bundleId;
            if (contentSha256 != null && contentSha256.matches("[0-9a-f]{64}")) {
                url += "&content_sha256=" + contentSha256;
            }
            connection = (HttpURLConnection) new URL(url).openConnection();
            connection.setConnectTimeout(6000);
            connection.setReadTimeout(9000);
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("x-supra-launcher-log-version", "2");
            int code = connection.getResponseCode();
            if (code == 404 || code == 409 || code == 503 || code >= 500) {
                return parseReceiptResult(code, "");
            }
            if (code != 200) return new ReceiptResult(UPLOAD_FAILED, code, "", "");
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(connection.getInputStream(), StandardCharsets.UTF_8))) {
                StringBuilder raw = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null && raw.length() < 4096) raw.append(line);
                return parseReceiptV2Result(code, raw.toString(), bundleId, contentSha256);
            }
        } catch (java.io.IOException ignored) {
            return new ReceiptResult(UPLOAD_TRANSPORT_ERROR, 0, "", "");
        } catch (Throwable ignored) {
            return new ReceiptResult(UPLOAD_FAILED, 0, "", "");
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    private static void deleteAfterArchiveReceipt(File file) {
        // Write local receipt before deletion so interruption cannot
        // accidentally cause a second full upload.
        synchronized (FILE_LOCK) {
            markSent(file);
            if (file.delete() || !file.exists()) {
                SEGMENT_COUNTS.remove(file.getAbsolutePath());
                clearRetry(file);
                closedMarker(file).delete();
                bufferedMarker(file).delete();
                conflictMarker(file).delete();
                failedMarker(file).delete();
                metaMarker(file).delete();
                receiptEnvelopeMarker(file).delete();
                sentMarker(file).delete();
            }
        }
    }

    static boolean isUploadDue(String deviceKey, File file, long nowMs) {
        return isUploadDue(deviceKey, file, nowMs, true);
    }

    static boolean isUploadDue(String deviceKey, File file, long nowMs, boolean clockTrusted) {
        String date = dateFromFile(file);
        if (date.isEmpty()) return false;
        // If clock is untrusted, any sealed/migrating segment is eligible to drain when transport allows.
        if (!clockTrusted) {
            if (closedMarker(file).exists() || metaMarker(file).exists()
                    || bufferedMarker(file).exists() || conflictMarker(file).exists()
                    || sentMarker(file).exists() || failedMarker(file).exists()) {
                return true;
            }
        }
        Calendar calendar = Calendar.getInstance(VN_TZ);
        calendar.setTimeInMillis(nowMs);
        String today = dateKey(calendar.getTime());
        int comparison = date.compareTo(today);
        // Past backlog OR future-dated files written under a skewed wall clock are immediately due.
        if (comparison != 0) return true;
        // Never send an unfinished segment early, even on Launcher relaunch.
        String filename = file.getName();
        if (filename.contains("-late")) return false; // Legacy late logs: tomorrow.
        int base = (filename.contains("-s1230") || filename.contains("-s1330")) ? WINDOW_1_START_MIN : WINDOW_2_START_MIN;
        int nowMinute = calendar.get(Calendar.HOUR_OF_DAY) * 60 + calendar.get(Calendar.MINUTE);
        return nowMinute >= slotMinute(deviceKey, today, base);
    }

    private static String uploadWindow(String deviceKey, String date, String suffix) {
        int base = ("s1230".equals(suffix) || "s1330".equals(suffix)) ? WINDOW_1_START_MIN : WINDOW_2_START_MIN;
        int minute = slotMinute(deviceKey, date, base);
        return String.format(Locale.US, "%02d:%02d Asia/Ho_Chi_Minh",
                minute / 60, minute % 60);
    }

    private static boolean networkUsable(Context context) {
        try {
            ConnectivityManager cm =
                    (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return false;
            Network network = cm.getActiveNetwork();
            NetworkCapabilities caps =
                    network == null ? null : cm.getNetworkCapabilities(network);
            return caps != null
                    && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean retryDue(File file) {
        File retry = retryMarker(file);
        if (!retry.isFile()) return true;
        try (BufferedReader reader = new BufferedReader(new FileReader(retry))) {
            String raw = reader.readLine();
            if (raw == null) return true;
            String[] parts = raw.trim().split(",");
            if (parts.length != 2) return true;
            long next = Long.parseLong(parts[1]);
            return System.currentTimeMillis() >= next;
        } catch (Throwable ignored) {
            return true;
        }
    }

    private static void scheduleRetry(File file) {
        File retry = retryMarker(file);
        int attempt = 0;
        if (retry.isFile()) {
            try (BufferedReader reader = new BufferedReader(new FileReader(retry))) {
                String raw = reader.readLine();
                if (raw != null) {
                    String[] parts = raw.trim().split(",");
                    if (parts.length > 0) attempt = Integer.parseInt(parts[0]);
                }
            } catch (Throwable ignored) { }
        }
        int index = Math.min(Math.max(0, attempt), RETRY_DELAYS_MS.length - 1);
        long next = System.currentTimeMillis() + RETRY_DELAYS_MS[index];
        int nextAttempt = Math.min(attempt + 1, RETRY_DELAYS_MS.length - 1);
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(retry, false))) {
            writer.write(nextAttempt + "," + next);
        } catch (Throwable ignored) { }
    }

    private static void clearRetry(File file) {
        try { retryMarker(file).delete(); } catch (Throwable ignored) { }
    }

    private static void markSent(File file) {
        try (BufferedWriter writer =
                     new BufferedWriter(new FileWriter(sentMarker(file), false))) {
            writer.write(isoNow());
        } catch (Throwable ignored) { }
    }

    private static File sentMarker(File file) {
        return new File(file.getParentFile(), file.getName() + ".sent");
    }

    private static File retryMarker(File file) {
        return new File(file.getParentFile(), file.getName() + ".retry");
    }

    private static File closedMarker(File file) {
        return new File(file.getParentFile(), file.getName() + ".closed");
    }

    private static void closeForUpload(File file) {
        if (file.getName().contains("-late")) return;
        if (closedMarker(file).exists()) return;
        try (BufferedWriter writer =
                     new BufferedWriter(new FileWriter(closedMarker(file), false))) {
            writer.write(isoNow());
        } catch (Throwable ignored) { }
    }

    private static String dateFromFile(File file) {
        String name = file.getName();
        if (!name.startsWith(FILE_PREFIX) || name.length() < FILE_PREFIX.length() + 10) {
            return "";
        }
        String date = name.substring(FILE_PREFIX.length(), FILE_PREFIX.length() + 10);
        return date.matches("\\d{4}-\\d{2}-\\d{2}") ? date : "";
    }

    private static void cleanupOldFiles(Context context) {
        File[] files = logDir(context).listFiles();
        if (files == null) return;
        final long staleMarkerCutoff = System.currentTimeMillis() - 7L * 24L * 60L * 60L * 1000L;
        for (File file : files) {
            try {
                String name = file.getName();
                if (name.endsWith(".tmp")) {
                    if (file.lastModified() < System.currentTimeMillis() - 60_000L) {
                        file.delete();
                    }
                    continue;
                }
                if (name.startsWith(FILE_PREFIX) && name.endsWith(FILE_SUFFIX)) {
                    // Never trust legacy .sent blindly or delete unverified JSONL here.
                    // The queue reconciler verifies exact GET /status before any deletion.
                    continue;
                }
                if ((name.endsWith(".retry") || name.endsWith(".closed")
                        || name.endsWith(".buffered") || name.endsWith(".sent")
                        || name.endsWith(".conflict") || name.endsWith(".failed")
                        || name.endsWith(".meta"))
                        && file.lastModified() < staleMarkerCutoff) {
                    String suffix = name.substring(name.lastIndexOf('.'));
                    File parentLog = new File(file.getParentFile(),
                            name.substring(0, name.length() - suffix.length()));
                    if (!parentLog.exists()) file.delete();
                }
                // NEVER auto-delete an unsent JSONL because it is old.
                // If Drive is unavailable, data must survive until confirmed.
            } catch (Throwable ignored) { }
        }
    }

    private static File logDir(Context context) {
        File dir = new File(context.getFilesDir(), LOG_DIR);
        if (!dir.exists()) dir.mkdirs();
        return dir;
    }

    private static SharedPreferences diagPrefs(Context context) {
        return context == null ? null : context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static int diagInt(Context context, String key) {
        SharedPreferences prefs = diagPrefs(context);
        return prefs == null ? 0 : prefs.getInt(key, 0);
    }

    private static void scheduleJob(Context context) {
        try {
            JobScheduler scheduler = (JobScheduler) context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if (scheduler == null) return;
            JobInfo existing = scheduler.getPendingJob(JOB_ID);
            if (!isDt50()) {
                if (existing != null) scheduler.cancel(JOB_ID);
                return;
            }
            // Replace the legacy 15-minute periodic sampling with a DT50-only
            // 3-hour JobScheduler sample; Android can defer this to save power.
            if (existing != null && existing.getIntervalMillis() == JOB_INTERVAL_MS) return;
            if (existing != null) scheduler.cancel(JOB_ID);
            scheduler.schedule(new JobInfo.Builder(JOB_ID,
                    new ComponentName(context, LauncherDiagnosticJobService.class))
                    .setPeriodic(JOB_INTERVAL_MS)
                    .setPersisted(true)
                    .build());
        } catch (Throwable ignored) { }
    }

    private static void installCrashHandler(Context context) {
        final Thread.UncaughtExceptionHandler previous =
                Thread.getDefaultUncaughtExceptionHandler();
        if (previous instanceof LauncherCrashHandler) return;
        Thread.setDefaultUncaughtExceptionHandler(
                new LauncherCrashHandler(context.getApplicationContext(), previous));
    }

    private static final class LauncherCrashHandler
            implements Thread.UncaughtExceptionHandler {
        private final Context context;
        private final Thread.UncaughtExceptionHandler previous;

        LauncherCrashHandler(Context context, Thread.UncaughtExceptionHandler previous) {
            this.context = context;
            this.previous = previous;
        }

        @Override public void uncaughtException(Thread thread, Throwable throwable) {
            try {
                JSONObject data = new JSONObject();
                data.put("thread", safeText(thread == null ? "" : thread.getName(), 80));
                data.put("exception_class",
                        throwable == null ? "" : throwable.getClass().getName());
                JSONArray frames = new JSONArray();
                if (throwable != null) {
                    StackTraceElement[] stack = throwable.getStackTrace();
                    for (int i = 0; i < Math.min(stack.length, 40); i++) {
                        StackTraceElement frame = stack[i];
                        JSONObject row = new JSONObject();
                        row.put("class", safeText(frame.getClassName(), 160));
                        row.put("method", safeText(frame.getMethodName(), 120));
                        row.put("file", safeText(frame.getFileName(), 120));
                        row.put("line", frame.getLineNumber());
                        frames.put(row);
                    }
                }
                data.put("stack", frames);
                appendEventSync(context, "uncaught_crash", data, true);
            } catch (Throwable ignored) { }

            if (previous != null) {
                previous.uncaughtException(thread, throwable);
            }
        }
    }

    private static String vietnamDateKey() {
        SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd", Locale.US);
        format.setTimeZone(VN_TZ);
        return format.format(new Date());
    }

    private static String isoAt(long epochMs) {
        SimpleDateFormat format =
                new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(new Date(epochMs));
    }

    private static String isoNow() {
        return isoAt(System.currentTimeMillis());
    }

    private static String sha256Hex(String input) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] bytes = digest.digest(input.getBytes(StandardCharsets.UTF_8));
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            out.append(String.format(Locale.US, "%02x", value & 0xff));
        }
        return out.toString();
    }

    private static String safeText(Object value, int max) {
        if (value == null) return "";
        String text = String.valueOf(value)
                .replace('\r', ' ')
                .replace('\n', ' ')
                .replace('\t', ' ')
                .trim();
        if (text.length() > max) return text.substring(0, max);
        return text;
    }
}
