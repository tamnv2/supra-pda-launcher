package vn.supra.pdalauncher;

import android.Manifest;
import android.app.admin.DevicePolicyManager;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import android.os.Build;
import android.os.SystemClock;
import android.os.UserManager;

import androidx.core.content.FileProvider;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Owner A1: Authenticated offline Bluetooth diagnostic export.
 * Creates a bounded (<=5 min), monotonic, boot- and process-bound temporary lease
 * that lifts ONLY our own Bluetooth restriction while keeping all other policies intact.
 * Exports only re-scrubbed diagnostic logs via narrow FileProvider cache URI and never
 * deletes local source logs or counts Bluetooth export as Drive success.
 */
final class BluetoothDiagnosticExport {
    static final long MAX_LEASE_MS = 5L * 60L * 1000L;
    static final String EXPORT_CACHE_SUBDIR = "bt_diag_export";
    private static final String PREF = "bt_diag_export_lease_v1";
    private static final String KEY_ACTIVE = "active";
    private static final String KEY_LEASE_ID = "lease_id";
    private static final String KEY_STARTED = "started_elapsed";
    private static final String KEY_EXPIRES = "expires_elapsed";
    private static final String KEY_BOOT = "boot_count";
    private static final String KEY_PROCESS = "process_token";
    private static final String KEY_DEVICE = "device_key";
    private static final String KEY_ARTIFACT = "artifact_path";
    private static final String KEY_URI = "uri_string";

    private static final Object LOCK = new Object();

    static final class LeaseState {
        final boolean active;
        final String leaseId;
        final long startedElapsed;
        final long expiresElapsed;
        final int bootCount;
        final String processToken;
        final String deviceKey;
        final String artifactPath;
        final String uriString;

        LeaseState(boolean active, String leaseId, long startedElapsed, long expiresElapsed,
                   int bootCount, String processToken, String deviceKey,
                   String artifactPath, String uriString) {
            this.active = active;
            this.leaseId = leaseId == null ? "" : leaseId;
            this.startedElapsed = startedElapsed;
            this.expiresElapsed = expiresElapsed;
            this.bootCount = bootCount;
            this.processToken = processToken == null ? "" : processToken;
            this.deviceKey = deviceKey == null ? "" : deviceKey;
            this.artifactPath = artifactPath == null ? "" : artifactPath;
            this.uriString = uriString == null ? "" : uriString;
        }
    }

    static final class ExportLaunchResult {
        final boolean ok;
        final String leaseId;
        final Intent bluetoothIntent;
        final String errorMessage;
        final int exportedLogCount;

        ExportLaunchResult(boolean ok, String leaseId, Intent bluetoothIntent,
                           String errorMessage, int exportedLogCount) {
            this.ok = ok;
            this.leaseId = leaseId == null ? "" : leaseId;
            this.bluetoothIntent = bluetoothIntent;
            this.errorMessage = errorMessage == null ? "" : errorMessage;
            this.exportedLogCount = exportedLogCount;
        }
    }

    private BluetoothDiagnosticExport() {}

    /** Pure monotonic + boot + process + auth + revocation validity check. Fails closed. */
    static boolean isLeaseValid(
            LeaseState lease,
            long nowElapsed,
            int currentBoot,
            String currentProcess,
            String currentDevice,
            boolean adminAuthorized,
            boolean securityRevoked,
            boolean maintenanceLocked) {
        if (lease == null || !lease.active) return false;
        if (!adminAuthorized || securityRevoked || maintenanceLocked) return false;
        if (lease.leaseId.isEmpty()) return false;
        if (currentBoot < 0 || lease.bootCount != currentBoot) return false;
        if (currentProcess == null || !currentProcess.equals(lease.processToken)) return false;
        if (currentDevice != null && !currentDevice.isEmpty() && !currentDevice.equals(lease.deviceKey)) {
            return false;
        }
        if (lease.expiresElapsed <= lease.startedElapsed) return false;
        if (lease.expiresElapsed - lease.startedElapsed > MAX_LEASE_MS) return false;
        return nowElapsed >= lease.startedElapsed && nowElapsed < lease.expiresElapsed;
    }

    private static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences(PREF, Context.MODE_PRIVATE);
    }

    private static File exportCacheDir(Context c) {
        File dir = new File(c.getApplicationContext().getCacheDir(), EXPORT_CACHE_SUBDIR);
        if (!dir.exists()) dir.mkdirs();
        return dir;
    }

    private static LeaseState loadLeaseLocked(SharedPreferences p) {
        return new LeaseState(
                p.getBoolean(KEY_ACTIVE, false),
                p.getString(KEY_LEASE_ID, ""),
                p.getLong(KEY_STARTED, 0L),
                p.getLong(KEY_EXPIRES, 0L),
                p.getInt(KEY_BOOT, -1),
                p.getString(KEY_PROCESS, ""),
                p.getString(KEY_DEVICE, ""),
                p.getString(KEY_ARTIFACT, ""),
                p.getString(KEY_URI, "")
        );
    }

    /**
     * Checked by {@link DeviceSettingsEnforcer} on every enforce cycle.
     * Automatically cleans up and fails closed if expired, rebooted, logged out, or revoked.
     */
    static boolean isBluetoothTemporarilyPermitted(Context c) {
        if (c == null) return false;
        Context app = c.getApplicationContext();
        boolean valid;
        boolean hadActive;
        synchronized (LOCK) {
            SharedPreferences p = prefs(app);
            LeaseState lease = loadLeaseLocked(p);
            hadActive = lease.active;
            valid = isLeaseValid(
                    lease,
                    SystemClock.elapsedRealtime(),
                    MaintenanceLease.currentBootCount(app),
                    MaintenanceLease.processToken(),
                    Prefs.getRegistryDeviceKey(app),
                    Prefs.isAdminSession(app),
                    OfflineSessionJournal.revoked(app),
                    OfflineSessionJournal.maintenanceLocked(app));
        }
        if (hadActive && !valid) {
            revokeAndCleanup(app, "expired_or_invalid");
            return false;
        }
        return valid;
    }

    static long remainingLeaseMs(Context c) {
        if (c == null) return 0L;
        synchronized (LOCK) {
            LeaseState lease = loadLeaseLocked(prefs(c));
            if (!lease.active) return 0L;
            return Math.max(0L, lease.expiresElapsed - SystemClock.elapsedRealtime());
        }
    }

    /**
     * Pure redacted ZIP builder for unit testing and offline export.
     * Re-scrubs every line (even invalid JSONL) and never deletes or modifies source logs.
     * Returns number of log files included.
     */
    static int buildRedactedExportZip(
            File logDir,
            File outputZip,
            String deviceKey,
            String versionName,
            int versionCode,
            long nowMs) throws Exception {
        File[] files = logDir == null ? null : logDir.listFiles((d, name) ->
                name.startsWith("launcher-log-") && name.endsWith(".jsonl"));
        if (files != null) {
            Arrays.sort(files, Comparator.comparing(File::getName));
        }

        File parent = outputZip.getParentFile();
        if (parent != null && !parent.exists()) parent.mkdirs();

        JSONArray fileMetaList = new JSONArray();
        int included = 0;

        try (FileOutputStream fos = new FileOutputStream(outputZip, false);
             ZipOutputStream zos = new ZipOutputStream(fos, StandardCharsets.UTF_8)) {
            if (files != null) {
                for (File f : files) {
                    if (!f.isFile()) continue;
                    JSONObject entryMeta = new JSONObject();
                    entryMeta.put("name", f.getName());
                    entryMeta.put("bytes", f.length());
                    JSONObject storedMeta = LauncherDiagnostics.readMeta(f);
                    if (storedMeta != null) {
                        entryMeta.put("state", storedMeta.optString("state", "QUEUED"));
                        entryMeta.put("attempts", storedMeta.optInt("attempts", 0));
                        entryMeta.put("last_error", storedMeta.optString("last_error", ""));
                        entryMeta.put("migrated_from_legacy", storedMeta.optBoolean("migrated_from_legacy", false));
                    } else {
                        entryMeta.put("state", "UNSEALED_OR_LEGACY");
                    }
                    fileMetaList.put(entryMeta);

                    ZipEntry ze = new ZipEntry("logs/" + f.getName());
                    zos.putNextEntry(ze);
                    try (BufferedReader reader = new BufferedReader(
                            new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8))) {
                        String line;
                        while ((line = reader.readLine()) != null) {
                            String safeLine;
                            try {
                                JSONObject parsed = new JSONObject(line);
                                safeLine = LauncherDiagnostics.sanitizeEventLine(parsed).toString();
                            } catch (Throwable invalidJson) {
                                // Preserve invalid line for diagnosis while still scrubbing all secrets/identifiers.
                                safeLine = LauncherDiagnostics.scrubLogString(line);
                            }
                            zos.write(safeLine.getBytes(StandardCharsets.UTF_8));
                            zos.write('\n');
                        }
                    }
                    zos.closeEntry();
                    included++;
                }
            }

            JSONObject manifest = new JSONObject();
            manifest.put("schema", "supra-launcher-bt-export-v1");
            SimpleDateFormat iso = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US);
            iso.setTimeZone(TimeZone.getTimeZone("UTC"));
            manifest.put("exported_at", iso.format(new Date(nowMs)));
            manifest.put("device_key_prefix", (deviceKey != null && deviceKey.length() >= 8)
                    ? deviceKey.substring(0, 8).toLowerCase(Locale.US) : "unknown");
            manifest.put("version_name", versionName == null ? "" : versionName);
            manifest.put("version_code", versionCode);
            manifest.put("export_channel", "bluetooth_offline");
            manifest.put("drive_archived", false);
            manifest.put("file_count", included);
            manifest.put("files", fileMetaList);

            ZipEntry me = new ZipEntry("manifest.json");
            zos.putNextEntry(me);
            zos.write(manifest.toString(2).getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
            zos.finish();
            fos.getFD().sync();
        }
        return included;
    }

    /**
     * Prepare redacted diagnostic ZIP, acquire bounded temporary Bluetooth lease,
     * lift ONLY our own Bluetooth DPM restriction if Owner, and build an explicit
     * Bluetooth OPP Intent (never falling back to other sharing apps).
     */
    static ExportLaunchResult beginAuthenticatedExport(Context c) {
        Context app = c.getApplicationContext();
        if (!Prefs.isAdminSession(app) || OfflineSessionJournal.revoked(app)
                || OfflineSessionJournal.maintenanceLocked(app)) {
            return new ExportLaunchResult(false, "", null,
                    "Cần xác thực quản trị hợp lệ trước khi xuất log qua Bluetooth.", 0);
        }

        PackageManager pm = app.getPackageManager();
        if (pm == null || !pm.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH)) {
            return new ExportLaunchResult(false, "", null,
                    "Thiết bị không hỗ trợ phần cứng Bluetooth.", 0);
        }
        if (Build.VERSION.SDK_INT >= 31
                && app.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) {
            return new ExportLaunchResult(false, "", null,
                    "Thiếu quyền BLUETOOTH_CONNECT trên Android 12+.", 0);
        }

        // Clean any prior stale export artifacts before creating a new snapshot.
        cleanupExportCache(app);

        String leaseId = UUID.randomUUID().toString();
        SimpleDateFormat stampFmt = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US);
        stampFmt.setTimeZone(TimeZone.getTimeZone("Asia/Ho_Chi_Minh"));
        String zipName = "supra-diag-" + stampFmt.format(new Date()) + ".zip";
        File zipFile = new File(exportCacheDir(app), zipName);

        int count;
        try {
            File logDir = new File(app.getFilesDir(), "launcher_diagnostics");
            count = buildRedactedExportZip(
                    logDir,
                    zipFile,
                    Prefs.getRegistryDeviceKey(app),
                    BuildConfig.VERSION_NAME,
                    BuildConfig.VERSION_CODE,
                    System.currentTimeMillis());
        } catch (Exception e) {
            zipFile.delete();
            LauncherDiagnostics.recordOperationalEvent(app, "bt_export", "zip_build_failed");
            return new ExportLaunchResult(false, "", null,
                    "Không tạo được gói log chẩn đoán tạm thời.", 0);
        }

        if (count == 0) {
            zipFile.delete();
            return new ExportLaunchResult(false, "", null,
                    "Không có tệp log nào trên máy để xuất qua Bluetooth.", 0);
        }

        Uri contentUri;
        try {
            contentUri = FileProvider.getUriForFile(
                    app, BuildConfig.APPLICATION_ID + ".fileprovider", zipFile);
        } catch (Exception e) {
            zipFile.delete();
            LauncherDiagnostics.recordOperationalEvent(app, "bt_export", "fileprovider_uri_failed");
            return new ExportLaunchResult(false, "", null,
                    "Không tạo được URI chia sẻ an toàn cho tệp log.", 0);
        }

        // Build strict Bluetooth-only OPP Intent; never fall back to arbitrary sharing apps.
        Intent btIntent = buildBluetoothOppIntent(pm, contentUri);
        if (btIntent == null) {
            zipFile.delete();
            LauncherDiagnostics.recordOperationalEvent(app, "bt_export", "opp_handler_missing");
            return new ExportLaunchResult(false, "", null,
                    "Thiết bị không có dịch vụ gửi tệp qua Bluetooth (OPP).", 0);
        }

        long nowElapsed = SystemClock.elapsedRealtime();
        long expiresElapsed = nowElapsed + MAX_LEASE_MS;
        synchronized (LOCK) {
            prefs(app).edit()
                    .putBoolean(KEY_ACTIVE, true)
                    .putString(KEY_LEASE_ID, leaseId)
                    .putLong(KEY_STARTED, nowElapsed)
                    .putLong(KEY_EXPIRES, expiresElapsed)
                    .putInt(KEY_BOOT, MaintenanceLease.currentBootCount(app))
                    .putString(KEY_PROCESS, MaintenanceLease.processToken())
                    .putString(KEY_DEVICE, Prefs.getRegistryDeviceKey(app))
                    .putString(KEY_ARTIFACT, zipFile.getAbsolutePath())
                    .putString(KEY_URI, contentUri.toString())
                    .commit();
        }

        // Lift ONLY our own Bluetooth restriction while lease is valid (keep all other policies intact).
        liftOwnBluetoothRestrictionForLease(app);

        // Best-effort check if Bluetooth adapter is available & enabled on Android < 33.
        try {
            BluetoothManager bm = (BluetoothManager) app.getSystemService(Context.BLUETOOTH_SERVICE);
            BluetoothAdapter adapter = bm != null ? bm.getAdapter() : BluetoothAdapter.getDefaultAdapter();
            if (adapter == null) {
                revokeAndCleanup(app, "adapter_null");
                return new ExportLaunchResult(false, "", null,
                        "Không tìm thấy bộ điều hợp Bluetooth trên thiết bị.", 0);
            }
            if (!adapter.isEnabled() && Build.VERSION.SDK_INT < 33) {
                //noinspection deprecation
                adapter.enable();
            }
        } catch (RuntimeException ignored) {
            // OEM/SDK may require user confirmation inside Bluetooth OPP picker.
        }

        LauncherDiagnostics.recordOperationalEvent(app, "bt_export", "lease_started");
        return new ExportLaunchResult(true, leaseId, btIntent, "", count);
    }

    static Intent buildBluetoothOppIntent(PackageManager pm, Uri contentUri) {
        Intent probe = new Intent(Intent.ACTION_SEND);
        probe.setType("application/zip");
        probe.putExtra(Intent.EXTRA_STREAM, contentUri);
        probe.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        List<ResolveInfo> handlers = pm.queryIntentActivities(probe, 0);
        if (handlers == null || handlers.isEmpty()) return null;

        ResolveInfo chosen = null;
        for (ResolveInfo info : handlers) {
            if (info == null || info.activityInfo == null) continue;
            String pkg = info.activityInfo.packageName;
            String cls = info.activityInfo.name;
            if (pkg == null) continue;
            String lowerPkg = pkg.toLowerCase(Locale.US);
            String lowerCls = cls == null ? "" : cls.toLowerCase(Locale.US);
            if ("com.android.bluetooth".equals(lowerPkg)
                    || "com.google.android.bluetooth".equals(lowerPkg)
                    || (lowerPkg.contains("bluetooth") && lowerCls.contains("opp"))) {
                chosen = info;
                break;
            }
        }
        if (chosen == null) return null;

        Intent send = new Intent(Intent.ACTION_SEND);
        send.setType("application/zip");
        send.putExtra(Intent.EXTRA_STREAM, contentUri);
        send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        send.setClassName(chosen.activityInfo.packageName, chosen.activityInfo.name);
        return send;
    }

    private static void liftOwnBluetoothRestrictionForLease(Context app) {
        if (!EnterprisePolicy.isOwner(app) || Build.VERSION.SDK_INT < 26) return;
        try {
            DevicePolicyManager dpm = (DevicePolicyManager) app.getSystemService(Context.DEVICE_POLICY_SERVICE);
            if (dpm != null) {
                dpm.clearUserRestriction(new ComponentName(app, LauncherAdminReceiver.class),
                        UserManager.DISALLOW_BLUETOOTH);
            }
        } catch (RuntimeException ignored) { }
    }

    /**
     * Cancel/finish/expire lease: revoke URI grant, delete temp ZIPs, clear lease,
     * and restore CURRENT DeviceSettingsEnforcer policy (never stale captured state).
     */
    static void revokeAndCleanup(Context c, String reason) {
        if (c == null) return;
        Context app = c.getApplicationContext();
        String uriStr;
        String artifactPath;
        boolean wasActive;
        synchronized (LOCK) {
            SharedPreferences p = prefs(app);
            wasActive = p.getBoolean(KEY_ACTIVE, false);
            uriStr = p.getString(KEY_URI, "");
            artifactPath = p.getString(KEY_ARTIFACT, "");
            p.edit().clear().commit();
        }
        if (uriStr != null && !uriStr.isEmpty()) {
            try {
                app.revokeUriPermission(Uri.parse(uriStr), Intent.FLAG_GRANT_READ_URI_PERMISSION);
            } catch (RuntimeException ignored) { }
        }
        if (artifactPath != null && !artifactPath.isEmpty()) {
            try { new File(artifactPath).delete(); } catch (RuntimeException ignored) { }
        }
        cleanupExportCache(app);
        if (wasActive) {
            LauncherDiagnostics.recordOperationalEvent(app, "bt_export",
                    "lease_ended_" + (reason == null ? "closed" : reason));
            // Restore CURRENT authoritative policy (not stale captured desired state).
            if (!"boot".equals(reason)) {
                try { DeviceSettingsEnforcer.enforce(app, "bt_export_end", true); }
                catch (RuntimeException ignored) { }
            }
        }
    }

    static void cleanupExportCache(Context c) {
        try {
            File dir = exportCacheDir(c);
            File[] files = dir.listFiles();
            if (files != null) {
                for (File f : files) {
                    try { f.delete(); } catch (RuntimeException ignored) { }
                }
            }
        } catch (RuntimeException ignored) { }
    }
}
