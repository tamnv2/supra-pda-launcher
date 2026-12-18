package vn.supra.pdalauncher;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.Settings;
import android.widget.Toast;

import androidx.core.content.FileProvider;

import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.lang.ref.WeakReference;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

final class UpdateManager {
    private static final String SERVICE_BASE = "https://inventory.supra.cc.cd";
    private static final String MANIFEST_URL = SERVICE_BASE + "/downloads/launcher/manifest";

    // 100 PDA checking once per hour is still very small traffic, while avoiding
    // the old six-hour delay before a mandatory update is noticed.
    private static final long AUTO_CHECK_INTERVAL_MS = 60L * 60L * 1000L;
    private static final long REQUIRED_RECHECK_INTERVAL_MS = 5L * 60L * 1000L;
    private static final long OPTIONAL_NOTICE_INTERVAL_MS=24L*60L*60L*1000L;
    private static WeakReference<AlertDialog> activeOptionalDialog=new WeakReference<>(null);

    private static final AtomicBoolean CHECK_IN_FLIGHT = new AtomicBoolean(false);
    private static final AtomicBoolean DOWNLOAD_IN_FLIGHT = new AtomicBoolean(false);
    private static WeakReference<AlertDialog> activeRequiredDialog =
            new WeakReference<>(null);
    private static String activeRequiredVersion = "";

    private UpdateManager() {}

    static void checkOnLaunch(final Activity activity) {
        if(OfflineSessionJournal.revoked(activity))return;
        if(OwnerMaintenance.handedOver(activity))return;
        if (Prefs.getRequiredUpdateCode(activity) > 0
                && Prefs.getRequiredUpdateCode(activity) <= BuildConfig.VERSION_CODE) {
            Prefs.clearRequiredUpdate(activity);
            dismissRequiredDialog();
        }

        boolean required = Prefs.isRequiredUpdate(activity, BuildConfig.VERSION_CODE);
        if (required) showCachedRequiredDialog(activity);

        long now = System.currentTimeMillis();
        long lastCheck = Prefs.getLastUpdateCheckAt(activity);
        long interval = required ? REQUIRED_RECHECK_INTERVAL_MS : AUTO_CHECK_INTERVAL_MS;
        if (lastCheck > 0L && now - lastCheck >= 0L && now - lastCheck < interval) return;

        if (!required && NightSyncPolicy.pause(activity)) return;
        checkInternal(activity, false);
    }

    static void check(final Activity activity, final boolean showUpToDate) {
        if(OfflineSessionJournal.revoked(activity))return;
        checkInternal(activity, showUpToDate);
    }

    private static void checkInternal(final Activity activity, final boolean showUpToDate) {
        if (!CHECK_IN_FLIGHT.compareAndSet(false, true)) {
            if (showUpToDate) {
                Toast.makeText(activity, "Đang kiểm tra cập nhật…", Toast.LENGTH_SHORT).show();
            }
            return;
        }

        if (showUpToDate) {
            Toast.makeText(activity, "Đang kiểm tra cập nhật…", Toast.LENGTH_SHORT).show();
        }
        LauncherDiagnostics.recordUpdateEvent(
                activity,
                showUpToDate ? "manual_check_started" : "auto_check_started",
                BuildConfig.VERSION_NAME);
        Prefs.markUpdateCheck(activity, System.currentTimeMillis());

        new Thread(() -> {
            HttpURLConnection connection = null;
            try {
                // The server resolves manufacturer/model from its own PDA Registry.
                // Never trust a model name supplied by an unauthenticated client.
                String deviceKey = Prefs.getRegistryDeviceKey(activity);
                String checkUrl = MANIFEST_URL;
                if (deviceKey != null && deviceKey.matches("[a-fA-F0-9]{64}")) {
                    checkUrl += "?device_key=" + deviceKey.toLowerCase(Locale.US);
                }
                long startedElapsed = android.os.SystemClock.elapsedRealtime();
                connection = (HttpURLConnection) new URL(checkUrl).openConnection();
                connection.setUseCaches(false);
                connection.setConnectTimeout(8000);
                connection.setReadTimeout(10000);
                connection.setRequestProperty("Accept", "application/json");
                connection.setRequestProperty(
                        "User-Agent", "SUPRA-PDA-Launcher/" + BuildConfig.VERSION_NAME);

                int code = connection.getResponseCode();
                if (code != 200) throw new IllegalStateException("Dịch vụ cập nhật HTTP " + code);

                BufferedReader reader =
                        new BufferedReader(new InputStreamReader(connection.getInputStream()));
                StringBuilder raw = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null && raw.length() < 32768) {
                    raw.append(line);
                }
                reader.close();

                JSONObject manifest = new JSONObject(raw.toString());
                String latestVersion = normalizeVersion(manifest.optString("version", ""));
                int latestVersionCode = manifest.optInt("version_code", 0);
                String sha256 = manifest.optString("sha256", "")
                        .trim().toLowerCase(Locale.US);
                String apkPath = manifest.optString("apk_path", "").trim();
                // Backend policy defaults omitted `required` to OPTIONAL.
                boolean required = manifest.optBoolean("required", false);
                String policyId = manifest.optString("policy_id", "foundation");

                if (latestVersion.length() == 0
                        || latestVersionCode <= 0
                        || releaseVersionCode(latestVersion)!=latestVersionCode
                        || !sha256.matches("[0-9a-f]{64}")
                        || !apkPath.startsWith("/downloads/launcher/")) {
                    throw new IllegalStateException("Manifest cập nhật không hợp lệ");
                }

                ManagedNetworkPolicy.observeManifest(activity,connection,startedElapsed);

                if (latestVersionCode > BuildConfig.VERSION_CODE) {
                    final String versionToShow = latestVersion;
                    final String urlToDownload = SERVICE_BASE + apkPath;
                    final String expectedSha256 = sha256;

                    boolean silent = required && SelfUpdateInstaller.eligible(activity);
                    // A Device Owner can install without an operator tap. Do not
                    // leave a blocking cache when the OS/Play Protect rejects it.
                    if (!silent && required) {
                        Prefs.markRequiredUpdate(
                                activity, versionToShow, latestVersionCode,
                                urlToDownload, expectedSha256);
                    } else {
                        Prefs.clearRequiredUpdate(activity);
                    }
                    LauncherDiagnostics.recordUpdateEvent(
                            activity, silent ? "update_required_silent" : required ? "update_required" : "update_available",
                            versionToShow + " policy=" + policyId);
                    activity.runOnUiThread(() -> {
                        if (silent) {
                            dismissRequiredDialog();
                            startDownload(activity, versionToShow, urlToDownload, expectedSha256);
                        } else if (required) {
                            showRequiredUpdateDialog(
                                    activity, versionToShow, urlToDownload, expectedSha256);
                        } else {
                            dismissRequiredDialog();
                            showOptionalUpdateDialog(activity, versionToShow,
                                    urlToDownload, expectedSha256,showUpToDate);
                        }
                    });
                } else {
                    // This also releases the gate if the server/channel was rolled
                    // back to a known-good version after a bad release.
                    Prefs.clearRequiredUpdate(activity);
                    LauncherDiagnostics.recordUpdateEvent(
                            activity, "update_channel_current", latestVersion);
                    activity.runOnUiThread(() -> {
                        dismissRequiredDialog();
                        if (showUpToDate) {
                            Toast.makeText(
                                    activity,
                                    "Đang dùng phiên bản mới nhất: " + BuildConfig.VERSION_NAME,
                                    Toast.LENGTH_LONG).show();
                        }
                    });
                }
            } catch (Exception e) {
                LauncherDiagnostics.recordUpdateEvent(
                        activity, "update_check_failed", e.getClass().getSimpleName());
                if (showUpToDate) {
                    activity.runOnUiThread(() -> Toast.makeText(
                            activity,
                            "Không thể kiểm tra cập nhật: " + e.getMessage(),
                            Toast.LENGTH_LONG).show());
                }
                // Fail open only when no mandatory update has previously been observed.
                // If a required update is already cached, its blocking dialog remains.
            } finally {
                if (connection != null) connection.disconnect();
                CHECK_IN_FLIGHT.set(false);
            }
        }, "supra-update-check").start();
    }

    private static void showOptionalUpdateDialog(
            Activity activity, String version, String url, String expectedSha256,boolean manual) {
        if (activity.isFinishing()||activity.isDestroyed()||(!manual&&!activity.hasWindowFocus())) return;
        AlertDialog previous=activeOptionalDialog.get();
        if(previous!=null&&previous.isShowing())return;
        android.content.SharedPreferences prefs=Prefs.preferences(activity);
        long now=System.currentTimeMillis(),last=prefs.getLong("ota_optional_notice_at",0L);
        if(!manual&&version.equals(prefs.getString("ota_optional_notice_version",""))&&now>=last&&now-last<OPTIONAL_NOTICE_INTERVAL_MS)return;
        AlertDialog dialog=new AlertDialog.Builder(activity)
                .setTitle("Có bản Launcher mới " + version)
                .setMessage("Có thể cập nhật bây giờ hoặc tiếp tục sử dụng phiên bản hiện tại.")
                .setPositiveButton("Cập nhật", (d, which) ->
                        startDownload(activity, version, url, expectedSha256))
                .setNegativeButton("Để sau", null)
                .create();
        activeOptionalDialog=new WeakReference<>(dialog);
        dialog.show();
        prefs.edit().putString("ota_optional_notice_version",version).putLong("ota_optional_notice_at",now).apply();
    }

    private static void showCachedRequiredDialog(Activity activity) {
        String version = normalizeVersion(Prefs.getRequiredUpdateVersion(activity));
        String apkUrl = Prefs.getRequiredUpdateUrl(activity);
        String sha256 = Prefs.getRequiredUpdateSha256(activity)
                .trim().toLowerCase(Locale.US);

        if (version.length() == 0
                || !apkUrl.startsWith(SERVICE_BASE + "/downloads/launcher/")
                || !sha256.matches("[0-9a-f]{64}")) {
            Prefs.clearRequiredUpdate(activity);
            return;
        }
        showRequiredUpdateDialog(activity, version, apkUrl, sha256);
    }

    private static void showRequiredUpdateDialog(
            final Activity activity,
            final String version,
            final String apkUrl,
            final String expectedSha256) {
        if (activity.isFinishing()) return;

        AlertDialog existing = activeRequiredDialog.get();
        if (existing != null && existing.isShowing()) {
            if (version.equals(activeRequiredVersion)) return;
            try {
                existing.dismiss();
            } catch (Exception ignored) { }
        }

        AlertDialog.Builder builder = new AlertDialog.Builder(activity)
                .setTitle("Có bản cập nhật quan trọng " + version)
                .setMessage(
                        "Đã có phiên bản Launcher mới. Hãy cập nhật khi thuận tiện; nếu Android hoặc Play Protect chặn cài đặt, bạn vẫn có thể tiếp tục sử dụng PDA và thử lại sau.\n\n"
                        + "Nếu bản phát hành được tạm dừng do lỗi, bấm “Kiểm tra lại” "
                                + "để nhận trạng thái mới từ hệ thống.")
                .setPositiveButton("Cập nhật", null)
                .setNeutralButton("Kiểm tra lại", null)
                .setNegativeButton("Để sau", null)
                .setCancelable(true);
        AlertDialog dialog = builder.create();

        dialog.setCanceledOnTouchOutside(false);
        dialog.setOnShowListener(ignored -> {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v ->
                    startDownload(activity, version, apkUrl, expectedSha256));
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v ->
                    checkInternal(activity, false));
        });
        dialog.setOnDismissListener(ignored -> {
            AlertDialog active = activeRequiredDialog.get();
            if (active == dialog) {
                activeRequiredDialog = new WeakReference<>(null);
                activeRequiredVersion = "";
            }
        });

        activeRequiredVersion = version;
        activeRequiredDialog = new WeakReference<>(dialog);
        dialog.show();
    }

    private static void dismissRequiredDialog() {
        AlertDialog dialog = activeRequiredDialog.get();
        if (dialog != null && dialog.isShowing()) {
            try {
                dialog.dismiss();
            } catch (Exception ignored) { }
        }
        activeRequiredDialog = new WeakReference<>(null);
        activeRequiredVersion = "";
    }

    private static void startDownload(
            final Activity activity,
            final String version,
            final String apkUrl,
            final String expectedSha256) {
        LauncherDiagnostics.recordUpdateEvent(
                activity, "update_download_requested", version);
        if (!SelfUpdateInstaller.eligible(activity) && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                && !activity.getPackageManager().canRequestPackageInstalls()) {
            try {
                Prefs.beginUpdateSession(activity);
                Intent permission = new Intent(
                        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:" + activity.getPackageName()));
                activity.startActivity(permission);
                LauncherDiagnostics.recordUpdateEvent(
                        activity, "update_install_permission_required", version);
                Toast.makeText(
                        activity,
                        "Hãy cho phép SUPRA PDA cài ứng dụng rồi quay lại bấm Cập nhật.",
                        Toast.LENGTH_LONG).show();
            } catch (Exception e) {
                Toast.makeText(
                        activity,
                        "Không mở được quyền cài đặt ứng dụng.",
                        Toast.LENGTH_LONG).show();
            }
            return;
        }

        if (!DOWNLOAD_IN_FLIGHT.compareAndSet(false, true)) {
            Toast.makeText(activity, "Bản cập nhật đang được tải…", Toast.LENGTH_SHORT).show();
            return;
        }

        Toast.makeText(activity, "Đang tải bản cập nhật…", Toast.LENGTH_SHORT).show();
        new Thread(() -> {
            HttpURLConnection connection = null;
            try {
                File dir = activity.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
                if (dir == null) {
                    throw new IllegalStateException("Không truy cập được thư mục tải xuống");
                }
                if (!dir.exists() && !dir.mkdirs()) {
                    throw new IllegalStateException("Không tạo được thư mục tải xuống");
                }

                File apk = new File(dir, "SUPRA-PDA-Launcher-" + version + ".apk");
                connection = (HttpURLConnection) new URL(apkUrl).openConnection();
                connection.setInstanceFollowRedirects(true);
                connection.setConnectTimeout(10000);
                connection.setReadTimeout(45000);
                connection.setRequestProperty(
                        "User-Agent", "SUPRA-PDA-Launcher/" + BuildConfig.VERSION_NAME);
                connection.connect();
                if (connection.getResponseCode() != 200) {
                    throw new IllegalStateException("HTTP " + connection.getResponseCode());
                }

                try (BufferedInputStream input =
                             new BufferedInputStream(connection.getInputStream());
                     FileOutputStream output = new FileOutputStream(apk)) {
                    byte[] buffer = new byte[8192];
                    int read;
                    while ((read = input.read(buffer)) != -1) {
                        output.write(buffer, 0, read);
                    }
                    output.flush();
                }

                String actualSha256 = sha256(apk);
                if (!expectedSha256.equalsIgnoreCase(actualSha256)) {
                    //noinspection ResultOfMethodCallIgnored
                    apk.delete();
                    throw new IllegalStateException(
                            "SHA-256 không khớp, đã hủy file cập nhật");
                }

                // Refuse wrong package, unexpected version or signer before opening installer.
                try{
                    android.content.pm.PackageManager pm=activity.getPackageManager();
                    int flags=Build.VERSION.SDK_INT>=28?android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES:android.content.pm.PackageManager.GET_SIGNATURES;
                    android.content.pm.PackageInfo candidate=pm.getPackageArchiveInfo(apk.getAbsolutePath(),flags);
                    android.content.pm.PackageInfo current=pm.getPackageInfo(activity.getPackageName(),flags);
                    long candidateCode=candidate==null?0:Build.VERSION.SDK_INT>=28?candidate.getLongVersionCode():candidate.versionCode;
                    if(candidate==null||!activity.getPackageName().equals(candidate.packageName)||candidateCode!=releaseVersionCode(version)||candidateCode<=BuildConfig.VERSION_CODE||!ManagedApps.cert(candidate).equals(ManagedApps.cert(current)))
                        throw new IllegalStateException("APK cập nhật sai package, phiên bản hoặc chữ ký");
                }catch(Exception invalid){apk.delete();throw invalid;}
                DOWNLOAD_IN_FLIGHT.set(false);
                LauncherDiagnostics.recordUpdateEvent(
                        activity, "update_download_verified", version);
                if(SelfUpdateInstaller.eligible(activity)){
                    // The verified bytes go through Android's ordinary PackageInstaller.
                    // Do not retry via a second installer after an ambiguous commit.
                    SelfUpdateInstaller.install(activity.getApplicationContext(),apk);
                }else activity.runOnUiThread(() -> launchInstaller(activity, apk));
            } catch (Exception e) {
                DOWNLOAD_IN_FLIGHT.set(false);
                LauncherDiagnostics.recordUpdateEvent(
                        activity, "update_download_failed", e.getClass().getSimpleName());
                activity.runOnUiThread(() -> Toast.makeText(
                        activity,
                        "Tải cập nhật thất bại: " + e.getMessage(),
                        Toast.LENGTH_LONG).show());
            } finally {
                if (connection != null) connection.disconnect();
            }
        }, "supra-update-download").start();
    }

    private static String sha256(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (FileInputStream input = new FileInputStream(file)) {
            byte[] buffer = new byte[8192];
            int read;
            while ((read = input.read(buffer)) != -1) digest.update(buffer, 0, read);
        }
        byte[] bytes = digest.digest();
        StringBuilder hex = new StringBuilder(bytes.length * 2);
        for (byte item : bytes) {
            hex.append(String.format(Locale.US, "%02x", item & 0xff));
        }
        return hex.toString();
    }

    private static void launchInstaller(Activity activity, File apk) {
        try {
            Prefs.beginUpdateSession(activity);
            Uri uri = FileProvider.getUriForFile(
                    activity,
                    BuildConfig.APPLICATION_ID + ".fileprovider",
                    apk);
            Intent install = new Intent(Intent.ACTION_VIEW);
            install.setDataAndType(uri, "application/vnd.android.package-archive");
            install.addFlags(
                    Intent.FLAG_GRANT_READ_URI_PERMISSION
                            | Intent.FLAG_ACTIVITY_NEW_TASK);
            activity.startActivity(install);
            LauncherDiagnostics.recordUpdateEvent(
                    activity, "update_installer_opened", apk.getName());
        } catch (Exception e) {
            Toast.makeText(
                    activity,
                    "Không mở được trình cài đặt: " + e.getMessage(),
                    Toast.LENGTH_LONG).show();
        }
    }

    private static String normalizeVersion(String version) {
        if (version == null) return "";
        String v = version.trim();
        if (v.startsWith("v") || v.startsWith("V")) v = v.substring(1);
        return v.matches("\\d+\\.\\d+\\.\\d+") ? v : "";
    }
    private static int releaseVersionCode(String v){
        try{
            String[] p=v.split("\\.");
            if(p.length!=3)return -1;
            int major=Integer.parseInt(p[0]),minor=Integer.parseInt(p[1]),patch=Integer.parseInt(p[2]);
            if(major<0||minor<0||minor>99||patch<0||patch>99)return -1;
            return Math.addExact(Math.multiplyExact(major,10000),minor*100+patch);
        }catch(RuntimeException e){return -1;}
    }
}
