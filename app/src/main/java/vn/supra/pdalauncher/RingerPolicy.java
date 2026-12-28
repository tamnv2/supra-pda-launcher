package vn.supra.pdalauncher;

import android.app.NotificationManager;
import android.content.Context;
import android.media.AudioManager;
import android.os.Build;
import android.os.SystemClock;
import android.provider.Settings;

/**
 * Shared ringer & alert max-volume policy for both normal Launcher and Device Owner.
 * Coalesces rapid events, only writes when state differs, guards against self-triggered
 * broadcast loops, and never hardcodes volume levels or modifies call/media streams.
 */
final class RingerPolicy {
    private RingerPolicy() {}

    static final class Result {
        final boolean ok;
        final String code;
        final String detail;
        final boolean dndBlocked;
        final boolean fixedVolume;
        final boolean permissionMissing;

        Result(boolean ok, String code, String detail, boolean dndBlocked, boolean fixedVolume, boolean permissionMissing) {
            this.ok = ok;
            this.code = code;
            this.detail = detail;
            this.dndBlocked = dndBlocked;
            this.fixedVolume = fixedVolume;
            this.permissionMissing = permissionMissing;
        }
    }

    private static final long COALESCE_MS = 800L;
    private static volatile boolean enforcing;
    private static long lastEnforceElapsed = -10_000L;
    private static volatile Result lastResult = new Result(true, "INIT", "", false, false, false);

    static Result lastResult() {
        return lastResult;
    }

    static boolean isSelfEnforcing() {
        return enforcing || DeviceSettingsEnforcer.isSelfEnforcing();
    }

    static synchronized Result enforce(Context c, String reason) {
        return enforce(c, reason, false);
    }

    static synchronized Result enforce(Context c, String reason, boolean force) {
        if (c == null) return new Result(false, "NO_CONTEXT", "Thiếu context", false, false, false);
        // Stop enforcing when device is revoked or in maintenance handover.
        if (OfflineSessionJournal.revoked(c) || OfflineSessionJournal.maintenanceLocked(c)) {
            Result r = new Result(true, "SKIPPED_LIFECYCLE", "Thiết bị đã thu hồi hoặc đang bảo trì", false, false, false);
            lastResult = r;
            return r;
        }
        // Respect active authenticated 5-minute lease unless Locate alarm is explicitly starting.
        if (!"locate_start".equals(reason) && MaintenanceLease.isActive(c)) {
            Result r = new Result(true, "SKIPPED_LEASE", "Đang trong phiên tạm hoãn thiết lập", false, false, false);
            lastResult = r;
            return r;
        }
        long now = SystemClock.elapsedRealtime();
        if (!force && (enforcing || (now - lastEnforceElapsed >= 0 && now - lastEnforceElapsed < COALESCE_MS))) {
            return lastResult;
        }
        AudioManager am = (AudioManager) c.getSystemService(Context.AUDIO_SERVICE);
        if (am == null) {
            Result r = new Result(false, "NO_AUDIO_SERVICE", "Không truy cập được AudioManager", false, false, false);
            lastResult = r;
            return r;
        }
        if (am.isVolumeFixed()) {
            Result r = new Result(false, "FIXED_VOLUME", "Thiết bị dùng âm lượng cố định (fixed volume)", false, true, false);
            lastResult = r;
            return r;
        }

        boolean dndActive = false;
        boolean dndAccess = true;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) {
                int filter = nm.getCurrentInterruptionFilter();
                dndActive = filter != NotificationManager.INTERRUPTION_FILTER_ALL
                        && filter != NotificationManager.INTERRUPTION_FILTER_UNKNOWN;
                dndAccess = nm.isNotificationPolicyAccessGranted();
            }
        }
        if (dndActive && !dndAccess) {
            // Do not crash or repeatedly open Settings; report real permission requirement.
            Result r = new Result(false, "DND_PERMISSION_REQUIRED",
                    "Thiết bị đang bật Không làm phiền (DND); cần cấp quyền truy cập Không làm phiền cho Launcher.",
                    true, false, true);
            lastResult = r;
            return r;
        }

        enforcing = true;
        lastEnforceElapsed = now;
        try {
            if (dndActive && dndAccess && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
                if (nm != null) {
                    try {
                        nm.setInterruptionFilter(NotificationManager.INTERRUPTION_FILTER_ALL);
                    } catch (SecurityException ignored) {
                        Result r = new Result(false, "DND_RESTRICTED",
                                "Hệ thống/OEM chặn tắt chế độ Không làm phiền (DND).", true, false, false);
                        lastResult = r;
                        return r;
                    }
                }
            }

            if (am.getRingerMode() != AudioManager.RINGER_MODE_NORMAL) {
                try {
                    am.setRingerMode(AudioManager.RINGER_MODE_NORMAL);
                } catch (SecurityException se) {
                    Result r = new Result(false, "RINGER_PERMISSION_DENIED",
                            "Cần cấp quyền Không làm phiền (Notification Policy Access) để bật chuông.",
                            true, false, true);
                    lastResult = r;
                    return r;
                }
            }

            if (!"locate_start".equals(reason)) {
                DeviceSettingsPolicy.Exceptions ex = DeviceSettingsEnforcer.loadExceptions(c);
                if (ex.ringer != DeviceSettingsPolicy.RingerKind.NORMAL) {
                    Result r = new Result(true, "EXCEPTION_ALLOWED", "Đang giữ ngoại lệ chế độ chuông", false, false, false);
                    lastResult = r;
                    return r;
                }
                if (DeviceSettingsEnforcer.isExternalAudioOutputConnected(am)) {
                    Result r = new Result(true, "EXTERNAL_ROUTE_SKIPPED", "Đang kết nối tai nghe/loa ngoài; không chỉnh âm lượng loa máy", false, false, false);
                    lastResult = r;
                    return r;
                }
            }
            // Dynamically read device max volume for RING and ALARM only; never touch CALL or MEDIA.
            // Respect active one-way volume floors except during explicit Locate alarm start.
            boolean isLocate = "locate_start".equals(reason);
            DeviceSettingsPolicy.Exceptions ex = isLocate ? null : DeviceSettingsEnforcer.loadExceptions(c);
            int maxRing = am.getStreamMaxVolume(AudioManager.STREAM_RING);
            int ringFloor = ex == null ? -1 : ex.volumeFloor(DeviceSettingsPolicy.AudioStream.RING);
            int targetRing = (ringFloor >= 0 && maxRing > 0) ? Math.min(ringFloor, maxRing) : maxRing;
            if (targetRing > 0 && am.getStreamVolume(AudioManager.STREAM_RING) < targetRing) {
                am.setStreamVolume(AudioManager.STREAM_RING, targetRing, 0);
            }
            int maxAlarm = am.getStreamMaxVolume(AudioManager.STREAM_ALARM);
            int alarmFloor = ex == null ? -1 : ex.volumeFloor(DeviceSettingsPolicy.AudioStream.ALARM);
            int targetAlarm = (alarmFloor >= 0 && maxAlarm > 0) ? Math.min(alarmFloor, maxAlarm) : maxAlarm;
            if (targetAlarm > 0 && am.getStreamVolume(AudioManager.STREAM_ALARM) < targetAlarm) {
                am.setStreamVolume(AudioManager.STREAM_ALARM, targetAlarm, 0);
            }

            boolean ringerOk = am.getRingerMode() == AudioManager.RINGER_MODE_NORMAL;
            boolean ringOk = targetRing <= 0 || am.getStreamVolume(AudioManager.STREAM_RING) >= targetRing;
            boolean alarmOk = targetAlarm <= 0 || am.getStreamVolume(AudioManager.STREAM_ALARM) >= targetAlarm;
            if (!ringerOk || !ringOk || !alarmOk) {
                Result r = new Result(false, "OEM_OR_DND_RESTRICTED",
                        "Không thể giữ chuông/cảnh báo ở mức tối đa do giới hạn DND hoặc OEM.",
                        !ringerOk, false, false);
                lastResult = r;
                return r;
            }
            Result r = new Result(true, "OK", "Chuông và cảnh báo ở mức tối đa", false, false, false);
            lastResult = r;
            return r;
        } catch (SecurityException se) {
            Result r = new Result(false, "PERMISSION_DENIED",
                    "Thiếu quyền điều chỉnh âm lượng/chuông: " + se.getMessage(), false, false, true);
            lastResult = r;
            return r;
        } catch (RuntimeException re) {
            Result r = new Result(false, "AUDIO_ERROR",
                    "Lỗi thiết lập chuông: " + re.getMessage(), false, false, false);
            lastResult = r;
            return r;
        } finally {
            enforcing = false;
        }
    }
}
