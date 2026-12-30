package vn.supra.pdalauncher;

import android.Manifest;
import android.app.NotificationManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.media.AudioManager;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.util.ArrayList;
import java.util.List;

/**
 * Evaluates minimum truly required permissions/capabilities for G2/C and G3/G4 reporting.
 * Separates grantable missing permissions (triggers red exclamation badge) from
 * policy-controlled, OS/ROM-limited, and hardware-absent items (never triggers badge).
 * Explicitly excludes POST_NOTIFICATIONS for Manager notices (single-box policy).
 */
final class PermissionChecklist {
    enum Category {
        RUNTIME,
        SPECIAL_ACCESS,
        POLICY_MANAGED,
        OS_OR_ROM_LIMITED,
        HARDWARE_ABSENT
    }

    static final class Item {
        final String key;
        final String title;
        final String effect;
        final Category category;
        final boolean granted;
        final boolean triggersBadge;
        final String settingsAction;
        final boolean usePackageUri;
        final String manualGuide;
        final String reasonCode;

        Item(String key, String title, String effect, Category category,
             boolean granted, boolean triggersBadge, String settingsAction,
             boolean usePackageUri, String manualGuide, String reasonCode) {
            this.key = key;
            this.title = title;
            this.effect = effect;
            this.category = category;
            this.granted = granted;
            this.triggersBadge = triggersBadge;
            this.settingsAction = settingsAction == null ? "" : settingsAction;
            this.usePackageUri = usePackageUri;
            this.manualGuide = manualGuide == null ? "" : manualGuide;
            this.reasonCode = reasonCode == null ? "" : reasonCode;
        }
    }

    /** Pure-Java decision: only grantable, applicable, missing items trigger the red exclamation icon. */
    static boolean shouldShowWarningBadge(List<Item> items) {
        if (items == null) return false;
        for (Item item : items) {
            if (item != null && item.triggersBadge && !item.granted) return true;
        }
        return false;
    }

    static List<Item> missingBadgeItems(List<Item> items) {
        List<Item> out = new ArrayList<>();
        if (items == null) return out;
        for (Item item : items) {
            if (item != null && item.triggersBadge && !item.granted) out.add(item);
        }
        return out;
    }

    private PermissionChecklist() {}

    static List<Item> evaluate(Context c) {
        List<Item> items = new ArrayList<>();
        if (c == null) return items;
        PackageManager pm = c.getPackageManager();
        boolean isOwner = EnterprisePolicy.isOwner(c);
        int sdk = Build.VERSION.SDK_INT;

        // 1. Overlay (SYSTEM_ALERT_WINDOW) — special access, needed for Manager notice box & lock fallback.
        boolean overlayOk = sdk < 23 || Settings.canDrawOverlays(c);
        items.add(new Item(
                "overlay",
                "Hiển thị trên ứng dụng khác",
                "Hiện hộp thông báo Manager và lớp khóa khi đang mở ứng dụng khác.",
                Category.SPECIAL_ACCESS,
                overlayOk,
                !overlayOk,
                sdk >= 23 ? Settings.ACTION_MANAGE_OVERLAY_PERMISSION : "",
                true,
                "Mở Cài đặt > Ứng dụng > Launcher PDA > Hiển thị trên ứng dụng khác và bật.",
                overlayOk ? "granted" : "overlay_permission_missing"));

        // 2. Accessibility GuardService — ONLY for Standard mode (never required for Device Owner).
        if (!isOwner) {
            boolean guardOk = GuardService.isConnected();
            items.add(new Item(
                    "accessibility_guard",
                    "Dịch vụ chống lách (Trợ năng)",
                    "Giữ quy tắc ứng dụng, theo dõi hết phiên tạm hoãn và thiết lập khi ở app khác.",
                    Category.SPECIAL_ACCESS,
                    guardOk,
                    !guardOk,
                    Settings.ACTION_ACCESSIBILITY_SETTINGS,
                    false,
                    "Mở Cài đặt > Hỗ trợ tiếp cận (Accessibility) > Launcher PDA - Chống lách và bật.",
                    guardOk ? "granted" : "guard_not_connected"));
        }

        // 3. DND / Notification Policy Access (API 23+).
        if (sdk >= 23) {
            NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
            boolean dndOk = nm != null && nm.isNotificationPolicyAccessGranted();
            items.add(new Item(
                    "dnd_policy",
                    "Truy cập Không làm phiền (DND)",
                    "Cho phép khôi phục chuông và tắt chế độ Không làm phiền theo quy định.",
                    Category.SPECIAL_ACCESS,
                    dndOk,
                    !dndOk,
                    Settings.ACTION_NOTIFICATION_POLICY_ACCESS_SETTINGS,
                    false,
                    "Mở Cài đặt > Ứng dụng > Quyền đặc biệt > Quyền truy cập Không làm phiền > Launcher PDA.",
                    dndOk ? "granted" : "dnd_access_missing"));
        }

        // 4. Write System Settings (API 23+) — needed to turn Auto-rotate back OFF.
        if (sdk >= 23) {
            boolean writeSettingsOk = Settings.System.canWrite(c);
            items.add(new Item(
                    "write_settings",
                    "Thay đổi cài đặt hệ thống",
                    "Cho phép tự tắt Xoay tự động khi hết phiên tạm hoãn.",
                    Category.SPECIAL_ACCESS,
                    writeSettingsOk,
                    !writeSettingsOk,
                    Settings.ACTION_MANAGE_WRITE_SETTINGS,
                    true,
                    "Mở Cài đặt > Ứng dụng > Quyền đặc biệt > Thay đổi cài đặt hệ thống > Launcher PDA.",
                    writeSettingsOk ? "granted" : "write_settings_missing"));
        }

        // 5. Bluetooth capability & permission (API-aware + hardware-aware).
        boolean hasBt = pm != null && pm.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH);
        if (!hasBt) {
            items.add(new Item(
                    "bluetooth",
                    "Bluetooth",
                    "Thiết bị không có phần cứng Bluetooth.",
                    Category.HARDWARE_ABSENT,
                    true,
                    false,
                    "",
                    false,
                    "",
                    "no_bluetooth_hardware"));
        } else if (sdk >= 31) {
            boolean btConnectOk = c.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED;
            String note = sdk >= 33
                    ? "Đọc trạng thái Bluetooth; trên Android 13+, hệ thống chặn ứng dụng tự tắt Bluetooth."
                    : "Cho phép đọc và tắt Bluetooth khi hết phiên tạm hoãn.";
            items.add(new Item(
                    "bluetooth_connect",
                    "Quyền Bluetooth (Thiết bị ở gần)",
                    note,
                    Category.RUNTIME,
                    btConnectOk,
                    !btConnectOk,
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    true,
                    "Mở Cài đặt > Ứng dụng > Launcher PDA > Quyền > Thiết bị ở gần > Cho phép.",
                    btConnectOk ? (sdk >= 33 ? "android13_toggle_restricted" : "granted") : "bluetooth_connect_missing"));
        }

        // 6. Audio / Fixed volume reporting (no badge).
        AudioManager am = (AudioManager) c.getSystemService(Context.AUDIO_SERVICE);
        if (am != null && am.isVolumeFixed()) {
            items.add(new Item(
                    "fixed_volume",
                    "Âm lượng loa",
                    "Thiết bị dùng âm lượng cố định do ROM/phần cứng.",
                    Category.OS_OR_ROM_LIMITED,
                    true,
                    false,
                    "",
                    false,
                    "",
                    "fixed_volume"));
        }

        // 7. Flashlight (no runtime permission needed for setTorchMode on API 23+).
        boolean hasFlash = pm != null && pm.hasSystemFeature(PackageManager.FEATURE_CAMERA_FLASH);
        items.add(new Item(
                "flashlight",
                "Đèn pin",
                hasFlash ? "Điều khiển qua CameraManager, không cần quyền Camera." : "Thiết bị không có đèn flash.",
                hasFlash ? Category.POLICY_MANAGED : Category.HARDWARE_ABSENT,
                true,
                false,
                "",
                false,
                "",
                hasFlash ? "managed_no_perm" : "no_flash_hardware"));

        // 8. Battery Saver & Airplane Mode (honest OS/ROM limitation reporting, never triggers red badge).
        items.add(new Item(
                "battery_saver",
                "Tiết kiệm pin",
                "Android hạn chế ứng dụng thường tự tắt Tiết kiệm pin; chỉ theo dõi trạng thái.",
                Category.OS_OR_ROM_LIMITED,
                true,
                false,
                "",
                false,
                "",
                "os_restricted_write_secure_settings"));

        items.add(new Item(
                "airplane_mode",
                "Chế độ máy bay",
                isOwner
                        ? "Device Owner có thể chặn bật/tắt qua chính sách hệ thống; không tự đổi trạng thái."
                        : "Android chặn ứng dụng thường bật/tắt chế độ máy bay.",
                isOwner ? Category.POLICY_MANAGED : Category.OS_OR_ROM_LIMITED,
                true,
                false,
                "",
                false,
                "",
                isOwner ? "dpm_restriction_only" : "os_restricted_airplane_mode"));

        return items;
    }

    /** Pure-Java scoped permission session bound to device, item, action, system component, and deadline. */
    static final class ScopeSession {
        final String deviceKey;
        final String itemKey;
        final String allowedAction;
        final String expectedPackage;
        final String expectedClass;
        final boolean isOwner;
        final long startedElapsed;
        final long expiresElapsed;
        final long dialogGeneration;

        ScopeSession(String deviceKey, String itemKey, String allowedAction,
                     String expectedPackage, String expectedClass, boolean isOwner,
                     long startedElapsed, long expiresElapsed, long dialogGeneration) {
            this.deviceKey = deviceKey == null ? "" : deviceKey;
            this.itemKey = itemKey == null ? "" : itemKey;
            this.allowedAction = allowedAction == null ? "" : allowedAction;
            this.expectedPackage = expectedPackage == null ? "" : expectedPackage;
            this.expectedClass = expectedClass == null ? "" : expectedClass;
            this.isOwner = isOwner;
            this.startedElapsed = startedElapsed;
            this.expiresElapsed = expiresElapsed;
            this.dialogGeneration = dialogGeneration;
        }

        long remainingMs(long nowElapsed) {
            if (nowElapsed < startedElapsed || expiresElapsed <= startedElapsed) return 0L;
            long left = expiresElapsed - nowElapsed;
            return left > 0L ? left : 0L;
        }

        boolean isActive(long nowElapsed) {
            return remainingMs(nowElapsed) > 0L;
        }

        /**
         * Strict pure-Java page access check. Rejects wrong device, wrong package, wrong
         * class/homepage, expired session, lock, revoke, maintenance, or non-matching action.
         */
        boolean allowsScreen(
                long nowElapsed,
                String currentDevice,
                boolean revoked,
                boolean maintenanceLocked,
                boolean securityOrTimedLocked,
                String actualPackage,
                String actualClass) {
            if (revoked || maintenanceLocked || securityOrTimedLocked) return false;
            if (!isActive(nowElapsed)) return false;
            if (!deviceKey.isEmpty() && (currentDevice == null || !deviceKey.equals(currentDevice))) {
                return false;
            }
            if (actualPackage == null || actualPackage.isEmpty() || expectedPackage.isEmpty()) {
                return false;
            }
            if (!expectedPackage.equals(actualPackage)) return false;
            if (isGenericSettingsHome(actualClass)) return false;
            if (expectedClass.isEmpty()) return false;
            return actualClass != null && expectedClass.equals(actualClass);
        }

        LauncherUiDecisions.ScopeEventVerdict evaluateEvent(
                long nowElapsed,
                String currentDevice,
                boolean revoked,
                boolean maintenanceLocked,
                boolean securityOrTimedLocked,
                boolean monitorActive,
                boolean isWindowStateChanged,
                String actualPackage,
                String actualClass,
                boolean hasConfirmedValidScreen,
                long unverifiedStateSinceElapsed) {
            return LauncherUiDecisions.evaluateScopeEvent(
                    nowElapsed,
                    startedElapsed,
                    expiresElapsed,
                    deviceKey,
                    currentDevice,
                    revoked,
                    maintenanceLocked,
                    securityOrTimedLocked,
                    monitorActive,
                    expectedPackage,
                    expectedClass,
                    isWindowStateChanged,
                    actualPackage,
                    actualClass,
                    isGenericSettingsHome(actualClass),
                    hasConfirmedValidScreen,
                    unverifiedStateSinceElapsed);
        }
    }

    static boolean isGenericSettingsHome(String className) {
        if (className == null || className.isEmpty()) return false;
        String lower = className.toLowerCase(java.util.Locale.ROOT);
        return lower.endsWith(".settings")
                || lower.endsWith(".settingshomepageactivity")
                || lower.endsWith(".homepageactivity")
                || lower.contains("settingshomepage");
    }

    static boolean isAllowedActionForItem(String itemKey, String action) {
        if (itemKey == null || action == null || action.isEmpty()) return false;
        switch (itemKey) {
            case "overlay": return Settings.ACTION_MANAGE_OVERLAY_PERMISSION.equals(action);
            case "accessibility_guard": return Settings.ACTION_ACCESSIBILITY_SETTINGS.equals(action);
            case "dnd_policy": return Settings.ACTION_NOTIFICATION_POLICY_ACCESS_SETTINGS.equals(action);
            case "write_settings": return Settings.ACTION_MANAGE_WRITE_SETTINGS.equals(action);
            case "bluetooth_connect": return Settings.ACTION_APPLICATION_DETAILS_SETTINGS.equals(action);
            default: return false;
        }
    }

    static boolean isScopeCapableForOwner(Item item, boolean canMonitorOwnerPage) {
        return isScopeCapableForOwner(item, canMonitorOwnerPage, Build.VERSION.SDK_INT);
    }

    static boolean isScopeCapableForOwner(Item item, boolean canMonitorOwnerPage, int sdkInt) {
        if (item == null) return false;
        return LauncherUiDecisions.isOwnerPermissionScopeCapable(
                item.key,
                item.triggersBadge,
                item.granted,
                item.usePackageUri,
                isAllowedActionForItem(item.key, item.settingsAction),
                canMonitorOwnerPage,
                sdkInt);
    }

    static final class ScopedIntentResult {
        final Intent intent;
        final String resolvedPackage;
        final String resolvedClass;
        final String blockReason;

        ScopedIntentResult(Intent intent, String resolvedPackage, String resolvedClass, String blockReason) {
            this.intent = intent;
            this.resolvedPackage = resolvedPackage == null ? "" : resolvedPackage;
            this.resolvedClass = resolvedClass == null ? "" : resolvedClass;
            this.blockReason = blockReason == null ? "" : blockReason;
        }

        boolean ok() {
            return intent != null && !resolvedPackage.isEmpty() && !resolvedClass.isEmpty();
        }
    }

    /**
     * Build a strictly pinned, system-verified Settings intent WITHOUT generic fallbacks.
     * For Device Owner, refuses pages whose scope cannot be bounded (returns blockReason).
     */
    static ScopedIntentResult buildScopedSettingsIntent(Context c, Item item, boolean isOwner, boolean canMonitorOwnerPage) {
        if (c == null || item == null || item.settingsAction.isEmpty()) {
            return new ScopedIntentResult(null, "", "", "missing_action");
        }
        if (!isAllowedActionForItem(item.key, item.settingsAction)) {
            return new ScopedIntentResult(null, "", "", "disallowed_action");
        }
        if (isOwner && !isScopeCapableForOwner(item, canMonitorOwnerPage)) {
            return new ScopedIntentResult(null, "", "",
                    LauncherUiDecisions.ownerScopeBlockReason(item.key, Build.VERSION.SDK_INT));
        }
        try {
            PackageManager pm = c.getPackageManager();
            if (pm == null) return new ScopedIntentResult(null, "", "", "no_pm");
            Intent intent = item.usePackageUri
                    ? new Intent(item.settingsAction, Uri.parse("package:" + c.getPackageName()))
                    : new Intent(item.settingsAction);
            ResolveInfo info = pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY);
            if (info == null || info.activityInfo == null || info.activityInfo.applicationInfo == null) {
                return new ScopedIntentResult(null, "", "", "no_target_activity");
            }
            if (!info.activityInfo.exported) {
                return new ScopedIntentResult(null, "", "", "target_not_exported");
            }
            int flags = info.activityInfo.applicationInfo.flags;
            boolean isSystemApp = (flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
            if (!isSystemApp) {
                return new ScopedIntentResult(null, "", "", "target_not_system");
            }
            String pkg = info.activityInfo.packageName;
            String cls = info.activityInfo.name;
            if (isGenericSettingsHome(cls)) {
                return new ScopedIntentResult(null, "", "", "target_is_generic_settings");
            }
            // Pin explicitly to the verified system Settings component; never fall back to all-apps list.
            intent.setComponent(new ComponentName(pkg, cls));
            int flags = Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS;
            if (LauncherUiDecisions.shouldUseNoHistoryFlag(item.key, Build.VERSION.SDK_INT)) {
                flags |= Intent.FLAG_ACTIVITY_NO_HISTORY;
            }
            intent.addFlags(flags);
            return new ScopedIntentResult(intent, pkg, cls, "");
        } catch (RuntimeException ignored) {
            return new ScopedIntentResult(null, "", "", "resolve_error");
        }
    }

    /** Backwards-compatible helper delegating strictly to buildScopedSettingsIntent. */
    static Intent buildSettingsIntent(Context c, Item item) {
        return buildScopedSettingsIntent(c, item, EnterprisePolicy.isOwner(c), GuardService.isConnected()).intent;
    }

    /** Local diagnostic snapshot for G3/G4 to forward to Manager later. */
    static JSONObject statusSummaryJson(Context c) {
        JSONObject out = new JSONObject();
        try {
            boolean isOwner = EnterprisePolicy.isOwner(c);
            List<Item> all = evaluate(c);
            out.put("mode", isOwner ? DeviceControlAdapter.MODE_DEVICE_OWNER : DeviceControlAdapter.MODE_STANDARD);
            out.put("missing_badge_count", missingBadgeItems(all).size());
            out.put("notice_last_reason", NoticeInbox.lastSurfaceReason());
            JSONArray arr = new JSONArray();
            for (Item it : all) {
                arr.put(new JSONObject()
                        .put("key", it.key)
                        .put("category", it.category.name())
                        .put("granted", it.granted)
                        .put("badge", it.triggersBadge)
                        .put("reason", it.reasonCode));
            }
            out.put("items", arr);
            out.put("exceptions", DeviceSettingsEnforcer.exceptionsJson(c));
        } catch (JSONException ignored) { }
        return out;
    }
}
