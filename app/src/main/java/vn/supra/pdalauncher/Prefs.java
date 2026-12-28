package vn.supra.pdalauncher;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;
import java.util.HashSet;
import java.util.Set;

final class Prefs {
    private static final String NAME = "launcher_prefs";
    static final String KEY_ALLOWED = "allowed_packages";
    static final String KEY_ADMIN_UNTIL = "admin_until";
    // An authenticated maintenance session is process-local and monotonic:
    // changing Android date/time or restarting the app cannot extend it.
    private static volatile long adminUntilElapsed;
    private static final long ADMIN_SESSION_MS=5*60_000L;
    private static final String KEY_SHOW_BATTERY = "show_battery";
    private static final String KEY_LOW_BATTERY_ALERT = "low_battery_alert";
    private static final String KEY_TIME_FIX_UNTIL = "time_fix_until";
    private static final String KEY_UPDATE_UNTIL = "update_until";
    private static final String KEY_UPDATE_LAST_CHECK_AT = "update_last_check_at";
    private static final String KEY_UPDATE_REQUIRED_VERSION = "update_required_version";
    private static final String KEY_UPDATE_REQUIRED_CODE = "update_required_code";
    private static final String KEY_UPDATE_REQUIRED_URL = "update_required_url";
    private static final String KEY_UPDATE_REQUIRED_SHA256 = "update_required_sha256";
    private static final String KEY_UNINSTALL_UNTIL = "uninstall_until";
    private static final String KEY_UNINSTALL_PACKAGE = "uninstall_package";
    private static final String KEY_GUARD_PAUSE_UNTIL_WALL = "guard_pause_until_wall";
    private static final String KEY_GUARD_PAUSE_UNTIL_ELAPSED = "guard_pause_until_elapsed";
    private static final long GUARD_PAUSE_MS = 5L * 60L * 1000L;
    private static final long PERM_FIX_SESSION_MS = 90L * 1000L;
    private static volatile PermissionChecklist.ScopeSession permScopeSession;
    private static final String KEY_REG_DEVICE_KEY = "registry_device_key";
    private static final String KEY_REG_PAYLOAD_HASH = "registry_payload_hash";
    private static final String KEY_REG_REGISTERED = "registry_registered";
    private static final String KEY_REG_REGISTERED_AT = "registry_registered_at";
    private static final String KEY_REG_LAST_VALIDATED_AT = "registry_last_validated_at";
    private static final String KEY_REG_LAST_ATTEMPT_AT = "registry_last_attempt_at";
    private static final String KEY_REG_SCHEMA_VERSION = "registry_schema_version";
    private static final String KEY_REG_RETRY_STEP = "registry_retry_step";
    private static final String KEY_REG_NEXT_RETRY_AT = "registry_next_retry_at";

    private Prefs() {}

    static SharedPreferences preferences(Context c) {
        return c.getSharedPreferences(NAME, Context.MODE_PRIVATE);
    }

    static Set<String> getAllowed(Context c) {
        Set<String> s = c.getSharedPreferences(NAME, Context.MODE_PRIVATE).getStringSet(KEY_ALLOWED, null);
        if(s!=null)return new HashSet<String>(s); // explicit local approvals/denials are retained
        Set<String> defaults=new HashSet<>();
        for(String pkg:new String[]{"com.android.settings","cd.cc.supra.inventory.beta"})
            if(ManagedApps.defaultInstalled(c,pkg))defaults.add(pkg);
        return defaults;
    }

    static void setAllowed(Context c, Set<String> s) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .putStringSet(KEY_ALLOWED, new HashSet<String>(s)).apply();
    }

    static void beginAdminSession(Context c) {
        adminUntilElapsed=SystemClock.elapsedRealtime()+ADMIN_SESSION_MS;
        preferences(c).edit().putLong(KEY_ADMIN_UNTIL,adminUntilElapsed).apply();
    }

    static long adminRemainingMs(){
        long left=adminUntilElapsed-SystemClock.elapsedRealtime();
        return left>0&&left<=ADMIN_SESSION_MS?left:0;
    }
    static boolean isAdminSession(Context c) { return adminRemainingMs()>0; }
    static long adminSessionDeadlineElapsed() { return adminUntilElapsed; }

    static void clearAdminSession(Context c) {
        adminUntilElapsed=0;
        preferences(c).edit().remove(KEY_ADMIN_UNTIL).apply();
    }

    static boolean isShowBattery(Context c) {
        return true;
    }

    static void setShowBattery(Context c, boolean enabled) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .putBoolean(KEY_SHOW_BATTERY, enabled).apply();
    }

    static boolean isLowBatteryAlertEnabled(Context c) {
        return true;
    }

    static void setLowBatteryAlertEnabled(Context c, boolean enabled) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .putBoolean(KEY_LOW_BATTERY_ALERT, enabled).apply();
    }

    static void beginTimeFixSession(Context c) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .putLong(KEY_TIME_FIX_UNTIL, System.currentTimeMillis() + 90L * 1000L).apply();
    }

    static boolean isTimeFixSession(Context c) {
        long until = c.getSharedPreferences(NAME, Context.MODE_PRIVATE).getLong(KEY_TIME_FIX_UNTIL, 0L);
        return System.currentTimeMillis() < until;
    }

    static void clearTimeFixSession(Context c) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit().remove(KEY_TIME_FIX_UNTIL).apply();
    }

    static void beginUpdateSession(Context c) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .putLong(KEY_UPDATE_UNTIL, System.currentTimeMillis() + 3L * 60L * 1000L).apply();
    }

    static boolean isUpdateSession(Context c) {
        long until = c.getSharedPreferences(NAME, Context.MODE_PRIVATE).getLong(KEY_UPDATE_UNTIL, 0L);
        long now = System.currentTimeMillis();
        long remaining = until - now;
        return remaining > 0L && remaining <= 3L * 60L * 1000L;
    }

    static void clearUpdateSession(Context c) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit().remove(KEY_UPDATE_UNTIL).apply();
    }


    static long getLastUpdateCheckAt(Context c) {
        return c.getSharedPreferences(NAME, Context.MODE_PRIVATE)
                .getLong(KEY_UPDATE_LAST_CHECK_AT, 0L);
    }

    static void markUpdateCheck(Context c, long at) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .putLong(KEY_UPDATE_LAST_CHECK_AT, at)
                .apply();
    }

    static void markRequiredUpdate(
            Context c,
            String version,
            int versionCode,
            String apkUrl,
            String sha256) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .putString(KEY_UPDATE_REQUIRED_VERSION, version == null ? "" : version)
                .putInt(KEY_UPDATE_REQUIRED_CODE, Math.max(0, versionCode))
                .putString(KEY_UPDATE_REQUIRED_URL, apkUrl == null ? "" : apkUrl)
                .putString(KEY_UPDATE_REQUIRED_SHA256, sha256 == null ? "" : sha256)
                .apply();
    }

    static boolean isRequiredUpdate(Context c, int currentVersionCode) {
        return getRequiredUpdateCode(c) > currentVersionCode;
    }

    static String getRequiredUpdateVersion(Context c) {
        return c.getSharedPreferences(NAME, Context.MODE_PRIVATE)
                .getString(KEY_UPDATE_REQUIRED_VERSION, "");
    }

    static int getRequiredUpdateCode(Context c) {
        return c.getSharedPreferences(NAME, Context.MODE_PRIVATE)
                .getInt(KEY_UPDATE_REQUIRED_CODE, 0);
    }

    static String getRequiredUpdateUrl(Context c) {
        return c.getSharedPreferences(NAME, Context.MODE_PRIVATE)
                .getString(KEY_UPDATE_REQUIRED_URL, "");
    }

    static String getRequiredUpdateSha256(Context c) {
        return c.getSharedPreferences(NAME, Context.MODE_PRIVATE)
                .getString(KEY_UPDATE_REQUIRED_SHA256, "");
    }

    static void clearRequiredUpdate(Context c) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .remove(KEY_UPDATE_REQUIRED_VERSION)
                .remove(KEY_UPDATE_REQUIRED_CODE)
                .remove(KEY_UPDATE_REQUIRED_URL)
                .remove(KEY_UPDATE_REQUIRED_SHA256)
                .apply();
    }

    static void beginGuardPause(Context c) {
        MaintenanceLease.State state = MaintenanceLease.beginAndReturn(c, GUARD_PAUSE_MS);
        if (state == null) return; // Already active or invalid: never extend.
        DeviceSettingsEnforcer.onLeaseStarted(c, state);
    }

    static boolean isGuardPaused(Context c) {
        return guardPauseRemainingMs(c) > 0L;
    }

    static long guardPauseRemainingMs(Context c) {
        // Coordinator clears expired lease and claims transition outside lock before returning 0.
        return MaintenanceLease.remainingMs(c);
    }

    static void clearGuardPause(Context c) {
        MaintenanceLease.stopAndCommit(c);
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .remove(KEY_GUARD_PAUSE_UNTIL_WALL)
                .remove(KEY_GUARD_PAUSE_UNTIL_ELAPSED)
                .apply();
    }

    /** Revoke/reset/deletion cleanup: never commits new one-way exceptions. */
    static void clearGuardPauseForRevoke(Context c) {
        MaintenanceLease.revokeOnBoot(c);
        clearPermissionFixSession();
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .remove(KEY_GUARD_PAUSE_UNTIL_WALL)
                .remove(KEY_GUARD_PAUSE_UNTIL_ELAPSED)
                .apply();
    }

    /**
     * Monotonic, strictly scoped permission-settings window bound to device, item, action,
     * verified system Settings component, and dialog generation.
     * In Standard mode, NEVER extends beyond the active 5-minute guard pause lease.
     */
    static boolean beginPermissionFixSession(
            Context c,
            PermissionChecklist.Item item,
            String resolvedPkg,
            String resolvedCls,
            boolean isOwner,
            long dialogGeneration) {
        if (c == null || item == null || resolvedPkg == null || resolvedPkg.isEmpty()
                || resolvedCls == null || resolvedCls.isEmpty()) {
            return false;
        }
        long now = SystemClock.elapsedRealtime();
        long expires = now + PERM_FIX_SESSION_MS;
        if (!isOwner) {
            long leaseLeft = MaintenanceLease.remainingMs(c);
            if (leaseLeft <= 0L) return false;
            expires = Math.min(expires, now + leaseLeft);
        }
        PermissionChecklist.ScopeSession existing = permScopeSession;
        if (existing != null && existing.isActive(now)
                && existing.dialogGeneration == dialogGeneration) {
            // Never extend time when switching items inside the same permission session!
            expires = Math.min(expires, existing.expiresElapsed);
        }
        if (expires <= now) return false;
        permScopeSession = new PermissionChecklist.ScopeSession(
                getRegistryDeviceKey(c),
                item.key,
                item.settingsAction,
                resolvedPkg,
                resolvedCls,
                isOwner,
                now,
                expires,
                dialogGeneration);
        GuardService.onPermissionFixSessionStarted(permScopeSession);
        return true;
    }

    static PermissionChecklist.ScopeSession permissionScopeSession() {
        PermissionChecklist.ScopeSession s = permScopeSession;
        if (s == null || !s.isActive(SystemClock.elapsedRealtime())) {
            permScopeSession = null;
            return null;
        }
        return s;
    }

    /** Current raw session reference without lazy expiry clearing (timer binding checks). */
    static PermissionChecklist.ScopeSession peekPermissionScopeSession() {
        return permScopeSession;
    }

    static boolean isPermissionFixSession() {
        return permissionScopeSession() != null;
    }

    static boolean allowsScopedSettingsScreen(Context c, String actualPkg, String actualCls) {
        PermissionChecklist.ScopeSession s = permissionScopeSession();
        if (s == null || c == null) return false;
        boolean locked = LockController.gate(c) || TimedLock.active(c);
        return s.allowsScreen(
                SystemClock.elapsedRealtime(),
                getRegistryDeviceKey(c),
                OfflineSessionJournal.revoked(c),
                OfflineSessionJournal.maintenanceLocked(c),
                locked,
                actualPkg,
                actualCls);
    }

    static void clearPermissionFixSession() {
        permScopeSession = null;
    }

    /** Clears only when the exact scope instance is still current (stale timers must not clear new). */
    static void clearPermissionFixSessionIf(PermissionChecklist.ScopeSession bound) {
        if (bound != null && permScopeSession == bound) permScopeSession = null;
    }


    static String getRegistryDeviceKey(Context c) {
        return c.getSharedPreferences(NAME, Context.MODE_PRIVATE)
                .getString(KEY_REG_DEVICE_KEY, "");
    }

    static String getRegistryPayloadHash(Context c) {
        return c.getSharedPreferences(NAME, Context.MODE_PRIVATE)
                .getString(KEY_REG_PAYLOAD_HASH, "");
    }

    static boolean isRegistryRegistered(Context c) {
        return c.getSharedPreferences(NAME, Context.MODE_PRIVATE)
                .getBoolean(KEY_REG_REGISTERED, false);
    }

    static long getRegistryLastValidatedAt(Context c) {
        return c.getSharedPreferences(NAME, Context.MODE_PRIVATE)
                .getLong(KEY_REG_LAST_VALIDATED_AT, 0L);
    }

    static long getRegistryLastAttemptAt(Context c) {
        return c.getSharedPreferences(NAME, Context.MODE_PRIVATE)
                .getLong(KEY_REG_LAST_ATTEMPT_AT, 0L);
    }

    static int getRegistryRetryStep(Context c) {
        return c.getSharedPreferences(NAME, Context.MODE_PRIVATE)
                .getInt(KEY_REG_RETRY_STEP, 0);
    }

    static long getRegistryNextRetryAt(Context c) {
        return c.getSharedPreferences(NAME, Context.MODE_PRIVATE)
                .getLong(KEY_REG_NEXT_RETRY_AT, 0L);
    }

    static void markRegistryAttempt(Context c, long at) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .putLong(KEY_REG_LAST_ATTEMPT_AT, at)
                .apply();
    }

    // Core accepted the identity; Sheets remains an independent audit mirror.
    static void markRegistryCoreAccepted(Context c,String deviceKey){
        if(!OfflineSessionJournal.enrolled(c))
            preferences(c).edit().putString(KEY_REG_DEVICE_KEY,deviceKey).apply();
    }

    static void markRegistrySuccess(Context c, String deviceKey, String payloadHash, int schemaVersion, long at) {
        SharedPreferences prefs = c.getSharedPreferences(NAME, Context.MODE_PRIVATE);
        long registeredAt = prefs.getLong(KEY_REG_REGISTERED_AT, 0L);
        SharedPreferences.Editor editor = prefs.edit()
                .putString(KEY_REG_DEVICE_KEY, deviceKey == null ? "" : deviceKey)
                .putString(KEY_REG_PAYLOAD_HASH, payloadHash == null ? "" : payloadHash)
                .putBoolean(KEY_REG_REGISTERED, true)
                .putInt(KEY_REG_SCHEMA_VERSION, schemaVersion)
                .putLong(KEY_REG_LAST_VALIDATED_AT, at)
                .putLong(KEY_REG_LAST_ATTEMPT_AT, at)
                .putInt(KEY_REG_RETRY_STEP, 0)
                .remove(KEY_REG_NEXT_RETRY_AT);
        if (registeredAt <= 0L) editor.putLong(KEY_REG_REGISTERED_AT, at);
        editor.apply();
    }

    static void markRegistryPending(Context c, int retryStep, long nextRetryAt, long at) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .putBoolean(KEY_REG_REGISTERED, false)
                .putInt(KEY_REG_RETRY_STEP, Math.max(0, retryStep))
                .putLong(KEY_REG_NEXT_RETRY_AT, Math.max(0L, nextRetryAt))
                .putLong(KEY_REG_LAST_ATTEMPT_AT, at)
                .apply();
    }

    static void markRegistryValidated(Context c, long at) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .putBoolean(KEY_REG_REGISTERED, true)
                .putLong(KEY_REG_LAST_VALIDATED_AT, at)
                .putLong(KEY_REG_LAST_ATTEMPT_AT, at)
                .apply();
    }

    static void resetRegistryForDeletion(Context c)throws Exception{
        clearAdminSession(c);clearGuardPauseForRevoke(c);clearTimeFixSession(c);clearUpdateSession(c);clearUninstallSession(c);
        if(!preferences(c).edit().remove(KEY_REG_PAYLOAD_HASH).remove(KEY_REG_REGISTERED_AT)
            .remove(KEY_REG_LAST_VALIDATED_AT).remove(KEY_REG_LAST_ATTEMPT_AT).remove(KEY_REG_SCHEMA_VERSION)
            .remove(KEY_REG_RETRY_STEP).remove(KEY_REG_NEXT_RETRY_AT).remove(KEY_ALLOWED)
            .putBoolean(KEY_REG_REGISTERED,false).commit())throw new IllegalStateException("Registry cleanup failed");
    }
    static void markRegistryMissing(Context c) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .putBoolean(KEY_REG_REGISTERED, false)
                .apply();
    }

    static void beginUninstallSession(Context c, String packageName) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .putLong(KEY_UNINSTALL_UNTIL, System.currentTimeMillis() + 90L * 1000L)
                .putString(KEY_UNINSTALL_PACKAGE, packageName == null ? "" : packageName)
                .apply();
    }

    static boolean isUninstallPackageAllowed(Context c, String packageName) {
        long until = c.getSharedPreferences(NAME, Context.MODE_PRIVATE).getLong(KEY_UNINSTALL_UNTIL, 0L);
        long now = System.currentTimeMillis();
        String allowed = c.getSharedPreferences(NAME, Context.MODE_PRIVATE)
                .getString(KEY_UNINSTALL_PACKAGE, "");
        return until > now
                && until - now <= 90L * 1000L
                && packageName != null
                && packageName.equals(allowed);
    }

    static void clearUninstallSession(Context c) {
        c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .remove(KEY_UNINSTALL_UNTIL)
                .remove(KEY_UNINSTALL_PACKAGE)
                .apply();
    }
}
