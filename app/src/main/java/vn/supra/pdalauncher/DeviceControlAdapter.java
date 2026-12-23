package vn.supra.pdalauncher;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.os.UserManager;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Fail-safe adapter separating Device Owner (OWNER) and Standard (NORMAL) modes,
 * and building the L7 {@code launcher_capabilities} payload aligned with backend relay.
 */
final class DeviceControlAdapter {
    static final String MODE_DEVICE_OWNER = "DEVICE_OWNER";
    static final String MODE_STANDARD = "STANDARD";

    static final String HEALTH_HEALTHY = "HEALTHY";
    static final String HEALTH_MAINTENANCE_PAUSED = "MAINTENANCE_PAUSED";
    static final String HEALTH_DEGRADED = "DEGRADED";

    enum Mode {
        OWNER,
        NORMAL
    }

    static final class Capabilities {
        final String launcherMode;
        final String enforcementHealth;
        final String lockLevel;
        final boolean homeVerified;
        final boolean guardConnected;

        Capabilities(
                String launcherMode,
                String enforcementHealth,
                String lockLevel,
                boolean homeVerified,
                boolean guardConnected) {
            this.launcherMode = sanitizeEnum(launcherMode, MODE_STANDARD);
            this.enforcementHealth = sanitizeEnum(enforcementHealth, HEALTH_DEGRADED);
            this.lockLevel = sanitizeEnum(lockLevel, LockController.UNLOCKED);
            this.homeVerified = homeVerified;
            this.guardConnected = guardConnected;
        }

        JSONObject toJson() throws JSONException {
            return new JSONObject()
                    .put("launcher_mode", launcherMode)
                    .put("enforcement_health", enforcementHealth)
                    .put("lock_level", lockLevel)
                    .put("home_verified", homeVerified)
                    .put("guard_connected", guardConnected);
        }
    }

    /**
     * Privileged Device Owner operations abstracted for fail-safe dispatch and JVM unit testing.
     */
    interface OwnerBackend {
        void syncPolicy();
        boolean setLockTaskPackages(String[] packages);
        boolean setDebuggingRestricted(boolean restrict);
        boolean ensurePersistentHome();
    }

    private DeviceControlAdapter() {}

    static String sanitizeEnum(String raw, String fallback) {
        if (raw == null) return fallback;
        String trimmed = raw.trim();
        return trimmed.matches("[A-Za-z0-9_:-]{1,64}") ? trimmed : fallback;
    }

    static Mode resolveMode(boolean isDeviceOwner) {
        return isDeviceOwner ? Mode.OWNER : Mode.NORMAL;
    }

    static Mode currentMode(Context c) {
        return resolveMode(EnterprisePolicy.isOwner(c));
    }

    static Capabilities buildCapabilities(
            boolean isOwner,
            boolean ownerPolicyEnabled,
            boolean homeVerified,
            boolean guardConnected,
            boolean guardPaused,
            boolean maintenanceLocked,
            String lockLevel) {
        String mode = isOwner ? MODE_DEVICE_OWNER : MODE_STANDARD;
        String health;
        if (maintenanceLocked || guardPaused) {
            health = HEALTH_MAINTENANCE_PAUSED;
        } else if (homeVerified && (isOwner ? ownerPolicyEnabled : guardConnected)) {
            health = HEALTH_HEALTHY;
        } else {
            health = HEALTH_DEGRADED;
        }
        String cleanLock = sanitizeEnum(lockLevel, LockController.UNLOCKED);
        return new Capabilities(mode, health, cleanLock, homeVerified, guardConnected);
    }

    static Capabilities collectCapabilities(Context c) {
        boolean isOwner = EnterprisePolicy.isOwner(c);
        boolean ownerPolicyEnabled = isOwner && EnterprisePolicy.enabled(c);
        boolean homeVerified = EnterprisePolicy.isDefaultHome(c);
        boolean guardConnected = GuardService.isConnected();
        boolean guardPaused = Prefs.isGuardPaused(c);
        boolean maintenanceLocked = OfflineSessionJournal.maintenanceLocked(c);
        String lockLevel = LockController.level(c);
        return buildCapabilities(
                isOwner,
                ownerPolicyEnabled,
                homeVerified,
                guardConnected,
                guardPaused,
                maintenanceLocked,
                lockLevel);
    }

    static JSONObject capabilitiesJson(Context c) throws JSONException {
        return collectCapabilities(c).toJson();
    }

    /**
     * Applies package policy safely. Never invokes Owner APIs in NORMAL mode.
     */
    static boolean applyPackagePolicy(Mode mode, OwnerBackend backend) {
        if (mode != Mode.OWNER || backend == null) return false;
        try {
            backend.syncPolicy();
            return true;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    /**
     * Configures LockTask packages safely. Never invokes Owner APIs in NORMAL mode.
     */
    static boolean setLockTaskPackages(Mode mode, OwnerBackend backend, String[] packages) {
        if (mode != Mode.OWNER || backend == null || packages == null) return false;
        try {
            return backend.setLockTaskPackages(packages);
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    /**
     * Toggles debugging restriction safely. Never invokes Owner APIs in NORMAL mode.
     */
    static boolean setDebuggingRestricted(Mode mode, OwnerBackend backend, boolean restrict) {
        if (mode != Mode.OWNER || backend == null) return false;
        try {
            return backend.setDebuggingRestricted(restrict);
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    /**
     * Ensures persistent HOME safely. Never invokes Owner APIs in NORMAL mode.
     */
    static boolean ensurePersistentHome(Mode mode, OwnerBackend backend, boolean homeCurrentlyVerified) {
        if (mode != Mode.OWNER || backend == null) return homeCurrentlyVerified;
        try {
            return backend.ensurePersistentHome();
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private static OwnerBackend androidOwnerBackend(Context c) {
        final Context app = c.getApplicationContext();
        return new OwnerBackend() {
            @Override
            public void syncPolicy() {
                EnterprisePolicy.sync(app);
            }

            @Override
            public boolean setLockTaskPackages(String[] packages) {
                DevicePolicyManager dpm = (DevicePolicyManager) app.getSystemService(Context.DEVICE_POLICY_SERVICE);
                if (dpm == null) return false;
                ComponentName admin = new ComponentName(app, LauncherAdminReceiver.class);
                dpm.setLockTaskPackages(admin, packages);
                return packages.length == 0 || dpm.isLockTaskPermitted(app.getPackageName());
            }

            @Override
            public boolean setDebuggingRestricted(boolean restrict) {
                DevicePolicyManager dpm = (DevicePolicyManager) app.getSystemService(Context.DEVICE_POLICY_SERVICE);
                if (dpm == null) return false;
                ComponentName admin = new ComponentName(app, LauncherAdminReceiver.class);
                if (restrict) dpm.addUserRestriction(admin, UserManager.DISALLOW_DEBUGGING_FEATURES);
                else dpm.clearUserRestriction(admin, UserManager.DISALLOW_DEBUGGING_FEATURES);
                return true;
            }

            @Override
            public boolean ensurePersistentHome() {
                EnterprisePolicy.ensureOwnerDefaults(app);
                return EnterprisePolicy.isDefaultHome(app);
            }
        };
    }

    static boolean applyPackagePolicy(Context c) {
        return applyPackagePolicy(currentMode(c), androidOwnerBackend(c));
    }

    static boolean setLockTaskPackages(Context c, String[] packages) {
        return setLockTaskPackages(currentMode(c), androidOwnerBackend(c), packages);
    }

    static boolean setDebuggingRestricted(Context c, boolean restrict) {
        return setDebuggingRestricted(currentMode(c), androidOwnerBackend(c), restrict);
    }

    static boolean ensurePersistentHome(Context c) {
        return ensurePersistentHome(currentMode(c), androidOwnerBackend(c), EnterprisePolicy.isDefaultHome(c));
    }
}
