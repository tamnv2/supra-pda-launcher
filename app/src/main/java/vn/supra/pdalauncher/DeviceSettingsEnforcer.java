package vn.supra.pdalauncher;

import android.Manifest;
import android.app.NotificationManager;
import android.app.admin.DevicePolicyManager;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraManager;
import android.media.AudioDeviceInfo;
import android.media.AudioManager;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import android.os.UserManager;
import android.provider.Settings;
import org.json.JSONObject;
import java.util.EnumMap;
import java.util.Map;

/**
 * Android bridge around {@link DeviceSettingsPolicy}.
 * Enforces defaults, tracks authenticated 5-minute lease changes, commits independent
 * one-way exceptions per managed device, and reports verified capability outcomes.
 */
final class DeviceSettingsEnforcer {
    private static final String PREF = "managed_settings_policy_v1";
    private static final String KEY_EXCEPTIONS = "exceptions_json";
    private static final String KEY_DEVICE = "device_key";
    private static final String KEY_LEASE_ACTIVE = "lease_active";
    private static final String KEY_LEASE_ID = "lease_id";
    private static final String KEY_PRE_LEASE = "pre_lease_json";
    private static final String KEY_CHANGED_TOGGLES = "lease_changed_toggles";
    private static final String KEY_CHANGED_VOLS = "lease_changed_vols";
    private static final String KEY_CHANGED_RINGER = "lease_changed_ringer";
    private static final String KEY_LAST_TOGGLES = "lease_last_toggles";
    private static final String KEY_LAST_VOLS = "lease_last_vols";
    private static final String KEY_LAST_MAX_VOLS = "lease_last_max_vols";
    private static final String KEY_LAST_RINGER = "lease_last_ringer";
    private static final String KEY_LAST_ELAPSED = "lease_last_elapsed";
    private static final String KEY_LEASE_START = "lease_start_elapsed";
    private static final String KEY_LEASE_EXPIRES = "lease_expires_elapsed";
    private static final String KEY_LEASE_BOOT = "lease_boot_count";
    private static final String KEY_LEASE_PROCESS = "lease_process_token";
    private static final String KEY_LEASE_UID = "lease_uid";
    private static final long COALESCE_MS = 600L;
    // Strict leaf locks: NEVER call MaintenanceLease or coordinator while holding these.
    private static final Object EXCEPTIONS_LOCK = new Object();
    private static final Object LEASE_STORE_LOCK = new Object();
    private static final Object ENFORCE_IO_LOCK = new Object();

    private static volatile boolean selfEnforcing;
    private static long lastEnforceElapsed = -10_000L;
    private static volatile Boolean torchOnKnown;
    private static volatile String torchCameraId;
    private static CameraManager.TorchCallback torchCallback;
    private static boolean torchRegistered;
    private static volatile Map<DeviceSettingsPolicy.Toggle, DeviceSettingsPolicy.ControlLevel> lastControls =
            new EnumMap<>(DeviceSettingsPolicy.Toggle.class);

    private DeviceSettingsEnforcer() {}

    static boolean isSelfEnforcing() {
        return selfEnforcing;
    }

    static DeviceSettingsPolicy.ControlLevel lastControlLevel(DeviceSettingsPolicy.Toggle t) {
        DeviceSettingsPolicy.ControlLevel lvl = lastControls.get(t);
        return lvl == null ? DeviceSettingsPolicy.ControlLevel.OK : lvl;
    }

    private static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences(PREF, Context.MODE_PRIVATE);
    }

    private static String deviceKey(Context c) {
        String reg = Prefs.getRegistryDeviceKey(c);
        return reg == null ? "" : reg;
    }

    private static ComponentName admin(Context c) {
        return new ComponentName(c, LauncherAdminReceiver.class);
    }

    private static DevicePolicyManager dpm(Context c) {
        return (DevicePolicyManager) c.getSystemService(Context.DEVICE_POLICY_SERVICE);
    }

    private static boolean lifecycleBlocked(Context c) {
        return OfflineSessionJournal.revoked(c)
                || OfflineSessionJournal.maintenanceLocked(c);
    }

    private static void ensureDeviceScope(Context c) {
        String key = deviceKey(c);
        SharedPreferences p = prefs(c);
        String stored = p.getString(KEY_DEVICE, "");
        if (!key.isEmpty() && !key.equals(stored)) {
            // Different managed device: do not carry over prior device exceptions or lease.
            p.edit().clear().putString(KEY_DEVICE, key).commit();
        }
    }

    static DeviceSettingsPolicy.Exceptions loadExceptions(Context c) {
        synchronized (EXCEPTIONS_LOCK) {
            ensureDeviceScope(c);
            String raw = prefs(c).getString(KEY_EXCEPTIONS, "");
            if (raw == null || raw.isEmpty()) return new DeviceSettingsPolicy.Exceptions();
            try {
                return DeviceSettingsPolicy.Exceptions.fromJson(new JSONObject(raw));
            } catch (Exception ignored) {
                return new DeviceSettingsPolicy.Exceptions();
            }
        }
    }

    static JSONObject exceptionsJson(Context c) {
        try {
            return loadExceptions(c).toJson();
        } catch (Exception ignored) {
            return new JSONObject();
        }
    }

    private static void saveExceptions(Context c, DeviceSettingsPolicy.Exceptions ex) {
        synchronized (EXCEPTIONS_LOCK) {
            try {
                prefs(c).edit()
                        .putString(KEY_DEVICE, deviceKey(c))
                        .putString(KEY_EXCEPTIONS, ex.toJson().toString())
                        .commit();
            } catch (Exception ignored) { }
        }
    }

    private static void ensureTorchCallback(Context c) {
        if (torchRegistered || Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return;
        try {
            PackageManager pm = c.getPackageManager();
            if (pm == null || !pm.hasSystemFeature(PackageManager.FEATURE_CAMERA_FLASH)) return;
            CameraManager cm = (CameraManager) c.getSystemService(Context.CAMERA_SERVICE);
            if (cm == null) return;
            for (String id : cm.getCameraIdList()) {
                CameraCharacteristics ch = cm.getCameraCharacteristics(id);
                Boolean flash = ch.get(CameraCharacteristics.FLASH_INFO_AVAILABLE);
                Integer facing = ch.get(CameraCharacteristics.LENS_FACING);
                if (Boolean.TRUE.equals(flash) && (facing == null || facing == CameraCharacteristics.LENS_FACING_BACK)) {
                    torchCameraId = id;
                    break;
                }
            }
            if (torchCameraId == null) return;
            final Context app = c.getApplicationContext();
            torchCallback = new CameraManager.TorchCallback() {
                @Override public void onTorchModeChanged(String cameraId, boolean enabled) {
                    if (cameraId != null && cameraId.equals(torchCameraId)) {
                        torchOnKnown = enabled;
                        if (!selfEnforcing) onSettingEvent(app, "torch_changed");
                    }
                }
                @Override public void onTorchModeUnavailable(String cameraId) {
                    if (cameraId != null && cameraId.equals(torchCameraId)) {
                        torchOnKnown = null;
                    }
                }
            };
            cm.registerTorchCallback(torchCallback, new Handler(Looper.getMainLooper()));
            torchRegistered = true;
        } catch (RuntimeException | android.hardware.camera2.CameraAccessException ignored) { }
    }

    static boolean isExternalAudioOutputConnected(AudioManager am) {
        if (am == null) return false;
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                AudioDeviceInfo[] outs = am.getDevices(AudioManager.GET_DEVICES_OUTPUTS);
                for (AudioDeviceInfo info : outs) {
                    int type = info.getType();
                    if (type == AudioDeviceInfo.TYPE_WIRED_HEADSET
                            || type == AudioDeviceInfo.TYPE_WIRED_HEADPHONES
                            || type == AudioDeviceInfo.TYPE_USB_HEADSET
                            || type == AudioDeviceInfo.TYPE_BLUETOOTH_A2DP
                            || type == AudioDeviceInfo.TYPE_BLUETOOTH_SCO
                            || type == AudioDeviceInfo.TYPE_HEARING_AID) {
                        return true;
                    }
                }
                return false;
            }
            return am.isWiredHeadsetOn() || am.isBluetoothA2dpOn() || am.isBluetoothScoOn();
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private static int streamId(DeviceSettingsPolicy.AudioStream s) {
        switch (s) {
            case RING: return AudioManager.STREAM_RING;
            case NOTIFICATION: return AudioManager.STREAM_NOTIFICATION;
            case ALARM: return AudioManager.STREAM_ALARM;
            case MUSIC: return AudioManager.STREAM_MUSIC;
            default: return AudioManager.STREAM_RING;
        }
    }

    private static BluetoothAdapter btAdapter(Context c) {
        try {
            BluetoothManager bm = (BluetoothManager) c.getSystemService(Context.BLUETOOTH_SERVICE);
            return bm != null ? bm.getAdapter() : BluetoothAdapter.getDefaultAdapter();
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static boolean hasBluetoothConnectPerm(Context c) {
        if (Build.VERSION.SDK_INT < 31) return true;
        return c.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED;
    }

    private static boolean hasDndAccess(Context c) {
        if (Build.VERSION.SDK_INT < 23) return true;
        NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
        return nm != null && nm.isNotificationPolicyAccessGranted();
    }

    private static boolean hasWriteSettings(Context c) {
        if (Build.VERSION.SDK_INT < 23) return true;
        return Settings.System.canWrite(c);
    }

    static DeviceSettingsPolicy.Snapshot captureSnapshot(Context c) {
        ensureTorchCallback(c);
        AudioManager am = (AudioManager) c.getSystemService(Context.AUDIO_SERVICE);
        boolean speakerRoute = true;
        boolean volumeFixed = false;
        DeviceSettingsPolicy.RingerKind ringer = DeviceSettingsPolicy.RingerKind.NORMAL;
        if (am != null) {
            speakerRoute = !isExternalAudioOutputConnected(am);
            volumeFixed = am.isVolumeFixed();
            int rm = am.getRingerMode();
            if (rm == AudioManager.RINGER_MODE_SILENT) ringer = DeviceSettingsPolicy.RingerKind.SILENT;
            else if (rm == AudioManager.RINGER_MODE_VIBRATE) ringer = DeviceSettingsPolicy.RingerKind.VIBRATE;
            else ringer = DeviceSettingsPolicy.RingerKind.NORMAL;
        }
        DeviceSettingsPolicy.Snapshot snap = new DeviceSettingsPolicy.Snapshot(ringer, speakerRoute, volumeFixed);
        if (am != null && !volumeFixed) {
            for (DeviceSettingsPolicy.AudioStream s : DeviceSettingsPolicy.AudioStream.values()) {
                int sid = streamId(s);
                try {
                    snap.maxVolumes.put(s, am.getStreamMaxVolume(sid));
                    snap.volumes.put(s, am.getStreamVolume(sid));
                } catch (RuntimeException ignored) { }
            }
        }
        // Bluetooth
        PackageManager pm = c.getPackageManager();
        if (pm != null && pm.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH) && hasBluetoothConnectPerm(c)) {
            BluetoothAdapter adapter = btAdapter(c);
            if (adapter != null) {
                try {
                    snap.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, adapter.isEnabled());
                } catch (RuntimeException ignored) { }
            }
        }
        // DND
        if (Build.VERSION.SDK_INT >= 23) {
            NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) {
                int filter = nm.getCurrentInterruptionFilter();
                boolean dndOn = filter != NotificationManager.INTERRUPTION_FILTER_ALL
                        && filter != NotificationManager.INTERRUPTION_FILTER_UNKNOWN;
                snap.toggles.put(DeviceSettingsPolicy.Toggle.DND, dndOn);
            }
        }
        // Flashlight
        if (torchOnKnown != null) {
            snap.toggles.put(DeviceSettingsPolicy.Toggle.FLASHLIGHT, torchOnKnown);
        }
        // Auto-rotate
        try {
            int rot = Settings.System.getInt(c.getContentResolver(), Settings.System.ACCELEROMETER_ROTATION, 0);
            snap.toggles.put(DeviceSettingsPolicy.Toggle.AUTO_ROTATE, rot == 1);
        } catch (RuntimeException ignored) { }
        // Battery saver
        try {
            PowerManager power = (PowerManager) c.getSystemService(Context.POWER_SERVICE);
            if (power != null) {
                snap.toggles.put(DeviceSettingsPolicy.Toggle.BATTERY_SAVER, power.isPowerSaveMode());
            }
        } catch (RuntimeException ignored) { }
        // Airplane mode
        try {
            int air = Settings.Global.getInt(c.getContentResolver(), Settings.Global.AIRPLANE_MODE_ON, 0);
            snap.toggles.put(DeviceSettingsPolicy.Toggle.AIRPLANE_MODE, air == 1);
        } catch (RuntimeException ignored) { }
        return snap;
    }

    private static JSONObject snapshotToJson(DeviceSettingsPolicy.Snapshot s) {
        JSONObject obj = new JSONObject();
        try {
            obj.put("ringer", s.ringer.name());
            obj.put("speaker", s.speakerRoute);
            obj.put("fixed", s.volumeFixed);
            JSONObject vols = new JSONObject();
            JSONObject maxs = new JSONObject();
            for (DeviceSettingsPolicy.AudioStream st : DeviceSettingsPolicy.AudioStream.values()) {
                if (s.volumes.containsKey(st)) vols.put(st.name(), s.volume(st));
                if (s.maxVolumes.containsKey(st)) maxs.put(st.name(), s.maxVolume(st));
            }
            obj.put("volumes", vols);
            obj.put("max_volumes", maxs);
            JSONObject togs = new JSONObject();
            for (Map.Entry<DeviceSettingsPolicy.Toggle, Boolean> e : s.toggles.entrySet()) {
                togs.put(e.getKey().name(), e.getValue());
            }
            obj.put("toggles", togs);
        } catch (Exception ignored) { }
        return obj;
    }

    private static DeviceSettingsPolicy.Snapshot snapshotFromJson(String raw) {
        if (raw == null || raw.isEmpty()) return null;
        try {
            JSONObject obj = new JSONObject(raw);
            DeviceSettingsPolicy.RingerKind rk = DeviceSettingsPolicy.RingerKind.NORMAL;
            try { rk = DeviceSettingsPolicy.RingerKind.valueOf(obj.optString("ringer", "NORMAL")); }
            catch (IllegalArgumentException ignored) { }
            DeviceSettingsPolicy.Snapshot s = new DeviceSettingsPolicy.Snapshot(
                    rk, obj.optBoolean("speaker", true), obj.optBoolean("fixed", false));
            JSONObject vols = obj.optJSONObject("volumes");
            JSONObject maxs = obj.optJSONObject("max_volumes");
            for (DeviceSettingsPolicy.AudioStream st : DeviceSettingsPolicy.AudioStream.values()) {
                if (vols != null && vols.has(st.name())) s.volumes.put(st, vols.optInt(st.name(), -1));
                if (maxs != null && maxs.has(st.name())) s.maxVolumes.put(st, maxs.optInt(st.name(), -1));
            }
            JSONObject togs = obj.optJSONObject("toggles");
            if (togs != null) {
                for (DeviceSettingsPolicy.Toggle t : DeviceSettingsPolicy.Toggle.values()) {
                    if (togs.has(t.name())) s.toggles.put(t, togs.optBoolean(t.name(), false));
                }
            }
            return s;
        } catch (Exception ignored) {
            return null;
        }
    }

    /** Called immediately when an authenticated 5-minute guard pause lease starts. */
    static void onLeaseStarted(Context c) {
        onLeaseStarted(c, MaintenanceLease.snapshotState(c));
    }

    static void onLeaseStarted(Context c, MaintenanceLease.State leaseState) {
        if (c == null || leaseState == null || lifecycleBlocked(c)) return;
        DeviceSettingsPolicy.Snapshot baseline = captureSnapshot(c);
        synchronized (LEASE_STORE_LOCK) {
            ensureDeviceScope(c);
            SharedPreferences p = prefs(c);
            String existingUid = p.getString(KEY_LEASE_UID, "");
            if (p.getBoolean(KEY_LEASE_ACTIVE, false) && existingUid.equals(leaseState.leaseId)) return;
            p.edit()
                    .putString(KEY_DEVICE, deviceKey(c))
                    .putBoolean(KEY_LEASE_ACTIVE, true)
                    .putString(KEY_LEASE_UID, leaseState.leaseId)
                    .putLong(KEY_LEASE_ID, leaseState.startedAtElapsed)
                    .putLong(KEY_LEASE_START, leaseState.startedAtElapsed)
                    .putLong(KEY_LEASE_EXPIRES, leaseState.expiresAtElapsed)
                    .putInt(KEY_LEASE_BOOT, leaseState.bootCount)
                    .putString(KEY_LEASE_PROCESS, leaseState.processToken)
                    .putString(KEY_PRE_LEASE, snapshotToJson(baseline).toString())
                    .putString(KEY_CHANGED_TOGGLES, "{}")
                    .putString(KEY_CHANGED_VOLS, "{}")
                    .putBoolean(KEY_CHANGED_RINGER, false)
                    .putString(KEY_LAST_TOGGLES, "{}")
                    .putString(KEY_LAST_VOLS, "{}")
                    .putString(KEY_LAST_MAX_VOLS, "{}")
                    .remove(KEY_LAST_RINGER)
                    .putLong(KEY_LAST_ELAPSED, -1L)
                    .commit();
        }
        // Temporarily lift narrow DPM restrictions so the admin can adjust during the 5-min window.
        clearAllManagedDpmRestrictions(c);
    }

    /**
     * Deadlock-free transition handler executed strictly with {@link LeaseTransitionCoordinator}'s
     * lock RELEASED. Guards the exception write via {@code applyIfCurrent(ticket, ...)} so a
     * concurrent revoke/reboot/new lease can never be overwritten or committed twice.
     */
    static void handleClaimedTransition(Context c, LeaseTransitionCoordinator.TransitionTicket ticket) {
        if (c == null || ticket == null || ticket.lease == null) return;
        final String targetUid = ticket.lease.leaseId;
        if (lifecycleBlocked(c) || !ticket.shouldCommitExceptions()) {
            discardLeaseIfMatches(c, targetUid);
            return;
        }
        final boolean earlyStop = (ticket.kind == LeaseTransitionCoordinator.OutcomeKind.EARLY_STOP);
        final DeviceSettingsPolicy.LeaseRecord rec;
        synchronized (LEASE_STORE_LOCK) {
            ensureDeviceScope(c);
            SharedPreferences p = prefs(c);
            if (!p.getBoolean(KEY_LEASE_ACTIVE, false)) return;
            String storedUid = p.getString(KEY_LEASE_UID, "");
            if (!storedUid.isEmpty() && !targetUid.isEmpty() && !storedUid.equals(targetUid)) {
                // Record now belongs to a newer lease; never touch it!
                return;
            }
            rec = loadLeaseRecord(p);
            if (rec.startedElapsed != ticket.lease.startedElapsed
                    || rec.expiresElapsed != ticket.lease.expiresElapsed) {
                return;
            }
        }
        DeviceSettingsPolicy.Snapshot earlySnap = null;
        long startRead = ticket.observedNowElapsed;
        long endRead = ticket.observedNowElapsed;
        boolean transientEvent = LocateController.isRinging(c);
        if (earlyStop) {
            startRead = SystemClock.elapsedRealtime();
            earlySnap = captureSnapshot(c);
            endRead = SystemClock.elapsedRealtime();
        }
        final DeviceSettingsPolicy.Snapshot finalEarlySnap = earlySnap;
        final long finalStartRead = startRead;
        final long finalEndRead = endRead;
        final boolean finalTransient = transientEvent;
        final String currentDev = deviceKey(c);
        final String currentProc = MaintenanceLease.processToken();

        // Check ticket validity atomically RIGHT BEFORE writing exceptions.
        boolean applied = MaintenanceLease.coordinator().applyIfCurrent(ticket, () -> {
            DeviceSettingsPolicy.Exceptions ex = loadExceptions(c);
            boolean committed = rec.commitAt(
                    earlyStop,
                    finalEarlySnap,
                    finalStartRead,
                    finalEndRead,
                    ticket.observedBoot,
                    currentProc,
                    currentDev,
                    finalTransient,
                    ex);
            if (committed) {
                saveExceptions(c, ex);
            }
        });
        discardLeaseIfMatches(c, targetUid);
        if (!applied) {
            return;
        }
        // Re-verify epoch/identity/absence of new lease atomically at the exact enforcement gate;
        // run final enforcement strictly outside coordinator.lock (zero stale writes, zero gap).
        MaintenanceLease.coordinator().runFinalEnforceIfCurrent(
                ticket,
                MaintenanceLease.storeFor(c),
                () -> enforceInternal(c, "lease_end", true, false));
    }

    /** Clears stored lease metadata ONLY if it matches {@code targetLeaseId} (never wipes a new lease). */
    private static void discardLeaseIfMatches(Context c, String targetLeaseId) {
        if (c == null) return;
        synchronized (LEASE_STORE_LOCK) {
            SharedPreferences p = prefs(c);
            if (targetLeaseId != null && !targetLeaseId.isEmpty()) {
                String storedUid = p.getString(KEY_LEASE_UID, "");
                if (!storedUid.isEmpty() && !storedUid.equals(targetLeaseId)) {
                    return;
                }
            }
            clearLeasePrefsLocked(p);
        }
    }

    private static void clearLeasePrefsLocked(SharedPreferences p) {
        p.edit()
                .putBoolean(KEY_LEASE_ACTIVE, false)
                .remove(KEY_LEASE_UID)
                .remove(KEY_LEASE_ID)
                .remove(KEY_LEASE_START)
                .remove(KEY_LEASE_EXPIRES)
                .remove(KEY_LEASE_BOOT)
                .remove(KEY_LEASE_PROCESS)
                .remove(KEY_PRE_LEASE)
                .remove(KEY_CHANGED_TOGGLES)
                .remove(KEY_CHANGED_VOLS)
                .remove(KEY_CHANGED_RINGER)
                .remove(KEY_LAST_TOGGLES)
                .remove(KEY_LAST_VOLS)
                .remove(KEY_LAST_MAX_VOLS)
                .remove(KEY_LAST_RINGER)
                .remove(KEY_LAST_ELAPSED)
                .commit();
    }

    /** Called on boot, revoke, or maintenance reset: never commits new exceptions. */
    static void discardLeaseWithoutCommit(Context c) {
        if (c == null) return;
        synchronized (LEASE_STORE_LOCK) {
            clearLeasePrefsLocked(prefs(c));
        }
    }

    /** Called from GuardService 5s tick and MainActivity ticks so expired leases commit in any app. */
    static void tick(Context c) {
        if (c == null) return;
        ensureTorchCallback(c);
        if (lifecycleBlocked(c)) {
            MaintenanceLease.revokeOnBoot(c);
            return;
        }
        // Check lease status through single coordinator FIRST (never while holding any other lock!).
        boolean leaseActive = MaintenanceLease.isActive(c);
        if (MaintenanceLease.isTransitionInFlight()) return;
        if (leaseActive) {
            observeCurrentDuringLease(c);
            return;
        }
        boolean staleActive;
        synchronized (LEASE_STORE_LOCK) {
            staleActive = prefs(c).getBoolean(KEY_LEASE_ACTIVE, false);
        }
        if (staleActive) {
            // MaintenanceLease was cleared externally; discard stale uncommitted metadata without reading live state.
            discardLeaseWithoutCommit(c);
        }
        enforceInternal(c, "tick", false, false);
    }

    static void onSettingEvent(Context c, String reason) {
        if (c == null || selfEnforcing || lifecycleBlocked(c)) return;
        boolean leaseActive = MaintenanceLease.isActive(c);
        if (MaintenanceLease.isTransitionInFlight()) return;
        if (leaseActive) {
            observeCurrentDuringLease(c);
            return;
        }
        enforceInternal(c, reason, false, false);
    }

    /** Direct in-Launcher button action to turn OFF a single exception and re-lock it. */
    static void disableException(Context c, DeviceSettingsPolicy.Toggle toggle) {
        if (c == null || toggle == null || lifecycleBlocked(c)) return;
        synchronized (EXCEPTIONS_LOCK) {
            DeviceSettingsPolicy.Exceptions ex = loadExceptions(c);
            ex.setToggleAllowed(toggle, false);
            saveExceptions(c, ex);
        }
        enforce(c, "manual_disable_exception", true);
    }

    private static DeviceSettingsPolicy.LeaseRecord loadLeaseRecord(SharedPreferences p) {
        DeviceSettingsPolicy.LeaseRecord rec = new DeviceSettingsPolicy.LeaseRecord();
        rec.active = p.getBoolean(KEY_LEASE_ACTIVE, false);
        rec.leaseId = p.getLong(KEY_LEASE_ID, 0L);
        rec.deviceKey = p.getString(KEY_DEVICE, "");
        rec.startedElapsed = p.getLong(KEY_LEASE_START, 0L);
        rec.expiresElapsed = p.getLong(KEY_LEASE_EXPIRES, 0L);
        rec.bootCount = p.getInt(KEY_LEASE_BOOT, -1);
        rec.processToken = p.getString(KEY_LEASE_PROCESS, "");
        rec.preLease = snapshotFromJson(p.getString(KEY_PRE_LEASE, ""));
        rec.ringerChangedInLease = p.getBoolean(KEY_CHANGED_RINGER, false);
        rec.lastValidObservedElapsed = p.getLong(KEY_LAST_ELAPSED, -1L);
        String lastRinger = p.getString(KEY_LAST_RINGER, "");
        if (!lastRinger.isEmpty()) {
            try { rec.lastValidRinger = DeviceSettingsPolicy.RingerKind.valueOf(lastRinger); }
            catch (IllegalArgumentException ignored) { }
        }
        try {
            JSONObject togs = new JSONObject(p.getString(KEY_CHANGED_TOGGLES, "{}"));
            for (DeviceSettingsPolicy.Toggle t : DeviceSettingsPolicy.Toggle.values()) {
                if (togs.optBoolean(t.name(), false)) rec.toggleChangedInLease.put(t, true);
            }
        } catch (Exception ignored) { }
        try {
            JSONObject lastTogs = new JSONObject(p.getString(KEY_LAST_TOGGLES, "{}"));
            for (DeviceSettingsPolicy.Toggle t : DeviceSettingsPolicy.Toggle.values()) {
                if (lastTogs.has(t.name())) rec.lastValidToggles.put(t, lastTogs.optBoolean(t.name(), false));
            }
        } catch (Exception ignored) { }
        try {
            JSONObject vols = new JSONObject(p.getString(KEY_CHANGED_VOLS, "{}"));
            for (DeviceSettingsPolicy.AudioStream s : DeviceSettingsPolicy.AudioStream.values()) {
                if (vols.optBoolean(s.name(), false)) rec.volumeChangedInLease.put(s, true);
            }
        } catch (Exception ignored) { }
        try {
            JSONObject lastVols = new JSONObject(p.getString(KEY_LAST_VOLS, "{}"));
            JSONObject lastMaxs = new JSONObject(p.getString(KEY_LAST_MAX_VOLS, "{}"));
            for (DeviceSettingsPolicy.AudioStream s : DeviceSettingsPolicy.AudioStream.values()) {
                if (lastVols.has(s.name())) rec.lastValidVolumes.put(s, lastVols.optInt(s.name(), -1));
                if (lastMaxs.has(s.name())) rec.lastValidMaxVolumes.put(s, lastMaxs.optInt(s.name(), -1));
            }
        } catch (Exception ignored) { }
        return rec;
    }

    private static void observeCurrentDuringLease(Context c) {
        final DeviceSettingsPolicy.LeaseRecord rec;
        final String storedUid;
        synchronized (LEASE_STORE_LOCK) {
            SharedPreferences p = prefs(c);
            if (!p.getBoolean(KEY_LEASE_ACTIVE, false)) return;
            storedUid = p.getString(KEY_LEASE_UID, "");
            rec = loadLeaseRecord(p);
        }
        if (!rec.active || rec.preLease == null) return;
        long startRead = SystemClock.elapsedRealtime();
        int boot = MaintenanceLease.currentBootCount(c);
        String token = MaintenanceLease.processToken();
        String dev = deviceKey(c);
        // Reject immediately if already past expiresElapsed before reading hardware state.
        if (!rec.isTimestampInLease(startRead, startRead, boot, token, dev)) {
            MaintenanceLease.isActive(c);
            return;
        }
        DeviceSettingsPolicy.Snapshot cur = captureSnapshot(c);
        long endRead = SystemClock.elapsedRealtime();
        // Post-read check rejects callbacks whose read crossed expiresElapsed!
        boolean changed = rec.observeAt(cur, startRead, endRead, boot, token, dev, LocateController.isRinging(c));
        if (!changed) return; // Avoid redundant disk writes when state did not change.
        synchronized (LEASE_STORE_LOCK) {
            SharedPreferences p = prefs(c);
            if (!p.getBoolean(KEY_LEASE_ACTIVE, false)) return;
            if (!storedUid.isEmpty() && !storedUid.equals(p.getString(KEY_LEASE_UID, ""))) {
                return; // Lease changed while capturing snapshot; discard stale observation.
            }
            try {
                JSONObject togs = new JSONObject();
                for (Map.Entry<DeviceSettingsPolicy.Toggle, Boolean> e : rec.toggleChangedInLease.entrySet()) {
                    if (Boolean.TRUE.equals(e.getValue())) togs.put(e.getKey().name(), true);
                }
                JSONObject lastTogs = new JSONObject();
                for (Map.Entry<DeviceSettingsPolicy.Toggle, Boolean> e : rec.lastValidToggles.entrySet()) {
                    if (e.getValue() != null) lastTogs.put(e.getKey().name(), e.getValue());
                }
                JSONObject vols = new JSONObject();
                for (Map.Entry<DeviceSettingsPolicy.AudioStream, Boolean> e : rec.volumeChangedInLease.entrySet()) {
                    if (Boolean.TRUE.equals(e.getValue())) vols.put(e.getKey().name(), true);
                }
                JSONObject lastVols = new JSONObject();
                JSONObject lastMaxs = new JSONObject();
                for (Map.Entry<DeviceSettingsPolicy.AudioStream, Integer> e : rec.lastValidVolumes.entrySet()) {
                    if (e.getValue() != null) lastVols.put(e.getKey().name(), e.getValue());
                }
                for (Map.Entry<DeviceSettingsPolicy.AudioStream, Integer> e : rec.lastValidMaxVolumes.entrySet()) {
                    if (e.getValue() != null) lastMaxs.put(e.getKey().name(), e.getValue());
                }
                SharedPreferences.Editor ed = p.edit()
                        .putString(KEY_CHANGED_TOGGLES, togs.toString())
                        .putString(KEY_LAST_TOGGLES, lastTogs.toString())
                        .putString(KEY_CHANGED_VOLS, vols.toString())
                        .putString(KEY_LAST_VOLS, lastVols.toString())
                        .putString(KEY_LAST_MAX_VOLS, lastMaxs.toString())
                        .putBoolean(KEY_CHANGED_RINGER, rec.ringerChangedInLease)
                        .putLong(KEY_LAST_ELAPSED, rec.lastValidObservedElapsed);
                if (rec.lastValidRinger != null) ed.putString(KEY_LAST_RINGER, rec.lastValidRinger.name());
                ed.commit();
            } catch (Exception ignored) { }
        }
    }

    static void enforce(Context c, String reason, boolean force) {
        enforceInternal(c, reason, force, true);
    }

    private static void enforceInternal(Context c, String reason, boolean force, boolean checkLease) {
        if (c == null || lifecycleBlocked(c)) return;
        // Check lease & in-flight transition BEFORE acquiring ENFORCE_IO_LOCK (strict DAG).
        if (checkLease) {
            if (MaintenanceLease.isActive(c)) return;
            if (MaintenanceLease.isTransitionInFlight()) return;
        }
        synchronized (ENFORCE_IO_LOCK) {
            if (checkLease && MaintenanceLease.isTransitionInFlight()) return;
            long now = SystemClock.elapsedRealtime();
            if (!force && (selfEnforcing || (now - lastEnforceElapsed >= 0L && now - lastEnforceElapsed < COALESCE_MS))) {
                return;
            }
            selfEnforcing = true;
            lastEnforceElapsed = now;
            try {
            boolean isOwner = EnterprisePolicy.isOwner(c);
            boolean locateRinging = LocateController.isRinging(c);
            DeviceSettingsPolicy.Exceptions ex = loadExceptions(c);
            DeviceSettingsPolicy.Snapshot live = captureSnapshot(c);
            DeviceSettingsPolicy.EnforcementPlan plan = DeviceSettingsPolicy.evaluateEnforcement(
                    live, ex, isOwner, false, locateRinging, false);
            if (plan.exceptionsChanged) {
                saveExceptions(c, ex);
            }

            // 1. Toggles: turn OFF unapproved toggles where permitted & apply narrow DPM blocks when Owner.
            boolean btExportLeaseValid = BluetoothDiagnosticExport.isBluetoothTemporarilyPermitted(c);
            Map<DeviceSettingsPolicy.Toggle, DeviceSettingsPolicy.ControlLevel> controls =
                    new EnumMap<>(DeviceSettingsPolicy.Toggle.class);
            PackageManager pm = c.getPackageManager();
            for (DeviceSettingsPolicy.Toggle t : DeviceSettingsPolicy.Toggle.values()) {
                boolean hw = true;
                boolean perm = true;
                boolean policyOk = false;
                if (t == DeviceSettingsPolicy.Toggle.BLUETOOTH) {
                    hw = pm != null && pm.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH);
                    perm = hasBluetoothConnectPerm(c);
                    if (btExportLeaseValid) {
                        // A1 temporary Bluetooth export lease: lift ONLY our own Bluetooth restriction.
                        if (isOwner) setManagedDpmRestriction(c, t, false);
                        controls.put(t, DeviceSettingsPolicy.ControlLevel.OK);
                        continue;
                    }
                } else if (t == DeviceSettingsPolicy.Toggle.FLASHLIGHT) {
                    hw = pm != null && pm.hasSystemFeature(PackageManager.FEATURE_CAMERA_FLASH);
                } else if (t == DeviceSettingsPolicy.Toggle.DND) {
                    perm = hasDndAccess(c);
                } else if (t == DeviceSettingsPolicy.Toggle.AUTO_ROTATE) {
                    perm = hasWriteSettings(c);
                }

                if (Boolean.TRUE.equals(plan.turnOffToggles.get(t))) {
                    tryTurnOffToggle(c, t);
                }
                if (isOwner && plan.applyDpmBlock.containsKey(t)) {
                    boolean block = Boolean.TRUE.equals(plan.applyDpmBlock.get(t));
                    policyOk = setManagedDpmRestriction(c, t, block);
                }
                controls.put(t, DeviceSettingsPolicy.classifyToggleControl(
                        t, isOwner, Build.VERSION.SDK_INT, hw, perm, policyOk,
                        ex.isToggleAllowed(t), false));
            }
            lastControls = controls;

            // 2. Ringer & Speaker streams (skip call/headset routes; respect fixed volume & Locate).
            AudioManager am = (AudioManager) c.getSystemService(Context.AUDIO_SERVICE);
            if (am != null && !live.volumeFixed) {
                if (plan.enforceRingerNormal && hasDndAccess(c)) {
                    try {
                        if (am.getRingerMode() != AudioManager.RINGER_MODE_NORMAL) {
                            am.setRingerMode(AudioManager.RINGER_MODE_NORMAL);
                        }
                    } catch (RuntimeException ignored) { }
                }
                if (live.speakerRoute && !locateRinging) {
                    for (Map.Entry<DeviceSettingsPolicy.AudioStream, Integer> e : plan.targetVolumes.entrySet()) {
                        int sid = streamId(e.getKey());
                        int target = e.getValue();
                        try {
                            int max = am.getStreamMaxVolume(sid);
                            int clamped = Math.max(0, Math.min(target, max));
                            if (am.getStreamVolume(sid) < clamped) {
                                am.setStreamVolume(sid, clamped, 0);
                            }
                        } catch (RuntimeException ignored) { }
                    }
                }
            }
        } finally {
            selfEnforcing = false;
        }
        }
    }

    private static void tryTurnOffToggle(Context c, DeviceSettingsPolicy.Toggle t) {
        switch (t) {
            case BLUETOOTH:
                if (Build.VERSION.SDK_INT >= 33 || !hasBluetoothConnectPerm(c)) return;
                try {
                    BluetoothAdapter adapter = btAdapter(c);
                    if (adapter != null && adapter.isEnabled()) {
                        //noinspection deprecation
                        adapter.disable();
                    }
                } catch (RuntimeException ignored) { }
                break;
            case DND:
                if (Build.VERSION.SDK_INT < 23 || !hasDndAccess(c)) return;
                try {
                    NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
                    if (nm != null && nm.getCurrentInterruptionFilter() != NotificationManager.INTERRUPTION_FILTER_ALL) {
                        nm.setInterruptionFilter(NotificationManager.INTERRUPTION_FILTER_ALL);
                    }
                } catch (RuntimeException ignored) { }
                break;
            case FLASHLIGHT:
                if (Build.VERSION.SDK_INT < 23 || torchCameraId == null) return;
                try {
                    CameraManager cm = (CameraManager) c.getSystemService(Context.CAMERA_SERVICE);
                    if (cm != null && Boolean.TRUE.equals(torchOnKnown)) {
                        cm.setTorchMode(torchCameraId, false);
                    }
                } catch (Exception ignored) { }
                break;
            case AUTO_ROTATE:
                if (!hasWriteSettings(c)) return;
                try {
                    Settings.System.putInt(c.getContentResolver(), Settings.System.ACCELEROMETER_ROTATION, 0);
                } catch (RuntimeException ignored) { }
                break;
            case BATTERY_SAVER:
            case AIRPLANE_MODE:
                // OS/API restricted for normal apps and non-system DPM; never fake toggle.
                break;
        }
    }

    /** Narrow DPM restrictions ONLY (never DISALLOW_ADJUST_VOLUME, never disable status bar). */
    private static boolean setManagedDpmRestriction(Context c, DeviceSettingsPolicy.Toggle t, boolean restrict) {
        if (!EnterprisePolicy.isOwner(c)) return false;
        String key = null;
        if (t == DeviceSettingsPolicy.Toggle.AIRPLANE_MODE && Build.VERSION.SDK_INT >= 28) {
            key = UserManager.DISALLOW_AIRPLANE_MODE;
        } else if (t == DeviceSettingsPolicy.Toggle.BLUETOOTH && Build.VERSION.SDK_INT >= 26) {
            key = UserManager.DISALLOW_BLUETOOTH;
        }
        if (key == null) return false;
        try {
            DevicePolicyManager manager = dpm(c);
            UserManager um = (UserManager) c.getSystemService(Context.USER_SERVICE);
            if (manager == null || um == null) return false;
            if (restrict) manager.addUserRestriction(admin(c), key);
            else manager.clearUserRestriction(admin(c), key);
            return um.hasUserRestriction(key) == restrict;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private static void clearAllManagedDpmRestrictions(Context c) {
        if (!EnterprisePolicy.isOwner(c)) return;
        setManagedDpmRestriction(c, DeviceSettingsPolicy.Toggle.BLUETOOTH, false);
        setManagedDpmRestriction(c, DeviceSettingsPolicy.Toggle.AIRPLANE_MODE, false);
    }
}
