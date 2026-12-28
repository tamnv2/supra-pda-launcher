package vn.supra.pdalauncher;

import org.json.JSONException;
import org.json.JSONObject;
import java.util.EnumMap;
import java.util.Map;

/**
 * Pure-Java one-way device settings policy engine shared by Device Owner and Standard modes.
 *
 * Rules:
 * - Defaults: ringer=NORMAL, speaker streams (RING/NOTIFICATION/ALARM/MUSIC)=max,
 *   toggles (BT/DND/FLASHLIGHT/AUTO_ROTATE/BATTERY_SAVER/AIRPLANE_MODE)=OFF.
 * - Never adjusts voice call or headset/external audio routes.
 * - Authenticated 5-minute lease suspends enforcement and records pre-lease state.
 * - When the lease ends cleanly (early stop or expiry), commits independent exceptions ONCE.
 * - Exceptions are strictly one-way toward default: turning a toggle OFF clears only its own
 *   exception; raising speaker volume ratchets its floor UP (never back down).
 * - Boot/revoke/crash never mints new exceptions; previously committed exceptions survive reboot.
 */
final class DeviceSettingsPolicy {
    enum Toggle {
        BLUETOOTH,
        DND,
        FLASHLIGHT,
        AUTO_ROTATE,
        BATTERY_SAVER,
        AIRPLANE_MODE
    }

    enum AudioStream {
        RING,
        NOTIFICATION,
        ALARM,
        MUSIC
    }

    enum RingerKind {
        NORMAL,
        VIBRATE,
        SILENT
    }

    enum ControlLevel {
        PREVENTED_BY_POLICY,
        RESTORE_AFTER_CHANGE,
        MISSING_PERMISSION,
        ROM_OR_API_LIMITED,
        UNSUPPORTED_HARDWARE,
        EXCEPTION_ALLOWED,
        LEASE_PAUSED,
        OK
    }

    static final class Snapshot {
        final RingerKind ringer;
        final boolean speakerRoute;
        final boolean volumeFixed;
        final Map<AudioStream, Integer> volumes = new EnumMap<>(AudioStream.class);
        final Map<AudioStream, Integer> maxVolumes = new EnumMap<>(AudioStream.class);
        final Map<Toggle, Boolean> toggles = new EnumMap<>(Toggle.class);

        Snapshot(RingerKind ringer, boolean speakerRoute, boolean volumeFixed) {
            this.ringer = ringer == null ? RingerKind.NORMAL : ringer;
            this.speakerRoute = speakerRoute;
            this.volumeFixed = volumeFixed;
        }

        Snapshot copy() {
            Snapshot c = new Snapshot(ringer, speakerRoute, volumeFixed);
            c.volumes.putAll(volumes);
            c.maxVolumes.putAll(maxVolumes);
            c.toggles.putAll(toggles);
            return c;
        }

        boolean isToggleOn(Toggle t) {
            Boolean v = toggles.get(t);
            return Boolean.TRUE.equals(v);
        }

        int volume(AudioStream s) {
            Integer v = volumes.get(s);
            return v == null ? -1 : v;
        }

        int maxVolume(AudioStream s) {
            Integer v = maxVolumes.get(s);
            return v == null ? -1 : v;
        }
    }

    static final class Exceptions {
        RingerKind ringer = RingerKind.NORMAL;
        final Map<AudioStream, Integer> volumeFloors = new EnumMap<>(AudioStream.class);
        final Map<Toggle, Boolean> toggleAllowed = new EnumMap<>(Toggle.class);

        Exceptions() {
            for (Toggle t : Toggle.values()) toggleAllowed.put(t, false);
        }

        boolean isToggleAllowed(Toggle t) {
            return Boolean.TRUE.equals(toggleAllowed.get(t));
        }

        void setToggleAllowed(Toggle t, boolean allowed) {
            toggleAllowed.put(t, allowed);
        }

        int volumeFloor(AudioStream s) {
            Integer v = volumeFloors.get(s);
            return v == null ? -1 : v;
        }

        void setVolumeFloor(AudioStream s, int floor) {
            if (floor < 0) volumeFloors.remove(s);
            else volumeFloors.put(s, floor);
        }

        boolean hasAny() {
            if (ringer != RingerKind.NORMAL) return true;
            if (!volumeFloors.isEmpty()) return true;
            for (Boolean v : toggleAllowed.values()) if (Boolean.TRUE.equals(v)) return true;
            return false;
        }

        JSONObject toJson() throws JSONException {
            JSONObject obj = new JSONObject();
            obj.put("ringer", ringer.name());
            JSONObject vols = new JSONObject();
            for (Map.Entry<AudioStream, Integer> e : volumeFloors.entrySet()) {
                if (e.getValue() != null && e.getValue() >= 0) {
                    vols.put(e.getKey().name(), e.getValue());
                }
            }
            obj.put("volumes", vols);
            JSONObject togs = new JSONObject();
            for (Toggle t : Toggle.values()) {
                if (isToggleAllowed(t)) togs.put(t.name(), true);
            }
            obj.put("toggles", togs);
            return obj;
        }

        static Exceptions fromJson(JSONObject obj) {
            Exceptions ex = new Exceptions();
            if (obj == null) return ex;
            try {
                ex.ringer = RingerKind.valueOf(obj.optString("ringer", RingerKind.NORMAL.name()));
            } catch (IllegalArgumentException ignored) {
                ex.ringer = RingerKind.NORMAL;
            }
            JSONObject vols = obj.optJSONObject("volumes");
            if (vols != null) {
                for (AudioStream s : AudioStream.values()) {
                    if (vols.has(s.name())) {
                        int val = vols.optInt(s.name(), -1);
                        if (val >= 0) ex.volumeFloors.put(s, val);
                    }
                }
            }
            JSONObject togs = obj.optJSONObject("toggles");
            if (togs != null) {
                for (Toggle t : Toggle.values()) {
                    if (togs.optBoolean(t.name(), false)) ex.toggleAllowed.put(t, true);
                }
            }
            return ex;
        }
    }

    /**
     * Tracks active lease baseline, continuity metadata, and the last verified snapshot
     * observed STRICTLY inside [startedElapsed, expiresElapsed).
     * Never admits samples whose read finished at or after expiresElapsed, or from a
     * different device/boot/process session.
     */
    static final class LeaseRecord {
        boolean active;
        long leaseId;
        String deviceKey = "";
        long startedElapsed;
        long expiresElapsed;
        int bootCount = -1;
        String processToken = "";
        Snapshot preLease;
        Snapshot lastValidInLease;
        long lastValidObservedElapsed = -1L;
        RingerKind lastValidRinger;
        boolean ringerChangedInLease;
        final Map<Toggle, Boolean> lastValidToggles = new EnumMap<>(Toggle.class);
        final Map<Toggle, Boolean> toggleChangedInLease = new EnumMap<>(Toggle.class);
        final Map<AudioStream, Integer> lastValidVolumes = new EnumMap<>(AudioStream.class);
        final Map<AudioStream, Integer> lastValidMaxVolumes = new EnumMap<>(AudioStream.class);
        final Map<AudioStream, Boolean> volumeChangedInLease = new EnumMap<>(AudioStream.class);

        void start(long id, Snapshot baseline) {
            start(id, "", Math.max(0L, id), Long.MAX_VALUE / 2L, -1, "", baseline);
        }

        void start(long id, String device, long startElapsed, long endElapsed, int boot, String token, Snapshot baseline) {
            if (active) return; // Never reset baseline or extend an active lease.
            if (endElapsed <= startElapsed) return;
            this.active = true;
            this.leaseId = id;
            this.deviceKey = device == null ? "" : device;
            this.startedElapsed = startElapsed;
            this.expiresElapsed = endElapsed;
            this.bootCount = boot;
            this.processToken = token == null ? "" : token;
            this.preLease = baseline == null ? null : baseline.copy();
            this.lastValidInLease = null;
            this.lastValidObservedElapsed = -1L;
            this.lastValidRinger = null;
            this.ringerChangedInLease = false;
            this.lastValidToggles.clear();
            this.toggleChangedInLease.clear();
            this.lastValidVolumes.clear();
            this.lastValidMaxVolumes.clear();
            this.volumeChangedInLease.clear();
        }

        boolean matchesContinuity(int currentBoot, String currentToken, String currentDevice) {
            if (!deviceKey.isEmpty() && currentDevice != null && !currentDevice.isEmpty()
                    && !deviceKey.equals(currentDevice)) {
                return false;
            }
            if (bootCount >= 0 && currentBoot >= 0) {
                return bootCount == currentBoot;
            }
            if (processToken.isEmpty()) return true;
            return processToken.equals(currentToken == null ? "" : currentToken);
        }

        boolean isTimestampInLease(long startReadElapsed, long endReadElapsed, int currentBoot, String currentToken, String currentDevice) {
            if (!active) return false;
            if (!matchesContinuity(currentBoot, currentToken, currentDevice)) return false;
            if (startReadElapsed < startedElapsed || startReadElapsed >= expiresElapsed) return false;
            if (endReadElapsed < startReadElapsed || endReadElapsed >= expiresElapsed) return false;
            return true;
        }

        void observe(Snapshot current, boolean transientLocateOrRoute) {
            observeAt(current, startedElapsed, startedElapsed, bootCount, processToken, deviceKey, transientLocateOrRoute);
        }

        /**
         * Accepts a sample ONLY if both startReadElapsed and endReadElapsed lie strictly
         * inside [startedElapsed, expiresElapsed) and continuity matches.
         * Returns true if at least one tracked value changed (avoids redundant disk writes).
         */
        boolean observeAt(
                Snapshot current,
                long startReadElapsed,
                long endReadElapsed,
                int currentBoot,
                String currentToken,
                String currentDevice,
                boolean transientLocateOrRoute) {
            if (current == null || !isTimestampInLease(startReadElapsed, endReadElapsed, currentBoot, currentToken, currentDevice)) {
                return false;
            }
            boolean dirty = false;
            for (Toggle t : Toggle.values()) {
                if (!current.toggles.containsKey(t)) continue;
                boolean curVal = current.isToggleOn(t);
                Boolean prevLast = lastValidToggles.get(t);
                if (prevLast == null || prevLast != curVal) {
                    lastValidToggles.put(t, curVal);
                    dirty = true;
                }
                if (preLease != null && preLease.toggles.containsKey(t) && curVal != preLease.isToggleOn(t)) {
                    if (!Boolean.TRUE.equals(toggleChangedInLease.get(t))) {
                        toggleChangedInLease.put(t, true);
                        dirty = true;
                    }
                }
            }
            if (!transientLocateOrRoute) {
                if (lastValidRinger != current.ringer) {
                    lastValidRinger = current.ringer;
                    dirty = true;
                }
                if (preLease != null && current.ringer != preLease.ringer && !ringerChangedInLease) {
                    ringerChangedInLease = true;
                    dirty = true;
                }
                if (current.speakerRoute && !current.volumeFixed) {
                    for (AudioStream s : AudioStream.values()) {
                        int curV = current.volume(s);
                        int maxV = current.maxVolume(s);
                        if (curV < 0 || maxV <= 0) continue;
                        Integer prevV = lastValidVolumes.get(s);
                        if (prevV == null || prevV != curV) {
                            lastValidVolumes.put(s, curV);
                            lastValidMaxVolumes.put(s, maxV);
                            dirty = true;
                        }
                        if (preLease != null && preLease.speakerRoute && !preLease.volumeFixed) {
                            int preV = preLease.volume(s);
                            if (preV >= 0 && curV != preV && !Boolean.TRUE.equals(volumeChangedInLease.get(s))) {
                                volumeChangedInLease.put(s, true);
                                dirty = true;
                            }
                        }
                    }
                }
            }
            if (dirty) {
                lastValidInLease = current.copy();
                lastValidObservedElapsed = endReadElapsed;
            }
            return dirty;
        }

        void clearWithoutCommit() {
            active = false;
            leaseId = 0L;
            deviceKey = "";
            startedElapsed = 0L;
            expiresElapsed = 0L;
            bootCount = -1;
            processToken = "";
            preLease = null;
            lastValidInLease = null;
            lastValidObservedElapsed = -1L;
            lastValidRinger = null;
            ringerChangedInLease = false;
            lastValidToggles.clear();
            toggleChangedInLease.clear();
            lastValidVolumes.clear();
            lastValidMaxVolumes.clear();
            volumeChangedInLease.clear();
        }

        boolean commitEnd(Snapshot endState, boolean transientLocateOrRoute, Exceptions exceptions) {
            return commitAt(true, endState, startedElapsed, startedElapsed, bootCount, processToken, deviceKey, transientLocateOrRoute, exceptions);
        }

        /**
         * Commits ONLY verified in-lease evidence EXACTLY ONCE.
         * - When earlyStop=true and the read finished strictly inside [start, expires),
         *   the early-stop snapshot is observed first before closing.
         * - When earlyStop=false (natural expiry), optionalEndState is IGNORED completely;
         *   only values already observed strictly before expiresElapsed are committed.
         * - Continuity mismatch (boot/process/device) clears lease WITHOUT committing.
         */
        boolean commitAt(
                boolean earlyStop,
                Snapshot optionalEarlyEndState,
                long startReadElapsed,
                long endReadElapsed,
                int currentBoot,
                String currentToken,
                String currentDevice,
                boolean transientLocateOrRoute,
                Exceptions exceptions) {
            if (!active) return false;
            if (!matchesContinuity(currentBoot, currentToken, currentDevice)) {
                clearWithoutCommit();
                return false;
            }
            if (earlyStop && optionalEarlyEndState != null) {
                observeAt(optionalEarlyEndState, startReadElapsed, endReadElapsed, currentBoot, currentToken, currentDevice, transientLocateOrRoute);
            }
            if (exceptions != null) {
                // 1. Toggles: use ONLY last verified in-lease toggle value.
                for (Map.Entry<Toggle, Boolean> entry : lastValidToggles.entrySet()) {
                    Toggle t = entry.getKey();
                    boolean onLast = Boolean.TRUE.equals(entry.getValue());
                    if (!onLast) {
                        exceptions.setToggleAllowed(t, false);
                    } else if (Boolean.TRUE.equals(toggleChangedInLease.get(t)) || exceptions.isToggleAllowed(t)) {
                        exceptions.setToggleAllowed(t, true);
                    }
                }
                // 2. Ringer: use ONLY last verified non-transient in-lease ringer value.
                if (lastValidRinger != null) {
                    if (lastValidRinger == RingerKind.NORMAL) {
                        exceptions.ringer = RingerKind.NORMAL;
                    } else if (ringerChangedInLease || exceptions.ringer != RingerKind.NORMAL) {
                        exceptions.ringer = lastValidRinger;
                    }
                }
                // 3. Speaker streams: use ONLY last verified speaker-route, non-fixed values.
                for (Map.Entry<AudioStream, Integer> entry : lastValidVolumes.entrySet()) {
                    AudioStream s = entry.getKey();
                    int val = entry.getValue();
                    Integer maxObj = lastValidMaxVolumes.get(s);
                    int max = maxObj == null ? -1 : maxObj;
                    if (max <= 0 || val < 0) continue;
                    if (val >= max) {
                        exceptions.setVolumeFloor(s, -1);
                    } else if (Boolean.TRUE.equals(volumeChangedInLease.get(s)) || exceptions.volumeFloor(s) >= 0) {
                        exceptions.setVolumeFloor(s, val);
                    }
                }
            }
            clearWithoutCommit();
            return true;
        }
    }

    /** Action plan produced for enforcement outside an active lease. */
    static final class EnforcementPlan {
        boolean enforceRingerNormal;
        final Map<AudioStream, Integer> targetVolumes = new EnumMap<>(AudioStream.class);
        final Map<Toggle, Boolean> turnOffToggles = new EnumMap<>(Toggle.class);
        final Map<Toggle, Boolean> applyDpmBlock = new EnumMap<>(Toggle.class);
        boolean exceptionsChanged;
    }

    private DeviceSettingsPolicy() {}

    /**
     * Reconciles active exceptions against live state (one-way ratchet) and outputs
     * concrete enforcement actions. Safe to call repeatedly without self-trigger loops.
     */
    static EnforcementPlan evaluateEnforcement(
            Snapshot live,
            Exceptions exceptions,
            boolean isDeviceOwner,
            boolean leaseActive,
            boolean locateRinging,
            boolean blockedByLifecycle) {
        EnforcementPlan plan = new EnforcementPlan();
        if (live == null || exceptions == null || leaseActive || blockedByLifecycle) {
            return plan;
        }

        // 1. Boolean toggles: OFF clears its own exception; ON without exception restores OFF / DPM block.
        for (Toggle t : Toggle.values()) {
            boolean hasState = live.toggles.containsKey(t);
            boolean isOn = hasState && live.isToggleOn(t);
            boolean allowed = exceptions.isToggleAllowed(t);
            if (allowed) {
                if (hasState && !isOn) {
                    exceptions.setToggleAllowed(t, false);
                    plan.exceptionsChanged = true;
                    if (isDeviceOwner) plan.applyDpmBlock.put(t, true);
                } else if (isDeviceOwner) {
                    plan.applyDpmBlock.put(t, false);
                }
            } else {
                if (isOn) plan.turnOffToggles.put(t, true);
                if (isDeviceOwner) plan.applyDpmBlock.put(t, true);
            }
        }

        // 2. Ringer mode: NORMAL clears exception; otherwise stays until returned to NORMAL.
        boolean enforceRinger;
        if (exceptions.ringer != RingerKind.NORMAL) {
            if (live.ringer == RingerKind.NORMAL) {
                exceptions.ringer = RingerKind.NORMAL;
                plan.exceptionsChanged = true;
                enforceRinger = true;
            } else {
                enforceRinger = false;
            }
        } else {
            enforceRinger = live.ringer != RingerKind.NORMAL;
        }
        plan.enforceRingerNormal = enforceRinger;

        // 3. Speaker streams: skip completely on headset/BT/USB route, fixed volume, or active Locate alarm.
        if (live.speakerRoute && !live.volumeFixed && !locateRinging) {
            for (AudioStream s : AudioStream.values()) {
                int max = live.maxVolume(s);
                int cur = live.volume(s);
                if (max <= 0 || cur < 0) continue;
                int floor = exceptions.volumeFloor(s);
                if (floor >= 0) {
                    if (cur >= max) {
                        exceptions.setVolumeFloor(s, -1);
                        plan.exceptionsChanged = true;
                    } else if (cur > floor) {
                        // One-way ratchet UP: raising from 60% -> 80% locks floor at 80%.
                        exceptions.setVolumeFloor(s, cur);
                        plan.exceptionsChanged = true;
                    } else if (cur < floor) {
                        plan.targetVolumes.put(s, floor);
                    }
                } else if (cur < max) {
                    plan.targetVolumes.put(s, max);
                }
            }
        }
        return plan;
    }

    /** Exact capability classification (never fakes PASS when API/ROM/hardware prevents control). */
    static ControlLevel classifyToggleControl(
            Toggle toggle,
            boolean isDeviceOwner,
            int sdkInt,
            boolean hardwarePresent,
            boolean hasRequiredPermission,
            boolean policyVerified,
            boolean exceptionAllowed,
            boolean leasePaused) {
        if (!hardwarePresent) return ControlLevel.UNSUPPORTED_HARDWARE;
        if (leasePaused) return ControlLevel.LEASE_PAUSED;
        if (exceptionAllowed) return ControlLevel.EXCEPTION_ALLOWED;
        switch (toggle) {
            case BLUETOOTH:
                if (isDeviceOwner && sdkInt >= 26 && policyVerified) return ControlLevel.PREVENTED_BY_POLICY;
                if (!hasRequiredPermission) return ControlLevel.MISSING_PERMISSION;
                if (sdkInt >= 33) return ControlLevel.ROM_OR_API_LIMITED;
                return ControlLevel.RESTORE_AFTER_CHANGE;
            case DND:
                if (!hasRequiredPermission) return ControlLevel.MISSING_PERMISSION;
                return ControlLevel.RESTORE_AFTER_CHANGE;
            case FLASHLIGHT:
                return ControlLevel.RESTORE_AFTER_CHANGE;
            case AUTO_ROTATE:
                if (!hasRequiredPermission) return ControlLevel.MISSING_PERMISSION;
                return ControlLevel.RESTORE_AFTER_CHANGE;
            case BATTERY_SAVER:
                return ControlLevel.ROM_OR_API_LIMITED;
            case AIRPLANE_MODE:
                if (isDeviceOwner && sdkInt >= 28 && policyVerified) return ControlLevel.PREVENTED_BY_POLICY;
                return ControlLevel.ROM_OR_API_LIMITED;
            default:
                return ControlLevel.ROM_OR_API_LIMITED;
        }
    }
}
