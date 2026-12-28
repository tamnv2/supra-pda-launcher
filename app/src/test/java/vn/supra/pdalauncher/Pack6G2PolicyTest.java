package vn.supra.pdalauncher;

import org.json.JSONObject;
import org.junit.Test;

import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.security.cert.CertificateExpiredException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import javax.net.ssl.SSLException;

import static org.junit.Assert.*;

/**
 * Pure-Java unit tests for PACK 6 G2 (simulated APIs, no Android device required).
 */
public class Pack6G2PolicyTest {
    private static final long VALID_WALL_2026 = 1_780_000_000_000L;
    private static final long INVALID_WALL_2022 = 1_640_995_200_000L;

    @Test
    public void networkDiagnostics_classifiesAllFailureKindsAndRateLimits() {
        assertEquals(NetworkDiagnostics.KIND_DNS,
                NetworkDiagnostics.classifyFailure(new UnknownHostException("host"), VALID_WALL_2026).kind);
        assertEquals(NetworkDiagnostics.KIND_TIMEOUT,
                NetworkDiagnostics.classifyFailure(new SocketTimeoutException("to"), VALID_WALL_2026).kind);
        assertEquals(NetworkDiagnostics.KIND_CONNECT,
                NetworkDiagnostics.classifyFailure(new ConnectException("refused"), VALID_WALL_2026).kind);
        assertEquals(NetworkDiagnostics.KIND_CONNECT,
                NetworkDiagnostics.classifyFailure(new NoRouteToHostException("nr"), VALID_WALL_2026).kind);
        assertEquals(NetworkDiagnostics.KIND_TLS_SKEW,
                NetworkDiagnostics.classifyFailure(new SSLException("x"), INVALID_WALL_2022).kind);
        assertEquals(NetworkDiagnostics.KIND_TLS_SKEW,
                NetworkDiagnostics.classifyFailure(new CertificateExpiredException("exp"), VALID_WALL_2026).kind);
        assertEquals(NetworkDiagnostics.KIND_TLS_OTHER,
                NetworkDiagnostics.classifyFailure(new SSLException("pin"), VALID_WALL_2026).kind);
        assertEquals(NetworkDiagnostics.KIND_HTTP, NetworkDiagnostics.classifyHttp(503).kind);
        assertEquals(503, NetworkDiagnostics.classifyHttp(503).httpStatus);
        assertEquals(NetworkDiagnostics.KIND_UNKNOWN,
                NetworkDiagnostics.classifyFailure(new RuntimeException("secret_token_123"), VALID_WALL_2026).kind);

        String tag = NetworkDiagnostics.classifyFailure(new UnknownHostException("secret"), VALID_WALL_2026)
                .formatTag("resume", 420);
        assertTrue(tag.contains("kind=dns"));
        assertTrue(tag.contains("trigger=resume"));
        assertTrue(tag.contains("ver=420"));
        assertFalse(tag.contains("secret"));

        assertTrue(NetworkDiagnostics.shouldWakeAfterClockRecovery(false, true));
        assertFalse(NetworkDiagnostics.shouldWakeAfterClockRecovery(true, true));
        assertFalse(NetworkDiagnostics.shouldWakeAfterClockRecovery(false, false));

        NetworkDiagnostics.RateLimiter rl = new NetworkDiagnostics.RateLimiter(30_000L, 4);
        assertTrue(rl.allow("k1", 1_000L));
        assertFalse(rl.allow("k1", 20_000L));
        assertTrue(rl.allow("k1", 31_000L));
        assertTrue(rl.allow("k2", 31_500L));
    }

    @Test
    public void deviceSettings_twoIndependentExceptionsAndOneWayClear() throws Exception {
        DeviceSettingsPolicy.Snapshot pre = new DeviceSettingsPolicy.Snapshot(
                DeviceSettingsPolicy.RingerKind.NORMAL, true, false);
        pre.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, false);
        pre.toggles.put(DeviceSettingsPolicy.Toggle.BATTERY_SAVER, false);
        pre.toggles.put(DeviceSettingsPolicy.Toggle.FLASHLIGHT, false);
        pre.toggles.put(DeviceSettingsPolicy.Toggle.AIRPLANE_MODE, false);

        DeviceSettingsPolicy.LeaseRecord lease = new DeviceSettingsPolicy.LeaseRecord();
        lease.start(100L, pre);

        // Second start while active must NOT overwrite baseline
        DeviceSettingsPolicy.Snapshot fakeOverwrite = pre.copy();
        fakeOverwrite.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, true);
        lease.start(200L, fakeOverwrite);
        assertEquals(100L, lease.leaseId);
        assertFalse(lease.preLease.isToggleOn(DeviceSettingsPolicy.Toggle.BLUETOOTH));

        // Enable BT + Battery Saver during lease
        DeviceSettingsPolicy.Snapshot mid = pre.copy();
        mid.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, true);
        mid.toggles.put(DeviceSettingsPolicy.Toggle.BATTERY_SAVER, true);
        lease.observe(mid, false);

        DeviceSettingsPolicy.Exceptions ex = new DeviceSettingsPolicy.Exceptions();
        assertTrue(lease.commitEnd(mid, false, ex));
        // Idempotent: second commit returns false
        assertFalse(lease.commitEnd(mid, false, ex));
        assertTrue(ex.isToggleAllowed(DeviceSettingsPolicy.Toggle.BLUETOOTH));
        assertTrue(ex.isToggleAllowed(DeviceSettingsPolicy.Toggle.BATTERY_SAVER));
        assertFalse(ex.isToggleAllowed(DeviceSettingsPolicy.Toggle.FLASHLIGHT));

        // Persist across reboot via JSON round-trip
        JSONObject serialized = ex.toJson();
        DeviceSettingsPolicy.Exceptions afterReboot = DeviceSettingsPolicy.Exceptions.fromJson(serialized);
        assertTrue(afterReboot.isToggleAllowed(DeviceSettingsPolicy.Toggle.BLUETOOTH));
        assertTrue(afterReboot.isToggleAllowed(DeviceSettingsPolicy.Toggle.BATTERY_SAVER));

        // Turn OFF Bluetooth only -> clears ONLY Bluetooth exception, keeps Battery Saver
        DeviceSettingsPolicy.Snapshot btOff = mid.copy();
        btOff.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, false);
        DeviceSettingsPolicy.EnforcementPlan p1 = DeviceSettingsPolicy.evaluateEnforcement(
                btOff, afterReboot, true, false, false, false);
        assertTrue(p1.exceptionsChanged);
        assertFalse(afterReboot.isToggleAllowed(DeviceSettingsPolicy.Toggle.BLUETOOTH));
        assertTrue(afterReboot.isToggleAllowed(DeviceSettingsPolicy.Toggle.BATTERY_SAVER));
        assertEquals(Boolean.TRUE, p1.applyDpmBlock.get(DeviceSettingsPolicy.Toggle.BLUETOOTH));
        assertEquals(Boolean.FALSE, p1.applyDpmBlock.get(DeviceSettingsPolicy.Toggle.BATTERY_SAVER));

        // Trying to turn Bluetooth back ON after exception cleared -> must be restored OFF
        DeviceSettingsPolicy.Snapshot btRetry = btOff.copy();
        btRetry.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, true);
        DeviceSettingsPolicy.EnforcementPlan p2 = DeviceSettingsPolicy.evaluateEnforcement(
                btRetry, afterReboot, false, false, false, false);
        assertEquals(Boolean.TRUE, p2.turnOffToggles.get(DeviceSettingsPolicy.Toggle.BLUETOOTH));
        assertFalse(p2.turnOffToggles.containsKey(DeviceSettingsPolicy.Toggle.BATTERY_SAVER));
    }

    @Test
    public void deviceSettings_volumeRatchetRouteAndLocateSafety() {
        DeviceSettingsPolicy.Snapshot pre = new DeviceSettingsPolicy.Snapshot(
                DeviceSettingsPolicy.RingerKind.NORMAL, true, false);
        pre.maxVolumes.put(DeviceSettingsPolicy.AudioStream.RING, 10);
        pre.volumes.put(DeviceSettingsPolicy.AudioStream.RING, 10);
        pre.maxVolumes.put(DeviceSettingsPolicy.AudioStream.MUSIC, 15);
        pre.volumes.put(DeviceSettingsPolicy.AudioStream.MUSIC, 15);

        DeviceSettingsPolicy.LeaseRecord lease = new DeviceSettingsPolicy.LeaseRecord();
        lease.start(1L, pre);

        // User lowers RING to 6/10 (60%) and MUSIC to 9/15 (60%) during lease
        DeviceSettingsPolicy.Snapshot end = pre.copy();
        end.volumes.put(DeviceSettingsPolicy.AudioStream.RING, 6);
        end.volumes.put(DeviceSettingsPolicy.AudioStream.MUSIC, 9);
        DeviceSettingsPolicy.Exceptions ex = new DeviceSettingsPolicy.Exceptions();
        assertTrue(lease.commitEnd(end, false, ex));
        assertEquals(6, ex.volumeFloor(DeviceSettingsPolicy.AudioStream.RING));
        assertEquals(9, ex.volumeFloor(DeviceSettingsPolicy.AudioStream.MUSIC));

        // Raising RING to 8/10 (80%) ratchets floor UP to 8
        DeviceSettingsPolicy.Snapshot raised = end.copy();
        raised.volumes.put(DeviceSettingsPolicy.AudioStream.RING, 8);
        DeviceSettingsPolicy.EnforcementPlan pRaise = DeviceSettingsPolicy.evaluateEnforcement(
                raised, ex, false, false, false, false);
        assertTrue(pRaise.exceptionsChanged);
        assertEquals(8, ex.volumeFloor(DeviceSettingsPolicy.AudioStream.RING));

        // Lowering RING back to 6/10 restores to 8/10 (NOT 6/10!)
        DeviceSettingsPolicy.Snapshot lowered = raised.copy();
        lowered.volumes.put(DeviceSettingsPolicy.AudioStream.RING, 6);
        DeviceSettingsPolicy.EnforcementPlan pLower = DeviceSettingsPolicy.evaluateEnforcement(
                lowered, ex, false, false, false, false);
        assertEquals(Integer.valueOf(8), pLower.targetVolumes.get(DeviceSettingsPolicy.AudioStream.RING));

        // Raising RING to max (10) clears exception completely
        DeviceSettingsPolicy.Snapshot maxed = lowered.copy();
        maxed.volumes.put(DeviceSettingsPolicy.AudioStream.RING, 10);
        DeviceSettingsPolicy.EnforcementPlan pMax = DeviceSettingsPolicy.evaluateEnforcement(
                maxed, ex, false, false, false, false);
        assertTrue(pMax.exceptionsChanged);
        assertEquals(-1, ex.volumeFloor(DeviceSettingsPolicy.AudioStream.RING));

        // Headset / external route: MUST NOT adjust volumes or mutate MUSIC floor!
        DeviceSettingsPolicy.Snapshot headset = new DeviceSettingsPolicy.Snapshot(
                DeviceSettingsPolicy.RingerKind.NORMAL, false, false);
        headset.maxVolumes.put(DeviceSettingsPolicy.AudioStream.MUSIC, 15);
        headset.volumes.put(DeviceSettingsPolicy.AudioStream.MUSIC, 4);
        DeviceSettingsPolicy.EnforcementPlan pHeadset = DeviceSettingsPolicy.evaluateEnforcement(
                headset, ex, false, false, false, false);
        assertTrue(pHeadset.targetVolumes.isEmpty());
        assertEquals(9, ex.volumeFloor(DeviceSettingsPolicy.AudioStream.MUSIC));

        // Locate ringing: skips volume enforcement and never commits audio changes
        DeviceSettingsPolicy.EnforcementPlan pLocate = DeviceSettingsPolicy.evaluateEnforcement(
                lowered, ex, false, false, true, false);
        assertTrue(pLocate.targetVolumes.isEmpty());

        // Fixed volume: skips volume enforcement completely
        DeviceSettingsPolicy.Snapshot fixed = new DeviceSettingsPolicy.Snapshot(
                DeviceSettingsPolicy.RingerKind.NORMAL, true, true);
        fixed.maxVolumes.put(DeviceSettingsPolicy.AudioStream.ALARM, 7);
        fixed.volumes.put(DeviceSettingsPolicy.AudioStream.ALARM, 3);
        DeviceSettingsPolicy.EnforcementPlan pFixed = DeviceSettingsPolicy.evaluateEnforcement(
                fixed, ex, false, false, false, false);
        assertTrue(pFixed.targetVolumes.isEmpty());
    }

    @Test
    public void deviceSettings_bootDiscardDoesNotCommitNewExceptionsAndControlMatrixIsHonest() {
        DeviceSettingsPolicy.Snapshot pre = new DeviceSettingsPolicy.Snapshot(
                DeviceSettingsPolicy.RingerKind.NORMAL, true, false);
        pre.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, false);

        DeviceSettingsPolicy.LeaseRecord lease = new DeviceSettingsPolicy.LeaseRecord();
        lease.start(5L, pre);
        lease.clearWithoutCommit();
        DeviceSettingsPolicy.Exceptions ex = new DeviceSettingsPolicy.Exceptions();
        assertFalse(lease.commitEnd(pre, false, ex));
        assertFalse(ex.isToggleAllowed(DeviceSettingsPolicy.Toggle.BLUETOOTH));

        // Owner vs Standard capability honesty
        assertEquals(DeviceSettingsPolicy.ControlLevel.PREVENTED_BY_POLICY,
                DeviceSettingsPolicy.classifyToggleControl(
                        DeviceSettingsPolicy.Toggle.AIRPLANE_MODE, true, 30, true, true, true, false, false));
        assertEquals(DeviceSettingsPolicy.ControlLevel.ROM_OR_API_LIMITED,
                DeviceSettingsPolicy.classifyToggleControl(
                        DeviceSettingsPolicy.Toggle.AIRPLANE_MODE, false, 30, true, true, false, false, false));
        assertEquals(DeviceSettingsPolicy.ControlLevel.ROM_OR_API_LIMITED,
                DeviceSettingsPolicy.classifyToggleControl(
                        DeviceSettingsPolicy.Toggle.BLUETOOTH, false, 33, true, true, false, false, false));
        assertEquals(DeviceSettingsPolicy.ControlLevel.MISSING_PERMISSION,
                DeviceSettingsPolicy.classifyToggleControl(
                        DeviceSettingsPolicy.Toggle.DND, false, 30, true, false, false, false, false));
        assertEquals(DeviceSettingsPolicy.ControlLevel.UNSUPPORTED_HARDWARE,
                DeviceSettingsPolicy.classifyToggleControl(
                        DeviceSettingsPolicy.Toggle.FLASHLIGHT, true, 30, false, true, false, false, false));
        assertEquals(DeviceSettingsPolicy.ControlLevel.LEASE_PAUSED,
                DeviceSettingsPolicy.classifyToggleControl(
                        DeviceSettingsPolicy.Toggle.AUTO_ROTATE, true, 30, true, true, false, false, true));
        assertEquals(DeviceSettingsPolicy.ControlLevel.EXCEPTION_ALLOWED,
                DeviceSettingsPolicy.classifyToggleControl(
                        DeviceSettingsPolicy.Toggle.BLUETOOTH, true, 30, true, true, true, true, false));
    }

    @Test
    public void deviceSettings_ringerIsOneWayAndStopsAtNormal() {
        DeviceSettingsPolicy.Snapshot pre = new DeviceSettingsPolicy.Snapshot(
                DeviceSettingsPolicy.RingerKind.NORMAL, true, false);
        DeviceSettingsPolicy.LeaseRecord lease = new DeviceSettingsPolicy.LeaseRecord();
        lease.start(10L, pre);

        DeviceSettingsPolicy.Snapshot end = new DeviceSettingsPolicy.Snapshot(
                DeviceSettingsPolicy.RingerKind.SILENT, true, false);
        DeviceSettingsPolicy.Exceptions ex = new DeviceSettingsPolicy.Exceptions();
        assertTrue(lease.commitEnd(end, false, ex));
        assertEquals(DeviceSettingsPolicy.RingerKind.SILENT, ex.ringer);

        // Still silent -> allowed
        DeviceSettingsPolicy.EnforcementPlan pSilent = DeviceSettingsPolicy.evaluateEnforcement(
                end, ex, false, false, false, false);
        assertFalse(pSilent.enforceRingerNormal);

        // User turns back to NORMAL -> clears exception & locks to NORMAL
        DeviceSettingsPolicy.Snapshot backNormal = new DeviceSettingsPolicy.Snapshot(
                DeviceSettingsPolicy.RingerKind.NORMAL, true, false);
        DeviceSettingsPolicy.EnforcementPlan pNorm = DeviceSettingsPolicy.evaluateEnforcement(
                backNormal, ex, false, false, false, false);
        assertTrue(pNorm.exceptionsChanged);
        assertEquals(DeviceSettingsPolicy.RingerKind.NORMAL, ex.ringer);

        // Re-silencing after cleared exception -> must restore NORMAL
        DeviceSettingsPolicy.EnforcementPlan pAgain = DeviceSettingsPolicy.evaluateEnforcement(
                end, ex, false, false, false, false);
        assertTrue(pAgain.enforceRingerNormal);
    }

    @Test
    public void permissionChecklist_warningBadgeIgnoresHardwareAndRomLimits() {
        List<PermissionChecklist.Item> onlyLimited = Arrays.asList(
                new PermissionChecklist.Item("bt", "BT", "", PermissionChecklist.Category.HARDWARE_ABSENT,
                        false, false, "", false, "", "no_bt"),
                new PermissionChecklist.Item("saver", "Saver", "", PermissionChecklist.Category.OS_OR_ROM_LIMITED,
                        false, false, "", false, "", "os_limited"),
                new PermissionChecklist.Item("flash", "Flash", "", PermissionChecklist.Category.POLICY_MANAGED,
                        true, false, "", false, "", "policy"));
        assertFalse(PermissionChecklist.shouldShowWarningBadge(onlyLimited));
        assertTrue(PermissionChecklist.missingBadgeItems(onlyLimited).isEmpty());

        List<PermissionChecklist.Item> withMissingSpecial = Arrays.asList(
                onlyLimited.get(0),
                new PermissionChecklist.Item("overlay", "Overlay", "", PermissionChecklist.Category.SPECIAL_ACCESS,
                        false, true, "android.settings.action.MANAGE_OVERLAY_PERMISSION", true, "", "missing"));
        assertTrue(PermissionChecklist.shouldShowWarningBadge(withMissingSpecial));
        assertEquals(1, PermissionChecklist.missingBadgeItems(withMissingSpecial).size());
        assertEquals("overlay", PermissionChecklist.missingBadgeItems(withMissingSpecial).get(0).key);

        assertFalse(PermissionChecklist.shouldShowWarningBadge(Collections.emptyList()));
    }

    @Test
    public void noticeSurface_neverReturnsNotificationFallback() {
        assertEquals(NoticeInbox.SurfaceDecision.DEFERRED_NO_PERMISSION,
                NoticeInbox.decideSurface(true, false, false, false, false, false, true));
        assertEquals(NoticeInbox.SurfaceDecision.DEFERRED_NO_PERMISSION,
                NoticeInbox.decideSurface(true, false, false, false, false, false, false));
        assertEquals(NoticeInbox.SurfaceDecision.OVERLAY,
                NoticeInbox.decideSurface(true, false, false, false, false, true, false));
        assertEquals(NoticeInbox.SurfaceDecision.IN_APP_DIALOG,
                NoticeInbox.decideSurface(true, false, false, false, true, false, false));
        assertEquals(NoticeInbox.SurfaceDecision.SUPPRESSED_LOCK_OR_MAINTENANCE,
                NoticeInbox.decideSurface(true, false, true, false, false, true, true));
    }

    @Test
    public void leaseTiming_strict299999Accepted_300000AndLateTick305000Rejected() {
        final String dev = "dev-a";
        final String tok = "proc-1";
        final int boot = 7;

        DeviceSettingsPolicy.Snapshot pre = new DeviceSettingsPolicy.Snapshot(
                DeviceSettingsPolicy.RingerKind.NORMAL, true, false);
        pre.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, false);
        pre.toggles.put(DeviceSettingsPolicy.Toggle.BATTERY_SAVER, false);
        pre.maxVolumes.put(DeviceSettingsPolicy.AudioStream.RING, 10);
        pre.volumes.put(DeviceSettingsPolicy.AudioStream.RING, 10);

        // Session [0, 300000)
        DeviceSettingsPolicy.LeaseRecord lease = new DeviceSettingsPolicy.LeaseRecord();
        lease.start(1L, dev, 0L, 300_000L, boot, tok, pre);

        // 1. Valid sample finishing strictly at 299999ms -> ACCEPTED (BT ON, RING=60%)
        DeviceSettingsPolicy.Snapshot inLease = pre.copy();
        inLease.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, true);
        inLease.volumes.put(DeviceSettingsPolicy.AudioStream.RING, 6);
        assertTrue(lease.observeAt(inLease, 299_990L, 299_999L, boot, tok, dev, false));

        // 2. Callback started at 299995ms but finished reading at 300000ms (crossed expiry!) -> REJECTED
        DeviceSettingsPolicy.Snapshot crossedExpiry = inLease.copy();
        crossedExpiry.toggles.put(DeviceSettingsPolicy.Toggle.BATTERY_SAVER, true);
        assertFalse(lease.observeAt(crossedExpiry, 299_995L, 300_000L, boot, tok, dev, false));

        // 3. First change at 300000ms or late tick at 305000ms -> REJECTED, NOT committed
        assertFalse(lease.observeAt(crossedExpiry, 300_000L, 300_001L, boot, tok, dev, false));
        DeviceSettingsPolicy.Exceptions ex = new DeviceSettingsPolicy.Exceptions();
        assertTrue(lease.commitAt(false, crossedExpiry, 305_000L, 305_001L, boot, tok, dev, false, ex));
        assertTrue("In-lease 299999ms BT change must be kept", ex.isToggleAllowed(DeviceSettingsPolicy.Toggle.BLUETOOTH));
        assertFalse("Post-expiry Battery Saver change must NOT create exception", ex.isToggleAllowed(DeviceSettingsPolicy.Toggle.BATTERY_SAVER));
        assertEquals("In-lease 60% volume floor must be kept", 6, ex.volumeFloor(DeviceSettingsPolicy.AudioStream.RING));

        // 4. Post-expiry volume drops to 20% -> restored to 60%, floor NEVER lowered!
        DeviceSettingsPolicy.Snapshot drop20 = pre.copy();
        drop20.volumes.put(DeviceSettingsPolicy.AudioStream.RING, 2);
        DeviceSettingsPolicy.EnforcementPlan p20 = DeviceSettingsPolicy.evaluateEnforcement(
                drop20, ex, false, false, false, false);
        assertEquals(Integer.valueOf(6), p20.targetVolumes.get(DeviceSettingsPolicy.AudioStream.RING));
        assertEquals(6, ex.volumeFloor(DeviceSettingsPolicy.AudioStream.RING));

        // 5. Post-expiry volume rises to 80% -> floor ratchets UP to 80%, then drop to 60% restores to 80%!
        DeviceSettingsPolicy.Snapshot rise80 = pre.copy();
        rise80.volumes.put(DeviceSettingsPolicy.AudioStream.RING, 8);
        DeviceSettingsPolicy.evaluateEnforcement(rise80, ex, false, false, false, false);
        assertEquals(8, ex.volumeFloor(DeviceSettingsPolicy.AudioStream.RING));
        DeviceSettingsPolicy.Snapshot back60 = pre.copy();
        back60.volumes.put(DeviceSettingsPolicy.AudioStream.RING, 6);
        DeviceSettingsPolicy.EnforcementPlan pBack = DeviceSettingsPolicy.evaluateEnforcement(
                back60, ex, false, false, false, false);
        assertEquals(Integer.valueOf(8), pBack.targetVolumes.get(DeviceSettingsPolicy.AudioStream.RING));
    }

    @Test
    public void leaseTiming_onThenOffInLease_reEnableAfterExpiryBlocked_andRebootDiscardsUncommitted() {
        final String dev = "dev-b";
        final String tok = "proc-2";
        final int boot = 3;

        DeviceSettingsPolicy.Snapshot pre = new DeviceSettingsPolicy.Snapshot(
                DeviceSettingsPolicy.RingerKind.NORMAL, true, false);
        pre.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, false);
        pre.toggles.put(DeviceSettingsPolicy.Toggle.AUTO_ROTATE, false);

        DeviceSettingsPolicy.LeaseRecord lease = new DeviceSettingsPolicy.LeaseRecord();
        lease.start(10L, dev, 1_000L, 301_000L, boot, tok, pre);

        // Turn BT ON at 10s, then back OFF at 200s inside lease
        DeviceSettingsPolicy.Snapshot btOn = pre.copy();
        btOn.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, true);
        assertTrue(lease.observeAt(btOn, 10_000L, 10_005L, boot, tok, dev, false));
        DeviceSettingsPolicy.Snapshot btOff = pre.copy();
        btOff.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, false);
        assertTrue(lease.observeAt(btOff, 200_000L, 200_005L, boot, tok, dev, false));

        // After expiry, user turns BT ON again before late tick runs -> must NOT become exception!
        DeviceSettingsPolicy.Exceptions ex = new DeviceSettingsPolicy.Exceptions();
        assertTrue(lease.commitAt(false, btOn, 305_000L, 305_001L, boot, tok, dev, false, ex));
        assertFalse(ex.isToggleAllowed(DeviceSettingsPolicy.Toggle.BLUETOOTH));
        DeviceSettingsPolicy.EnforcementPlan pBlock = DeviceSettingsPolicy.evaluateEnforcement(
                btOn, ex, false, false, false, false);
        assertEquals(Boolean.TRUE, pBlock.turnOffToggles.get(DeviceSettingsPolicy.Toggle.BLUETOOTH));

        // Already-committed exception survives reboot; new uncommitted lease on old boot MUST be discarded!
        ex.setToggleAllowed(DeviceSettingsPolicy.Toggle.AUTO_ROTATE, true);
        DeviceSettingsPolicy.LeaseRecord lease2 = new DeviceSettingsPolicy.LeaseRecord();
        lease2.start(20L, dev, 1_000L, 301_000L, boot, tok, pre);
        assertTrue(lease2.observeAt(btOn, 20_000L, 20_005L, boot, tok, dev, false));
        // Boot changed from 3 -> 4
        assertFalse(lease2.commitAt(false, btOn, 10_000L, 10_005L, boot + 1, "proc-3", dev, false, ex));
        assertFalse("Reboot must discard uncommitted BT exception", ex.isToggleAllowed(DeviceSettingsPolicy.Toggle.BLUETOOTH));
        assertTrue("Prior committed AUTO_ROTATE exception must survive reboot", ex.isToggleAllowed(DeviceSettingsPolicy.Toggle.AUTO_ROTATE));

        // MaintenanceLease.classify distinguishes ACTIVE, EXPIRED_CLEAN, and INVALID_OR_MISSING
        MaintenanceLease.State s = MaintenanceLease.create(0L, 300_000L, 5, "tokA");
        assertEquals(MaintenanceLease.LeaseStatus.ACTIVE, MaintenanceLease.classify(s, 299_999L, 5, "tokA"));
        assertEquals(MaintenanceLease.LeaseStatus.EXPIRED_CLEAN, MaintenanceLease.classify(s, 300_000L, 5, "tokA"));
        assertEquals(MaintenanceLease.LeaseStatus.EXPIRED_CLEAN, MaintenanceLease.classify(s, 305_000L, 5, "tokA"));
        assertEquals(MaintenanceLease.LeaseStatus.INVALID_OR_MISSING, MaintenanceLease.classify(s, 5_000L, 6, "tokA"));
        assertEquals(MaintenanceLease.LeaseStatus.INVALID_OR_MISSING, MaintenanceLease.classify(s, 5_000L, -1, "tokB"));
        assertEquals(MaintenanceLease.LeaseStatus.INVALID_OR_MISSING, MaintenanceLease.classify(null, 5_000L, 5, "tokA"));
    }

    @Test
    public void leaseTiming_earlyStopCommitsValidState_andNoDuplicateDiskWriteOnUnchanged() {
        final String dev = "dev-c";
        final String tok = "proc-9";
        final int boot = 2;

        DeviceSettingsPolicy.Snapshot pre = new DeviceSettingsPolicy.Snapshot(
                DeviceSettingsPolicy.RingerKind.NORMAL, true, false);
        pre.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, false);
        DeviceSettingsPolicy.LeaseRecord lease = new DeviceSettingsPolicy.LeaseRecord();
        lease.start(1L, dev, 100L, 300_100L, boot, tok, pre);

        DeviceSettingsPolicy.Snapshot btOn = pre.copy();
        btOn.toggles.put(DeviceSettingsPolicy.Toggle.BLUETOOTH, true);
        assertTrue("First change marks dirty", lease.observeAt(btOn, 1_000L, 1_010L, boot, tok, dev, false));
        assertFalse("Unchanged repeat observation must not trigger disk write", lease.observeAt(btOn, 5_000L, 5_010L, boot, tok, dev, false));

        // Early stop at 50s captures valid state before close
        DeviceSettingsPolicy.Snapshot btOnStill = btOn.copy();
        DeviceSettingsPolicy.Exceptions ex = new DeviceSettingsPolicy.Exceptions();
        assertTrue(lease.commitAt(true, btOnStill, 50_000L, 50_010L, boot, tok, dev, false, ex));
        assertTrue(ex.isToggleAllowed(DeviceSettingsPolicy.Toggle.BLUETOOTH));
        // Second commit is idempotent no-op
        assertFalse(lease.commitAt(false, pre, 60_000L, 60_010L, boot, tok, dev, false, ex));
    }

    @Test
    public void ownerPermissionScope_enforcesExactComponentExpiryDeviceLockAndBlocksGenericSettings() {
        PermissionChecklist.ScopeSession session = new PermissionChecklist.ScopeSession(
                "dev-owner-1",
                "overlay",
                "android.settings.action.MANAGE_OVERLAY_PERMISSION",
                "com.android.settings",
                "com.android.settings.Settings$OverlaySettingsActivity",
                true,
                1_000L,
                91_000L,
                42L);

        // Valid exact target inside [1000, 91000)
        assertTrue(session.allowsScreen(5_000L, "dev-owner-1", false, false, false,
                "com.android.settings", "com.android.settings.Settings$OverlaySettingsActivity"));

        // Different class inside SAME package (com.android.settings) -> BLOCKED!
        assertFalse(session.allowsScreen(5_000L, "dev-owner-1", false, false, false,
                "com.android.settings", "com.android.settings.Settings$WifiSettingsActivity"));

        // Generic Settings homepage -> BLOCKED!
        assertFalse(session.allowsScreen(5_000L, "dev-owner-1", false, false, false,
                "com.android.settings", "com.android.settings.Settings"));
        assertFalse(session.allowsScreen(5_000L, "dev-owner-1", false, false, false,
                "com.android.settings", "com.android.settings.homepage.SettingsHomepageActivity"));

        // Wrong package -> BLOCKED!
        assertFalse(session.allowsScreen(5_000L, "dev-owner-1", false, false, false,
                "com.evil.settings", "com.android.settings.Settings$OverlaySettingsActivity"));

        // Wrong device -> BLOCKED!
        assertFalse(session.allowsScreen(5_000L, "dev-other-2", false, false, false,
                "com.android.settings", "com.android.settings.Settings$OverlaySettingsActivity"));

        // Expired at 91000ms -> BLOCKED!
        assertFalse(session.allowsScreen(91_000L, "dev-owner-1", false, false, false,
                "com.android.settings", "com.android.settings.Settings$OverlaySettingsActivity"));

        // Locked, revoked, or maintenance -> BLOCKED!
        assertFalse(session.allowsScreen(5_000L, "dev-owner-1", true, false, false,
                "com.android.settings", "com.android.settings.Settings$OverlaySettingsActivity"));
        assertFalse(session.allowsScreen(5_000L, "dev-owner-1", false, true, false,
                "com.android.settings", "com.android.settings.Settings$OverlaySettingsActivity"));
        assertFalse(session.allowsScreen(5_000L, "dev-owner-1", false, false, true,
                "com.android.settings", "com.android.settings.Settings$OverlaySettingsActivity"));

        // DND policy without active monitor on Owner -> NOT scope-capable (refuses generic list!)
        PermissionChecklist.Item dndMissing = new PermissionChecklist.Item(
                "dnd_policy", "DND", "", PermissionChecklist.Category.SPECIAL_ACCESS,
                false, true, "android.settings.NOTIFICATION_POLICY_ACCESS_SETTINGS", false, "", "dnd_access_missing");
        assertFalse(PermissionChecklist.isScopeCapableForOwner(dndMissing, false));
        assertTrue(PermissionChecklist.isScopeCapableForOwner(dndMissing, true));

        // Overlay with package URI -> allowed when strictly pinned
        PermissionChecklist.Item overlayMissing = new PermissionChecklist.Item(
                "overlay", "Overlay", "", PermissionChecklist.Category.SPECIAL_ACCESS,
                false, true, "android.settings.action.MANAGE_OVERLAY_PERMISSION", true, "", "overlay_permission_missing");
        assertTrue(PermissionChecklist.isScopeCapableForOwner(overlayMissing, false));
        assertTrue(PermissionChecklist.isAllowedActionForItem("overlay", "android.settings.action.MANAGE_OVERLAY_PERMISSION"));
        assertFalse(PermissionChecklist.isAllowedActionForItem("overlay", "android.settings.SETTINGS"));
    }
}
