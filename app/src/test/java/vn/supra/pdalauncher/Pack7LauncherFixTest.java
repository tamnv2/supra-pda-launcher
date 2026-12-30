package vn.supra.pdalauncher;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.Assert.*;

/**
 * Pure-Java runtime unit tests for PACK7 Step 2 Launcher fixes.
 * Compiles and executes directly against production classes (LauncherUiDecisions,
 * AppAccessDecision) with JDK 17 + JUnit 4 even when Android SDK is absent.
 */
public class Pack7LauncherFixTest {
    private static final String DEVICE_KEY =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String OTHER_DEVICE =
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    private static final String PKG_SETTINGS = "com.android.settings";
    private static final String CLS_OVERLAY_LIST = "com.android.settings.Settings$OverlaySettingsActivity";
    private static final String CLS_SUB_SETTINGS = "com.android.settings.SubSettings";
    private static final String CLS_WIFI = "com.android.settings.Settings$WifiSettingsActivity";
    private static final String PKG_1291 = "cd.cc.supra.inventory.beta";

    @Test
    public void overlay_api30OwnerBlocked_api29Allowed_noHistoryFlagAdjusted() {
        // Android 11+ (API 30+) ignores package: URI -> Owner cannot safely scope SubSettings.
        assertFalse(LauncherUiDecisions.isOwnerPermissionScopeCapable(
                "overlay", true, false, true, true, false, 30));
        assertFalse(LauncherUiDecisions.isOwnerPermissionScopeCapable(
                "overlay", true, false, true, true, true, 30));
        assertEquals("owner_overlay_api30_unbounded",
                LauncherUiDecisions.ownerScopeBlockReason("overlay", 30));
        assertFalse(LauncherUiDecisions.shouldUseNoHistoryFlag("overlay", 30));

        // API 29 still supports single-app package URI overlay target.
        assertTrue(LauncherUiDecisions.isOwnerPermissionScopeCapable(
                "overlay", true, false, true, true, false, 29));
        assertTrue(LauncherUiDecisions.shouldUseNoHistoryFlag("overlay", 29));

        // Other permissions remain unchanged.
        assertTrue(LauncherUiDecisions.isOwnerPermissionScopeCapable(
                "write_settings", true, false, true, true, false, 30));
        assertTrue(LauncherUiDecisions.shouldUseNoHistoryFlag("write_settings", 30));
        assertFalse(LauncherUiDecisions.isOwnerPermissionScopeCapable(
                "dnd_policy", true, false, false, true, false, 30));
        assertTrue(LauncherUiDecisions.isOwnerPermissionScopeCapable(
                "dnd_policy", true, false, false, true, true, 30));
        assertTrue(LauncherUiDecisions.isOwnerPermissionScopeCapable(
                "bluetooth_connect", true, false, true, true, false, 31));
        assertEquals("owner_scope_unbounded",
                LauncherUiDecisions.ownerScopeBlockReason("dnd_policy", 30));
    }

    @Test
    public void overlay_noiseIgnoredOnlyWhenSessionValidAndConfirmed_allSecurityInvariantsBlocked() {
        // Exact target confirmed on TYPE_WINDOW_STATE_CHANGED
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.ALLOW_CONFIRMED,
                LauncherUiDecisions.evaluateScopeEvent(
                        2_000L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false, false, 0L));

        // Secondary TYPE_WINDOWS_CHANGED empty/widget events while already confirmed -> IGNORE_NOISE
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.IGNORE_NOISE,
                LauncherUiDecisions.evaluateScopeEvent(
                        60_000L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false,
                        PKG_SETTINGS, "", false, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.IGNORE_NOISE,
                LauncherUiDecisions.evaluateScopeEvent(
                        60_500L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false,
                        PKG_SETTINGS, "android.widget.FrameLayout", false, true, 0L));

        // Startup grace allows brief empty TYPE_WINDOWS_CHANGED before first confirmation, then fails safe
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.IGNORE_NOISE,
                LauncherUiDecisions.evaluateScopeEvent(
                        2_500L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false,
                        PKG_SETTINGS, "", false, false, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(
                        5_000L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false,
                        PKG_SETTINGS, "", false, false, 0L));

        // Unverified TYPE_WINDOW_STATE_CHANGED with empty class times out after 5s and blocks
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.IGNORE_NOISE,
                LauncherUiDecisions.evaluateScopeEvent(
                        10_000L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, "", false, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(
                        16_000L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, "", false, true, 10_000L));

        // Generic SubSettings / wrong Settings page / generic homepage / wrong package -> ALWAYS BLOCK
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(
                        2_200L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, CLS_SUB_SETTINGS, false, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(
                        2_200L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false,
                        PKG_SETTINGS, CLS_WIFI, false, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(
                        2_200L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, "com.android.settings.Settings", true, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(
                        2_200L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false,
                        "com.other.app", "", false, true, 0L));

        // Lock, revoke, maintenance, expired, wrong device, monitor lost -> BLOCK even on empty noise!
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(
                        91_000L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false,
                        PKG_SETTINGS, "", false, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(
                        2_000L, 1_000L, 91_000L, DEVICE_KEY, OTHER_DEVICE,
                        false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false,
                        PKG_SETTINGS, "", false, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(
                        2_000L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        true, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false,
                        PKG_SETTINGS, "", false, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(
                        2_000L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        false, true, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false,
                        PKG_SETTINGS, "", false, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(
                        2_000L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        false, false, true, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false,
                        PKG_SETTINGS, "", false, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(
                        2_000L, 1_000L, 91_000L, DEVICE_KEY, DEVICE_KEY,
                        false, false, false, false,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false,
                        PKG_SETTINGS, "", false, true, 0L));
    }

    @Test
    public void adminLocalToggle_distinguishesDenyNoOpPendingAndConflict() {
        assertEquals(LauncherUiDecisions.LocalToggleOutcome.DENIED_BY_POLICY,
                LauncherUiDecisions.classifyLocalToggleOutcome(true, false, true, true, false));
        assertEquals(LauncherUiDecisions.LocalToggleOutcome.QUEUED_EFFECTIVE_MATCH,
                LauncherUiDecisions.classifyLocalToggleOutcome(true, true, false, true, false));
        assertEquals(LauncherUiDecisions.LocalToggleOutcome.QUEUED_EFFECTIVE_MISMATCH,
                LauncherUiDecisions.classifyLocalToggleOutcome(true, false, false, true, false));
        assertEquals(LauncherUiDecisions.LocalToggleOutcome.NO_OP,
                LauncherUiDecisions.classifyLocalToggleOutcome(true, true, false, false, false));
        assertEquals(LauncherUiDecisions.LocalToggleOutcome.CONFLICT_REVERTED,
                LauncherUiDecisions.classifyLocalToggleOutcome(true, false, false, false, true));

        assertTrue(LauncherUiDecisions.localToggleMessage(
                LauncherUiDecisions.LocalToggleOutcome.DENIED_BY_POLICY, true).contains("deny"));
        assertTrue(LauncherUiDecisions.localToggleMessage(
                LauncherUiDecisions.LocalToggleOutcome.CONFLICT_REVERTED, true).contains("409"));

        assertEquals(" • Bị chặn (deny)", LauncherUiDecisions.formatAdminAppStatus(
                true, LauncherUiDecisions.LAUNCH_STATE_LAUNCHABLE, false, true, true, false, false));
        assertEquals(" • Chưa xác minh Android", LauncherUiDecisions.formatAdminAppStatus(
                true, LauncherUiDecisions.LAUNCH_STATE_UNVERIFIED, false, true, false, false, true));
        assertEquals(" • Bị đình chỉ (nguồn ngoài)", LauncherUiDecisions.formatAdminAppStatus(
                true, LauncherUiDecisions.LAUNCH_STATE_SUSPENDED, false, true, false, false, true));
        assertEquals(" • Đang đồng bộ khóa Launcher", LauncherUiDecisions.formatAdminAppStatus(
                true, LauncherUiDecisions.LAUNCH_STATE_SUSPENDED, true, true, false, false, true));
        assertEquals(" • Chờ đồng bộ (bật)", LauncherUiDecisions.formatAdminAppStatus(
                true, LauncherUiDecisions.LAUNCH_STATE_LAUNCHABLE, false, true, false, true, true));
        assertEquals(" • Chờ đồng bộ (khóa/chưa hiệu lực)", LauncherUiDecisions.formatAdminAppStatus(
                true, LauncherUiDecisions.LAUNCH_STATE_LAUNCHABLE, false, true, false, true, false));
        assertEquals(" • Android đã tắt", LauncherUiDecisions.formatAdminAppStatus(
                false, LauncherUiDecisions.LAUNCH_STATE_DISABLED_OR_MISSING, false, true, false, false, true));
    }

    @Test
    public void launchDecision1291_coversLifecycleClockSuspendAndErrorCases() {
        Set<String> maliciousDeny = new HashSet<>(Collections.singletonList(PKG_1291));

        // 1. Not borrowed -> SESSION_INACTIVE
        LauncherUiDecisions.LaunchDecision unborrowed = LauncherUiDecisions.classifyLaunchDecision(
                PKG_1291, true, false, false, false, false,
                LauncherUiDecisions.LAUNCH_STATE_LAUNCHABLE, false, true, maliciousDeny, false);
        assertFalse(unborrowed.allowed);
        assertEquals(LauncherUiDecisions.LaunchBlockCode.SESSION_INACTIVE, unborrowed.code);

        // 2. Borrowed + approved + launchable -> ALLOWED (even if package_deny contains protected 1291)
        LauncherUiDecisions.LaunchDecision activeOk = LauncherUiDecisions.classifyLaunchDecision(
                PKG_1291, true, true, false, false, false,
                LauncherUiDecisions.LAUNCH_STATE_LAUNCHABLE, false, true, maliciousDeny, false);
        assertTrue(activeOk.allowed);
        assertEquals(LauncherUiDecisions.LaunchBlockCode.ALLOWED, activeOk.code);

        // 3. Valid active offline session with invalid clock -> still ALLOWED & appArea NOT dimmed
        LauncherUiDecisions.LaunchDecision offlineBadClock = LauncherUiDecisions.classifyLaunchDecision(
                PKG_1291, true, true, false, false, false,
                LauncherUiDecisions.LAUNCH_STATE_LAUNCHABLE, false, true, Collections.emptySet(), true);
        assertTrue(offlineBadClock.allowed);
        assertFalse(LauncherUiDecisions.shouldDimAppAreaForTime(true, true));

        // 4. Unenrolled / no active session with invalid clock -> SYSTEM_TIME_INVALID & appArea dimmed
        LauncherUiDecisions.LaunchDecision unenrolledBadClock = LauncherUiDecisions.classifyLaunchDecision(
                PKG_1291, false, false, false, false, false,
                LauncherUiDecisions.LAUNCH_STATE_LAUNCHABLE, false, true, Collections.emptySet(), true);
        assertFalse(unenrolledBadClock.allowed);
        assertEquals(LauncherUiDecisions.LaunchBlockCode.SYSTEM_TIME_INVALID, unenrolledBadClock.code);
        assertTrue(LauncherUiDecisions.shouldDimAppAreaForTime(true, false));

        // 5. Locked / maintenance / conflict priority over time or Android state
        assertEquals(LauncherUiDecisions.LaunchBlockCode.LOCKED_SECURITY_OR_TIMED,
                LauncherUiDecisions.classifyLaunchDecision(
                        PKG_1291, true, true, true, true, true,
                        LauncherUiDecisions.LAUNCH_STATE_SUSPENDED, false, true, Collections.emptySet(), true).code);
        assertEquals(LauncherUiDecisions.LaunchBlockCode.MAINTENANCE_OR_REAPPROVAL,
                LauncherUiDecisions.classifyLaunchDecision(
                        PKG_1291, true, true, false, false, true,
                        LauncherUiDecisions.LAUNCH_STATE_LAUNCHABLE, false, true, Collections.emptySet(), false).code);
        assertEquals(LauncherUiDecisions.LaunchBlockCode.SESSION_CONFLICT,
                LauncherUiDecisions.classifyLaunchDecision(
                        PKG_1291, true, true, true, false, false,
                        LauncherUiDecisions.LAUNCH_STATE_LAUNCHABLE, false, true, Collections.emptySet(), false).code);

        // 6. Suspended external vs Launcher-tracked vs PackageManager unverified vs disabled
        assertEquals(LauncherUiDecisions.LaunchBlockCode.ANDROID_SUSPENDED_EXTERNAL,
                LauncherUiDecisions.classifyLaunchDecision(
                        PKG_1291, true, true, false, false, false,
                        LauncherUiDecisions.LAUNCH_STATE_SUSPENDED, false, true, Collections.emptySet(), false).code);
        assertEquals(LauncherUiDecisions.LaunchBlockCode.ANDROID_SUSPENDED_BY_LAUNCHER,
                LauncherUiDecisions.classifyLaunchDecision(
                        "com.example.wms", true, true, false, false, false,
                        LauncherUiDecisions.LAUNCH_STATE_SUSPENDED, true, true, Collections.emptySet(), false).code);
        assertEquals(LauncherUiDecisions.LaunchBlockCode.ANDROID_UNVERIFIED,
                LauncherUiDecisions.classifyLaunchDecision(
                        PKG_1291, true, true, false, false, false,
                        LauncherUiDecisions.LAUNCH_STATE_UNVERIFIED, false, true, Collections.emptySet(), false).code);
        assertEquals(LauncherUiDecisions.LaunchBlockCode.ANDROID_DISABLED_OR_MISSING,
                LauncherUiDecisions.classifyLaunchDecision(
                        PKG_1291, true, true, false, false, false,
                        LauncherUiDecisions.LAUNCH_STATE_DISABLED_OR_MISSING, false, true, Collections.emptySet(), false).code);

        // 7. Non-protected package deny & unapproved / signer mismatch
        Set<String> deny = new HashSet<>(Collections.singletonList("com.example.wms"));
        assertEquals(LauncherUiDecisions.LaunchBlockCode.POLICY_DENIED,
                LauncherUiDecisions.classifyLaunchDecision(
                        "com.example.wms", true, true, false, false, false,
                        LauncherUiDecisions.LAUNCH_STATE_LAUNCHABLE, false, true, deny, false).code);
        assertEquals(LauncherUiDecisions.LaunchBlockCode.POLICY_NOT_APPROVED,
                LauncherUiDecisions.classifyLaunchDecision(
                        "com.example.wms", true, true, false, false, false,
                        LauncherUiDecisions.LAUNCH_STATE_LAUNCHABLE, false, false, Collections.emptySet(), false).code);
    }

    @Test
    public void overlay_guidanceSeparatesGrantRevokeAdmin_andKeepsOwnerApi30Blocked(){
        String ownerGuide = LauncherUiDecisions.overlayPermissionGuide(true, 30);
        assertTrue(ownerGuide.contains("CẤP QUYỀN"));
        assertTrue(ownerGuide.contains("THU HỒI"));
        assertTrue(ownerGuide.contains("quản trị viên thiết bị"));
        assertTrue(ownerGuide.contains("canDrawOverlays"));
        assertTrue(ownerGuide.contains("không tự mở trang quyền"));
        assertFalse(ownerGuide.toLowerCase(java.util.Locale.ROOT).contains("appops"));
        assertFalse(ownerGuide.toLowerCase(java.util.Locale.ROOT).contains("adb"));

        String standardGuide = LauncherUiDecisions.overlayPermissionGuide(false, 30);
        assertTrue(standardGuide.contains("CẤP QUYỀN"));
        assertTrue(standardGuide.contains("THU HỒI"));
        assertFalse(standardGuide.contains("không tự mở trang quyền"));
        String ownerDetail = LauncherUiDecisions.ownerOverlayBlockDetail(30);
        assertTrue(ownerDetail.contains("Device Owner"));
        assertTrue(ownerDetail.contains("THU HỒI"));
        assertTrue(ownerDetail.contains("quản trị viên thiết bị"));

        // Owner API 30+ Overlay remains refused; API 29 and other permissions unchanged.
        assertFalse(LauncherUiDecisions.isOwnerPermissionScopeCapable(
                "overlay", true, false, true, true, true, 30));
        assertTrue(LauncherUiDecisions.isOwnerPermissionScopeCapable(
                "overlay", true, false, true, true, false, 29));
        assertTrue(LauncherUiDecisions.isOwnerPermissionScopeCapable(
                "write_settings", true, false, true, true, false, 30));
        assertTrue(LauncherUiDecisions.isOwnerPermissionScopeCapable(
                "bluetooth_connect", true, false, true, true, false, 31));
        assertEquals("owner_scope_unbounded",
                LauncherUiDecisions.ownerScopeBlockReason("write_settings", 30));
    }

    @Test
    public void overlay_standardLeaseExpiry_directSettingsPaths_andOtherPermissionsIntact(){
        // Standard scoped session is capped by the guard pause lease (expires at 6000ms).
        long started = 1_000L;
        long leaseEnd = 6_000L;
        // Active exact Overlay list screen -> ALLOW_CONFIRMED.
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.ALLOW_CONFIRMED,
                LauncherUiDecisions.evaluateScopeEvent(2_000L, started, leaseEnd,
                        DEVICE_KEY, DEVICE_KEY, false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false, true, 0L));
        // Lease expires mid-way -> target and noise blocked.
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(6_000L, started, leaseEnd,
                        DEVICE_KEY, DEVICE_KEY, false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(6_000L, started, leaseEnd,
                        DEVICE_KEY, DEVICE_KEY, false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false,
                        PKG_SETTINGS, "", false, true, 0L));
        // Direct Settings home, SubSettings detail, other Settings page, wrong app -> BLOCK.
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(2_000L, started, leaseEnd,
                        DEVICE_KEY, DEVICE_KEY, false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, "com.android.settings.Settings", true, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(2_000L, started, leaseEnd,
                        DEVICE_KEY, DEVICE_KEY, false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, CLS_SUB_SETTINGS, false, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(2_000L, started, leaseEnd,
                        DEVICE_KEY, DEVICE_KEY, false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, CLS_WIFI, false, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(2_000L, started, leaseEnd,
                        DEVICE_KEY, DEVICE_KEY, false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        "com.other.app", CLS_OVERLAY_LIST, false, true, 0L));
        // Lock / revoke / maintenance / monitor loss block even the exact target.
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(2_000L, started, leaseEnd,
                        DEVICE_KEY, DEVICE_KEY, true, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(2_000L, started, leaseEnd,
                        DEVICE_KEY, DEVICE_KEY, false, true, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(2_000L, started, leaseEnd,
                        DEVICE_KEY, DEVICE_KEY, false, false, true, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false, true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(2_000L, started, leaseEnd,
                        DEVICE_KEY, DEVICE_KEY, false, false, false, false,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false, true, 0L));
        // NoHistory behavior: only API30+ Overlay drops NO_HISTORY; others keep it.
        assertFalse(LauncherUiDecisions.shouldUseNoHistoryFlag("overlay", 30));
        assertTrue(LauncherUiDecisions.shouldUseNoHistoryFlag("overlay", 29));
        assertTrue(LauncherUiDecisions.shouldUseNoHistoryFlag("dnd_policy", 30));
        assertTrue(LauncherUiDecisions.shouldUseNoHistoryFlag("write_settings", 30));
        assertTrue(LauncherUiDecisions.shouldUseNoHistoryFlag("bluetooth_connect", 31));
    }
    @Test
    public void scopeDeadline_earliestStartupUnverifiedAndLeaseExpiry_neverExtendedByNoise(){
        // Startup grace expires at 1000 + 3000 + 1 (evaluateScopeEvent uses <= at the grace boundary).
        assertEquals(4001L, LauncherUiDecisions.scopeDeadlineElapsed(1_000L, 91_000L, false, 0L));
        // Confirmed valid screen, no unverified state -> session/lease expiry is the deadline.
        assertEquals(91_000L, LauncherUiDecisions.scopeDeadlineElapsed(1_000L, 91_000L, true, 0L));
        // Confirmed -> empty TYPE_WINDOW_STATE_CHANGED at 10000 -> unverified deadline 15001.
        assertEquals(15_001L, LauncherUiDecisions.scopeDeadlineElapsed(1_000L, 91_000L, true, 10_000L));
        // Standard lease-capped session (expires 6000) wins over later unverified deadline.
        assertEquals(6_000L, LauncherUiDecisions.scopeDeadlineElapsed(1_000L, 6_000L, true, 2_000L));
        // Degenerate interval.
        assertEquals(0L, LauncherUiDecisions.scopeDeadlineElapsed(1_000L, 1_000L, false, 0L));

        // Startup silence: at the scheduled deadline the production decision blocks.
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(4_001L, 1_000L, 91_000L,
                        DEVICE_KEY, DEVICE_KEY, false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false,
                        PKG_SETTINGS, "", false, false, 0L));
        // Valid screen -> empty event -> silence: repeated noise at 12000 is ignored, deadline stays 15001.
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.IGNORE_NOISE,
                LauncherUiDecisions.evaluateScopeEvent(12_000L, 1_000L, 91_000L,
                        DEVICE_KEY, DEVICE_KEY, false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, "", false, true, 10_000L));
        assertEquals(15_001L, LauncherUiDecisions.scopeDeadlineElapsed(1_000L, 91_000L, true, 10_000L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(15_001L, 1_000L, 91_000L,
                        DEVICE_KEY, DEVICE_KEY, false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, "", false, true, 10_000L));
        // Deadline timer is also bound by session/lease expiry when no event arrives.
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(6_000L, 1_000L, 6_000L,
                        DEVICE_KEY, DEVICE_KEY, false, false, false, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false,
                        PKG_SETTINGS, "", false, true, 0L));
        // Even at deadline, lock/revoke/monitor loss still blocks (never falls through to allow).
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                LauncherUiDecisions.evaluateScopeEvent(12_000L, 1_000L, 91_000L,
                        DEVICE_KEY, DEVICE_KEY, false, false, false, false,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, true,
                        PKG_SETTINGS, CLS_OVERLAY_LIST, false, true, 0L));
    }
    @Test
    public void localPolicyOutcomeInbox_exactDeviceEventPackage_noCrossTalk(){
        LauncherUiDecisions.LocalPolicyOutcomeInbox inbox =
                new LauncherUiDecisions.LocalPolicyOutcomeInbox();
        inbox.record(new LauncherUiDecisions.LocalPolicyOutcomeInbox.Entry(
                DEVICE_KEY, PKG_SETTINGS, "evt-A", true, 1L));
        inbox.record(new LauncherUiDecisions.LocalPolicyOutcomeInbox.Entry(
                DEVICE_KEY, PKG_SETTINGS, "evt-B", false, 2L));
        // Exact device + eventId + package required; mismatches must not consume or return another click.
        assertNull(inbox.take(OTHER_DEVICE, "evt-A", PKG_SETTINGS));
        assertNull(inbox.take(DEVICE_KEY, "evt-A", PKG_1291));
        assertNull(inbox.take(DEVICE_KEY, "unknown-event", PKG_SETTINGS));
        LauncherUiDecisions.LocalPolicyOutcomeInbox.Entry a =
                inbox.take(DEVICE_KEY, "evt-A", PKG_SETTINGS);
        assertNotNull(a);
        assertTrue(a.conflict);
        assertEquals(1L, a.seq);
        assertNull(inbox.take(DEVICE_KEY, "evt-A", PKG_SETTINGS)); // consumed once
        // Same package, different operation/event: must not be confused with evt-A.
        LauncherUiDecisions.LocalPolicyOutcomeInbox.Entry b =
                inbox.take(DEVICE_KEY, "evt-B", PKG_SETTINGS);
        assertNotNull(b);
        assertFalse(b.conflict);
        assertEquals(2L, b.seq);
        // No-op / pending handling: eventId empty never matches; no-op must not be reported as queued.
        LauncherUiDecisions.LocalToggleOutcome noop =
                LauncherUiDecisions.classifyLocalToggleOutcome(true, true, false, false, false);
        assertEquals(LauncherUiDecisions.LocalToggleOutcome.NO_OP, noop);
        assertEquals("Không có thay đổi so với chính sách hiện tại.",
                LauncherUiDecisions.localToggleMessage(noop, true));
        assertNull(inbox.take(DEVICE_KEY, "", PKG_SETTINGS));
    }
    @Test
    public void localPolicyOutcomeInbox_keepsAll100DistinctResultsPerSyncRound(){
        LauncherUiDecisions.LocalPolicyOutcomeInbox inbox =
                new LauncherUiDecisions.LocalPolicyOutcomeInbox();
        for (int i = 0; i < 100; i++) {
            inbox.record(new LauncherUiDecisions.LocalPolicyOutcomeInbox.Entry(
                    DEVICE_KEY, PKG_SETTINGS, "s" + i, i == 0, 1000L + i));
        }
        // Independent of CAPACITY: a regression back to 64 must fail here.
        assertEquals(100, inbox.size());
        for (int i = 0; i < 100; i++) {
            LauncherUiDecisions.LocalPolicyOutcomeInbox.Entry e =
                    inbox.take(DEVICE_KEY, "s" + i, PKG_SETTINGS);
            assertNotNull(e);
            assertEquals(i == 0, e.conflict);
            assertEquals(1000L + i, e.seq);
            assertNull(inbox.take(DEVICE_KEY, "s" + i, PKG_SETTINGS));
        }
        assertEquals(0, inbox.size());
    }
    @Test
    public void localPolicyOutcomeInbox_boundedEvictsEldestAtCapacity(){
        LauncherUiDecisions.LocalPolicyOutcomeInbox inbox =
                new LauncherUiDecisions.LocalPolicyOutcomeInbox();
        int capacity = LauncherUiDecisions.LocalPolicyOutcomeInbox.CAPACITY;
        for (int i = 0; i <= capacity; i++) {
            inbox.record(new LauncherUiDecisions.LocalPolicyOutcomeInbox.Entry(
                    DEVICE_KEY, PKG_SETTINGS, "e" + i, false, 10L + i));
        }
        assertEquals(capacity, inbox.size());
        assertNull(inbox.take(DEVICE_KEY, "e0", PKG_SETTINGS));
        assertNotNull(inbox.take(DEVICE_KEY, "e1", PKG_SETTINGS));
        assertNotNull(inbox.take(DEVICE_KEY, "e" + capacity, PKG_SETTINGS));
        inbox.clear();
        assertEquals(0, inbox.size());
    }
    @Test
    public void packageRecompute_singleFlightCoalescesLateEvents_andFailureRetriesOnce() {
        List<Runnable> pending = new ArrayList<>();
        SingleFlightCoordinator flight = new SingleFlightCoordinator(pending::add);
        final int[] runs = {0};
        SingleFlightCoordinator.Task task = () -> { runs[0]++; return true; };
        // First trigger starts exactly one worker.
        assertTrue(flight.submit(true, true, task, null));
        assertTrue(flight.isRunning());
        assertEquals(1, pending.size());
        // Many events while running coalesce into exactly one follow-up (no parallel workers).
        assertFalse(flight.submit(true, true, task, null));
        assertFalse(flight.submit(true, true, task, null));
        assertEquals(1, pending.size());
        pending.remove(0).run(); // first pass finishes; late event already queued one follow-up
        assertEquals(1, runs[0]);
        assertTrue(flight.isRunning());
        assertEquals(1, pending.size());
        // Another event arrives while follow-up is pending (still running): still one follow-up.
        assertFalse(flight.submit(true, true, task, null));
        assertEquals(1, pending.size());
        pending.remove(0).run();
        assertEquals(2, runs[0]);
        assertTrue(flight.isRunning());
        assertEquals(1, pending.size());
        pending.remove(0).run(); // final pass; no new dirty -> idle, no leftover worker
        assertEquals(3, runs[0]);
        assertFalse(flight.isRunning());
        assertEquals(0, pending.size());

        // Failure with a concurrent dirty event: exactly one forced follow-up, then idle.
        SingleFlightCoordinator failingFlight = new SingleFlightCoordinator(pending::add);
        final int[] failRuns = {0};
        SingleFlightCoordinator.Task failing = () -> { failRuns[0]++; return false; };
        assertTrue(failingFlight.submit(true, true, failing, null));
        assertFalse(failingFlight.submit(true, true, failing, null));
        pending.remove(0).run();
        assertEquals(1, failRuns[0]);
        assertTrue(failingFlight.isRunning());
        assertEquals(1, pending.size());
        pending.remove(0).run();
        assertEquals(2, failRuns[0]);
        assertFalse(failingFlight.isRunning());
        assertEquals(0, pending.size());
        // Failure without dirty state does not loop on its own.
        assertTrue(failingFlight.submit(true, true, failing, null));
        pending.remove(0).run();
        assertEquals(3, failRuns[0]);
        assertFalse(failingFlight.isRunning());
        assertEquals(0, pending.size());
        // A new event after release starts exactly one fresh worker.
        assertTrue(failingFlight.submit(true, true, failing, null));
        assertEquals(1, pending.size());
        pending.remove(0).run();
        assertEquals(4, failRuns[0]);
        assertFalse(failingFlight.isRunning());
        assertEquals(0, pending.size());
    }
    @Test
    public void packageBroadcast_intermediateReplaceIsNotStableState() {
        assertTrue(LauncherUiDecisions.isIntermediatePackageReplaceBroadcast(
                "android.intent.action.PACKAGE_REMOVED", true));
        assertFalse(LauncherUiDecisions.isIntermediatePackageReplaceBroadcast(
                "android.intent.action.PACKAGE_ADDED", true));
        assertFalse(LauncherUiDecisions.isIntermediatePackageReplaceBroadcast(
                "android.intent.action.PACKAGE_REPLACED", true));
        assertFalse(LauncherUiDecisions.isIntermediatePackageReplaceBroadcast(
                "android.intent.action.PACKAGE_REMOVED", false));
        assertFalse(LauncherUiDecisions.isIntermediatePackageReplaceBroadcast(null, true));
    }
    @Test
    public void lockInstruction_exactRequiredVietnameseText() {
        assertEquals("YÊU CẦU VỀ BÀN CHUYÊN VIÊN", LauncherUiDecisions.LOCK_INSTRUCTION_TEXT);
    }
}
