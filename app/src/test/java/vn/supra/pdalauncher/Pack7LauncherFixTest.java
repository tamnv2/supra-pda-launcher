package vn.supra.pdalauncher;

import org.junit.Test;

import java.util.Collections;
import java.util.HashSet;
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
    public void lockInstruction_exactRequiredVietnameseText() {
        assertEquals("YÊU CẦU VỀ BÀN CHUYÊN VIÊN", LauncherUiDecisions.LOCK_INSTRUCTION_TEXT);
    }
}
