package vn.supra.pdalauncher;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.junit.Assert.*;

/**
 * PACK7 Step 1 diagnosis & regression characterization tests against v0.4.21 (88331cb8).
 * Calls production methods directly (PermissionChecklist, AppAccessDecision, ManagedApps)
 * without duplicating production logic.
 *
 * NOTE: Baseline defect assertions are documented clearly so Step 2 (Helium High) can flip
 * the expected outcomes once the runtime fixes are implemented.
 */
public class Pack7Step1DiagnosisTest {
    private static final String DEVICE_KEY =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String OTHER_DEVICE =
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    private static final String PKG_1291 = "cd.cc.supra.inventory.beta";
    private static final String CERT_1291 =
            "cd428e9a816eb5ba2f10d4ef4d1d415a3d04cdc2f88362be7a316290c3a3992b";
    private static final String CERT_A =
            "1111111111111111111111111111111111111111111111111111111111111111";
    private static final String CERT_B =
            "2222222222222222222222222222222222222222222222222222222222222222";

    @Test
    public void bug1_overlayAndroid11_detailAndEmptyClassRejectedOnBaseline() {
        PermissionChecklist.ScopeSession session = new PermissionChecklist.ScopeSession(
                DEVICE_KEY,
                "overlay",
                "android.settings.action.MANAGE_OVERLAY_PERMISSION",
                "com.android.settings",
                "com.android.settings.Settings$OverlaySettingsActivity",
                true,
                1_000L,
                91_000L,
                1L);

        // Exact resolved list activity is allowed while active.
        assertTrue(session.allowsScreen(
                2_000L, DEVICE_KEY, false, false, false,
                "com.android.settings",
                "com.android.settings.Settings$OverlaySettingsActivity"));

        // BASELINE BUG REPRO (Android 11):
        // 1) TYPE_WINDOWS_CHANGED or non-activity widget events arrive with empty/widget className
        //    -> allowsScreen returns false -> GuardService:171-174 clears session & forces HOME.
        assertFalse(session.allowsScreen(
                2_100L, DEVICE_KEY, false, false, false,
                "com.android.settings", ""));
        assertFalse(session.allowsScreen(
                2_150L, DEVICE_KEY, false, false, false,
                "com.android.settings", "android.widget.FrameLayout"));

        // 2) Tapping Launcher PDA in Android 11 overlay list opens per-app detail SubSettings
        //    -> allowsScreen MUST remain strict (reject generic SubSettings without verified target).
        assertFalse(session.allowsScreen(
                2_200L, DEVICE_KEY, false, false, false,
                "com.android.settings", "com.android.settings.SubSettings"));

        // 3) Owner API 30+ overlay auto-open must be blocked cleanly instead of looping.
        PermissionChecklist.Item overlayMissing = new PermissionChecklist.Item(
                "overlay", "Overlay", "", PermissionChecklist.Category.SPECIAL_ACCESS,
                false, true, "android.settings.action.MANAGE_OVERLAY_PERMISSION",
                true, "", "overlay_permission_missing");
        assertFalse(PermissionChecklist.isScopeCapableForOwner(overlayMissing, true, 30));
        assertTrue(PermissionChecklist.isScopeCapableForOwner(overlayMissing, true, 29));

        // 4) evaluateEvent ignores secondary empty/widget TYPE_WINDOWS_CHANGED after confirmation,
        //    while still blocking SubSettings immediately.
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.IGNORE_NOISE,
                session.evaluateEvent(2_100L, DEVICE_KEY, false, false, false, true, false,
                        "com.android.settings", "", true, 0L));
        assertEquals(LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME,
                session.evaluateEvent(2_200L, DEVICE_KEY, false, false, false, true, true,
                        "com.android.settings", "com.android.settings.SubSettings", true, 0L));
    }

    @Test
    public void bug1_overlaySecurityInvariantsMustStayBlocked() {
        PermissionChecklist.ScopeSession session = new PermissionChecklist.ScopeSession(
                DEVICE_KEY,
                "overlay",
                "android.settings.action.MANAGE_OVERLAY_PERMISSION",
                "com.android.settings",
                "com.android.settings.Settings$OverlaySettingsActivity",
                true,
                1_000L,
                91_000L,
                1L);

        // Generic Settings home must ALWAYS be blocked.
        assertTrue(PermissionChecklist.isGenericSettingsHome("com.android.settings.Settings"));
        assertTrue(PermissionChecklist.isGenericSettingsHome("com.android.settings.homepage.SettingsHomepageActivity"));
        assertFalse(session.allowsScreen(
                2_000L, DEVICE_KEY, false, false, false,
                "com.android.settings", "com.android.settings.Settings"));

        // Expired session, wrong device, lock, revoke, maintenance must ALWAYS be blocked.
        assertFalse(session.allowsScreen(
                91_000L, DEVICE_KEY, false, false, false,
                "com.android.settings", "com.android.settings.Settings$OverlaySettingsActivity"));
        assertFalse(session.allowsScreen(
                2_000L, OTHER_DEVICE, false, false, false,
                "com.android.settings", "com.android.settings.Settings$OverlaySettingsActivity"));
        assertFalse(session.allowsScreen(
                2_000L, DEVICE_KEY, true, false, false,
                "com.android.settings", "com.android.settings.Settings$OverlaySettingsActivity"));
        assertFalse(session.allowsScreen(
                2_000L, DEVICE_KEY, false, true, false,
                "com.android.settings", "com.android.settings.Settings$OverlaySettingsActivity"));
        assertFalse(session.allowsScreen(
                2_000L, DEVICE_KEY, false, false, true,
                "com.android.settings", "com.android.settings.Settings$OverlaySettingsActivity"));
    }

    @Test
    public void bug2_appDisappearsOnSignerChangeOrPackageDeny() throws Exception {
        // Policy allows com.example.wms with CERT_A, but installed APK was updated/re-signed with CERT_B.
        JSONArray policy = new JSONArray()
                .put(new JSONObject()
                        .put("device_key", DEVICE_KEY)
                        .put("package_name", "com.example.wms")
                        .put("cert_hash", CERT_A)
                        .put("allowed", 1));
        JSONArray appsReSigned = new JSONArray()
                .put(new JSONObject().put("package_name", "com.example.wms").put("cert_hash", CERT_B));

        Set<String> approvedAfterResign = ManagedApps.approved(
                DEVICE_KEY, policy, appsReSigned, Collections.emptySet());
        assertFalse("Changed signer must drop approval until policy updated",
                approvedAfterResign.contains("com.example.wms:" + CERT_B));

        // Package deny overrides device-level allow=1 -> app disappears from Home even if allowed rule exists.
        JSONArray appsOriginal = new JSONArray()
                .put(new JSONObject().put("package_name", "com.example.wms").put("cert_hash", CERT_A));
        Set<String> deny = new HashSet<>(Collections.singletonList("com.example.wms"));
        Set<String> approvedWithDeny = ManagedApps.approved(DEVICE_KEY, policy, appsOriginal, deny);
        assertFalse("package_deny wins over device allow=1",
                approvedWithDeny.contains("com.example.wms:" + CERT_A));
    }

    @Test
    public void bug3_app1291DimmedAndLockedWhenSessionInactiveOrSuspended() throws Exception {
        // 1291 (cd.cc.supra.inventory.beta) is protected & default business app with pinned cert.
        assertTrue(AppAccessDecision.isProtectedPackage(PKG_1291));
        assertTrue(ManagedApps.defaultBusinessApp(PKG_1291, CERT_1291));
        assertFalse(ManagedApps.defaultBusinessApp(PKG_1291, CERT_B));

        JSONArray apps = new JSONArray()
                .put(new JSONObject().put("package_name", PKG_1291).put("cert_hash", CERT_1291));
        Set<String> maliciousDeny = new HashSet<>(Collections.singletonList(PKG_1291));
        Set<String> approved = ManagedApps.approved(DEVICE_KEY, new JSONArray(), apps, maliciousDeny);
        assertTrue("1291 remains approved even if package_deny contains it",
                approved.contains(PKG_1291 + ":" + CERT_1291));

        // Case A: Not borrowed / expired / conflict / timed lock / security lock / maintenance / reapproval
        // -> Home still shows icon (via policyPackages), Admin shows ON, but mayLaunch=false -> dimmed + lock toast.
        AppAccessDecision inactive = AppAccessDecision.evaluate(
                PKG_1291, false, true, true, Collections.emptySet());
        assertFalse(inactive.allowed);
        assertEquals(AppAccessDecision.Reason.DENIED_SESSION_INACTIVE, inactive.reason);

        // Case B: Active session, approved, but Android reports suspended (isPackageSuspended=true -> launchable=false)
        // -> Home still shows icon, Admin shows ON, but mayLaunch=false -> dimmed + lock toast.
        AppAccessDecision suspended = AppAccessDecision.evaluate(
                PKG_1291, true, false, true, Collections.emptySet());
        assertFalse(suspended.allowed);
        assertEquals(AppAccessDecision.Reason.DENIED_NOT_LAUNCHABLE, suspended.reason);

        // Case C: Active session + launchable + approved -> allowed.
        AppAccessDecision ok = AppAccessDecision.evaluate(
                PKG_1291, true, true, true, Collections.emptySet());
        assertTrue(ok.allowed);
        assertEquals(AppAccessDecision.Reason.ALLOWED_POLICY, ok.reason);
    }
}
