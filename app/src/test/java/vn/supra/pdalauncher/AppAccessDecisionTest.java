package vn.supra.pdalauncher;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.junit.Assert.*;

public class AppAccessDecisionTest {
    private static final String DEVICE_KEY = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String CERT_A = "1111111111111111111111111111111111111111111111111111111111111111";
    private static final String CERT_B = "2222222222222222222222222222222222222222222222222222222222222222";

    @Test
    public void denyWinsOverAllowInPureDecisionAndManagedApps() throws Exception {
        Set<String> deny = new HashSet<>(Collections.singletonList("com.example.shop"));
        AppAccessDecision decision = AppAccessDecision.evaluate(
                "com.example.shop", true, true, true, deny);
        assertFalse(decision.allowed);
        assertEquals(AppAccessDecision.Reason.DENIED_PACKAGE_DENY, decision.reason);

        JSONArray policy = new JSONArray()
                .put(new JSONObject().put("device_key", DEVICE_KEY).put("package_name", "com.example.shop").put("cert_hash", CERT_A).put("allowed", 1))
                .put(new JSONObject().put("device_key", "").put("package_name", "com.example.allowed").put("cert_hash", CERT_B).put("allowed", 1));
        JSONArray apps = new JSONArray()
                .put(new JSONObject().put("package_name", "com.example.shop").put("cert_hash", CERT_A))
                .put(new JSONObject().put("package_name", "com.example.allowed").put("cert_hash", CERT_B));

        Set<String> approved = ManagedApps.approved(DEVICE_KEY, policy, apps, deny);
        assertFalse(approved.contains("com.example.shop:" + CERT_A));
        assertTrue(approved.contains("com.example.allowed:" + CERT_B));
    }

    @Test
    public void protectedPackagesCannotBeDeniedEvenByMalformedPayload() throws Exception {
        JSONArray malformedDeny = new JSONArray(Arrays.asList(
                "vn.supra.pdalauncher",
                "com.android.systemui",
                "com.android.settings",
                "com.android.packageinstaller",
                "com.google.android.packageinstaller",
                "android",
                "vn.supra.inventory",
                "com.supra.inventory",
                "cd.cc.supra.inventory.beta",
                "com.android.phone",
                "com.android.providers.settings",
                "com.example.blocked"
        ));
        Set<String> sanitized = AppAccessDecision.parsePackageDeny(malformedDeny);
        assertEquals(1, sanitized.size());
        assertTrue(sanitized.contains("com.example.blocked"));
        assertFalse(sanitized.contains("vn.supra.pdalauncher"));
        assertFalse(sanitized.contains("com.android.settings"));

        // Direct evaluate with unsanitized deny set still protects launcher & settings
        Set<String> rawMalicious = new HashSet<>(Arrays.asList("vn.supra.pdalauncher", "com.android.settings"));
        AppAccessDecision launcher = AppAccessDecision.evaluate("vn.supra.pdalauncher", true, true, true, rawMalicious);
        assertTrue(launcher.allowed);
        assertEquals(AppAccessDecision.Reason.ALLOWED_POLICY, launcher.reason);

        AppAccessDecision settings = AppAccessDecision.evaluate("com.android.settings", true, true, true, rawMalicious);
        assertTrue(settings.allowed);
        assertEquals(AppAccessDecision.Reason.ALLOWED_POLICY, settings.reason);

        // ManagedApps.approved also ignores protected packages in package_deny
        JSONArray apps = new JSONArray()
                .put(new JSONObject().put("package_name", "com.android.settings").put("cert_hash", CERT_A));
        Set<String> approved = ManagedApps.approved(DEVICE_KEY, new JSONArray(), apps, rawMalicious);
        assertTrue(approved.contains("com.android.settings:" + CERT_A));
    }

    @Test
    public void sessionAndLaunchableGatesEnforcedBeforeAllow() {
        AppAccessDecision inactive = AppAccessDecision.evaluate("com.example.ok", false, true, true, Collections.emptySet());
        assertFalse(inactive.allowed);
        assertEquals(AppAccessDecision.Reason.DENIED_SESSION_INACTIVE, inactive.reason);

        AppAccessDecision notLaunchable = AppAccessDecision.evaluate("com.example.ok", true, false, true, Collections.emptySet());
        assertFalse(notLaunchable.allowed);
        assertEquals(AppAccessDecision.Reason.DENIED_NOT_LAUNCHABLE, notLaunchable.reason);

        AppAccessDecision notApproved = AppAccessDecision.evaluate("com.example.ok", true, true, false, Collections.emptySet());
        assertFalse(notApproved.allowed);
        assertEquals(AppAccessDecision.Reason.DENIED_NOT_APPROVED, notApproved.reason);

        AppAccessDecision allowed = AppAccessDecision.evaluate("com.example.ok", true, true, true, Collections.emptySet());
        assertTrue(allowed.allowed);
        assertEquals(AppAccessDecision.Reason.ALLOWED_POLICY, allowed.reason);
    }
}
