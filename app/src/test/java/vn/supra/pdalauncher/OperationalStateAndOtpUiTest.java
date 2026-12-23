package vn.supra.pdalauncher;

import org.json.JSONObject;
import org.junit.Test;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class OperationalStateAndOtpUiTest {

    private static final List<String> FORBIDDEN_TERMS = Arrays.asList(
            "v2.1", "cas", "tombstone", "outbox", "payload", "schema",
            "clock_untrusted", "revision", "relay", "full_do", "limited_overlay",
            "recall_pending", "ota_outdated", "launcher_locked"
    );

    private static void assertCleanVietnamese(String text) {
        String lower = text.toLowerCase(Locale.ROOT);
        for (String term : FORBIDDEN_TERMS) {
            assertFalse("Leaked internal term '" + term + "' in: " + text, lower.contains(term));
        }
    }

    @Test
    public void parseOperationalSnapshotTopLevelAndNested() throws Exception {
        JSONObject top = new JSONObject()
                .put("ota_outdated", true)
                .put("launcher_locked", true)
                .put("recall_state", "recall_pending");
        LauncherOperationalState.Snapshot s1 = LauncherOperationalState.parse(top, null);
        assertTrue(s1.otaOutdated);
        assertTrue(s1.launcherLocked);
        assertEquals(LauncherOperationalState.RECALL_PENDING, s1.recallState);

        JSONObject nested = new JSONObject().put("asset", new JSONObject()
                .put("ota_outdated", false)
                .put("launcher_locked", false)
                .put("recall_state", "RECALLED"));
        LauncherOperationalState.Snapshot s2 = LauncherOperationalState.parse(nested, s1);
        assertFalse(s2.otaOutdated);
        assertFalse(s2.launcherLocked);
        assertEquals(LauncherOperationalState.RECALL_RECALLED, s2.recallState);

        JSONObject invalidRecall = new JSONObject().put("recall_state", "UNKNOWN_X");
        LauncherOperationalState.Snapshot s3 = LauncherOperationalState.parse(invalidRecall, s2);
        assertEquals(LauncherOperationalState.RECALL_IDLE, s3.recallState);
    }

    @Test
    public void bannerTextIsEmptyWhenHealthyAndCleanVietnameseWhenActive() {
        LauncherOperationalState.Snapshot clean = LauncherOperationalState.Snapshot.empty();
        assertEquals("", LauncherOperationalState.bannerText(clean, false, false, 0));

        LauncherOperationalState.Snapshot alert = new LauncherOperationalState.Snapshot(
                true, true, LauncherOperationalState.RECALL_PENDING);
        String banner = LauncherOperationalState.bannerText(alert, false, false, 2);
        assertTrue(banner.contains("thu hồi máy"));
        assertTrue(banner.contains("bị khóa từ quản trị"));
        assertTrue(banner.contains("Cần cập nhật"));
        assertTrue(banner.contains("2 thông báo chưa đọc"));
        assertCleanVietnamese(banner);

        // When local lock UI is already active, do not duplicate remote lock text.
        String whileLocalLocked = LauncherOperationalState.bannerText(alert, true, false, 0);
        assertFalse(whileLocalLocked.contains("bị khóa từ quản trị"));
        assertCleanVietnamese(whileLocalLocked);
    }

    @Test
    public void lockAndRecallLabelsContainNoTechnicalJargon() {
        String[] labels = new String[]{
                LauncherOperationalState.lockLabel(LockController.FULL_DO, false, false),
                LauncherOperationalState.lockLabel(LockController.LIMITED_OVERLAY, false, false),
                LauncherOperationalState.lockLabel(LockController.UNLOCKED, true, false),
                LauncherOperationalState.lockLabel(LockController.UNLOCKED, false, true),
                LauncherOperationalState.lockLabel(LockController.UNLOCKED, false, false),
                LauncherOperationalState.recallLabel(LauncherOperationalState.RECALL_IDLE),
                LauncherOperationalState.recallLabel(LauncherOperationalState.RECALL_PENDING),
                LauncherOperationalState.recallLabel(LauncherOperationalState.RECALL_ACK),
                LauncherOperationalState.recallLabel(LauncherOperationalState.RECALL_RECALLED)
        };
        for (String label : labels) {
            assertFalse(label.trim().isEmpty());
            assertCleanVietnamese(label);
        }
    }

    @Test
    public void otpRecoveryPromptsShow4DigitChallengeCleanly() {
        String normalPrompt = LauncherOperationalState.otpPromptText(false, false, "");
        assertCleanVietnamese(normalPrompt);
        assertTrue(normalPrompt.contains("6 số"));

        String untrustedPrompt = LauncherOperationalState.otpPromptText(true, true, "0482");
        assertCleanVietnamese(untrustedPrompt);
        assertTrue(untrustedPrompt.contains("0482"));
        assertTrue(untrustedPrompt.contains("4 số"));
        assertTrue(untrustedPrompt.contains("6 số"));

        String timedUntrustedHint = LauncherOperationalState.timedLockHintText(true, true, "7391");
        assertCleanVietnamese(timedUntrustedHint);
        assertTrue(timedUntrustedHint.contains("7391"));
        assertTrue(timedUntrustedHint.contains("6 số"));
    }
}
