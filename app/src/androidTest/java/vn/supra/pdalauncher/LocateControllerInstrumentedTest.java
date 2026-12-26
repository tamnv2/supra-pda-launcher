package vn.supra.pdalauncher;

import android.content.Context;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class LocateControllerInstrumentedTest {
    private Context c;
    private AtomicLong fakeClock;
    private AtomicInteger startCount;
    private AtomicInteger stopCount;
    private LocateController.PlayOutcome nextOutcome;

    @Before
    public void setUp() throws Exception {
        c = InstrumentationRegistry.getInstrumentation().getTargetContext();
        cleanup();
        fakeClock = new AtomicLong(10_000L);
        startCount = new AtomicInteger(0);
        stopCount = new AtomicInteger(0);
        nextOutcome = LocateController.PlayOutcome.STARTED;
        LocateController.setTestHooks(fakeClock::get, new LocateController.AlarmPlayer() {
            @Override
            public LocateController.PlayOutcome start(Context ctx) {
                startCount.incrementAndGet();
                return nextOutcome;
            }
            @Override
            public void stop() {
                stopCount.incrementAndGet();
            }
        });
    }

    @After
    public void tearDown() throws Exception {
        LocateController.setTestHooks(null, null);
        cleanup();
    }

    private void cleanup() throws Exception {
        LocateController.onBoot(c);
        c.getSharedPreferences("managed_locate_v1", Context.MODE_PRIVATE).edit().clear().commit();
        c.getSharedPreferences("managed_timed_lock", Context.MODE_PRIVATE).edit().clear().commit();
        OfflineSessionJournal.wipeForRevocation(c);
    }

    @Test
    public void locate_startsOnce_stopsOfflineWithoutOtp_preservesTimedLock_andNeverReplaysOnRetryOrReboot() throws Exception {
        // Active timed lock must remain untouched when locate starts/stops
        TimedLock.accept(c, new JSONObject().put("revision", 5).put("remaining_ms", 120_000));
        assertTrue(TimedLock.active(c));

        // 1) Start rev 1
        LocateController.accept(c, new JSONObject().put("revision", 1).put("desired_state", "RINGING").put("status", "PENDING_DELIVERY"));
        assertTrue(LocateController.isRinging(c));
        assertEquals(1, startCount.get());

        // Duplicate sync with same rev 1 MUST NOT start a second player
        LocateController.accept(c, new JSONObject().put("revision", 1).put("desired_state", "RINGING").put("status", "RINGING"));
        assertEquals(1, startCount.get());

        // 2) Stop locally while offline (no OTP) -> preserves TimedLock, queues STOPPED_LOCAL ACK
        LocateController.stopLocal(c);
        assertFalse(LocateController.isRinging(c));
        assertTrue("TimedLock must remain active after stopping locate", TimedLock.active(c));
        JSONObject req = new JSONObject();
        LocateController.populateSyncRequest(c, req);
        assertEquals("STOPPED_LOCAL", req.optString("locate_state"));
        assertEquals(1L, req.optLong("locate_state_revision"));

        // 3) Reboot + resync same rev 1 MUST NOT auto-replay!
        LocateController.onBoot(c);
        LocateController.accept(c, new JSONObject().put("revision", 1).put("desired_state", "RINGING").put("status", "RINGING"));
        assertFalse(LocateController.isRinging(c));
        assertEquals(1, startCount.get());
    }

    @Test
    public void locate_autoStopsAt60sMonotonic_andRemoteCancelStopsWithoutBlockingNextRevision() throws Exception {
        // Start rev 2 -> advance monotonic clock to 60_000ms -> auto-stops with STOPPED_TIMEOUT
        LocateController.accept(c, new JSONObject().put("revision", 2).put("desired_state", "RINGING"));
        assertTrue(LocateController.isRinging(c));
        fakeClock.addAndGet(59_999L);
        LocateController.checkTimeout(c);
        assertTrue(LocateController.isRinging(c));
        fakeClock.addAndGet(1L);
        LocateController.checkTimeout(c);
        assertFalse(LocateController.isRinging(c));
        JSONObject req = new JSONObject();
        LocateController.populateSyncRequest(c, req);
        assertEquals("STOPPED_TIMEOUT", req.optString("locate_state"));
        assertEquals(2L, req.optLong("locate_state_revision"));

        // Start rev 3, then remote cancel rev 4 -> stops immediately and reports STOPPED_REMOTE for rev 4 (matching server curRev!)
        LocateController.accept(c, new JSONObject().put("revision", 3).put("desired_state", "RINGING"));
        assertTrue(LocateController.isRinging(c));
        LocateController.accept(c, new JSONObject().put("revision", 4).put("desired_state", "IDLE").put("status", "STOP_QUEUED"));
        assertFalse(LocateController.isRinging(c));
        JSONObject remoteStopReq = new JSONObject();
        LocateController.populateSyncRequest(c, remoteStopReq);
        assertEquals("STOPPED_REMOTE", remoteStopReq.optString("locate_state"));
        assertEquals(4L, remoteStopReq.optLong("locate_state_revision"));

        // Failure outcome distinguishes FAILED_NO_OUTPUT without claiming RINGING
        nextOutcome = LocateController.PlayOutcome.FAILED_NO_OUTPUT;
        LocateController.accept(c, new JSONObject().put("revision", 5).put("desired_state", "RINGING"));
        assertFalse(LocateController.isRinging(c));
        JSONObject failReq = new JSONObject();
        LocateController.populateSyncRequest(c, failReq);
        assertEquals("FAILED_NO_OUTPUT", failReq.optString("locate_state"));
        assertEquals(5L, failReq.optLong("locate_state_revision"));

        // Stale STOP rev 4 arriving AFTER new START rev 6 must NOT stop rev 6
        nextOutcome = LocateController.PlayOutcome.STARTED;
        LocateController.accept(c, new JSONObject().put("revision", 6).put("desired_state", "RINGING"));
        assertTrue(LocateController.isRinging(c));
        LocateController.accept(c, new JSONObject().put("revision", 4).put("desired_state", "IDLE").put("status", "STOP_QUEUED"));
        assertTrue("Stale stop rev 4 must not stop newer start rev 6", LocateController.isRinging(c));
        LocateController.stopLocal(c);
        assertFalse(LocateController.isRinging(c));
    }

    @Test
    public void locate_underIndefiniteLockAndActiveMnv_uiStopButtonWorksOfflineWithoutOtpAndPreservesEverything() throws Exception {
        // Enroll device + provision REC4P + borrow MNV + apply INDEFINITE lock
        String dk = "000000000000000000000000000000000000000000000000000000000000000b";
        String serial = "SN-LOC-3A";
        String keyHex = "488dbee59a593d2a3074e3a7b00b223dca221aa1052fa2bec5c801230e0a8800";
        Prefs.markRegistrySuccess(c, dk, "synthetic", 1, 1L);
        ManagedCredential.store(c, dk, "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd");
        byte[] pairingKey = new byte[32];
        java.util.Arrays.fill(pairingKey, (byte) 0x55);
        JSONObject remoteInit = new JSONObject()
                .put("device_key", dk).put("serial", serial).put("session", "")
                .put("employee_code", "").put("loan_rev", 0).put("return_pending", false)
                .put("policy_rev", 0).put("policy", new org.json.JSONArray())
                .put("otp_key_version", 1L).put("otp_key_state", "PROVISIONED")
                .put("server_now_ms", System.currentTimeMillis());
        OfflineSessionJournal.provisionVerified(c, dk, pairingKey.clone(), remoteInit, new org.json.JSONArray());
        DeviceOtpV21.syncProvisioning(c, remoteInit, (action, body) -> {
            if ("otp-provision".equals(action)) {
                return new JSONObject().put("device_key", dk).put("serial", serial)
                        .put("otp_key_version", 1L).put("state", "PROVISIONED")
                        .put("device_otp_key_hex", keyHex).put("server_now_ms", System.currentTimeMillis());
            }
            return new JSONObject().put("ok", true).put("otp_key_version", 1L).put("server_now_ms", System.currentTimeMillis());
        });
        OfflineSessionState reqLoan = OfflineSessionJournal.request(c, "NV001");
        OfflineSessionState loan = OfflineSessionJournal.verify(c, OfflineUnlockCode.response(pairingKey, dk, reqLoan.challenge, "NV001"));
        assertTrue(loan.active());

        // Apply INDEFINITE lock
        TimedLock.accept(c, new JSONObject()
                .put("revision", 10).put("mode", "INDEFINITE").put("desired_state", "LOCKED")
                .put("status", "PENDING_DELIVERY").put("remaining_ms", 0));
        assertTrue(TimedLock.active(c));
        assertTrue(TimedLock.isIndefinite(c));

        // Start Locate rev 11
        LocateController.accept(c, new JSONObject().put("revision", 11).put("desired_state", "RINGING").put("status", "PENDING_DELIVERY"));
        assertTrue(LocateController.isRinging(c));
        int startsBefore = startCount.get();
        int stopsBefore = stopCount.get();

        // Launch real MainActivity UI -> verify "Tắt chuông cảnh báo" button is visible, clickable, and stops locate WITHOUT OTP!
        try (androidx.test.core.app.ActivityScenario<MainActivity> scenario = androidx.test.core.app.ActivityScenario.launch(MainActivity.class)) {
            InstrumentationRegistry.getInstrumentation().waitForIdleSync();
            scenario.onActivity(activity -> {
                android.view.View root = activity.findViewById(android.R.id.content);
                android.widget.Button stopBtn = findButtonByText(root, "Tắt chuông cảnh báo");
                assertNotNull("Tắt chuông cảnh báo button must be present while INDEFINITE locked", stopBtn);
                assertEquals("Tắt chuông cảnh báo button must be VISIBLE", android.view.View.VISIBLE, stopBtn.getVisibility());
                assertTrue("Tắt chuông cảnh báo button must be shown on screen", stopBtn.isShown());
                assertTrue("Tắt chuông cảnh báo button must be enabled & clickable", stopBtn.isEnabled() && stopBtn.isClickable());
                // Also verify indefinite lock UI ("Khóa vô thời hạn") is still visible
                assertNotNull("Indefinite lock panel text must be visible", findTextViewContaining(root, "Khóa vô thời hạn"));
                // Click stop button directly on UI (offline, no OTP)
                assertTrue(stopBtn.performClick());
            });
            InstrumentationRegistry.getInstrumentation().waitForIdleSync();
            scenario.onActivity(activity -> {
                android.view.View root = activity.findViewById(android.R.id.content);
                android.widget.Button stopBtnAfter = findButtonByText(root, "Tắt chuông cảnh báo");
                assertNotNull(stopBtnAfter);
                assertFalse("Locate banner must hide after clicking Tắt chuông cảnh báo", stopBtnAfter.isShown());
                assertNotNull("Indefinite lock UI must remain visible after stopping locate", findTextViewContaining(root, "Khóa vô thời hạn"));
            });
        }

        // Verify all invariants: locate stopped, MNV preserved, INDEFINITE lock preserved, reconnect does not replay
        assertFalse(LocateController.isRinging(c));
        assertTrue("stopCount must increment", stopCount.get() > stopsBefore);
        assertTrue("MNV must remain active", OfflineSessionJournal.active(c));
        assertEquals(loan.session, OfflineSessionJournal.current(c).session);
        assertTrue("INDEFINITE lock must remain active", TimedLock.active(c) && TimedLock.isIndefinite(c));
        assertEquals(10L, TimedLock.revision(c));

        // Reconnect with same locate rev 11 MUST NOT replay; interleaving rejected lock rev 12 does not affect locate
        LocateController.accept(c, new JSONObject().put("revision", 11).put("desired_state", "RINGING").put("status", "RINGING"));
        assertFalse(LocateController.isRinging(c));
        assertEquals(startsBefore, startCount.get());
        TimedLock.accept(c, new JSONObject().put("revision", 12).put("desired_state", "LOCKED").put("mode", "INDEFINITE")
                .put("status", "LOCKED").put("command_status", "REJECTED").put("active_lock", true).put("active_revision", 10).put("active_mode", "INDEFINITE"));
        assertTrue(TimedLock.isIndefinite(c));
        assertFalse(LocateController.isRinging(c));

        // Cleanup OTP state added by this test
        DeviceOtpV21.clearForDeletion(c);
    }

    private static android.widget.Button findButtonByText(android.view.View view, String exact) {
        if (view instanceof android.widget.Button) {
            CharSequence t = ((android.widget.Button) view).getText();
            if (t != null && exact.equals(t.toString())) return (android.widget.Button) view;
        }
        if (view instanceof android.view.ViewGroup) {
            android.view.ViewGroup vg = (android.view.ViewGroup) view;
            for (int i = 0; i < vg.getChildCount(); i++) {
                android.widget.Button found = findButtonByText(vg.getChildAt(i), exact);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static android.widget.TextView findTextViewContaining(android.view.View view, String sub) {
        if (view instanceof android.widget.TextView && view.isShown()) {
            CharSequence t = ((android.widget.TextView) view).getText();
            if (t != null && t.toString().contains(sub)) return (android.widget.TextView) view;
        }
        if (view instanceof android.view.ViewGroup) {
            android.view.ViewGroup vg = (android.view.ViewGroup) view;
            for (int i = 0; i < vg.getChildCount(); i++) {
                android.widget.TextView found = findTextViewContaining(vg.getChildAt(i), sub);
                if (found != null) return found;
            }
        }
        return null;
    }
}
