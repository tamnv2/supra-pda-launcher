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

        // Start rev 3, then remote cancel rev 4 -> stops immediately
        LocateController.accept(c, new JSONObject().put("revision", 3).put("desired_state", "RINGING"));
        assertTrue(LocateController.isRinging(c));
        LocateController.accept(c, new JSONObject().put("revision", 4).put("desired_state", "IDLE").put("status", "STOP_QUEUED"));
        assertFalse(LocateController.isRinging(c));

        // Failure outcome distinguishes FAILED_NO_OUTPUT without claiming RINGING
        nextOutcome = LocateController.PlayOutcome.FAILED_NO_OUTPUT;
        LocateController.accept(c, new JSONObject().put("revision", 5).put("desired_state", "RINGING"));
        assertFalse(LocateController.isRinging(c));
        JSONObject failReq = new JSONObject();
        LocateController.populateSyncRequest(c, failReq);
        assertEquals("FAILED_NO_OUTPUT", failReq.optString("locate_state"));
        assertEquals(5L, failReq.optLong("locate_state_revision"));
    }
}
