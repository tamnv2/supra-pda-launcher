package vn.supra.pdalauncher;

import static org.junit.Assert.*;
import android.content.Context;
import java.util.ArrayList;
import java.util.List;
import org.json.JSONObject;
import org.junit.Test;

public class ScreenPresenceTest {
    private static final class FakeTransport implements ScreenPresence.Transport {
        boolean wsConnected = true;
        final List<JSONObject> wsSent = new ArrayList<>();
        int httpSyncTriggers = 0;

        @Override public boolean isWsConnected() { return wsConnected; }
        @Override public boolean sendWs(JSONObject message) {
            if (!wsConnected) return false;
            wsSent.add(message);
            return true;
        }
        @Override public void triggerHttpSync(Context context) { httpSyncTriggers++; }
    }

    @Test
    public void transitions_dedup_renewal_and_no_stale_on_when_off() throws Exception {
        ScreenPresence.resetForTest("boot-sess-1");
        FakeTransport tr = new FakeTransport();

        // Initial ON -> sends seq=1 over WS
        ScreenPresence.onInteractiveObserved(null, true, 1000L, tr);
        assertEquals(1, tr.wsSent.size());
        JSONObject p1 = tr.wsSent.get(0).getJSONObject("screen_v1");
        assertTrue(p1.getBoolean("interactive"));
        assertEquals(1L, p1.getLong("seq"));
        assertEquals("boot-sess-1", p1.getString("session_id"));

        // Duplicate ON -> ignored (no extra WS frame)
        ScreenPresence.onInteractiveObserved(null, true, 5000L, tr);
        assertEquals(1, tr.wsSent.size());

        // Reconcile before 90s -> no renewal yet
        ScreenPresence.reconcileAt(null, true, 50_000L, true, tr);
        assertEquals(1, tr.wsSent.size());

        // Reconcile at +90s while screen stays ON -> renews ON once without changing seq
        ScreenPresence.reconcileAt(null, true, 91_000L, true, tr);
        assertEquals(2, tr.wsSent.size());
        assertTrue(tr.wsSent.get(1).getJSONObject("screen_v1").getBoolean("interactive"));
        assertEquals(90_000L, tr.wsSent.get(1).getJSONObject("screen_v1").getLong("age_ms"));

        // Transition to OFF -> sends seq=2 over WS
        ScreenPresence.onInteractiveObserved(null, false, 100_000L, tr);
        assertEquals(3, tr.wsSent.size());
        JSONObject pOff = tr.wsSent.get(2).getJSONObject("screen_v1");
        assertFalse(pOff.getBoolean("interactive"));
        assertEquals(2L, pOff.getLong("seq"));

        // While OFF, reconcile even after 200s sends ZERO frames (no polling!)
        ScreenPresence.reconcileAt(null, false, 300_000L, true, tr);
        assertEquals(3, tr.wsSent.size());

        // HTTP fallback snapshot reflects current OFF, never stale ON
        JSONObject httpOff = ScreenPresence.snapshotForHttpAt(false, 310_000L);
        assertFalse(httpOff.getBoolean("interactive"));
        assertEquals(210_000L, httpOff.getLong("age_ms"));
    }

    @Test
    public void ws_down_on_transition_coalesces_http_sync_with_anti_storm() throws Exception {
        ScreenPresence.resetForTest("boot-sess-2");
        FakeTransport tr = new FakeTransport();
        tr.wsConnected = false;

        // ON while WS is down -> triggers 1 HTTP sync
        ScreenPresence.onInteractiveObserved(null, true, 10_000L, tr);
        assertEquals(0, tr.wsSent.size());
        assertEquals(1, tr.httpSyncTriggers);

        // Rapid OFF -> ON within 5s cooldown -> anti-storm prevents second immediate HTTP sync
        ScreenPresence.onInteractiveObserved(null, false, 11_000L, tr);
        ScreenPresence.onInteractiveObserved(null, true, 12_000L, tr);
        assertEquals(1, tr.httpSyncTriggers);

        // After cooldown passes, another OFF -> ON triggers HTTP sync
        ScreenPresence.onInteractiveObserved(null, false, 20_000L, tr);
        ScreenPresence.onInteractiveObserved(null, true, 21_000L, tr);
        assertEquals(2, tr.httpSyncTriggers);

        // Reconnect WS -> sendOnOpen emits current interactive=true immediately
        tr.wsConnected = true;
        ScreenPresence.sendOnOpenAt(null, true, 25_000L, tr);
        assertEquals(1, tr.wsSent.size());
        assertTrue(tr.wsSent.get(0).getJSONObject("screen_v1").getBoolean("interactive"));
    }
}
