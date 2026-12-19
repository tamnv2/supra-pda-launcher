package vn.supra.pdalauncher;

import android.content.Context;
import android.content.Intent;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class ChargeEventsInstrumentedTest {
    private static final String REVOCATION_PREF="managed_revocation_v1";
    private Context c;

    @Before public void setUp()throws Exception{
        c=InstrumentationRegistry.getInstrumentation().getTargetContext();
        ChargeEvents.clearForTest(c);
        c.getSharedPreferences(REVOCATION_PREF,Context.MODE_PRIVATE).edit().clear().commit();
        OfflineSessionJournal.wipeForRevocation(c);
    }
    @After public void tearDown()throws Exception{
        ChargeEvents.clearForTest(c);
        c.getSharedPreferences(REVOCATION_PREF,Context.MODE_PRIVATE).edit().clear().commit();
        OfflineSessionJournal.wipeForRevocation(c);
    }

    private static JSONObject response(JSONArray events)throws Exception{
        JSONObject last=events.getJSONObject(events.length()-1);
        return new JSONObject().put("accepted",events.length()).put("duplicates",0)
            .put("charging",last.getBoolean("charging")).put("charging_at",last.getLong("event_time"))
            .put("last_sync_at",9000L).put("state_rev",1L);
    }
    private static final class Fake implements ChargeEvents.Transport {
        final List<String> actions=new ArrayList<>();
        final List<JSONObject> bodies=new ArrayList<>();
        @Override public JSONObject call(String action,JSONObject body)throws Exception{
            actions.add(action);bodies.add(new JSONObject(body.toString()));
            return response(body.getJSONArray("events"));
        }
    }

    @Test public void deduplicatedEventIsDurableAndUsesBothWireKeys()throws Exception{
        assertTrue(ChargeEvents.record(c,true,"power_connected"));
        assertFalse(ChargeEvents.record(c,true,"power_disconnected"));
        JSONArray outbox=ChargeEvents.outbox(c);
        assertEquals(1,outbox.length());
        JSONObject event=outbox.getJSONObject(0);
        assertTrue(event.getString("event_id").matches("[A-Za-z0-9._:-]{1,128}"));
        assertTrue(event.getLong("event_time")>0);
        assertTrue(event.getBoolean("charging"));
        assertEquals("power_connected",event.getString("source"));
        assertEquals("only event fields are stored",4,event.length());
        assertEquals(outbox.toString(),
            c.getSharedPreferences(ChargeEvents.PREF,Context.MODE_PRIVATE).getString("outbox",""));
        // A fresh process reads the same durable record from SharedPreferences.
        assertEquals(1,ChargeEvents.pendingCount(c));
        Fake transport=new Fake();
        ChargeEvents.flush(c,transport);
        assertEquals(1,transport.actions.size());
        assertEquals("charge-event",transport.actions.get(0));
        JSONObject body=transport.bodies.get(0);
        assertEquals(body.getJSONArray("events").toString(),body.getJSONArray("charge_events").toString());
        assertEquals(event.getString("event_id"),body.getJSONArray("events").getJSONObject(0).getString("event_id"));
        assertEquals(0,ChargeEvents.pendingCount(c));
        JSONObject state=ChargeEvents.serverState(c);
        assertTrue(state.getBoolean("charging"));
        assertEquals(9000L,state.getLong("last_sync_at"));
        assertEquals(event.getLong("event_time"),state.getLong("charging_at"));
    }

    @Test public void orderedEventsAreSentInTwentyEventBatches()throws Exception{
        for(int i=0;i<25;i++)assertTrue(ChargeEvents.record(c,i%2==0,"tick_"+i));
        JSONArray outbox=ChargeEvents.outbox(c);
        assertEquals(25,outbox.length());
        Set<String> ids=new HashSet<>();
        long prior=0;
        for(int i=0;i<outbox.length();i++){
            JSONObject event=outbox.getJSONObject(i);
            assertTrue(ids.add(event.getString("event_id")));
            assertTrue(event.getLong("event_time")>prior);
            prior=event.getLong("event_time");
        }
        Fake transport=new Fake();
        ChargeEvents.flush(c,transport);
        assertEquals(2,transport.actions.size());
        assertEquals(20,transport.bodies.get(0).getJSONArray("events").length());
        assertEquals(5,transport.bodies.get(1).getJSONArray("events").length());
        assertEquals(0,ChargeEvents.pendingCount(c));
    }

    @Test public void conflictingEventIdIsDroppedWithoutBlockingOthers()throws Exception{
        assertTrue(ChargeEvents.record(c,true,"e1"));
        assertTrue(ChargeEvents.record(c,false,"e2"));
        assertTrue(ChargeEvents.record(c,true,"e3"));
        final String conflictId=ChargeEvents.outbox(c).getJSONObject(1).getString("event_id");
        final Set<String> seen=new HashSet<>();
        ChargeEvents.Transport transport=(action,body)->{
            JSONArray events=body.getJSONArray("events");
            for(int i=0;i<events.length();i++){
                String id=events.getJSONObject(i).getString("event_id");
                seen.add(id);
                if(id.equals(conflictId))throw new ManagedRelay.Rejected(409,"CHARGE_EVENT_CONFLICT");
            }
            return response(events);
        };
        ChargeEvents.flush(c,transport);
        assertEquals(0,ChargeEvents.pendingCount(c));
        assertTrue(seen.contains(conflictId));
        assertEquals(3,seen.size());
    }

    @Test public void transientFailureKeepsTheSameEventForRetry()throws Exception{
        assertTrue(ChargeEvents.record(c,true,"power_connected"));
        String id=ChargeEvents.outbox(c).getJSONObject(0).getString("event_id");
        try{
            ChargeEvents.flush(c,(action,body)->{throw new IOException("offline");});
            fail("transport failure was swallowed");
        }catch(IOException expected){}
        assertEquals(1,ChargeEvents.pendingCount(c));
        assertEquals(id,ChargeEvents.outbox(c).getJSONObject(0).getString("event_id"));
        ChargeEvents.flush(c,new Fake());
        assertEquals(0,ChargeEvents.pendingCount(c));
    }

    @Test public void syncReadbackMergesTopLevelAndNestedChargeResult()throws Exception{
        ChargeEvents.acceptReadback(c,new JSONObject().put("charging",true).put("charging_at",11L)
            .put("charge_result",new JSONObject().put("charging",false).put("charging_at",22L).put("last_sync_at",33L)));
        JSONObject state=ChargeEvents.serverState(c);
        assertFalse("nested charge_result wins",state.getBoolean("charging"));
        assertEquals(22L,state.getLong("charging_at"));
        assertEquals(33L,state.getLong("last_sync_at"));
        ChargeEvents.acceptReadback(c,new JSONObject().put("accepted",0));
        assertEquals(22L,ChargeEvents.serverState(c).getLong("charging_at"));
    }

    @Test public void powerBroadcastSettlesBeforeQueueingAndFinishesReceiver()throws Exception{
        final CountDownLatch done=new CountDownLatch(1);
        ChargeEvents.observeIntent(c,new Intent(Intent.ACTION_POWER_CONNECTED),done::countDown);
        assertEquals("event must wait for the debounce window",0,ChargeEvents.pendingCount(c));
        assertTrue("receiver was not finished",done.await(5,TimeUnit.SECONDS));
        JSONArray outbox=ChargeEvents.outbox(c);
        assertEquals(1,outbox.length());
        assertTrue(outbox.getJSONObject(0).getBoolean("charging"));
        assertEquals("power_connected",outbox.getJSONObject(0).getString("source"));
    }
}
