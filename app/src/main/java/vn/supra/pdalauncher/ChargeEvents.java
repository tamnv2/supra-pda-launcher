package vn.supra.pdalauncher;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.BatteryManager;
import android.os.Handler;
import android.os.Looper;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Durable charge-state outbox. State changes settle for 2.5s before one event
 * is queued; each event keeps a stable id until the relay accepts, deduplicates
 * or permanently conflicts with it. Pair codes, tokens and employee data never
 * enter this log. Synchronization reuses the existing ManagedSync triggers; this
 * class never polls.
 */
final class ChargeEvents {
    static final String PREF="managed_charge_v1";
    static final long DEBOUNCE_MS=2500L;
    static final int MAX_OUTBOX=100;
    static final int BATCH=20;
    interface Transport { JSONObject call(String action,JSONObject body)throws Exception; }

    private static final Object LOCK=new Object();
    private static final Handler MAIN=new Handler(Looper.getMainLooper());
    private static boolean candidate,hasCandidate;
    private static String candidateSource="";
    private static Intent candidateIntent;
    private static Context candidateContext;
    private static final List<Runnable> waiters=new ArrayList<>();
    private static final Runnable SETTLE=new Runnable(){public void run(){settle();}};
    private ChargeEvents(){}

    private static SharedPreferences prefs(Context c){return c.getApplicationContext().getSharedPreferences(PREF,Context.MODE_PRIVATE);}

    /** Observe the sticky battery state once at launcher/boot foreground. */
    static void initialize(Context context){
        if(context==null)return;
        // A live power broadcast is newer than the sticky baseline; let its
        // debounce finish instead of reverting it while the activity resumes.
        synchronized(LOCK){if(hasCandidate)return;}
        try {
            Intent battery=androidx.core.content.ContextCompat.registerReceiver(context.getApplicationContext(),null,
                new android.content.IntentFilter(Intent.ACTION_BATTERY_CHANGED),androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED);
            if(battery!=null)observeIntent(context,battery,null);
        } catch(RuntimeException ignored){/* Sticky battery must never break startup. */}
    }

    /** Debounce a power/battery broadcast; done runs after the state settles. */
    static void observeIntent(Context context,Intent intent,Runnable done){
        if(context==null||intent==null){finish(done);return;}
        String action=intent.getAction(),source;boolean charging;
        if(Intent.ACTION_POWER_CONNECTED.equals(action)){source="power_connected";charging=true;}
        else if(Intent.ACTION_POWER_DISCONNECTED.equals(action)){source="power_disconnected";charging=false;}
        else if(Intent.ACTION_BATTERY_CHANGED.equals(action)){
            source="battery_sticky";charging=intent.getIntExtra(BatteryManager.EXTRA_PLUGGED,0)>0;
        }else{finish(done);return;}
        observe(context,charging,source,intent,done);
    }

    private static void finish(Runnable done){if(done!=null)try{done.run();}catch(RuntimeException ignored){}}

    private static void observe(Context context,boolean charging,String source,Intent intent,Runnable done){
        boolean skip=false;
        List<Runnable> immediate=null;
        synchronized(LOCK){
            Context app=context.getApplicationContext();
            if(OfflineSessionJournal.revoked(app)){
                // A revoked credential can never deliver an event again.
                hasCandidate=false;candidateContext=null;candidateIntent=null;
                MAIN.removeCallbacks(SETTLE);
                skip=true;
            }else{
                SharedPreferences p=prefs(app);
                boolean sameAsLast=p.getBoolean("has_last",false)&&p.getBoolean("last_charging",false)==charging;
                boolean batteryChanged=false;
                if(sameAsLast)try{batteryChanged=BatteryTelemetry.materialChange(app,intent);}
                catch(RuntimeException ignored){/* telemetry must not block charge queue */}
                if(sameAsLast&&!batteryChanged){
                    // Reverted within the debounce window or a duplicate broadcast:
                    // drop the candidate and finish receivers waiting on it.
                    hasCandidate=false;candidateContext=null;candidateSource="";candidateIntent=null;
                    MAIN.removeCallbacks(SETTLE);
                    if(!waiters.isEmpty()){immediate=new ArrayList<>(waiters);waiters.clear();}
                    skip=true;
                }else{
                    candidate=charging;candidateSource=source;candidateContext=app;candidateIntent=intent;hasCandidate=true;
                    if(done!=null)waiters.add(done);
                    MAIN.removeCallbacks(SETTLE);
                    MAIN.postDelayed(SETTLE,DEBOUNCE_MS);
                }
            }
        }
        if(immediate!=null)for(Runnable r:immediate)finish(r);
        if(skip)finish(done);
    }

    private static void settle(){
        Context c;boolean charging;String source;Intent intent;List<Runnable> done=null;
        synchronized(LOCK){
            c=candidateContext;charging=candidate;source=candidateSource;intent=candidateIntent;
            hasCandidate=false;candidateContext=null;candidateSource="";candidateIntent=null;
            if(!waiters.isEmpty()){done=new ArrayList<>(waiters);waiters.clear();}
        }
        if(c!=null){
            try{if(record(c,charging,source))ManagedSync.invalidate(c);}
            catch(Exception e){LauncherDiagnostics.recordOperationalEvent(c,"managed_charge","persist_failed");}
            // Battery telemetry follows the settled charging state; it is never
            // sent directly from a power broadcast before the debounce window.
            if(intent!=null)try{BatteryTelemetry.observeIntent(c,intent);}
            catch(RuntimeException ignored){/* telemetry must not block charge queue */}
        }
        if(done!=null)for(Runnable r:done)finish(r);
    }

    /** Persist one stable event. Consecutive identical states are deduplicated. */
    static boolean record(Context context,boolean charging,String source)throws Exception{
        Context app=context.getApplicationContext();
        if(OfflineSessionJournal.revoked(app))return false;
        synchronized(LOCK){
            SharedPreferences p=prefs(app);
            if(p.getBoolean("has_last",false)&&p.getBoolean("last_charging",false)==charging)return false;
            JSONArray outbox=readOutbox(p);
            long eventTime=Math.max(System.currentTimeMillis(),p.getLong("last_event_time",0L)+1);
            outbox.put(new JSONObject().put("event_id",UUID.randomUUID().toString())
                .put("event_time",eventTime).put("charging",charging).put("source",cleanSource(source)));
            while(outbox.length()>MAX_OUTBOX)outbox.remove(0);
            if(!p.edit().putString("outbox",outbox.toString()).putBoolean("has_last",true)
                .putBoolean("last_charging",charging).putLong("last_event_time",eventTime).commit())
                throw new IllegalStateException("Charge event persist failed");
        }
        return true;
    }

    private static String cleanSource(String source){
        if(source==null)return "";
        String value=source.trim();
        return value.length()>64?value.substring(0,64):value;
    }

    private static JSONArray readOutbox(SharedPreferences p){
        try{return new JSONArray(p.getString("outbox","[]"));}
        catch(Exception invalid){return new JSONArray();}
    }

    static JSONArray outbox(Context context){
        synchronized(LOCK){return readOutbox(prefs(context));}
    }
    static int pendingCount(Context context){return outbox(context).length();}

    /** Snapshot of the server's last read-back state for diagnostics/tests. */
    static JSONObject serverState(Context context){
        try{
            SharedPreferences p=prefs(context);
            return new JSONObject().put("charging",p.getBoolean("server_charging",false))
                .put("charging_at",p.getLong("server_charging_at",0L))
                .put("last_sync_at",p.getLong("server_sync_at",0L));
        }catch(Exception e){return new JSONObject();}
    }

    /** Merge top-level sync or charge-event read-back without touching the outbox. */
    static void acceptReadback(Context context,JSONObject answer){
        if(answer==null)return;
        try{
            SharedPreferences p=prefs(context);
            SharedPreferences.Editor edit=p.edit();
            boolean changed=readback(edit,answer);
            JSONObject nested=answer.optJSONObject("charge_result");
            if(nested!=null&&readback(edit,nested))changed=true;
            if(changed)edit.commit();
        }catch(Exception ignored){/* Read-back is diagnostic only. */}
    }
    private static boolean readback(SharedPreferences.Editor edit,JSONObject source){
        boolean changed=false;
        if(source.has("charging")){edit.putBoolean("server_charging",source.optBoolean("charging"));changed=true;}
        if(source.has("charging_at")){edit.putLong("server_charging_at",source.optLong("charging_at",0L));changed=true;}
        if(source.has("last_sync_at")){edit.putLong("server_sync_at",source.optLong("last_sync_at",0L));changed=true;}
        return changed;
    }

    /**
     * Drain the durable outbox through the authenticated device transport.
     * A 409 CHARGE_EVENT_CONFLICT isolates only the offending id instead of
     * blocking valid events behind it; every other failure retains the events
     * for the next existing sync trigger.
     */
    static void flush(Context context,Transport transport)throws Exception{
        Context c=context.getApplicationContext();
        for(int round=0;round<=MAX_OUTBOX/BATCH;round++){
            JSONArray batch;
            synchronized(LOCK){
                JSONArray all=readOutbox(prefs(c));
                if(all.length()==0)return;
                batch=new JSONArray();
                for(int i=0;i<all.length()&&i<BATCH;i++)batch.put(all.getJSONObject(i));
            }
            JSONObject body=new JSONObject().put("events",batch)
                .put("charge_events",new JSONArray(batch.toString()));
            JSONObject answer;
            try{
                answer=transport.call("charge-event",body);
            }catch(ManagedRelay.Rejected rejected){
                if(rejected.status==409&&"CHARGE_EVENT_CONFLICT".equals(rejected.code)){
                    flushConflicts(c,batch,transport);
                    continue;
                }
                throw rejected;
            }
            if(answer==null)throw new IllegalStateException("Missing charge response");
            acceptReadback(c,answer);
            if(!acknowledge(c,batch))throw new IllegalStateException("Charge batch not acknowledged");
        }
    }

    private static void flushConflicts(Context c,JSONArray batch,Transport transport)throws Exception{
        for(int i=0;i<batch.length();i++){
            JSONObject event=batch.getJSONObject(i);
            JSONObject single=new JSONObject().put("events",new JSONArray().put(event))
                .put("charge_events",new JSONArray().put(event));
            try{
                JSONObject answer=transport.call("charge-event",single);
                if(answer==null)throw new IllegalStateException("Missing charge response");
                acceptReadback(c,answer);
                if(!acknowledge(c,new JSONArray().put(event)))throw new IllegalStateException("Charge event not acknowledged");
            }catch(ManagedRelay.Rejected rejected){
                if(rejected.status==409&&"CHARGE_EVENT_CONFLICT".equals(rejected.code)){
                    // The server already owns this event id with different content.
                    // Retrying it forever would block every later charge event.
                    if(acknowledge(c,new JSONArray().put(event)))
                        LauncherDiagnostics.recordOperationalEvent(c,"managed_charge","event_conflict_dropped");
                }else throw rejected;
            }
        }
    }

    /** Remove only acknowledged ids so events appended during the request survive. */
    private static boolean acknowledge(Context c,JSONArray sent){
        synchronized(LOCK){
            SharedPreferences p=prefs(c);
            JSONArray all=readOutbox(p),next=new JSONArray();
            int removed=0;
            for(int i=0;i<all.length();i++){
                JSONObject event;
                try{event=all.getJSONObject(i);}catch(Exception invalid){continue;}
                boolean drop=false;
                for(int j=0;j<sent.length();j++){
                    try{if(sent.getJSONObject(j).getString("event_id").equals(event.optString("event_id"))){drop=true;break;}}
                    catch(Exception ignored){}
                }
                if(drop)removed++;else next.put(event);
            }
            if(removed==0)return false;
            return p.edit().putString("outbox",next.toString()).commit();
        }
    }

    /** Test-only reset of durable charge state. */
    static void clearForTest(Context context){
        synchronized(LOCK){
            hasCandidate=false;candidateContext=null;candidateSource="";waiters.clear();
            MAIN.removeCallbacks(SETTLE);
            prefs(context).edit().clear().commit();
        }
    }
}
