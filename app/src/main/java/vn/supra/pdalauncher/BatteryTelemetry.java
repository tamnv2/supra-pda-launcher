package vn.supra.pdalauncher;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.BatteryManager;
import org.json.JSONObject;

/** Durable battery snapshot sent over the existing socket and HTTP fallback. */
final class BatteryTelemetry {
    private static final String PREF="managed_battery_v2";
    private BatteryTelemetry(){}

    private static SharedPreferences prefs(Context c){
        return c.getApplicationContext().getSharedPreferences(PREF,Context.MODE_PRIVATE);
    }

    /** Same material-change rule as the relay battery contract. */
    static boolean changed(int oldPct,boolean oldCharging,int pct,boolean charging,boolean hasPrior){
        if(!hasPrior)return true;
        return Math.abs(oldPct-pct)>=5||(oldPct<=15)!=(pct<=15)||(oldPct<=10)!=(pct<=10)||
            (oldPct<100)!=(pct<100)||oldCharging!=charging;
    }

    private static JSONObject payload(int pct,boolean charging,long at,long revision){
        try{
            JSONObject snapshot=new JSONObject().put("battery_pct",pct).put("charging",charging)
                .put("at",at).put("revision",revision);
            return new JSONObject().put("type","battery").put("revision",revision)
                .put("at",at).put("battery_pct",pct).put("charging",charging)
                .put("battery_snapshot",snapshot);
        }catch(Exception ignored){return null;}
    }

    static synchronized JSONObject accept(Context context,int pct,boolean charging,long at,boolean force){
        if(pct<0||pct>100)return null;
        SharedPreferences p=prefs(context);
        boolean hasPrior=p.getBoolean("has",false);
        int oldPct=p.getInt("pct",-1);boolean oldCharging=p.getBoolean("charging",false);
        if(!force&&!changed(oldPct,oldCharging,pct,charging,hasPrior))return null;
        long revision=Math.max(p.getLong("revision",0L)+1,System.currentTimeMillis());
        long observed=at>0?at:System.currentTimeMillis();
        if(!p.edit().putBoolean("has",true).putInt("pct",pct).putBoolean("charging",charging)
            .putLong("at",observed).putLong("revision",revision).commit())return null;
        return payload(pct,charging,observed,revision);
    }

    private static void send(Context context,JSONObject message){
        if(message==null||!NightSyncPolicy.telemetryAllowed(context))return;
        ManagedEvents.sendBattery(message);
    }

    static Intent sticky(Context context){
        try{
            Intent battery=context.getApplicationContext().registerReceiver(null,new android.content.IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            return battery;
        }catch(RuntimeException ignored){return null;}
    }

    private static JSONObject observe(Intent battery,Context context,boolean force){
        if(battery==null)return null;
        int level=battery.getIntExtra(BatteryManager.EXTRA_LEVEL,-1);
        int scale=battery.getIntExtra(BatteryManager.EXTRA_SCALE,-1);
        if(level<0||scale<=0||level>scale)return null;
        int pct=(int)Math.round(100.0*level/scale);
        boolean charging=battery.getIntExtra(BatteryManager.EXTRA_PLUGGED,0)>0;
        return accept(context,pct,charging,System.currentTimeMillis(),force);
    }

    /** True when a broadcast would change the durable telemetry snapshot.
     * Used by ChargeEvents so percentage changes share the same debounce window
     * as charge plug/unplug instead of being sent from a polling path. */
    static boolean materialChange(Context context,Intent intent){
        if(context==null||intent==null)return false;
        Intent battery=Intent.ACTION_BATTERY_CHANGED.equals(intent.getAction())?intent:sticky(context);
        if(battery==null)return false;
        int level=battery.getIntExtra(BatteryManager.EXTRA_LEVEL,-1);
        int scale=battery.getIntExtra(BatteryManager.EXTRA_SCALE,-1);
        if(level<0||scale<=0||level>scale)return false;
        int pct=(int)Math.round(100.0*level/scale);
        boolean charging=battery.getIntExtra(BatteryManager.EXTRA_PLUGGED,0)>0;
        SharedPreferences p=prefs(context);
        return changed(p.getInt("pct",-1),p.getBoolean("charging",false),pct,charging,p.getBoolean("has",false));
    }

    /** Observe one battery/power broadcast and send material changes when online. */
    static void observeIntent(Context context,Intent intent){
        if(context==null||intent==null)return;
        String action=intent.getAction();
        JSONObject message=null;
        if(Intent.ACTION_BATTERY_CHANGED.equals(action))message=observe(intent,context,false);
        else if(Intent.ACTION_POWER_CONNECTED.equals(action)||Intent.ACTION_POWER_DISCONNECTED.equals(action))
            message=observe(sticky(context),context,false);
        send(context,message);
    }

    /** Reconnect contract: always resend the current snapshot with a newer revision. */
    static void sendOnOpen(Context context){
        JSONObject message=observe(sticky(context),context,true);
        if(message==null){
            SharedPreferences p=prefs(context);
            if(p.getBoolean("has",false)){
                message=accept(context,p.getInt("pct",-1),p.getBoolean("charging",false),
                    System.currentTimeMillis(),true);
            }
        }
        send(context,message);
    }

    /** HTTP fallback snapshot: only the last debounced durable state, never a
     * fresh observation that could bypass the ChargeEvents debounce window. */
    static JSONObject telemetryForHttp(Context context){
        if(!NightSyncPolicy.telemetryAllowed(context))return null;
        SharedPreferences p=prefs(context);
        if(!p.getBoolean("has",false))return null;
        try{
            return new JSONObject().put("battery_pct",p.getInt("pct",-1))
                .put("charging",p.getBoolean("charging",false))
                .put("revision",p.getLong("revision",0L));
        }catch(Exception ignored){return null;}
    }
}
