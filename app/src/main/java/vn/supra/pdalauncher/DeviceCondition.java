package vn.supra.pdalauncher;

import android.content.Context;
import android.content.SharedPreferences;
import org.json.JSONObject;
import java.util.Locale;

/** Offline-cached machine condition: INTACT / SCREEN_BROKEN / DAMAGED. */
final class DeviceCondition {
    static final String INTACT="INTACT",SCREEN_BROKEN="SCREEN_BROKEN",DAMAGED="DAMAGED";
    private static final String PREF="managed_device_condition",KEY_STATE="state";
    private DeviceCondition(){}
    private static SharedPreferences prefs(Context c){
        return c.getApplicationContext().getSharedPreferences(PREF,Context.MODE_PRIVATE);
    }
    static boolean valid(String state){return INTACT.equals(state)||SCREEN_BROKEN.equals(state)||DAMAGED.equals(state);}
    static String current(Context c){
        String state=prefs(c).getString(KEY_STATE,INTACT);
        return valid(state)?state:INTACT;
    }
    static String label(Context c){
        String state=current(c);
        if(SCREEN_BROKEN.equals(state))return "Vỡ màn hình";
        if(DAMAGED.equals(state))return "Hư hỏng";
        return "Nguyên vẹn";
    }
    static boolean hasIssue(Context c){return !INTACT.equals(current(c));}
    private static String stateOf(JSONObject value){
        if(value==null)return null;
        if(value.has("condition_state")){
            String state=value.optString("condition_state","").trim().toUpperCase(Locale.ROOT);
            if(valid(state))return state;
        }
        if(value.has("machine_condition")){
            String state=value.optString("machine_condition","").trim().toUpperCase(Locale.ROOT);
            if(valid(state))return state;
        }
        if(value.has("damaged")||value.has("broken")){
            if(value.optBoolean("damaged",false))return DAMAGED;
            if(value.optBoolean("broken",false))return SCREEN_BROKEN;
            return INTACT;
        }
        return null;
    }
    /** Persist the relay's condition (top-level or nested device/pda/asset object). */
    static synchronized boolean accept(Context c,JSONObject server){
        if(server==null)return false;
        String state=stateOf(server);
        if(state==null)state=stateOf(server.optJSONObject("device"));
        if(state==null)state=stateOf(server.optJSONObject("pda"));
        if(state==null)state=stateOf(server.optJSONObject("asset"));
        if(state==null)return false;
        SharedPreferences p=prefs(c);
        if(state.equals(p.getString(KEY_STATE,"")))return false;
        return p.edit().putString(KEY_STATE,state).commit();
    }
}
