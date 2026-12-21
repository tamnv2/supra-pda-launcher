package vn.supra.pdalauncher;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.provider.Settings;

/** Two-layer command lock: Device Owner LockTask first, overlay fallback. */
final class LockController {
    static final String FULL_DO="FULL_DO",LIMITED_OVERLAY="LIMITED_OVERLAY",FAILED="FAILED",UNLOCKED="UNLOCKED",NONE="NONE";
    private static final String PREF="managed_lock_v2";
    private LockController(){}

    private static SharedPreferences prefs(Context c){
        return c.getApplicationContext().getSharedPreferences(PREF,Context.MODE_PRIVATE);
    }
    static String level(Context c){return prefs(c).getString("level",UNLOCKED);}
    static boolean locked(Context c){String level=level(c);return FULL_DO.equals(level)||LIMITED_OVERLAY.equals(level);}
    static boolean securityLocked(Context c){return prefs(c).getBoolean("security",false)&&locked(c);}

    /** Returns the lock layer actually applied, or FAILED when neither is available. */
    static synchronized String lock(Context c,boolean security,String commandId,String reason){
        Context app=c.getApplicationContext();
        // Never let a notice surface sit above or race the security lock layers.
        NoticeOverlayService.stop(app);
        String existing=level(app);
        if(locked(app)){
            if(security&&!prefs(app).getBoolean("security",false))
                prefs(app).edit().putBoolean("security",true).commit();
            return existing;
        }
        String applied=show(app,FULL_DO,reason);
        if(applied==null)applied=show(app,LIMITED_OVERLAY,reason);
        if(applied==null)applied=FAILED;
        if(!prefs(app).edit().putString("level",applied).putBoolean("security",security)
            .putString("command_id",commandId==null?"":commandId).putString("reason",reason==null?"":reason)
            .putLong("locked_at",System.currentTimeMillis()).commit())return FAILED;
        return applied;
    }
    private static String show(Context c,String layer,String reason){
        if(FULL_DO.equals(layer)){
            if(!EnterprisePolicy.isOwner(c))return null;
            try{
                DevicePolicyManager dpm=(DevicePolicyManager)c.getSystemService(Context.DEVICE_POLICY_SERVICE);
                if(dpm==null)return null;
                dpm.setLockTaskPackages(new ComponentName(c,LauncherAdminReceiver.class),new String[]{c.getPackageName()});
                if(!dpm.isLockTaskPermitted(c.getPackageName()))return null;
                Intent intent=new Intent(c,LockActivity.class)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_CLEAR_TOP|Intent.FLAG_ACTIVITY_SINGLE_TOP)
                    .putExtra("reason",reason==null?"":reason);
                c.startActivity(intent);
                return FULL_DO;
            }catch(RuntimeException e){return null;}
        }
        if(!Settings.canDrawOverlays(c))return null;
        try{
            Intent intent=new Intent(c,LockOverlayService.class).putExtra("reason",reason==null?"":reason);
            if(Build.VERSION.SDK_INT>=26)c.startForegroundService(intent);else c.startService(intent);
            return LIMITED_OVERLAY;
        }catch(RuntimeException e){return null;}
    }

    static synchronized String unlock(Context c){
        Context app=c.getApplicationContext();
        LockActivity.dismiss();
        LockOverlayService.stop(app);
        try{
            if(EnterprisePolicy.isOwner(app)){
                DevicePolicyManager dpm=(DevicePolicyManager)app.getSystemService(Context.DEVICE_POLICY_SERVICE);
                if(dpm!=null)dpm.setLockTaskPackages(new ComponentName(app,LauncherAdminReceiver.class),new String[0]);
            }
        }catch(RuntimeException ignored){ }
        prefs(app).edit().putString("level",UNLOCKED).putBoolean("security",false)
            .remove("command_id").remove("locked_at").commit();
        NoticeOverlayService.refresh(app);
        return UNLOCKED;
    }

    /** Re-apply a durable lock after process death/reboot without weakening it. */
    static synchronized void reconcile(Context c){
        if(!locked(c))return;
        String level=level(c),reason=prefs(c).getString("reason","");
        if(FULL_DO.equals(level)){if(!LockActivity.isActive())show(c,FULL_DO,reason);}
        else if(LIMITED_OVERLAY.equals(level)&&!LockOverlayService.isActive())show(c,LIMITED_OVERLAY,reason);
    }
}
