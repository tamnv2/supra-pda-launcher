package vn.supra.pdalauncher;

import android.app.ActivityManager;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.SystemClock;
import android.provider.Settings;
import java.util.concurrent.atomic.AtomicBoolean;

/** Two-layer command lock: Device Owner LockTask first, overlay fallback. */
final class LockController {
    static final String FULL_DO="FULL_DO",LIMITED_OVERLAY="LIMITED_OVERLAY",FAILED="FAILED",UNLOCKED="UNLOCKED",NONE="NONE";
    private static final String PREF="managed_lock_v2";
    private static final long VERIFY_TIMEOUT_MS=800L;
    private static final AtomicBoolean recovering=new AtomicBoolean();
    private LockController(){}

    private interface Check { boolean ready(); }
    private static SharedPreferences prefs(Context c){
        return c.getApplicationContext().getSharedPreferences(PREF,Context.MODE_PRIVATE);
    }
    static String level(Context c){return prefs(c).getString("level",UNLOCKED);}
    static boolean locked(Context c){String level=level(c);return FULL_DO.equals(level)||LIMITED_OVERLAY.equals(level);}
    /** SECURITY_LOCK is a hard local gate as soon as it is accepted. It stays
     * closed even when both lock layers failed, until a valid UNLOCK command
     * clears it; reconcile() retries the lock in the meantime. */
    static boolean securityLocked(Context c){return prefs(c).getBoolean("security",false);}
    /** Gate for every launcher business operation (borrow/exit/sync/commands). */
    static boolean gate(Context c){return locked(c)||securityLocked(c);}

    private static boolean lockTaskRunning(Context c){
        try{
            ActivityManager am=(ActivityManager)c.getSystemService(Context.ACTIVITY_SERVICE);
            if(am==null)return false;
            if(Build.VERSION.SDK_INT>=23)
                // PINNED is not the same as Device Owner LockTask. FULL_DO is
                // only real at LOCK_TASK_MODE_LOCKED; PINNED must fall back to
                // LIMITED_OVERLAY/FAILED below.
                return am.getLockTaskModeState()==ActivityManager.LOCK_TASK_MODE_LOCKED;
            return am.isInLockTaskMode();
        }catch(RuntimeException e){return false;}
    }
    private static boolean verified(Context c,String layer){
        if(FULL_DO.equals(layer))
            return lockTaskRunning(c)&&LockActivity.isActive()&&LockOverlayService.isActive();
        if(LIMITED_OVERLAY.equals(layer))return LockOverlayService.isActive();
        return false;
    }
    private static boolean waitFor(Check check){
        long deadline=SystemClock.elapsedRealtime()+VERIFY_TIMEOUT_MS;
        do{
            if(check.ready())return true;
            SystemClock.sleep(20L);
        }while(SystemClock.elapsedRealtime()<deadline);
        return check.ready();
    }

    /** Returns the lock layer actually applied and verified, or FAILED when neither is available. */
    static synchronized String lock(Context c,boolean security,String commandId,String reason){
        Context app=c.getApplicationContext();
        // Never let a notice surface sit above or race the security lock layers.
        NoticeOverlayService.stop(app);
        String existing=level(app);
        boolean securityRequired=security||prefs(app).getBoolean("security",false);
        if(verified(app,existing)){
            if(securityRequired&&!prefs(app).getBoolean("security",false))
                if(!prefs(app).edit().putBoolean("security",true).commit())return FAILED;
            return existing;
        }
        // Persist the hard security gate before starting either lock layer.
        // If the activity/service launch fails or the process dies mid-lock,
        // the business gate must already survive the next start until UNLOCK.
        if(securityRequired&&!prefs(app).getBoolean("security",false))
            if(!prefs(app).edit().putBoolean("security",true).commit())return FAILED;
        String applied=show(app,FULL_DO,reason);
        if(applied==null){
            applied=show(app,LIMITED_OVERLAY,reason);
            if(LIMITED_OVERLAY.equals(applied)&&verified(app,FULL_DO))applied=FULL_DO;
        }
        if(applied==null)applied=FAILED;
        if(!prefs(app).edit().putString("level",applied).putBoolean("security",securityRequired)
            .putString("command_id",commandId==null?"":commandId).putString("reason",reason==null?"":reason)
            .putLong("locked_at",System.currentTimeMillis()).commit())return FAILED;
        return applied;
    }
    private static void startOverlay(Context c,String reason){
        if(LockOverlayService.isActive())return;
        Intent intent=new Intent(c,LockOverlayService.class).putExtra("reason",reason==null?"":reason);
        if(Build.VERSION.SDK_INT>=26)c.startForegroundService(intent);else c.startService(intent);
    }
    private static String show(Context c,String layer,String reason){
        if(FULL_DO.equals(layer)){
            if(!EnterprisePolicy.isOwner(c))return null;
            try{
                DevicePolicyManager dpm=(DevicePolicyManager)c.getSystemService(Context.DEVICE_POLICY_SERVICE);
                if(dpm==null)return null;
                dpm.setLockTaskPackages(new ComponentName(c,LauncherAdminReceiver.class),new String[]{c.getPackageName()});
                if(!dpm.isLockTaskPermitted(c.getPackageName()))return null;
                if(!LockActivity.isActive()){
                    Intent intent=new Intent(c,LockActivity.class)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_CLEAR_TOP|Intent.FLAG_ACTIVITY_SINGLE_TOP)
                        .putExtra("reason",reason==null?"":reason);
                    c.startActivity(intent);
                }
                // FULL_DO is only real when LockTask is running AND the overlay
                // view has been attached, so start both layers and verify them.
                startOverlay(c,reason);
                return waitFor(()->lockTaskRunning(c)&&LockActivity.isActive()&&LockOverlayService.isActive())?FULL_DO:null;
            }catch(RuntimeException e){return null;}
        }
        if(!Settings.canDrawOverlays(c))return null;
        try{
            startOverlay(c,reason);
            return waitFor(()->LockOverlayService.isActive())?LIMITED_OVERLAY:null;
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
        if(!securityLocked(c)&&!locked(c))return;
        String existing=level(c);
        if(!verified(c,existing)){
            // A failed SECURITY_LOCK keeps its flag/gate and retries on every
            // resume and GuardService tick until both layers are really live.
            // On the main thread let the activity/service start before we
            // verify them, otherwise waiting would block their own lifecycle.
            if(android.os.Looper.myLooper()==android.os.Looper.getMainLooper()){
                if(!recovering.compareAndSet(false,true))return;
                Context app=c.getApplicationContext();
                new Thread(()->{
                    try{reconcileNow(app);}
                    finally{recovering.set(false);}
                },"pda-lock-recovery").start();
                return;
            }
            reconcileNow(c);
        }
    }
    private static synchronized void reconcileNow(Context c){
        if(!securityLocked(c)&&!locked(c))return;
        if(verified(c,level(c)))return;
        String commandId=prefs(c).getString("command_id",""),reason=prefs(c).getString("reason","");
        lock(c,securityLocked(c),commandId,reason);
    }
}
