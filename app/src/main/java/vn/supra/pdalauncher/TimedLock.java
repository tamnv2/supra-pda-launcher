package vn.supra.pdalauncher;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.SystemClock;
import android.provider.Settings;
import org.json.JSONObject;

/** Authenticated revision received from the relay. Local elapsed time is authoritative
 * until reboot; a reboot while offline conservatively retains the last remaining lease. */
final class TimedLock {
    private TimedLock(){}
    private static final long MAX=60*60_000L;
    private static final long CHECKPOINT_MS=30_000L;
    private static SharedPreferences prefs(Context c){return c.getSharedPreferences("managed_timed_lock",Context.MODE_PRIVATE);}
    private static int boot(Context c){return Settings.Global.getInt(c.getContentResolver(),Settings.Global.BOOT_COUNT,-1);}
    static long revision(Context c){return prefs(c).getLong("revision",0);}
    static synchronized long localUnlockRevision(Context c){long rev=prefs(c).getLong("local_unlock_revision",0);return rev==revision(c)?rev:0;}
    static synchronized long remaining(Context c){
        SharedPreferences p=prefs(c);long duration=p.getLong("duration",0);
        if(duration<=0)return 0;
        long now=SystemClock.elapsedRealtime(),start=p.getLong("start",now);
        int b=boot(c);
        if(p.getInt("boot",-2)!=b||now<start){
            // Clock changes cannot clear a lease. After reboot re-anchor once.
            // Restore only the last durable remaining duration, never the original lease.
            // Count time since boot even when Launcher starts late. No wall-clock dependency.
            duration=Math.min(duration,p.getLong("checkpoint_remaining",duration));
            start=0;
            if(!p.edit().putLong("duration",duration).putLong("start",start).putInt("boot",b)
                .putLong("checkpoint_remaining",duration).putLong("checkpoint_at",0).commit())return Math.max(0,duration-now);
        }
        long left=Math.max(0,duration-(now-start));
        if(left==0||now-p.getLong("checkpoint_at",start)>=CHECKPOINT_MS){
            if(p.getLong("checkpoint_remaining",duration)!=left)
                p.edit().putLong("checkpoint_remaining",left).putLong("checkpoint_at",now).commit();
        }
        return left;
    }
    static boolean active(Context c){return remaining(c)>0;}
    static void accept(Context c,JSONObject value)throws Exception{
        boolean changedToLocked;
        synchronized(TimedLock.class){
        if(value==null)return;
        long rev=value.getLong("revision"),duration=value.getLong("remaining_ms");
        if(rev<0||duration<0||duration>MAX)throw new IllegalStateException("Invalid lock lease");
        long old=revision(c);if(rev<old)return;
        boolean before=active(c);
        if(rev==old)duration=Math.min(duration,remaining(c));
        SharedPreferences p=prefs(c);
        if(rev==old&&duration==remaining(c))return;
        if(!p.edit().putLong("revision",rev).putLong("duration",duration).putLong("start",SystemClock.elapsedRealtime()).putInt("boot",boot(c))
            .putLong("checkpoint_remaining",duration).putLong("checkpoint_at",SystemClock.elapsedRealtime()).commit())throw new IllegalStateException("Lock persist failed");
        changedToLocked=!before&&duration>0;
        }
        if(changedToLocked){
            try{EnterprisePolicy.sync(c);}catch(RuntimeException ignored){}
            if(EnterprisePolicy.isOwner(c)&&EnterprisePolicy.isDefaultHome(c)){
                try{c.startActivity(new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));}catch(RuntimeException ignored){}
            }
        }
    }
    /** One-time admin proof clears this lease only. A newer revision remains effective.
     *  When REC4P (DeviceOtpV21) is active, recovery mode strictly verifies purpose-bound ADMIN
     *  (never unscoped REC4 or EXIT_SESSION, and never falls back to shared fleet key). */
    static boolean unlockWithOtp(Context c,long expectedRevision,String code,boolean recovery)throws Exception{
        synchronized(TimedLock.class){
            if(revision(c)!=expectedRevision||!active(c)||OfflineSessionJournal.maintenanceLocked(c))return false;
            boolean verified;
            if(recovery&&DeviceOtpV21.available(c)){
                verified=DeviceOtpV21.verifyPurposeRecovery(c,DeviceOtpV21.Purpose.ADMIN,code);
            }else{
                verified=AdminOtp.verify(c,code,recovery);
            }
            if(!verified)return false;
            if(!prefs(c).edit().putLong("duration",0).putLong("checkpoint_remaining",0).putLong("local_unlock_revision",expectedRevision)
                .putLong("checkpoint_at",SystemClock.elapsedRealtime()).commit())
                throw new IllegalStateException("Unlock persist failed");
        }
        try{EnterprisePolicy.sync(c);}catch(RuntimeException e){android.util.Log.e("TimedLock","Unlock policy reconciliation failed",e);}
        reconcile(c);
        return true;
    }
    private static boolean lastActive;
    static boolean reconcile(Context c){
        synchronized(TimedLock.class){boolean current=active(c);if(current==lastActive)return false;lastActive=current;}
        try{EnterprisePolicy.sync(c);}catch(RuntimeException ignored){}
        return true;
    }
}
