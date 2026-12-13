package vn.supra.pdalauncher;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.SystemClock;
import android.provider.Settings;
import java.net.HttpURLConnection;
import javax.net.ssl.HttpsURLConnection;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/** Use existing HTTPS requests as clock samples; never bypass TLS or add polling. */
final class ManagedNetworkPolicy {
    private static final long PERIOD=15*60_000L;
    private static final long DRIFT=30_000L;
    private static final AtomicBoolean BUSY=new AtomicBoolean();
    private static final ExecutorService IO=Executors.newSingleThreadExecutor(r->{
        Thread t=new Thread(r,"pda-network-policy");t.setDaemon(true);return t;
    });
    private static volatile long last=-PERIOD;
    private static volatile Sample sample;
    private static final class Sample {
        final long epoch, elapsed;
        Sample(long epoch,long elapsed){this.epoch=epoch;this.elapsed=elapsed;}
    }
    private ManagedNetworkPolicy(){}

    static void observeManifest(Context c,HttpURLConnection connection,long startedElapsed) {
        long received=SystemClock.elapsedRealtime(), rtt=received-startedElapsed;
        if(!(connection instanceof HttpsURLConnection) ||
           !"inventory.supra.cc.cd".equalsIgnoreCase(connection.getURL().getHost()) ||
           rtt<0 || rtt>2_000L || connection.getHeaderFieldInt("Age",0)>0)return;
        long date=connection.getDate();
        if(date<1_704_067_200_000L||date>4_102_444_800_000L)return;
        sample=new Sample(date+rtt/2L+500L,received);
        maintain(c,true);
    }
    static Long trustedNow() {
        Sample s=sample;
        if(s==null)return null;
        long delta=SystemClock.elapsedRealtime()-s.elapsed;
        return delta<0||delta>2*60*60_000L?null:s.epoch+delta;
    }
    static void maintain(Context context,boolean freshSample) {
        Context c=context.getApplicationContext();
        if(!OfflineSessionJournal.enrolled(c)||!EnterprisePolicy.enabled(c)||OfflineSessionJournal.maintenanceLocked(c))return;
        long now=SystemClock.elapsedRealtime();
        if(!freshSample && now-last>=0 && now-last<PERIOD)return;
        if(!BUSY.compareAndSet(false,true))return;
        last=now;
        IO.execute(()->{
            try {apply(c);} finally {BUSY.set(false);}
        });
    }
    private static boolean flag(Context c,String key) {
        return Settings.Global.getInt(c.getContentResolver(),key,0)==1;
    }
    private static void apply(Context c) {
        if(!EnterprisePolicy.enabled(c)||!OfflineSessionJournal.enrolled(c)||OfflineSessionJournal.maintenanceLocked(c))return;
        try {
            WifiManager wifi=(WifiManager)c.getSystemService(Context.WIFI_SERVICE);
            if(wifi!=null&&!wifi.isWifiEnabled()&&!wifi.setWifiEnabled(true))
                LauncherDiagnostics.recordOperationalEvent(c,"managed_wifi","enable_rejected");
        } catch(RuntimeException e) {
            LauncherDiagnostics.recordOperationalEvent(c,"managed_wifi","unsupported");
        }
        DevicePolicyManager dpm=(DevicePolicyManager)c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if(dpm==null)return;
        ComponentName admin=new ComponentName(c,LauncherAdminReceiver.class);
        try {
            Long trusted=trustedNow();
            if(Build.VERSION.SDK_INT>=30) {
                if(trusted!=null && Math.abs(trusted-System.currentTimeMillis())>DRIFT) {
                    boolean corrected=false;
                    try {
                        dpm.setAutoTimeEnabled(admin,false);
                        Long fresh=trustedNow();
                        if(fresh!=null)corrected=dpm.setTime(admin,fresh);
                    } finally {
                        dpm.setAutoTimeEnabled(admin,true);
                    }
                    Long verified=trustedNow();
                    LauncherDiagnostics.recordOperationalEvent(c,"managed_clock",
                        corrected && verified!=null && Math.abs(System.currentTimeMillis()-verified)<=5_000L?
                        "corrected":"verify_required");
                } else if(!flag(c,Settings.Global.AUTO_TIME)) {
                    dpm.setAutoTimeEnabled(admin,true);
                }
                if(!flag(c,Settings.Global.AUTO_TIME_ZONE))
                    dpm.setAutoTimeZoneEnabled(admin,true);
            } else if(Build.VERSION.SDK_INT>=29) {
                // Android 10 OEMs differ in manual clock APIs. Enforce the
                // supported automatic-time policy rather than risk leaving
                // auto time disabled following an unsupported correction.
                if(!flag(c,Settings.Global.AUTO_TIME))dpm.setAutoTimeRequired(admin,true);
                if(trusted!=null&&Math.abs(trusted-System.currentTimeMillis())>DRIFT)
                    LauncherDiagnostics.recordOperationalEvent(c,"managed_clock","android10_drift");
            }
        } catch(RuntimeException e) {
            // Best-effort restoration; never keep a device locked because an
            // OEM refused a privileged clock operation.
            try {
                if(Build.VERSION.SDK_INT>=30)dpm.setAutoTimeEnabled(admin,true);
                else dpm.setAutoTimeRequired(admin,true);
            } catch(RuntimeException ignored){}
            LauncherDiagnostics.recordOperationalEvent(c,"managed_clock","policy_rejected");
        }
    }
}
