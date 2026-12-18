package vn.supra.pdalauncher;

import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.os.SystemClock;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/** One bounded network worker; no work on legacy unenrolled devices. */
final class ManagedSync {
    static final int JOB_ID=12910400;
    private static final AtomicBoolean RUNNING=new AtomicBoolean(),DIRTY=new AtomicBoolean();
    private static final ExecutorService IO=Executors.newSingleThreadExecutor(r->{
        Thread t=new Thread(r,"pda-manager-sync");t.setDaemon(true);return t;
    });
    // Keep the healthy socket reconciliation at 60s until the relay's
    // existing 120s timed-lock freshness contract has an approved successor.
    private static final long ACTIVE_INTERVAL_MS=15000L;
    private static volatile long lastAttempt=-120000;
    private static volatile long retryInterval=ACTIVE_INTERVAL_MS;
    private static volatile long retryJitter=0;
    // Only failure retries are staggered; preserve the existing successful
    // 60s reconciliation and immediate authenticated event handling.
    static long failureJitter(long interval){
        return java.util.concurrent.ThreadLocalRandom.current().nextLong(Math.max(1L,interval/5+1));
    }
    private ManagedSync(){}
    interface Done {void completed(boolean success);}
    static void schedule(Context context){
        Context c=context.getApplicationContext();
        if(!OfflineSessionJournal.enrolled(c)||OwnerMaintenance.receiptConfirmed(c)||OfflineSessionJournal.revoked(c))return;
        JobScheduler scheduler=(JobScheduler)c.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if(scheduler==null||scheduler.getPendingJob(JOB_ID)!=null)return;
        JobInfo job=new JobInfo.Builder(JOB_ID,new ComponentName(c,ManagedSyncJob.class))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPeriodic(15*60_000L)
            .setPersisted(true).setBackoffCriteria(30_000L,JobInfo.BACKOFF_POLICY_EXPONENTIAL).build();
        scheduler.schedule(job);
    }
    static void cancelRetired(Context c){
        JobScheduler scheduler=(JobScheduler)c.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if(scheduler!=null)scheduler.cancel(JOB_ID);
        DIRTY.set(false);
    }
    static void invalidate(Context c){if(OfflineSessionJournal.revoked(c))return;DIRTY.set(true);run(c,true,null);}
    static boolean networkAvailable(Context c){
        try{
            android.net.ConnectivityManager m=(android.net.ConnectivityManager)c.getSystemService(Context.CONNECTIVITY_SERVICE);
            // Do not require VALIDATED: private/captive networks may still reach Relay.
            return m==null||m.getActiveNetwork()!=null;
        }catch(RuntimeException ignored){return true;}
    }
    static boolean run(Context context,boolean manual,Done done){
        Context c=context.getApplicationContext();
        if(!OfflineSessionJournal.enrolled(c)||OwnerMaintenance.receiptConfirmed(c)||OfflineSessionJournal.revoked(c))return false;
        // Existing ticks observe recovery; no new receiver, wake lock or timer.
        // Explicit user/command sync still uses the existing error path.
        // Existing command hints and scheduled jobs must respect quiet hours too.
        if(NightSyncPolicy.pause(c)){ManagedEvents.stop();return false;}
        if(!manual&&!networkAvailable(c))return false;
        long now=SystemClock.elapsedRealtime();
        long interval=(ManagedEvents.connected()?Math.max(retryInterval,60_000L):retryInterval)+retryJitter;
        if(!manual&&now-lastAttempt>=0&&now-lastAttempt<interval)return false;
        if(!RUNNING.compareAndSet(false,true))return false;
        DIRTY.set(false);lastAttempt=now;
        IO.execute(()->{
            boolean ok=false;
            try{if(!NightSyncPolicy.pause(c)){ManagedRelay.sync(c);ok=true;retryInterval=ACTIVE_INTERVAL_MS;retryJitter=0;}}
            catch(Exception e){retryInterval=Math.min(60_000L,Math.max(ACTIVE_INTERVAL_MS,retryInterval*2));retryJitter=failureJitter(retryInterval);LauncherDiagnostics.recordOperationalEvent(c,"managed_sync","retry_required");}
            finally{
                if(!OfflineSessionJournal.revoked(c)){
                    try{EnterprisePolicy.sync(c);}catch(RuntimeException ignored){}
                    TimedLock.reconcile(c);
                }
                RUNNING.set(false);
                if(done!=null)done.completed(ok);
                if(ok&&DIRTY.get())run(c,true,null);
            }
        });
        return true;
    }
}
