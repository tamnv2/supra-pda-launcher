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
    private static final AtomicBoolean RUNNING=new AtomicBoolean();
    private static final ExecutorService IO=Executors.newSingleThreadExecutor(r->{
        Thread t=new Thread(r,"pda-manager-sync");t.setDaemon(true);return t;
    });
    private static final long ACTIVE_INTERVAL_MS=5000L;
    private static volatile long lastAttempt=-120000;
    private static volatile long retryInterval=ACTIVE_INTERVAL_MS;
    private ManagedSync(){}
    interface Done {void completed(boolean success);}
    static void schedule(Context context){
        Context c=context.getApplicationContext();
        if(!OfflineSessionJournal.enrolled(c)||OwnerMaintenance.receiptConfirmed(c))return;
        JobScheduler scheduler=(JobScheduler)c.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if(scheduler==null||scheduler.getPendingJob(JOB_ID)!=null)return;
        JobInfo job=new JobInfo.Builder(JOB_ID,new ComponentName(c,ManagedSyncJob.class))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPeriodic(15*60_000L)
            .setPersisted(true).setBackoffCriteria(30_000L,JobInfo.BACKOFF_POLICY_EXPONENTIAL).build();
        scheduler.schedule(job);
    }
    static boolean run(Context context,boolean manual,Done done){
        Context c=context.getApplicationContext();
        if(!OfflineSessionJournal.enrolled(c)||OwnerMaintenance.receiptConfirmed(c))return false;
        long now=SystemClock.elapsedRealtime();
        if(!manual&&now-lastAttempt>=0&&now-lastAttempt<retryInterval)return false;
        if(!RUNNING.compareAndSet(false,true))return false;
        lastAttempt=now;
        IO.execute(()->{
            boolean ok=false;
            try{ManagedRelay.sync(c);ok=true;retryInterval=ACTIVE_INTERVAL_MS;}
            catch(Exception e){retryInterval=Math.min(60_000L,Math.max(ACTIVE_INTERVAL_MS,retryInterval*2));LauncherDiagnostics.recordOperationalEvent(c,"managed_sync","retry_required");}
            finally{
                try{EnterprisePolicy.sync(c);}catch(RuntimeException ignored){}
                TimedLock.reconcile(c);
                RUNNING.set(false);
                if(done!=null)done.completed(ok);
            }
        });
        return true;
    }
}
