package vn.supra.pdalauncher;

import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.os.SystemClock;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** One bounded network worker; single-flight serialized sync with coalesced dirty triggers. */
final class ManagedSync {
    static final int JOB_ID=12910400;
    private static final ExecutorService IO=Executors.newSingleThreadExecutor(r->{
        Thread t=new Thread(r,"pda-manager-sync");t.setDaemon(true);return t;
    });
    private static final SingleFlightCoordinator FLIGHT=new SingleFlightCoordinator(IO);
    // Keep the healthy socket reconciliation at 60s until the relay's
    // existing 120s timed-lock freshness contract has an approved successor.
    private static final long ACTIVE_INTERVAL_MS=15000L;
    private static volatile long lastAttempt=-120000;
    private static volatile long retryInterval=ACTIVE_INTERVAL_MS;
    private static volatile long retryJitter=0;
    private static final NetworkDiagnostics.RateLimiter FAIL_LOG_LIMIT=new NetworkDiagnostics.RateLimiter(30_000L,12);
    private static volatile Runnable onSyncCompleted;
    static void setOnSyncCompleted(Runnable listener){onSyncCompleted=listener;}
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
        FLIGHT.resetDirty();
    }
    static void invalidate(Context c){if(OfflineSessionJournal.revoked(c))return;run(c,true,null);}
    static void onNetworkRestored(Context c){
        if(c==null)return;
        LauncherDiagnostics.onNetworkRestored(c);
        if(OfflineSessionJournal.revoked(c))return;
        retryInterval=ACTIVE_INTERVAL_MS;
        retryJitter=0L;
        lastAttempt=-120000L;
        run(c,false,null);
    }
    /** Trigger a single missed sync once when trusted clock recovers. */
    static void onClockRecovered(Context c){
        if(c!=null)LauncherDiagnostics.onClockRecovered(c);
        onNetworkRestored(c);
    }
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
        // NightSync throttles background telemetry only. The command/lock channel
        // and its WebSocket must stay connected and keep synchronizing.
        if(!manual&&!networkAvailable(c))return false;
        long now=SystemClock.elapsedRealtime();
        long interval=(ManagedEvents.connected()?Math.max(retryInterval,60_000L):retryInterval)+retryJitter;
        if(!manual&&now-lastAttempt>=0&&now-lastAttempt<interval)return false;
        return FLIGHT.submit(manual,false,()->{
            lastAttempt=SystemClock.elapsedRealtime();
            boolean ok=false;
            try{
                ManagedRelay.sync(c);
                ok=true;
                retryInterval=ACTIVE_INTERVAL_MS;
                retryJitter=0;
            }catch(Exception e){
                retryInterval=Math.min(60_000L,Math.max(ACTIVE_INTERVAL_MS,retryInterval*2));
                retryJitter=failureJitter(retryInterval);
                if(e instanceof ManagedRelay.Rejected){
                    ManagedRelay.Rejected r=(ManagedRelay.Rejected)e;
                    long rev=-1L;
                    try{rev=OfflineSessionJournal.syncState(c).optLong("loan_rev",-1L);}catch(Exception ignored){}
                    LauncherDiagnostics.recordOperationalEvent(c,"managed_sync",
                        BorrowErrorMapper.formatDiagnostic(
                            manual?BorrowErrorMapper.PHASE_MANUAL_SYNC:BorrowErrorMapper.PHASE_BG_SYNC,
                            r.status,r.code,r.correlationId,rev,r.recovery));
                }else{
                    NetworkDiagnostics.FailureInfo info=NetworkDiagnostics.classifyFailure(e,System.currentTimeMillis());
                    String base=manual?"manual_retry_required":"retry_required";
                    if(FAIL_LOG_LIMIT.allow(base+":"+info.kind,SystemClock.elapsedRealtime())){
                        LauncherDiagnostics.recordOperationalEvent(c,"managed_sync",
                            base+";"+info.formatTag(manual?"manual":"bg",BuildConfig.VERSION_CODE));
                    }
                    if(NetworkDiagnostics.KIND_TLS_SKEW.equals(info.kind)){
                        ManagedNetworkPolicy.triggerRecovery(c,"tls_skew_suspected");
                    }
                }
            }finally{
                if(!OfflineSessionJournal.revoked(c)){
                    try{EnterprisePolicy.sync(c);}catch(RuntimeException ignored){}
                    TimedLock.reconcile(c);
                }
                Runnable cb=onSyncCompleted;
                if(cb!=null){try{cb.run();}catch(RuntimeException ignored){}}
            }
            return ok;
        },done==null?null:done::completed);
    }
}
