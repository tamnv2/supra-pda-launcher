package vn.supra.pdalauncher;

import android.app.job.JobParameters;
import android.app.job.JobService;

public final class ManagedSyncJob extends JobService {
    private volatile JobParameters active;
    @Override public boolean onStartJob(JobParameters params){
        active=params;
        boolean started=ManagedSync.run(this,true,ok->{
            if(active==params){active=null;jobFinished(params,!ok);}
        });
        if(!started)active=null;
        return started;
    }
    @Override public boolean onStopJob(JobParameters params){
        if(active==params)active=null;
        return true;
    }
}
