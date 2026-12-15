package vn.supra.pdalauncher;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** System-only own-package replacement. No network, polling or new enrollment. */
public final class LauncherUpdateReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context c, Intent intent) {
        if(!Intent.ACTION_MY_PACKAGE_REPLACED.equals(intent.getAction()))return;
        android.util.Log.i("SUPRA_UPDATE","PACKAGE_REPLACED version="+BuildConfig.VERSION_CODE);
        try{
            Prefs.clearUpdateSession(c);
            SelfUpdateInstaller.clearCompleted(c);
            if(OfflineSessionJournal.maintenanceLocked(c))return;
            boolean owner=EnterprisePolicy.isOwner(c);
            boolean home=owner?EnterprisePolicy.recoverHomeAfterUpdate(c):EnterprisePolicy.isDefaultHome(c);
            android.util.Log.i("SUPRA_UPDATE",home?"HOME_VERIFIED":"HOME_NOT_VERIFIED");
            LauncherDiagnostics.recordOperationalEvent(c,"update_home",home?"home_verified":"home_not_verified");
            if(!home)return;
            // A Device Owner may start an activity from the background. On other
            // devices Android may refuse; HOME still routes to its default handler.
            Intent launch=new Intent(c,MainActivity.class);
            launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_CLEAR_TOP);
            c.startActivity(launch);
        }catch(RuntimeException e){
            android.util.Log.w("SUPRA_UPDATE","HOME_RECOVERY_"+e.getClass().getSimpleName());
        }
    }
}
