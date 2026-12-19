package vn.supra.pdalauncher;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Non-exported power-state receiver; no polling and no wake lock. */
public class ChargeEventReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context,Intent intent){
        if(context==null||intent==null)return;
        String action=intent.getAction();
        if(!Intent.ACTION_POWER_CONNECTED.equals(action)&&!Intent.ACTION_POWER_DISCONNECTED.equals(action))return;
        final PendingResult pending=goAsync();
        Runnable done=pending::finish;
        try{ChargeEvents.observeIntent(context.getApplicationContext(),intent,done);}
        catch(RuntimeException failure){done.run();}
    }
}
