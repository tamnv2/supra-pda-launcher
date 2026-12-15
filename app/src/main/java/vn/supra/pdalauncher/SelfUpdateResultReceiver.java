package vn.supra.pdalauncher;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Explicit, non-exported Android installer status callback. */
public final class SelfUpdateResultReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context c,Intent intent){SelfUpdateInstaller.onResult(c,intent);}
}
