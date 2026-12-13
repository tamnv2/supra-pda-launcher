package vn.supra.pdalauncher;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
/** Explicit non-exported PackageInstaller callback. */
public final class RemoteApkResultReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context c,Intent intent){RemoteApkInstall.onResult(c.getApplicationContext(),intent);}
}
