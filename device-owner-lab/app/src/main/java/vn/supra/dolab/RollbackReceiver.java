package vn.supra.dolab;
import android.app.admin.DevicePolicyManager;
import android.content.*;
public final class RollbackReceiver extends BroadcastReceiver {
 @Override public void onReceive(Context c, Intent i) {
  DevicePolicyManager d=c.getSystemService(DevicePolicyManager.class);
  if(d.isDeviceOwnerApp(c.getPackageName())) {
   try { d.setLockTaskPackages(new ComponentName(c,AdminReceiver.class),new String[0]); }
   catch(RuntimeException e) { android.util.Log.e("DO-LAB","Kiosk rollback failed",e); }
  }
 }
}
