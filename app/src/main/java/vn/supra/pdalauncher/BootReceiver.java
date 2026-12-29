package vn.supra.pdalauncher;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public class BootReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        if(!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction()))return;
        try {
            MaintenanceLease.revokeOnBoot(context);
            BluetoothDiagnosticExport.revokeAndCleanup(context, "boot");
            Prefs.clearAdminSession(context);
            LocateController.onBoot(context);
            LauncherDiagnostics.onSystemClockOrBoot(context);
            if(OfflineSessionJournal.revoked(context))return;
            ChargeEvents.initialize(context);
            if(OfflineSessionJournal.maintenanceLocked(context))return;
            DeviceSettingsEnforcer.enforce(context,"boot",true);
            ManagedNetworkPolicy.triggerRecovery(context,"boot");
            if(EnterprisePolicy.isOwner(context)&&!EnterprisePolicy.isDefaultHome(context))
                EnterprisePolicy.recoverHomeAfterUpdate(context);
            if(!EnterprisePolicy.isDefaultHome(context))return;
            Intent home = new Intent(context, MainActivity.class);
            home.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            context.startActivity(home);
        } catch (Exception ignored) { }
    }
}
