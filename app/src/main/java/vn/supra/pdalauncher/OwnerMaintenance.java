package vn.supra.pdalauncher;
import android.content.*;
import android.os.Build;
import android.os.SystemClock;
import org.json.JSONObject;
import java.util.Locale;

/** Non-exported maintenance orchestrator; commands only from authenticated device TLS transport. */
final class OwnerMaintenance {
    private OwnerMaintenance(){}
    interface Transport{JSONObject call(String operation,JSONObject body)throws Exception;}
    private static boolean physicalHardware(){
        String model=Build.MODEL==null?"":Build.MODEL;
        String fp=String.valueOf(Build.FINGERPRINT).toLowerCase(Locale.ROOT);
        return Build.VERSION.SDK_INT>=29&&model.matches("(?i)(NLS[- ]?MT90|MT90|DT50)")&&
            !fp.matches(".*(generic|emulator|sdk_gphone|goldfish|ranchu|test-keys).*");
    }
    static boolean eligible(Context c){
        return physicalHardware()&&!Prefs.getRegistryDeviceKey(c).isEmpty()&&Prefs.getRegistryDeviceKey(c).equals(DeviceRegistryClient.currentDeviceKey(c));
    }
    static boolean process(Context c,JSONObject server,Transport transport)throws Exception{
        JSONObject local=OfflineSessionJournal.maintenance(c),command=server.optJSONObject("owner_maintenance");
        if(local==null&&command==null)return false;
        if(!physicalHardware()||(local==null&&!eligible(c)))return local!=null;
        if(local!=null){
            String id=local.getString("requestId");
            String phase=local.getString("phase");
            if(local.optBoolean("receipt_confirmed")&&!cleanupPending(c,local))return true;
            if("REVOKE_PASS".equals(phase)||"REVOKE_PARTIAL".equals(phase)){
                if(cleanupPending(c,local))finish(c,transport,id,true);
                else sendReceipt(c,transport,id,phase,local.optBoolean("policy_released"));return true;
            }
            if("EXECUTING".equals(phase)){
                // Do not repeat privileged mutations after process death or lost claim.
                finish(c,transport,id,local.optBoolean("policy_released"));return true;
            }
            if(command==null||!id.equals(command.optString("requestId"))){
                // A lost response could mean the claim was committed. Keep
                // the device locked and never infer completion or retry mutation.
                JSONObject status=transport.call("maintenance-device-status",new JSONObject().put("request_id",id));
                if(("EXPIRED".equals(status.optString("status"))&&"REQUESTED".equals(status.optString("phase")))||"ACTIVE_LOAN".equals(status.optString("phase"))||"CANCELLED".equals(status.optString("phase")))
                    OfflineSessionJournal.cancelPreparedMaintenance(c,id);
                else if("CLAIMED".equals(status.optString("phase")))finish(c,transport,id,false);
                return true;
            }
        }
        if(command==null||!"REVOKE_LAUNCHER_OWNER".equals(command.optString("action"))||
            !Prefs.getRegistryDeviceKey(c).equals(command.optString("device_key"))||
            !server.optString("session").isEmpty()||server.optBoolean("return_pending")||
            !server.optString("conflict_session").isEmpty()||!EnterprisePolicy.ownerPresentVerified(c)||
            !EnterprisePolicy.hasSystemHome(c))return local!=null;
        String id=command.getString("requestId");
        if(local==null&&(OfflineSessionJournal.current(c).active()||OfflineSessionJournal.pending(c).length()!=0||OfflineSessionJournal.pendingPolicy(c).length()!=0))return false;
        boolean repair=command.optBoolean("repair_v2");
        if(repair&&(!RemoteApkInstall.idleForDeletion(c)||TimedLock.active(c)))return local!=null;
        OfflineSessionJournal.prepareMaintenance(c,id,repair);
        long start=SystemClock.elapsedRealtime();
        JSONObject grant=transport.call("maintenance-claim",new JSONObject().put("request_id",id)
            .put("local_idle",true).put("owner_present",true).put("repair_v2",repair));
        long ttl=grant.getLong("ttl_ms"),elapsed=SystemClock.elapsedRealtime()-start;
        if(!id.equals(grant.getString("requestId"))||!Prefs.getRegistryDeviceKey(c).equals(grant.getString("device_key"))||
            !"REVOKE_LAUNCHER_OWNER".equals(grant.getString("action"))||grant.optBoolean("repair_v2")!=repair||ttl<=elapsed||ttl>30_000)
            throw new IllegalStateException("Invalid maintenance grant");
        OfflineSessionJournal.maintenancePhase(c,id,"EXECUTING",false);
        try{EnterprisePolicy.releaseVerifiedMaintenance(c,id,start+ttl);}
        catch(Exception e){LauncherDiagnostics.recordOperationalEvent(c,"owner_maintenance","local_release_failed");}
        JSONObject after=OfflineSessionJournal.maintenance(c);
        finish(c,transport,id,after.optBoolean("policy_released"));
        return true;
    }
    private static void finish(Context c,Transport transport,String id,boolean released)throws Exception{
        // GuardService disables only its own accessibility service after the
        // owner has been released. Give Android time to finish asynchronous
        // admin removal and the in-process preference listener.
        if(released&&!EnterprisePolicy.ownerPresentVerified(c)){
            try{EnterprisePolicy.finishReleasedMaintenance(c,id);}catch(RuntimeException ignored){}
            GuardService.requestMaintenanceRelease();
            long deadline=SystemClock.elapsedRealtime()+6000L;
            while(SystemClock.elapsedRealtime()<deadline&&(EnterprisePolicy.adminPresentVerified(c)||!guardReleased(c)))
                SystemClock.sleep(150);
        }
        boolean repair=OfflineSessionJournal.maintenance(c).optBoolean("repair_v2");
        boolean pass=released&&!EnterprisePolicy.ownerPresentVerified(c)&&!EnterprisePolicy.adminPresentVerified(c)&&guardReleased(c)&&(!repair||EnterprisePolicy.systemHomeVerified(c));
        String status=pass?"REVOKE_PASS":"REVOKE_PARTIAL";
        OfflineSessionJournal.maintenancePhase(c,id,status,released);
        sendReceipt(c,transport,id,status,released);
    }
    private static boolean guardReleased(Context c){
        String services=android.provider.Settings.Secure.getString(c.getContentResolver(),android.provider.Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        ComponentName own=new ComponentName(c,GuardService.class);
        if(services!=null)for(String entry:services.split(":")){
            if(own.equals(ComponentName.unflattenFromString(entry)))return false;
        }
        return !GuardService.isConnected();
    }
    private static boolean cleanupPending(Context c,JSONObject m){
        return "REVOKE_PARTIAL".equals(m.optString("phase"))&&m.optBoolean("policy_released")&&!EnterprisePolicy.ownerPresentVerified(c);
    }
    static boolean handedOver(Context c){
        if(!OfflineSessionJournal.maintenanceLocked(c))return false;
        try{JSONObject m=OfflineSessionJournal.maintenance(c);return m!=null&&m.optBoolean("repair_v2")&&"REVOKE_PASS".equals(m.optString("phase"))&&m.optBoolean("receipt_confirmed");}catch(Exception e){return false;}
    }
    static boolean finishLocalReceipt(Context c)throws Exception{
        if(!OfflineSessionJournal.maintenanceLocked(c))return false;
        JSONObject m=OfflineSessionJournal.maintenance(c);
        if(m==null||!m.optBoolean("repair_v2")||!m.optBoolean("receipt_confirmed")||!"REVOKE_PASS".equals(m.optString("phase")))return false;
        if(!m.optBoolean("credentials_cleared")){
            ManagedEvents.stop();
            AdminOtp.clearForDeletion(c);DeviceOtpV21.clearForDeletion(c);ManagedCredential.clearForDeletion(c);
            OfflineSessionJournal.finishRepairCredentialCleanup(c,m.getString("requestId"));
        }
        ManagedSync.cancelRetired(c);
        return true;
    }
    static boolean receiptConfirmed(Context c){
        if(!OfflineSessionJournal.maintenanceLocked(c))return false;
        try{JSONObject m=OfflineSessionJournal.maintenance(c);return m!=null&&m.optBoolean("receipt_confirmed")&&!cleanupPending(c,m)&&(!m.optBoolean("repair_v2")||!"REVOKE_PASS".equals(m.optString("phase"))||m.optBoolean("credentials_cleared"));}
        catch(Exception e){return false;}
    }
    private static void sendReceipt(Context c,Transport transport,String id,String status,boolean released)throws Exception{
        boolean owner=EnterprisePolicy.ownerPresentVerified(c),admin=EnterprisePolicy.adminPresentVerified(c);
        boolean guard=guardReleased(c);
        if("REVOKE_PASS".equals(status)&&(!released||owner||admin||!guard))throw new IllegalStateException("Owner verification changed");
        boolean home=EnterprisePolicy.systemHomeVerified(c);
        if("REVOKE_PASS".equals(status)&&OfflineSessionJournal.maintenance(c).optBoolean("repair_v2")&&!home)throw new IllegalStateException("System HOME not verified");
        JSONObject answer=transport.call("maintenance-result",new JSONObject().put("request_id",id).put("status",status)
            .put("owner_present",owner).put("admin_present",admin).put("policy_released",released).put("guard_released",guard).put("system_home_verified",home));
        if(!id.equals(answer.optString("requestId"))||!status.equals(answer.optString("status")))throw new IllegalStateException("Maintenance receipt mismatch");
        OfflineSessionJournal.maintenanceReceiptConfirmed(c,id);
        finishLocalReceipt(c);
    }
}
