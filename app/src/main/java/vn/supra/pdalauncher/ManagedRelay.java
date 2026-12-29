package vn.supra.pdalauncher;

import android.content.Context;
import android.os.SystemClock;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.HttpsURLConnection;

/** Narrow device transport. All calls run on background threads. */
final class ManagedRelay {
    private static final String BASE="https://inventory.supra.cc.cd/api/pda/manager/v1/";
    private static final int MAX=2*1024*1024;
    private static final long DIRECTORY_PERIOD=60*60_000L;
    private static long directoryUpdated=-DIRECTORY_PERIOD;
    private ManagedRelay(){}
    static final class Rejected extends Exception {
        final int status; final String code;
        final long currentLoanRevision; final long expectedLoanRevision;
        final String phase; final String correlationId; final String recovery;
        final String rawBody;
        Rejected(int status){this(status,"",-1L,-1L,BorrowErrorMapper.PHASE_BORROW,"","none","");}
        Rejected(int status,String code){this(status,code,-1L,-1L,BorrowErrorMapper.PHASE_BORROW,"","none","");}
        Rejected(int status,String code,long currentLoanRevision,long expectedLoanRevision){
            this(status,code,currentLoanRevision,expectedLoanRevision,BorrowErrorMapper.PHASE_BORROW,"","none","");
        }
        Rejected(int status,String code,long currentLoanRevision,long expectedLoanRevision,String phase,String correlationId,String recovery){
            this(status,code,currentLoanRevision,expectedLoanRevision,phase,correlationId,recovery,"");
        }
        Rejected(int status,String code,long currentLoanRevision,long expectedLoanRevision,String phase,String correlationId,String recovery,String rawBody){
            super(code==null||code.isEmpty()?"HTTP "+status:"HTTP "+status+" "+code);
            this.status=status;this.code=code==null?"":code;
            this.currentLoanRevision=currentLoanRevision;this.expectedLoanRevision=expectedLoanRevision;
            this.phase=phase==null?BorrowErrorMapper.PHASE_BORROW:phase;
            this.correlationId=BorrowErrorMapper.sanitizeCorrelationId(correlationId);
            this.recovery=recovery==null?"none":recovery;
            this.rawBody=rawBody==null?"":rawBody;
        }
        Rejected withContext(String phase,String recovery){
            return new Rejected(status,code,currentLoanRevision,expectedLoanRevision,phase,correlationId,recovery,rawBody);
        }
    }
    private static String correlationId(HttpsURLConnection conn){
        String id=BorrowErrorMapper.sanitizeCorrelationId(conn.getHeaderField("x-request-id"));
        if(!id.isEmpty())return id;
        return BorrowErrorMapper.sanitizeCorrelationId(conn.getHeaderField("cf-ray"));
    }
    private static BorrowErrorMapper.ParsedError parseRejection(int status,HttpsURLConnection conn){
        try(InputStream in=conn.getErrorStream()){
            if(in==null)return new BorrowErrorMapper.ParsedError(status,"",-1L,-1L);
            ByteArrayOutputStream out=new ByteArrayOutputStream();
            byte[] buf=new byte[1024];int n;
            while((n=in.read(buf))!=-1){
                if(out.size()+n>16384)return new BorrowErrorMapper.ParsedError(status,"",-1L,-1L);
                out.write(buf,0,n);
            }
            return BorrowErrorMapper.parseError(status,new String(out.toByteArray(),StandardCharsets.UTF_8));
        }catch(Exception ignored){return new BorrowErrorMapper.ParsedError(status,"",-1L,-1L);}
    }
    private static boolean syncRevoked(JSONObject value){
        return value.optBoolean("credential_revoked",false)||value.optBoolean("pda_credential_revoked",false)||value.optBoolean("revoked",false);
    }
    private static void revokeQuietly(Context c){
        try{revoke(c);}catch(Exception ignored){LauncherDiagnostics.recordOperationalEvent(c,"managed_relay","revocation_cleanup_pending");}
    }
    private static JSONObject call(Context c,String device,String token,String action,JSONObject body)throws Exception{
        byte[] bytes=body.toString().getBytes(StandardCharsets.UTF_8);
        if(bytes.length>262144)throw new IllegalArgumentException("Payload too large");
        HttpsURLConnection conn=(HttpsURLConnection)new URL(BASE+action).openConnection();
        long started=SystemClock.elapsedRealtime();
        try{
            conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(5000);conn.setReadTimeout(10000);
            conn.setUseCaches(false);conn.setRequestMethod("POST");conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type","application/json");conn.setRequestProperty("Accept","application/json");
            conn.setRequestProperty("x-pda-device-key",device);conn.setRequestProperty("x-pda-device-token",token);
            conn.setFixedLengthStreamingMode(bytes.length);
            try(OutputStream out=conn.getOutputStream()){out.write(bytes);}
            int code=conn.getResponseCode();
            if(code!=200){
                BorrowErrorMapper.ParsedError parsed=parseRejection(code,conn);
                String cid=correlationId(conn);
                if((code==401||code==409)&&"PDA_CREDENTIAL_REVOKED".equals(parsed.errorCode))revokeQuietly(c);
                throw new Rejected(code,parsed.errorCode,parsed.currentLoanRevision,parsed.expectedLoanRevision,BorrowErrorMapper.PHASE_BORROW,cid,"none",parsed.rawBody);
            }
            ManagedNetworkPolicy.observeManifest(c,conn,started);
            try(InputStream in=conn.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                byte[] buf=new byte[8192];int n;
                while((n=in.read(buf))!=-1){if(out.size()+n>MAX)throw new IllegalStateException("Response too large");out.write(buf,0,n);}
                JSONObject result=new JSONObject(new String(out.toByteArray(),StandardCharsets.UTF_8));
                if(syncRevoked(result)){
                    revokeQuietly(c);
                    throw new Rejected(401,"PDA_CREDENTIAL_REVOKED");
                }
                return result;
            }
        }finally{conn.disconnect();}
    }
    private static JSONObject call(Context c,String action,JSONObject body)throws Exception{
        String device=OfflineSessionJournal.current(c).deviceKey;
        return call(c,device,ManagedCredential.load(c,device),action,body);
    }
    private static boolean deletionLocalIdle(Context c)throws Exception{
        return OfflineSessionJournal.reapprovalLocalIdle(c)&&!TimedLock.active(c)&&
            !Prefs.isAdminSession(c)&&!Prefs.isGuardPaused(c)&&RemoteApkInstall.idleForDeletion(c);
    }
    // All cleanup is resumable after process death. Keep the durable local
    // reapproval gate until a fresh credential is explicitly approved.
    private static void resumeDeletionReset(Context c)throws Exception{
        if(OfflineSessionJournal.revoked(c))return;
        if(OfflineSessionJournal.deletionResetRevision(c)<=0)return;
        if(!deletionLocalIdle(c))throw new IllegalStateException("Deletion cleanup not idle");
        NoticeOverlayService.stop(c);
        ManagedEvents.stop();
        ManagedCredential.clearForDeletion(c);AdminOtp.clearForDeletion(c);DeviceOtpV21.clearForDeletion(c);
        LocateController.onLifecycleRevokedOrHandover(c);
        for(String name:new String[]{"managed_relay_sync","managed_timed_lock","managed_locate_v1","managed_notice_v1","remote_apk_v1","managed_charge_v1","managed_device_condition","managed_operational_state_v1","managed_trusted_clock_v21","managed_permission_report_v1"}){
            if(!c.getSharedPreferences(name,Context.MODE_PRIVATE).edit().clear().commit())throw new IllegalStateException("Deletion cache cleanup failed");
        }
        Prefs.resetRegistryForDeletion(c);
        OfflineSessionJournal.finishDeletionReset(c);
        directoryUpdated=-DIRECTORY_PERIOD;
        DeviceRegistryClient.syncIfNeeded(c);
    }
    /** Stop with the old credential, clean local secrets and release Owner once. */
    static synchronized void revoke(Context c)throws Exception{
        if(!OfflineSessionJournal.revoked(c))OfflineSessionJournal.markRevoked(c);
        try{SessionLinkQa.revoke(c);}catch(Exception ignored){}
        if(EnterprisePolicy.isOwner(c))EnterprisePolicy.releaseRevokedOwner(c);
        NoticeOverlayService.stop(c);
        ManagedEvents.stop();
        ManagedSync.cancelRetired(c);
        ManagedCredential.clearForDeletion(c);
        AdminOtp.clearForDeletion(c);
        DeviceOtpV21.clearForDeletion(c);
        LocateController.onLifecycleRevokedOrHandover(c);
        for(String name:new String[]{"managed_relay_sync","managed_timed_lock","managed_locate_v1","managed_notice_v1","remote_apk_v1","managed_charge_v1","managed_device_condition","managed_operational_state_v1","managed_trusted_clock_v21","managed_permission_report_v1"}){
            c.getSharedPreferences(name,Context.MODE_PRIVATE).edit().clear().apply();
        }
        Prefs.resetRegistryForDeletion(c);
        OfflineSessionJournal.wipeForRevocation(c);
        directoryUpdated=-DIRECTORY_PERIOD;
    }
    private static void acceptDeletionReceipt(Context c,JSONObject value)throws Exception{
        if(!value.optBoolean("deleted")||!Prefs.getRegistryDeviceKey(c).equals(value.getString("device_key")))
            throw new IllegalStateException("Deletion receipt mismatch");
        if(!value.has("delete_revision")){
            revoke(c);
            throw new Rejected(401,"PDA_CREDENTIAL_REVOKED");
        }
        OfflineSessionJournal.beginDeletionReset(c,value.getLong("delete_revision"));
        resumeDeletionReset(c);
        throw new ReapprovalPending();
    }
    private static JSONObject remote(Context c)throws Exception{
        JSONObject local=OfflineSessionJournal.syncState(c);
        long now=SystemClock.elapsedRealtime();
        boolean refresh=now-directoryUpdated<0||now-directoryUpdated>=DIRECTORY_PERIOD;
        JSONObject request=new JSONObject().put("policy_rev",local.optLong("policy_rev",-1))
            .put("device_policy_revision",local.optLong("device_policy_revision",0L))
            .put("launcher_version",BuildConfig.VERSION_NAME).put("client_version",BuildConfig.VERSION_NAME)
            .put("reapproval_v1",true).put("delete_v1",true).put("delete_local_idle",deletionLocalIdle(c)).put("reapproval_local_idle",OfflineSessionJournal.reapprovalLocalIdle(c))
            .put("employee_directory",refresh).put("fleet_version",AdminOtp.version(c)).put("notice_v1",true).put("timed_lock_v1",true).put("timed_lock_v2",true).put("lock_received_revision",TimedLock.revision(c))
            .put("department_loan_v1",true);
        boolean localIdleForDeptAck=!OfflineSessionJournal.current(c).active()
            &&!OfflineSessionJournal.offlineJournalPending(c)
            &&OfflineSessionJournal.pending(c).length()==0;
        long ackedDeptRev=LauncherOperationalState.ackedDepartmentLoanRev(c);
        if(localIdleForDeptAck&&ackedDeptRev>0L)request.put("department_loan_ack_rev",ackedDeptRev);
        OfflineSessionJournal.ClosureAck sentClosureAck=null;
        try{
            OfflineSessionJournal.ClosureAck candidate=OfflineSessionJournal.pendingClosureAck(c);
            if(candidate!=null&&ManagedAccess.enforcementReady(c)&&!EnterprisePolicy.hasPendingPolicyError(c)){
                request.put("session_ack_revision",candidate.revision);
                request.put("closed_session_ack",candidate.session);
                sentClosureAck=candidate;
            }
        }catch(Exception ignored){}
        // Offline EXIT/HANDOVER entries block non-security commands on the relay
        // until they are flushed; SECURITY_LOCK is still returned first.
        if(!LockController.securityLocked(c)&&(OfflineSessionJournal.offlineJournalPending(c)||OfflineSessionJournal.pending(c).length()>0))request.put("journal_pending",true);
        if(android.os.Build.VERSION.SDK_INT>=29)request.put("apk_v1",true).put("apk_delivery_v2",true).put("apk_remove_v1",EnterprisePolicy.isOwner(c));
        if(SessionLinkQa.trustedPackage(c))request.put("session_link_qa_v1",true);
        LocateController.populateSyncRequest(c,request);
        long locallyReleased=TimedLock.localUnlockRevision(c);
        if(locallyReleased>0)request.put("lock_local_unlock_revision",locallyReleased);
        long rejectedLockRev=TimedLock.rejectedRevision(c);
        if(rejectedLockRev>0){
            request.put("lock_rejected_revision",rejectedLockRev);
            request.put("lock_reject_reason",TimedLock.rejectedReason(c));
        }
        if(OwnerMaintenance.eligible(c))request.put("maintenance_v1",true).put("repair_v2",true).put("owner_present",EnterprisePolicy.ownerPresentVerified(c));
        // HTTP fallback uses the same durable snapshot as the WebSocket path.
        try {
            JSONObject telemetry=BatteryTelemetry.telemetryForHttp(c);
            if(telemetry!=null)request.put("telemetry_v1",telemetry);
        } catch(Exception ignored){/* Telemetry must not prevent management sync. */}
        try {
            JSONObject screen=ScreenPresence.snapshotForHttp(c);
            if(screen!=null)request.put("screen_v1",screen);
        } catch(Exception ignored){/* Screen presence must not prevent management sync. */}
        try {
            request.put("launcher_capabilities",DeviceControlAdapter.capabilitiesJson(c));
        } catch(Exception ignored){/* Capabilities must not prevent management sync. */}
        JSONObject maintenance=OfflineSessionJournal.maintenance(c);
        if(maintenance!=null&&maintenance.optBoolean("repair_v2"))request.put("repair_receipt_id",maintenance.getString("requestId"));
        JSONObject value=call(c,"sync",request);
        if(!local.getString("device").equals(value.getString("device_key")))throw new IllegalStateException("Wrong PDA");
        if(syncRevoked(value)){
            revoke(c);
            throw new Rejected(401,"PDA_CREDENTIAL_REVOKED");
        }
        if(sentClosureAck!=null){
            try{OfflineSessionJournal.reconcileClosureAckAfterSync(c,sentClosureAck,value);}catch(Exception ignored){}
        }
        if(value.optBoolean("repair_retired")){
            if(maintenance==null||!maintenance.optBoolean("repair_v2")||!maintenance.getString("requestId").equals(value.optString("request_id")))throw new IllegalStateException("Repair receipt mismatch");
            return value;
        }
        // Persist the original session/revision expected by conditional
        // recall/reassign commands and release only holds already reconciled.
        OfflineSessionJournal.noteConditionalCommands(c,value);
        OfflineSessionJournal.reconcileConditionalHolds(c,value);
        boolean conditionalHold=V2Commands.hasConditionalRevocation(value)||OfflineSessionJournal.conditionalHeld(c);
        conditionalHold=conditionalHold||OfflineSessionJournal.hasPendingCommandResults(c);
        if(!conditionalHold){
            boolean serverClosed=OfflineSessionJournal.applyServerClosure(c,value);
            if(serverClosed){
                try{
                    if(EnterprisePolicy.isOwner(c))EnterprisePolicy.sync(c);
                }catch(RuntimeException policyErr){
                    LauncherDiagnostics.recordOperationalEvent(c,"closure_ack","policy_enforcement_failed");
                }
                OfflineSessionJournal.ClosureAck immediateAck=OfflineSessionJournal.pendingClosureAck(c);
                if(immediateAck!=null){
                    if(ManagedAccess.enforcementReady(c)&&!EnterprisePolicy.hasPendingPolicyError(c)){
                        try{
                            JSONObject ackReply=call(c,"sync",new JSONObject()
                                .put("policy_rev",local.optLong("policy_rev",-1))
                                .put("session_ack_revision",immediateAck.revision)
                                .put("closed_session_ack",immediateAck.session)
                                .put("journal_pending",false));
                            if(local.getString("device").equals(ackReply.optString("device_key",""))){
                                OfflineSessionJournal.reconcileClosureAckAfterSync(c,immediateAck,ackReply);
                                value=ackReply;
                            }
                        }catch(Exception ignored){
                            LauncherDiagnostics.recordOperationalEvent(c,"closure_ack","retry_on_next_sync");
                        }
                    }else{
                        LauncherDiagnostics.recordOperationalEvent(c,"closure_ack","policy_enforcement_pending");
                    }
                }
            }
        }
        if(value.optBoolean("deleted")){
            // The deletion receipt may arrive with stale local work; drop the old
            // generation first so the durable local gate can accept it, unless a
            // conditional revoke command still owns the old session condition.
            if(!conditionalHold)
                OfflineSessionJournal.applyServerRevision(c,value);
            acceptDeletionReceipt(c,value);
        }
        // Persist G3C server capabilities independently from version/HTTP 200.
        try{OfflineSessionJournal.applyServerCapabilities(c,value);}catch(Exception ignored){}
        // Keep the previous local session/revision intact while a conditional
        // REASSIGN_REVOKE_LOCK/RECALL_LOAN is pending or while the ordered
        // offline EXIT/BORROW chain still needs to drain. The snapshot is
        // applied only after commands/queue are processed.
        if(!conditionalHold&&!OfflineSessionJournal.offlineJournalPending(c)
                &&OfflineSessionJournal.pending(c).length()==0)
            OfflineSessionJournal.applyServerRevision(c,value);
        ChargeEvents.acceptReadback(c,value);
        if(value.optBoolean("reapproval_pending")){
            long revision=value.getLong("reapproval_revision");
            if(revision<=0)throw new IllegalStateException("Invalid reapproval revision");
            OfflineSessionJournal.setReapproval(c,revision);
            if(EnterprisePolicy.isOwner(c))EnterprisePolicy.sync(c);
            boolean deleting=value.optBoolean("delete_pending");
            boolean idle=deleting?deletionLocalIdle(c):OfflineSessionJournal.reapprovalLocalIdle(c);
            if(!idle&&deleting){
                JSONObject cancelled=call(c,"sync",new JSONObject().put("reapproval_v1",true).put("delete_v1",true).put("reapproval_local_idle",false));
                if(!local.getString("device").equals(cancelled.getString("device_key")))throw new IllegalStateException("Wrong reapproval cancel");
                OfflineSessionJournal.applyServerRevision(c,cancelled);
            }else if(idle&&ManagedAccess.enforcementReady(c)){
                JSONObject ack=call(c,"sync",new JSONObject().put("reapproval_v1",true).put("delete_v1",true).put("delete_local_idle",deleting).put("reapproval_local_idle",true).put("reapproval_ack",revision));
                if(!local.getString("device").equals(ack.getString("device_key")))throw new IllegalStateException("Wrong reapproval ACK");
                OfflineSessionJournal.applyServerRevision(c,ack);
                if(ack.optBoolean("deleted"))acceptDeletionReceipt(c,ack);
                // Reapproval may race with an earlier ACK. Reconcile full state next sync.
            }
            throw new ReapprovalPending();
        }
        TimedLock.accept(c,value.optJSONObject("timed_lock"));
        try{LocateController.accept(c,value.optJSONObject("locate"));}catch(Exception ignored){LauncherDiagnostics.recordOperationalEvent(c,"managed_locate","snapshot_invalid");}
        try{
            java.util.List<String> revokedNotices=NoticeInbox.applyRevocations(c,value.optJSONArray("revoked_notices"));
            if(!revokedNotices.isEmpty())NoticeOverlayService.handleRevoked(c,revokedNotices);
        }catch(Exception ignored){LauncherDiagnostics.recordOperationalEvent(c,"managed_notice","revoke_invalid");}
        try{NoticeInbox.accept(c,value.optJSONArray("notices"));}catch(Exception ignored){LauncherDiagnostics.recordOperationalEvent(c,"managed_notice","snapshot_invalid");}
        DeviceCondition.accept(c,value);
        LauncherOperationalState.accept(c,value);
        LauncherOperationalState.Snapshot opSnap=LauncherOperationalState.current(c);
        if(LauncherOperationalState.DEPT_LOAN_PENDING_SYNC.equals(opSnap.departmentLoanState)
                &&opSnap.departmentLoanRev>0L
                &&!OfflineSessionJournal.current(c).active()
                &&!OfflineSessionJournal.offlineJournalPending(c)
                &&OfflineSessionJournal.pending(c).length()==0){
            LauncherOperationalState.recordDepartmentLoanAck(c,opSnap.departmentLoanRev);
            try{
                JSONObject ackReply=call(c,"sync",new JSONObject()
                    .put("policy_rev",local.optLong("policy_rev",-1))
                    .put("department_loan_v1",true)
                    .put("department_loan_ack_rev",opSnap.departmentLoanRev)
                    .put("journal_pending",false));
                LauncherOperationalState.accept(c,ackReply);
            }catch(Exception ignored){/* Will retry ACK on next sync; local borrow block is already persisted. */}
        }
        NoticeOverlayService.refresh(c);
        AdminOtp.observe(c,value);
        DeviceOtpV21.observeClock(c,value);
        TrustedServerClock.observe(c,value);
        if(refresh&&value.optJSONArray("employee_codes")!=null){
            ManagedCredential.storeDirectory(c,local.getString("device"),value.getJSONArray("employee_codes"));
            directoryUpdated=now;
        }
        return value;
    }
    static String discoveryFingerprint(Context c){
        try{
            String key=Prefs.getRegistryDeviceKey(c);
            return ManagedApps.hash(ManagedCredential.load(c,key).getBytes(StandardCharsets.US_ASCII)).substring(0,12).toUpperCase(java.util.Locale.ROOT);
        }catch(Exception e){return "";}
    }
    static synchronized boolean discover(Context c)throws Exception{
        if(OfflineSessionJournal.revoked(c))return false;
        resumeDeletionReset(c);
        if(OfflineSessionJournal.enrolled(c))return true;
        String device=Prefs.getRegistryDeviceKey(c);
        if(!device.matches("[0-9a-f]{64}")||!device.equals(DeviceRegistryClient.currentDeviceKey(c)))return false;
        String token;
        try{token=ManagedCredential.load(c,device);}
        catch(Exception missing){
            byte[] raw=new byte[32];new java.security.SecureRandom().nextBytes(raw);
            token=ManagedApps.hex(raw);java.util.Arrays.fill(raw,(byte)0);
            ManagedCredential.store(c,device,token);
        }
        JSONObject payload=new JSONObject().put("device_key",device).put("device_token",token);
        byte[] bytes=payload.toString().getBytes(StandardCharsets.UTF_8);
        HttpsURLConnection conn=(HttpsURLConnection)new URL("https://inventory.supra.cc.cd/api/pda-manager/setup/request").openConnection();
        boolean approved;
        try{
            conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(5000);conn.setReadTimeout(10000);
            conn.setUseCaches(false);conn.setRequestMethod("POST");conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type","application/json");conn.setFixedLengthStreamingMode(bytes.length);
            try(OutputStream out=conn.getOutputStream()){out.write(bytes);}
            int status=conn.getResponseCode();
            if(status!=200){
                BorrowErrorMapper.ParsedError parsed=parseRejection(status,conn);
                if("PDA_CREDENTIAL_REVOKED".equals(parsed.errorCode))revokeQuietly(c);
                throw new Rejected(status,parsed.errorCode,parsed.currentLoanRevision,parsed.expectedLoanRevision);
            }
            try(InputStream in=conn.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                byte[] buf=new byte[1024];int n;
                while((n=in.read(buf))!=-1){if(out.size()+n>4096)throw new IllegalStateException("Discovery response too large");out.write(buf,0,n);}
                approved=new JSONObject(new String(out.toByteArray(),StandardCharsets.UTF_8)).getBoolean("approved");
            }
        }finally{conn.disconnect();}
        if(!approved)return false;
        completeEnrollment(c,device,token);
        return true;
    }
    static synchronized void enrollFromSetup(Context c,String ticket)throws Exception{
        if(OfflineSessionJournal.revoked(c))throw new IllegalStateException("PDA đã bị thu hồi; cần cài đặt lại");
        boolean repair=OwnerMaintenance.handedOver(c);
        if(repair){
            if(!EnterprisePolicy.isOwner(c))throw new IllegalStateException("Physical Owner setup required");
            OwnerMaintenance.finishLocalReceipt(c);
        }
        if(OfflineSessionJournal.enrolled(c)&&!repair){
            if(EnterprisePolicy.isOwner(c))EnterprisePolicy.ensureOwnerDefaults(c);
            if(!ManagedAccess.enforcementReady(c))throw new IllegalStateException("Managed guard not ready");
            return;
        }
        if(!ticket.matches("[0-9a-f]{64}"))throw new IllegalArgumentException("Invalid setup ticket");
        String device=Prefs.getRegistryDeviceKey(c);
        if(!device.matches("[0-9a-f]{64}"))throw new IllegalStateException("Registry not ready");
        if(EnterprisePolicy.isOwner(c))EnterprisePolicy.ensureOwnerDefaults(c);
        if(!EnterprisePolicy.isDefaultHome(c))throw new IllegalStateException("HOME not ready");
        if(!EnterprisePolicy.isOwner(c)&&!GuardService.isConnected())throw new IllegalStateException("Standard guard not ready");
        String token;
        try{token=ManagedCredential.load(c,device);}
        catch(Exception missing){
            byte[] raw=new byte[32];new java.security.SecureRandom().nextBytes(raw);
            token=ManagedApps.hex(raw);java.util.Arrays.fill(raw,(byte)0);
            ManagedCredential.store(c,device,token);
        }
        DeviceIdentifier.Result id=DeviceIdentifier.resolve(c);
        String serial=id.isAvailable()?id.value.trim():"";
        String model=android.os.Build.MODEL==null?"":android.os.Build.MODEL.trim();
        JSONObject payload=new JSONObject().put("ticket",ticket).put("device_key",device)
            .put("credential_hash",ManagedApps.hash(token.getBytes(StandardCharsets.US_ASCII))).put("repair_reenroll",repair);
        if(!serial.isEmpty())payload.put("serial",serial);
        if(!model.isEmpty())payload.put("model",model);
        byte[] bytes=payload.toString().getBytes(StandardCharsets.UTF_8);
        HttpsURLConnection conn=(HttpsURLConnection)new URL("https://inventory.supra.cc.cd/api/pda-manager/setup/redeem").openConnection();
        try{
            conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(5000);conn.setReadTimeout(10000);
            conn.setUseCaches(false);conn.setRequestMethod("POST");conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type","application/json");conn.setFixedLengthStreamingMode(bytes.length);
            try(OutputStream out=conn.getOutputStream()){out.write(bytes);}
            int code=conn.getResponseCode();
            if(code!=200){
                BorrowErrorMapper.ParsedError parsed=parseRejection(code,conn);
                if("PDA_CREDENTIAL_REVOKED".equals(parsed.errorCode))revokeQuietly(c);
                throw new Rejected(code,parsed.errorCode,parsed.currentLoanRevision,parsed.expectedLoanRevision);
            }
        }finally{conn.disconnect();}
        if(repair){
            // Only the successful, device-bound server ticket authorizes replacing
            // the locally retired journal. No automatic recovery on reboot.
            OfflineSessionJournal.resetRetiredJournalForSetup(c);
            EnterprisePolicy.ensureOwnerDefaults(c);
        }
        completeEnrollment(c,device,token);
    }
    private static void completeEnrollment(Context c,String device,String token)throws Exception{
        JSONObject enrollReq=new JSONObject().put("policy_rev",-1).put("launcher_version",BuildConfig.VERSION_NAME).put("client_version",BuildConfig.VERSION_NAME).put("employee_directory",true).put("fleet_version",0).put("timed_lock_v1",true);
        try{enrollReq.put("launcher_capabilities",DeviceControlAdapter.capabilitiesJson(c));}catch(Exception ignored){}
        JSONObject result=call(c,device,token,"sync",enrollReq);
        if(syncRevoked(result)){
            revoke(c);
            throw new Rejected(401,"PDA_CREDENTIAL_REVOKED");
        }
        if(!device.equals(result.getString("device_key"))||result.getLong("loan_rev")<0||result.optJSONArray("policy")==null)
            throw new IllegalStateException("Enrollment state mismatch");
        if(result.optLong("fleet_version",0)<=0||result.optJSONArray("employee_codes")==null)
            throw new IllegalStateException("Managed directory or OTP key unavailable");
        AdminOtp.observe(c,result);
        DeviceOtpV21.observeClock(c,result);
        TrustedServerClock.observe(c,result);
        ManagedCredential.storeDirectory(c,device,result.getJSONArray("employee_codes"));
        directoryUpdated=SystemClock.elapsedRealtime();
        byte[] localKey=new byte[32];new java.security.SecureRandom().nextBytes(localKey);
        OfflineSessionJournal.provisionVerified(c,device,localKey,result,ManagedApps.snapshot(c));
        OfflineSessionJournal.applyServerSession(c,result);
        TimedLock.accept(c,result.optJSONObject("timed_lock"));
        // Enrollment/OTP must not depend on the guard already being active.
        // Employee admission still requires enforcementReady.
        if(EnterprisePolicy.isOwner(c)&&EnterprisePolicy.isDefaultHome(c))EnterprisePolicy.activateManagedProvisioned(c);
        sync(c);
    }

    /** Physical pairing under the existing verified administrator session.
     * Manager registers a fresh device credential digest before transferring
     * the two independent random secrets locally. TLS proof precedes activation. */
    static synchronized void pair(Context c,String token,String otpKey)throws Exception{
        if(!Prefs.isAdminSession(c)||OfflineSessionJournal.enrolled(c))throw new IllegalStateException("Admin enrollment required");
        if(!ManagedAccess.enforcementReady(c))throw new IllegalStateException("Managed Home/guard not active");
        String device=Prefs.getRegistryDeviceKey(c);
        if(!device.matches("[0-9a-f]{64}")||!token.matches("[0-9a-f]{64}")||token.equals(otpKey))
            throw new IllegalArgumentException("Invalid pairing");
        byte[] key=ManagedApps.unhex(otpKey);
        try{
            JSONObject result=call(c,device,token,"sync",new JSONObject().put("policy_rev",-1).put("employee_directory",true));
            // Backend carries forward the last loan revision of a deleted PDA.
            if(!device.equals(result.getString("device_key"))||!result.getString("session").isEmpty()
                ||result.optBoolean("return_pending")||result.optInt("return_pending",0)!=0
                ||!result.optString("conflict_session","").isEmpty()
                ||result.getLong("loan_rev")<0||result.optJSONArray("policy")==null
                ||!BorrowErrorMapper.validatePairingSnapshot(device,result))
                throw new IllegalStateException("Pairing state mismatch");
            JSONArray apps=ManagedApps.snapshot(c);
            ManagedApps.approved(device,result.getJSONArray("policy"),apps);
            ManagedCredential.store(c,device,token);
            synchronized(OfflineSessionJournal.class){
                OfflineSessionJournal.provisionVerified(c,device,key,result,apps);
                OfflineSessionJournal.applyServerSession(c,result);
            }
            AdminOtp.observe(c,result);
        DeviceOtpV21.observeClock(c,result);
        TrustedServerClock.observe(c,result);
            if(result.optJSONArray("employee_codes")!=null){
                ManagedCredential.storeDirectory(c,device,result.getJSONArray("employee_codes"));
                directoryUpdated=SystemClock.elapsedRealtime();
            }
        }finally{java.util.Arrays.fill(key,(byte)0);}
    }
    private static final class ReapprovalPending extends Exception {}
    private static void flushChargeEvents(Context c)throws Exception{
        try{ChargeEvents.flush(c,(op,body)->call(c,op,body));}
        catch(Rejected rejected){
            if((rejected.status==401||rejected.status==409)&&"PDA_CREDENTIAL_REVOKED".equals(rejected.code))throw rejected;
            LauncherDiagnostics.recordOperationalEvent(c,"managed_charge","retry_required");
        }catch(Exception failure){
            LauncherDiagnostics.recordOperationalEvent(c,"managed_charge","retry_required");
        }
    }
    static synchronized void sync(Context c)throws Exception{
        if(OfflineSessionJournal.revoked(c))return;
        try{resumeDeletionReset(c);syncApproved(c);}catch(ReapprovalPending pending){/* durable local gate; normal sync retries */}
    }
    /** Reconnect priority: SECURITY_LOCK, offline journal, then other commands. */
    private static JSONObject processV2Commands(Context c,JSONObject server)throws Exception{
        V2Commands.Transport transport=(op,body)->call(c,op,body);
        V2Commands.processSecurity(c,server,transport);
        if(LockController.securityLocked(c)){
            V2Commands.processUnlockOnly(c,server,transport);
            return server;
        }
        // Drain the single chronological offline queue exactly as recorded:
        // EXIT(A) -> BORROW(B) -> EXIT(B) -> BORROW(C). EXIT/HANDOVER entries
        // use the journal endpoint; a BORROW head must be sent to offline-borrow
        // before any later EXIT can be flushed, otherwise the relay returns 409.
        for(int count=0;count<200&&!LockController.securityLocked(c);count++){
            JSONObject head=OfflineSessionJournal.offlineChainHead(c);
            if(head==null)break;
            if("BORROW".equals(head.optString("entry_type"))){
                String session=head.getString("session"),employee=head.getString("employee_code");
                JSONObject answer;
                try{
                    answer=call(c,"offline-borrow",new JSONObject().put("session",session)
                        .put("employee_code",employee).put("expected_revision",head.getLong("expected_revision")));
                }catch(Rejected rejected){
                    if(rejected.status==409||rejected.status==404)OfflineSessionJournal.markConflict(c);
                    throw rejected;
                }
                if(!session.equals(answer.getString("session")))throw new IllegalStateException("Offline session mismatch");
                OfflineSessionJournal.acknowledgeVerified(c,session,answer.getLong("loan_rev"));
            }else{
                String before=head.optString("entry_id");
                V2Commands.flushJournal(c,transport);
                JSONObject after=OfflineSessionJournal.offlineChainHead(c);
                if(after!=null&&before.equals(after.optString("entry_id")))break;
            }
            server=remote(c);
            // The fresh snapshot may carry a new SECURITY_LOCK. It must be
            // applied again before any other pending command is processed.
            V2Commands.processSecurity(c,server,transport);
            if(LockController.securityLocked(c)){
                V2Commands.processUnlockOnly(c,server,transport);
                return server;
            }
        }
        if(OfflineSessionJournal.offlineJournalPending(c)||OfflineSessionJournal.pending(c).length()>0)return server;
        boolean flushedResults=V2Commands.flushPendingResults(c,transport);
        if(flushedResults){
            server=remote(c);
        }
        V2Commands.processPending(c,server,transport);
        if((flushedResults||V2Commands.hasConditionalRevocation(server))&&!OfflineSessionJournal.hasPendingCommandResults(c)){
            // Fetch a fresh post-RESULT snapshot so the stale pre-RESULT server
            // snapshot can never restore the revoked session, then apply it.
            server=remote(c);
            JSONObject snapshot=new JSONObject(server.toString());
            snapshot.remove("commands");
            OfflineSessionJournal.applyServerRevision(c,snapshot);
        }
        return server;
    }
    private static void syncApproved(Context c)throws Exception{
        if(!OfflineSessionJournal.enrolled(c))return;
        if(OwnerMaintenance.finishLocalReceipt(c)||OwnerMaintenance.receiptConfirmed(c))return;
        JSONObject server=remote(c);
        if(OwnerMaintenance.process(c,server,(op,body)->call(c,op,body)))return;
        server=processV2Commands(c,server);
        flushChargeEvents(c);
        try{NoticeInbox.flush(c,(op,body)->call(c,op,body),OfflineSessionJournal.noticeDisplayV1Supported(c));}catch(Exception ignored){LauncherDiagnostics.recordOperationalEvent(c,"managed_notice","receipt_pending");}
        JSONArray apps=ManagedApps.syncSnapshot(c);
        OfflineSessionJournal.applyPolicy(c,server,apps);
        for(int count=0;count<100;count++){
            JSONArray queue=OfflineSessionJournal.pendingPolicy(c);if(queue.length()==0)break;
            JSONObject event=queue.getJSONObject(0);boolean conflict=false;
            try{call(c,"local-policy",event);}
            catch(Rejected e){if(e.status!=409)throw e;conflict=true;}
            server=remote(c);
            OfflineSessionJournal.finishLocalPolicy(c,event,conflict,server,apps);
            if(conflict)LauncherDiagnostics.recordOperationalEvent(c,"managed_local_policy","revision_conflict");
        }
        if(server.optBoolean("conflict_discard")&&!OfflineSessionJournal.syncState(c).has("discard_ack")){
            OfflineSessionJournal.discardOfflineVerified(c,server.getString("conflict_session"));
        }
        String discard=OfflineSessionJournal.syncState(c).optString("discard_ack","");
        if(!discard.isEmpty()){
            requireLockedEnforcement(c);
            JSONObject answer=call(c,"conflict-ack",new JSONObject().put("session",discard));
            if(!answer.optBoolean("discarded")||!discard.equals(answer.optString("session")))
                throw new IllegalStateException("Discard ACK mismatch");
            OfflineSessionJournal.acknowledgeDiscard(c,discard);
            server=remote(c);
        }
        // The ordered EXIT/BORROW chain is drained only by processV2Commands;
        // this method never sends a later BORROW ahead of an earlier EXIT.
        // A device that exited offline is already logged out locally; do not
        // resurrect the old server loan before its EXIT journal is applied.
        if(!OfflineSessionJournal.offlineJournalPending(c)&&!OfflineSessionJournal.conditionalHeld(c))
            OfflineSessionJournal.applyServerSession(c,server);
        JSONObject ack=OfflineSessionJournal.syncState(c).optJSONObject("return_ack");
        if(ack!=null&&!LockController.securityLocked(c)){
            String session=ack.getString("session");long revision=ack.getLong("revision");
            requireLockedEnforcement(c);
            JSONObject answer=call(c,"return-ack",new JSONObject().put("session",session).put("expected_revision",revision));
            if(!answer.getBoolean("returned"))throw new IllegalStateException("Return not accepted");
            OfflineSessionJournal.acknowledgeReturn(c,session,answer.getLong("loan_rev"));
        }
        String hash=ManagedApps.hash(apps.toString().getBytes(StandardCharsets.UTF_8));
        android.content.SharedPreferences p=c.getSharedPreferences("managed_relay_sync",Context.MODE_PRIVATE);
        if(!hash.equals(p.getString("app_hash",""))){
            try{
                JSONObject answer=call(c,"apps",new JSONObject().put("app_hash",hash).put("apps",apps));
                if(!hash.equals(answer.getString("app_hash")))throw new IllegalStateException("Snapshot mismatch");
                if(!p.edit().putString("app_hash",hash).commit())throw new IllegalStateException("Snapshot cursor failed");
            }catch(Rejected rejected){
                if((rejected.status==401||rejected.status==409)&&BorrowErrorMapper.PDA_CREDENTIAL_REVOKED.equals(rejected.code))throw rejected;
                LauncherDiagnostics.recordOperationalEvent(c,"managed_apps_sync","deferred");
            }
        }
        if(OfflineSessionJournal.reapprovalPending(c))OfflineSessionJournal.setReapproval(c,0);
        try{DeviceOtpV21.syncProvisioning(c,server,(op,body)->call(c,op,body));}
        catch(Rejected rejected){
            if((rejected.status==401||rejected.status==409)&&"PDA_CREDENTIAL_REVOKED".equals(rejected.code))throw rejected;
            LauncherDiagnostics.recordOperationalEvent(c,"managed_device_otp","provision_deferred");
        }catch(Exception ignored){
            LauncherDiagnostics.recordOperationalEvent(c,"managed_device_otp","provision_deferred");
        }
        try{reportPolicyReceipt(c,server);}
        catch(Rejected rejected){
            if((rejected.status==401||rejected.status==409)&&BorrowErrorMapper.PDA_CREDENTIAL_REVOKED.equals(rejected.code))throw rejected;
            LauncherDiagnostics.recordOperationalEvent(c,"managed_policy_receipt","deferred");
        }
        try{reportLockReceipt(c,server);}
        catch(Rejected rejected){
            if((rejected.status==401||rejected.status==409)&&BorrowErrorMapper.PDA_CREDENTIAL_REVOKED.equals(rejected.code))throw rejected;
            LauncherDiagnostics.recordOperationalEvent(c,"managed_lock_receipt","deferred");
        }
        try{reportPermissionIfNeeded(c);}
        catch(Rejected rejected){
            if((rejected.status==401||rejected.status==409)&&BorrowErrorMapper.PDA_CREDENTIAL_REVOKED.equals(rejected.code))throw rejected;
            LauncherDiagnostics.recordOperationalEvent(c,"managed_perm_report","deferred");
        }catch(Exception ignored){
            LauncherDiagnostics.recordOperationalEvent(c,"managed_perm_report","deferred");
        }
        if(android.os.Build.VERSION.SDK_INT>=29){
            String device=OfflineSessionJournal.current(c).deviceKey,token=ManagedCredential.load(c,device);
            RemoteApkInstall.accept(c,server,(op,body)->call(c,device,token,op,body));
            SessionLinkQa.accept(c,server,(op,body)->call(c,device,token,op,body));
        }
    }
    /** Report durable receipt separately from verified local enforcement.
     * A maintenance pause or unresolved local policy never becomes an applied
     * receipt. Report once per revision; retry on lost responses. */
    private static void reportLockReceipt(Context c,JSONObject server)throws Exception{
        JSONObject lease=server.optJSONObject("timed_lock");if(lease==null)return;
        long leaseRev=lease.optLong("revision",-1);
        long rejectedRev=TimedLock.rejectedRevision(c);
        if(rejectedRev>0&&rejectedRev==leaseRev){
            JSONObject rejReq=new JSONObject().put("policy_rev",OfflineSessionJournal.syncState(c).optLong("policy_rev",-1))
                .put("fleet_version",AdminOtp.version(c)).put("timed_lock_v1",true).put("timed_lock_v2",true)
                .put("lock_rejected_revision",rejectedRev).put("lock_reject_reason",TimedLock.rejectedReason(c));
            long localUnl=TimedLock.localUnlockRevision(c);
            if(localUnl>0)rejReq.put("lock_local_unlock_revision",localUnl);
            JSONObject rejResult=call(c,"sync",rejReq);
            OfflineSessionJournal.applyServerRevision(c,rejResult);
            TimedLock.accept(c,rejResult.optJSONObject("timed_lock"));
            return;
        }
        String cmdStatus=lease.optString("command_status",lease.optString("status",""));
        if("REJECTED".equals(cmdStatus)||"EXPIRED".equals(cmdStatus)
                ||("CANCELLED".equals(cmdStatus)&&lease.optBoolean("active_lock",false))){
            return;
        }
        long revision=TimedLock.revision(c);
        if(leaseRev!=revision)return;
        // Application means platform policy is reconciled, not an unverified promise
        // that every OEM allows a foreground activity launch.
        if(EnterprisePolicy.isOwner(c))EnterprisePolicy.sync(c);
        boolean serverLocked=("INDEFINITE".equals(lease.optString("mode"))&&"LOCKED".equals(lease.optString("desired_state")))||lease.optLong("remaining_ms",0)>0;
        boolean applied=ManagedAccess.enforcementReady(c)&&!Prefs.isAdminSession(c)&&(serverLocked==TimedLock.active(c));
        if(lease.optLong("received_revision",-1)>=revision&&(!applied||lease.optLong("applied_revision",-1)>=revision))return;
        JSONObject request=new JSONObject().put("policy_rev",OfflineSessionJournal.syncState(c).optLong("policy_rev",-1))
            .put("fleet_version",AdminOtp.version(c)).put("timed_lock_v1",true).put("timed_lock_v2",true).put("lock_received_revision",revision);
        if(applied)request.put("lock_applied_revision",revision);
        JSONObject result=call(c,"sync",request);JSONObject ack=result.optJSONObject("timed_lock");
        if(ack==null||ack.optLong("received_revision",-1)<revision||(applied&&ack.optLong("applied_revision",-1)<revision))
            throw new IllegalStateException("Lock receipt mismatch");
        OfflineSessionJournal.applyServerRevision(c,result);
        ChargeEvents.acceptReadback(c,result);
        TimedLock.accept(c,ack);AdminOtp.observe(c,result);
    }
    private static void reportPolicyReceipt(Context c,JSONObject server)throws Exception{
        JSONObject local=OfflineSessionJournal.syncState(c);
        long rev=local.optLong("policy_rev",-1);
        if(rev<0||server.optLong("policy_sent_rev",-1)<rev)return;
        boolean received=server.optLong("policy_received_rev",-1)>=rev;
        boolean applied=server.optLong("policy_applied_rev",-1)>=rev;
        boolean ready=false;
        if(!applied&&ManagedAccess.enforcementReady(c)&&!Prefs.isAdminSession(c)
                &&OfflineSessionJournal.pendingPolicy(c).length()==0){
            if(EnterprisePolicy.isOwner(c))EnterprisePolicy.sync(c);
            ready=ManagedAccess.enforcementReady(c);
        }
        if(received&&(applied||!ready))return;
        JSONObject receipt=new JSONObject().put("policy_rev",rev)
            .put("received_policy_rev",rev).put("fleet_version",AdminOtp.version(c));
        if(ready)receipt.put("applied_policy_rev",rev);
        JSONObject reply=call(c,"sync",receipt);
        if(!local.getString("device").equals(reply.getString("device_key"))
                ||reply.optLong("policy_received_rev",-1)<rev
                ||(ready&&reply.optLong("policy_applied_rev",-1)<rev))
            throw new IllegalStateException("Policy receipt mismatch");
        OfflineSessionJournal.applyServerRevision(c,reply);
        ChargeEvents.acceptReadback(c,reply);
        AdminOtp.observe(c,reply);
        // A newer policy can arrive concurrently; the journal is intentionally
        // not advanced here. The next normal sync will receive it again.
    }
    private static void requireLockedEnforcement(Context c)throws Exception{
        if(!ManagedAccess.enforcementReady(c)||OfflineSessionJournal.active(c))throw new IllegalStateException("Managed guard unavailable or session active");
        if(EnterprisePolicy.isOwner(c))EnterprisePolicy.sync(c);
        if(!ManagedAccess.enforcementReady(c))throw new IllegalStateException("Managed guard became unavailable");
    }
    /**
     * Online first. Only a transport failure during the pre-borrow sync may
     * fall back to a local loan. A server rejection or an uncertain response
     * to the actual borrow mutation must never create a second local loan.
     * Return true when the accepted loan is provisional/offline.
     */
    private static void reportPermissionIfNeeded(Context c)throws Exception{
        if(!OfflineSessionJournal.permissionReportV1Supported(c))return;
        String device=OfflineSessionJournal.current(c).deviceKey;
        if(device==null||device.isEmpty())return;
        JSONObject raw=PermissionChecklist.statusSummaryJson(c);
        JSONObject sanitized=ShiftContract.sanitizePermissionReport(raw);
        if(sanitized==null)return;
        String canonical=sanitized.toString();
        String hash=ShiftContract.sha256Hex(canonical);
        if(hash.isEmpty())return;
        android.content.SharedPreferences p=c.getSharedPreferences("managed_permission_report_v1",Context.MODE_PRIVATE);
        if(!device.equals(p.getString("device",""))){
            p.edit().clear().putString("device",device).apply();
        }
        String lastSentHash=p.getString("last_sent_hash","");
        if(hash.equals(lastSentHash))return;
        long now=SystemClock.elapsedRealtime();
        String pendingHash=p.getString("retry_hash","");
        int attempts=hash.equals(pendingHash)?p.getInt("retry_attempts",0):0;
        long nextRetryAt=hash.equals(pendingHash)?p.getLong("retry_after_ms",0L):0L;
        if(!ShiftContract.shouldRetry(attempts,nextRetryAt,now))return;
        try{
            JSONObject answer=call(c,"permission-report",sanitized);
            if(answer.optBoolean("ok",false)){
                p.edit().putString("device",device)
                    .putString("last_sent_hash",hash)
                    .remove("retry_hash").remove("retry_attempts").remove("retry_after_ms")
                    .apply();
            }
        }catch(Rejected rejected){
            if((rejected.status==401||rejected.status==409)&&BorrowErrorMapper.PDA_CREDENTIAL_REVOKED.equals(rejected.code))throw rejected;
            int nextAttempts=attempts+1;
            long backoff=ShiftContract.nextBackoffMs(nextAttempts);
            p.edit().putString("device",device)
                .putString("retry_hash",hash)
                .putInt("retry_attempts",nextAttempts)
                .putLong("retry_after_ms",now+backoff)
                .apply();
            throw rejected;
        }catch(Exception err){
            int nextAttempts=attempts+1;
            long backoff=ShiftContract.nextBackoffMs(nextAttempts);
            p.edit().putString("device",device)
                .putString("retry_hash",hash)
                .putInt("retry_attempts",nextAttempts)
                .putLong("retry_after_ms",now+backoff)
                .apply();
            throw err;
        }
    }
    static ShiftContract.ShiftPreview employeePreviewWithShift(Context c,String code,boolean requestShift)throws Exception{
        if(!BorrowErrorMapper.isValidEmployeeLookup(code))throw new IllegalArgumentException("Invalid employee");
        if(OfflineSessionJournal.revoked(c))throw new IllegalStateException("PDA đã bị thu hồi");
        String device=OfflineSessionJournal.current(c).deviceKey;
        android.content.SharedPreferences cache=c.getSharedPreferences("managed_relay_sync",Context.MODE_PRIVATE);
        JSONObject payload=ShiftContract.buildEmployeePreviewRequest(code,requestShift);
        JSONObject response=call(c,"employee-preview",payload);
        ShiftContract.ShiftPreview preview=ShiftContract.parsePreviewResponse(code,response);
        JSONObject emp=response.optJSONObject("employee");
        if(emp!=null)cache.edit().putString("employee_preview:"+device+":"+code,emp.toString()).apply();
        return preview;
    }
    static JSONObject employeePreview(Context c,String code)throws Exception{
        if(!BorrowErrorMapper.isValidEmployeeLookup(code))throw new IllegalArgumentException("Invalid employee");
        if(OfflineSessionJournal.revoked(c))throw new IllegalStateException("PDA đã bị thu hồi");
        String device=OfflineSessionJournal.current(c).deviceKey;
        android.content.SharedPreferences cache=c.getSharedPreferences("managed_relay_sync",Context.MODE_PRIVATE);
        try{
            JSONObject employee=call(c,"employee-preview",new JSONObject().put("employee_code",code)).getJSONObject("employee");
            if(!BorrowErrorMapper.matchesResolvedEmployee(code,employee.optString("employee_code","")))throw new IllegalStateException("Employee mismatch");
            cache.edit().putString("employee_preview:"+code,employee.toString()).apply();
            return employee;
        }catch(java.net.UnknownHostException|java.net.SocketTimeoutException|java.net.SocketException unavailable){
            if(ManagedCredential.localEmployee(c,device,code)==null)throw new IllegalArgumentException("Employee not in local directory");
            return new JSONObject(cache.getString("employee_preview:"+code,"{}")).put("employee_code",code);
        }
    }
    static synchronized ShiftContract.ShiftState shiftSelect(Context c,String session,String shiftCode,String expectedBusinessDate)throws Exception{
        if(OfflineSessionJournal.revoked(c))throw new Rejected(401,BorrowErrorMapper.PDA_CREDENTIAL_REVOKED);
        if(!OfflineSessionJournal.shiftV1Supported(c))throw new IllegalStateException("Backend chưa hỗ trợ chọn Ca");
        OfflineSessionState current=OfflineSessionJournal.current(c);
        if(!current.active()||!current.session.equals(session))throw new Rejected(409,BorrowErrorMapper.SESSION_MISMATCH);
        ShiftContract.ShiftState localShift=OfflineSessionJournal.shiftState(c);
        if(!localShift.canSelectFirstTime(current.session,true))throw new Rejected(409,BorrowErrorMapper.SHIFT_ALREADY_ASSIGNED);
        JSONObject req=ShiftContract.buildShiftSelectRequest(session,shiftCode,expectedBusinessDate);
        JSONObject reply=call(c,"shift-select",req);
        ShiftContract.ShiftState next=ShiftContract.ShiftState.fromServer(session,reply);
        OfflineSessionJournal.applyShiftSnapshot(c,session,reply);
        return next;
    }
    static synchronized boolean borrow(Context c,String code)throws Exception{
        return borrow(c,code,null,null,-1L,true);
    }
    static synchronized boolean borrow(Context c,String code,String previewBusinessDate,String selectedShiftCode,long expectedRevisionOverride,boolean runPreSync)throws Exception{
        if(OfflineSessionJournal.revoked(c))throw new Rejected(401,BorrowErrorMapper.PDA_CREDENTIAL_REVOKED,-1L,-1L,BorrowErrorMapper.PHASE_LOCAL_GUARD,"","none");
        if(LockController.gate(c))throw new IllegalStateException("PDA đang bị khóa");
        if(RemoteApkInstall.removalInProgress(c))throw new Rejected(409,BorrowErrorMapper.APK_REMOVE_IN_PROGRESS,-1L,-1L,BorrowErrorMapper.PHASE_LOCAL_GUARD,"","none");
        if(OfflineSessionJournal.reapprovalPending(c))throw new Rejected(409,BorrowErrorMapper.PDA_REAPPROVAL_PENDING,-1L,-1L,BorrowErrorMapper.PHASE_LOCAL_GUARD,"","none");
        if(OfflineSessionJournal.maintenanceLocked(c))throw new Rejected(409,BorrowErrorMapper.MAINTENANCE_IN_PROGRESS,-1L,-1L,BorrowErrorMapper.PHASE_LOCAL_GUARD,"","none");
        if(LauncherOperationalState.isDepartmentLentOut(c))throw new Rejected(409,BorrowErrorMapper.PDA_DEPARTMENT_LENT_OUT,-1L,-1L,BorrowErrorMapper.PHASE_LOCAL_GUARD,"","none");
        if(!ManagedAccess.enforcementReady(c))throw new IllegalStateException("Managed Home/guard not active");
        if(!BorrowErrorMapper.isValidEmployeeLookup(code))throw new IllegalArgumentException("Invalid employee");
        android.net.ConnectivityManager cm=(android.net.ConnectivityManager)c.getSystemService(Context.CONNECTIVITY_SERVICE);
        if(cm!=null&&cm.getActiveNetwork()==null){
            OfflineSessionJournal.borrowLocal(c,code);return true;
        }
        if(runPreSync){
            try{sync(c);}
            catch(java.net.UnknownHostException|java.net.SocketTimeoutException|java.net.SocketException unavailable){
                if(!ManagedAccess.enforcementReady(c))throw new IllegalStateException("Managed guard unavailable");
                OfflineSessionJournal.borrowLocal(c,code);return true;
            }catch(Rejected preSyncRejected){
                long rev=-1L;
                try{rev=OfflineSessionJournal.syncState(c).optLong("loan_rev",-1L);}catch(Exception ignored){}
                Rejected tagged=preSyncRejected.withContext(BorrowErrorMapper.PHASE_PRE_SYNC,"none");
                LauncherDiagnostics.recordOperationalEvent(c,"borrow_rejected",
                    BorrowErrorMapper.formatDiagnostic(tagged.phase,tagged.status,tagged.code,tagged.correlationId,rev,tagged.recovery));
                throw tagged;
            }
        }
        JSONObject answer;
        final long[] lastExpectedRev=new long[]{-1L};
        try{
            answer=BorrowErrorMapper.executeWithRevisionRetry(attempt->{
                if(OfflineSessionJournal.revoked(c))throw new Rejected(401,BorrowErrorMapper.PDA_CREDENTIAL_REVOKED,-1L,-1L,BorrowErrorMapper.PHASE_BORROW,"","none");
                if(OfflineSessionJournal.reapprovalPending(c))throw new Rejected(409,BorrowErrorMapper.PDA_REAPPROVAL_PENDING,-1L,-1L,BorrowErrorMapper.PHASE_BORROW,"","none");
                if(LockController.gate(c))throw new IllegalStateException("PDA đang bị khóa");
                if(LauncherOperationalState.isDepartmentLentOut(c))throw new Rejected(409,BorrowErrorMapper.PDA_DEPARTMENT_LENT_OUT,-1L,-1L,BorrowErrorMapper.PHASE_BORROW,"","none");
                JSONObject currentLocal=OfflineSessionJournal.syncState(c);
                if(OfflineSessionJournal.current(c).active())throw new Rejected(409,BorrowErrorMapper.PDA_ALREADY_BORROWED,-1L,-1L,BorrowErrorMapper.PHASE_BORROW,"","none");
                if(currentLocal.optBoolean("conflict"))throw new Rejected(409,BorrowErrorMapper.OFFLINE_CONFLICT_PENDING,-1L,-1L,BorrowErrorMapper.PHASE_BORROW,"","none");
                if(currentLocal.has("return_ack"))throw new Rejected(409,BorrowErrorMapper.RETURN_ACK_PENDING,-1L,-1L,BorrowErrorMapper.PHASE_BORROW,"","none");
                if(OfflineSessionJournal.offlineJournalPending(c))throw new Rejected(409,BorrowErrorMapper.OFFLINE_JOURNAL_PENDING,-1L,-1L,BorrowErrorMapper.PHASE_BORROW,"","none");
                if(OfflineSessionJournal.conditionalHeld(c)||OfflineSessionJournal.hasPendingCommandResults(c))
                    throw new Rejected(409,BorrowErrorMapper.COMMAND_CONDITION_REQUIRED,-1L,-1L,BorrowErrorMapper.PHASE_PRE_SYNC,"","isolated");
                long expectedRev=expectedRevisionOverride>=0L?expectedRevisionOverride:currentLocal.getLong("loan_rev");
                lastExpectedRev[0]=expectedRev;
                try{
                    boolean shiftV1=OfflineSessionJournal.shiftV1Supported(c);
                    JSONObject body=ShiftContract.buildBorrowRequest(code,expectedRev,shiftV1,previewBusinessDate,selectedShiftCode);
                    return call(c,"borrow",body);
                }catch(Rejected rejected){
                    long diagRev=rejected.currentLoanRevision>=0?rejected.currentLoanRevision:expectedRev;
                    String rec=attempt>0?"retry_failed":(BorrowErrorMapper.isRevisionConflict(rejected.status,rejected.code)?"retry_scheduled":"none");
                    Rejected tagged=rejected.withContext(BorrowErrorMapper.PHASE_BORROW,rec);
                    LauncherDiagnostics.recordOperationalEvent(c,"borrow_rejected",
                        BorrowErrorMapper.formatDiagnostic(tagged.phase,tagged.status,tagged.code,tagged.correlationId,diagRev,tagged.recovery));
                    throw tagged;
                }
            },serverRev->{
                sync(c);
            });
        }catch(Rejected rejected){
            throw rejected;
        }catch(java.io.IOException transportLost){
            // Lost response after POST /borrow may have committed on server.
            // Reconcile authoritatively before any retry; never fall back offline.
            long expRev=lastExpectedRev[0];
            try{
                sync(c);
                OfflineSessionState after=OfflineSessionJournal.current(c);
                long afterRev=OfflineSessionJournal.syncState(c).optLong("loan_rev",-1L);
                BorrowErrorMapper.LostResponseOutcome outcome=BorrowErrorMapper.classifyLostBorrowReconcile(
                    code,expRev,after.active(),after.employee,afterRev);
                if(outcome==BorrowErrorMapper.LostResponseOutcome.COMMITTED_SAME_EMPLOYEE){
                    LauncherDiagnostics.recordOperationalEvent(c,"borrow_recovered",
                        BorrowErrorMapper.formatDiagnostic(BorrowErrorMapper.PHASE_BORROW,200,"RECONCILED_OK","",afterRev,"reconciled_active"));
                    return false;
                }
                if(outcome==BorrowErrorMapper.LostResponseOutcome.COMMITTED_OTHER_EMPLOYEE){
                    Rejected conflict=new Rejected(409,BorrowErrorMapper.PDA_ALREADY_BORROWED,afterRev,expRev,BorrowErrorMapper.PHASE_BORROW,"","reconciled_other");
                    LauncherDiagnostics.recordOperationalEvent(c,"borrow_rejected",
                        BorrowErrorMapper.formatDiagnostic(conflict.phase,conflict.status,conflict.code,"",afterRev,conflict.recovery));
                    throw conflict;
                }
                Rejected lost=new Rejected(0,BorrowErrorMapper.BORROW_RESPONSE_LOST,afterRev,expRev,BorrowErrorMapper.PHASE_BORROW,"","reconciled_idle");
                LauncherDiagnostics.recordOperationalEvent(c,"borrow_rejected",
                    BorrowErrorMapper.formatDiagnostic(lost.phase,lost.status,lost.code,"",afterRev,lost.recovery));
                throw lost;
            }catch(Rejected r){
                throw r;
            }catch(Exception reconcileErr){
                Rejected lost=new Rejected(0,BorrowErrorMapper.BORROW_RESPONSE_LOST,-1L,expRev,BorrowErrorMapper.PHASE_BORROW,"","reconcile_failed");
                LauncherDiagnostics.recordOperationalEvent(c,"borrow_rejected",
                    BorrowErrorMapper.formatDiagnostic(lost.phase,lost.status,lost.code,"",expRev,lost.recovery));
                throw lost;
            }
        }
        if(answer.getString("session").isEmpty()||!BorrowErrorMapper.matchesResolvedEmployee(code,answer.optString("employee_code","")))
            throw new IllegalStateException("Borrow response mismatch");
        answer.put("return_pending",false);
        OfflineSessionJournal.applyServerSession(c,answer);
        if(SessionLinkQa.trustedPackage(c)){
            String device=OfflineSessionJournal.current(c).deviceKey,token=ManagedCredential.load(c,device);
            SessionLinkQa.accept(c,answer,(op,body)->call(c,device,token,op,body));
        }
        return false;
    }
}
