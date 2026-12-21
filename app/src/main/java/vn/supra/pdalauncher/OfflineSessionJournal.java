package vn.supra.pdalauncher;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;
import org.json.JSONArray;
import org.json.JSONObject;
import java.security.KeyStore;
import javax.crypto.SecretKey;
import android.security.keystore.KeyProperties;
import android.security.keystore.KeyProtection;
import javax.crypto.spec.SecretKeySpec;

/**
 * Durable local offline journal. No UI or exported Android component may
 * enroll a device directly: provisionVerified must be invoked only by the
 * authenticated, device-bound enrollment transport after policy validation.
 */
final class OfflineSessionJournal {
    private static final String PREF = "managed_offline_session_v1";
    private static final String REVOKED_PREF = "managed_revocation_v1";
    private static final String ALIAS = "supra_pda_manager_hmac_v1";
    private static final String RECORD = "state";
    private static final int MAX_PENDING = 100;
    private static final int MAX_USED_OTPS = 200;
    private static volatile OfflineSessionState cached;
    private static volatile java.util.Set<String> cachedApprovals;
    private static volatile boolean cachedConflict;
    private OfflineSessionJournal() {}

    static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences(PREF, Context.MODE_PRIVATE);
    }
    private static SharedPreferences revocationPrefs(Context c) {
        return c.getSharedPreferences(REVOKED_PREF, Context.MODE_PRIVATE);
    }
    static boolean revoked(Context c) {
        return revocationPrefs(c).getBoolean("revoked", false);
    }
    static synchronized void markRevoked(Context c) throws Exception {
        if (!revocationPrefs(c).edit().putBoolean("revoked", true).commit())
            throw new IllegalStateException("Revocation persist failed");
    }
    static boolean revocationPrompted(Context c) {
        return revocationPrefs(c).getBoolean("uninstall_prompted", false);
    }
    static void markRevocationPrompted(Context c) {
        revocationPrefs(c).edit().putBoolean("uninstall_prompted", true).apply();
    }
    static synchronized void wipeForRevocation(Context c) throws Exception {
        try { keyStore().deleteEntry(ALIAS); } catch (Exception ignored) { }
        if (!prefs(c).edit().clear().commit())
            throw new IllegalStateException("Revocation cleanup failed");
        cached = null; cachedApprovals = null; cachedConflict = false;
    }
    private static KeyStore keyStore() throws Exception {
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return ks;
    }
    private static JSONObject read(Context c) throws Exception {
        String raw=prefs(c).getString(RECORD,null);
        if(raw==null)throw new IllegalStateException("Not enrolled");
        JSONObject record=new JSONObject(raw);
        if(!record.getString("device").equals(Prefs.getRegistryDeviceKey(c)))
            throw new IllegalStateException("Device identity changed");
        return record;
    }
    private static OfflineSessionState state(JSONObject j) throws Exception {
        return new OfflineSessionState(j.getString("device"),j.getString("employee"),
                j.getString("challenge"),j.getString("session"),j.getInt("failures"),
                j.getLong("blocked"),j.getLong("elapsed"));
    }
    private static void save(Context c,JSONObject j,OfflineSessionState s) throws Exception {
        if(!s.active()||!s.session.equals(j.optString("employee_meta_session",""))){j.remove("employee_full_name");j.remove("employee_contractor");j.remove("employee_meta_session");}
        j.put("device",s.deviceKey).put("employee",s.employee).put("challenge",s.challenge)
            .put("session",s.session).put("failures",s.failures)
            .put("blocked",s.blockedUntil).put("elapsed",s.lastElapsed);
        if(!prefs(c).edit().putString(RECORD,j.toString()).putBoolean("maintenance_lock",j.has("owner_maintenance")).commit())
            throw new IllegalStateException("Session state could not be persisted");
        OfflineSessionState prior=cached;boolean priorConflict=cachedConflict;
        cached=s;
        cachedApprovals=approvalSet(j);
        cachedConflict=j.optBoolean("conflict",false);
        // Queue local logout reconciliation only on a real loan/gate edge.
        // The Binder call runs outside this journal monitor.
        if(prior==null||!prior.session.equals(s.session)||priorConflict!=cachedConflict||j.has("owner_maintenance"))SessionLinkQa.localChanged(c);
    }

    // Enrollment is intentionally not exposed until the relay verifies device
    // identity and administrator authorization. Existing sessions cannot be
    // overwritten by re-enrollment.
    static synchronized void provisionVerified(Context c,String device,byte[] secret,JSONObject initial,JSONArray apps) throws Exception {
        if(!device.equals(Prefs.getRegistryDeviceKey(c)) || secret==null || secret.length!=32)
            throw new IllegalArgumentException("Enrollment mismatch");
        if(prefs(c).contains(RECORD))throw new IllegalStateException("Already enrolled");
        long revision=initial.getLong("policy_rev");
        JSONArray policy=initial.getJSONArray("policy");
        if(revision<0||!device.equals(initial.getString("device_key")))throw new IllegalArgumentException("Initial policy mismatch");
        java.util.Set<String> approved=ManagedApps.approved(device,policy,apps);
        KeyStore ks=keyStore();
        try {
            ks.setEntry(ALIAS,new KeyStore.SecretKeyEntry(new SecretKeySpec(secret,"HmacSHA256")),
                    new KeyProtection.Builder(KeyProperties.PURPOSE_SIGN|KeyProperties.PURPOSE_VERIFY)
                        .setDigests(KeyProperties.DIGEST_SHA256).build());
            JSONObject record=new JSONObject();
            record.put("pending",new JSONArray()).put("policy",policy)
                .put("approved",new JSONArray(approved)).put("policy_rev",revision).put("loan_rev",0)
                .put("session_revision",initial.optLong("session_revision",0L))
                .put("v2_journal",new JSONArray()).put("used_otps",new JSONArray()).put("journal_seq",0L);
            save(c,record,OfflineSessionState.empty(device));
        } catch(Exception failure) {
            try { ks.deleteEntry(ALIAS); } catch(Exception cleanup) {failure.addSuppressed(cleanup);}
            throw failure;
        } finally {java.util.Arrays.fill(secret,(byte)0);}
    }
    static boolean enrolled(Context c) { return prefs(c).contains(RECORD); }

    static synchronized OfflineSessionState current(Context c) throws Exception {
        OfflineSessionState value=cached;
        if(value==null) {JSONObject j=read(c);value=state(j);cachedApprovals=approvalSet(j);cachedConflict=j.optBoolean("conflict",false);cached=value;}
        if(!value.deviceKey.equals(Prefs.getRegistryDeviceKey(c)))
            throw new IllegalStateException("Device identity changed");
        return value;
    }
    static boolean active(Context c) {
        if(!enrolled(c))return false;
        try {return current(c).active()&&!cachedConflict;} catch(Exception e){return false;}
    }
    static boolean maintenanceLocked(Context c){return prefs(c).getBoolean("maintenance_lock",false);}
    static boolean reapprovalPending(Context c){return prefs(c).getLong("reapproval_revision",0L)>0;}
    static synchronized boolean reapprovalLocalIdle(Context c)throws Exception{
        JSONObject j=read(c);
        return !state(j).active()&&j.getJSONArray("pending").length()==0&&journal(j).length()==0&&localPolicyQueue(j).length()==0&&!j.has("return_ack")&&!j.has("discard_ack")&&!j.optBoolean("conflict")&&!maintenanceLocked(c);
    }
    static long deletionResetRevision(Context c){return prefs(c).getLong("deletion_reset_revision",0L);}
    static synchronized void beginDeletionReset(Context c,long revision)throws Exception{
        if(revision<=0||prefs(c).getLong("reapproval_revision",0L)!=revision||!reapprovalLocalIdle(c))
            throw new IllegalStateException("Deletion receipt does not match idle local gate");
        if(!prefs(c).edit().putLong("deletion_reset_revision",revision).commit())throw new IllegalStateException("Deletion reset persist failed");
    }
    static synchronized void finishDeletionReset(Context c)throws Exception{
        long revision=deletionResetRevision(c);
        if(revision<=0)return;
        // Never erase a live loan or unsent journal. Keep the waiting-approval
        // gate through the next authenticated enrollment, including across reboot.
        if(!reapprovalLocalIdle(c))throw new IllegalStateException("Deletion local state changed");
        keyStore().deleteEntry(ALIAS);
        if(!prefs(c).edit().clear().putLong("reapproval_revision",revision).commit())
            throw new IllegalStateException("Deletion local state persist failed");
        cached=null;cachedApprovals=null;cachedConflict=false;
    }
    static synchronized void setReapproval(Context c,long revision)throws Exception{
        if(revision<0)throw new IllegalArgumentException("Invalid reapproval revision");
        if(prefs(c).getLong("reapproval_revision",0L)!=revision&&!prefs(c).edit().putLong("reapproval_revision",revision).commit())throw new IllegalStateException("Reapproval persist failed");
    }
    static synchronized JSONObject maintenance(Context c)throws Exception{
        JSONObject m=read(c).optJSONObject("owner_maintenance");
        return m==null?null:new JSONObject(m.toString());
    }
    static synchronized void prepareMaintenance(Context c,String id)throws Exception{prepareMaintenance(c,id,false);}
    static synchronized void prepareMaintenance(Context c,String id,boolean repair)throws Exception{
        JSONObject j=read(c);
        if(reapprovalPending(c)||!id.matches("[a-f0-9-]{36}")||state(j).active()||j.getJSONArray("pending").length()!=0||
            localPolicyQueue(j).length()!=0||j.has("return_ack")||j.has("discard_ack")||j.optBoolean("conflict")||
            (Prefs.isAdminSession(c)||Prefs.isGuardPaused(c)))throw new IllegalStateException("Local session or policy pending");
        JSONObject prior=j.optJSONObject("owner_maintenance");
        if(prior!=null){
            if(id.equals(prior.getString("requestId"))&&"PREPARED".equals(prior.getString("phase"))&&prior.optBoolean("repair_v2")==repair)return;
            throw new IllegalStateException("Maintenance already locked");
        }
        j.put("owner_maintenance",new JSONObject().put("requestId",id).put("phase","PREPARED").put("repair_v2",repair));
        save(c,j,state(j));
    }
    static synchronized void maintenancePhase(Context c,String id,String phase,boolean released)throws Exception{
        JSONObject j=read(c),m=j.getJSONObject("owner_maintenance");
        if(!id.equals(m.getString("requestId")))throw new IllegalStateException("Maintenance identity changed");
        m.put("phase",phase).put("policy_released",released);save(c,j,state(j));
    }
    static synchronized void maintenanceReceiptConfirmed(Context c,String id)throws Exception{
        JSONObject j=read(c),m=j.getJSONObject("owner_maintenance");
        if(!id.equals(m.getString("requestId"))||!m.getString("phase").startsWith("REVOKE_"))
            throw new IllegalStateException("Receipt not final");
        m.put("receipt_confirmed",true);save(c,j,state(j));
    }
    static synchronized void resetRetiredJournalForSetup(Context c)throws Exception{
        JSONObject j=read(c),m=j.getJSONObject("owner_maintenance");
        if(!m.optBoolean("repair_v2")||!m.optBoolean("receipt_confirmed")||!m.optBoolean("credentials_cleared")||!"REVOKE_PASS".equals(m.getString("phase"))||state(j).active()||!EnterprisePolicy.isOwner(c))throw new IllegalStateException("Repair setup not authorized");
        if(!prefs(c).edit().remove(RECORD).remove("maintenance_lock").commit())throw new IllegalStateException("Repair setup journal reset failed");
        cached=null;cachedApprovals=null;cachedConflict=false;
    }
    static synchronized void finishRepairCredentialCleanup(Context c,String id)throws Exception{
        JSONObject j=read(c),m=j.getJSONObject("owner_maintenance");
        if(!id.equals(m.getString("requestId"))||!m.optBoolean("repair_v2")||!m.optBoolean("receipt_confirmed")||!"REVOKE_PASS".equals(m.getString("phase")))
            throw new IllegalStateException("Repair cleanup not authorized");
        keyStore().deleteEntry(ALIAS);
        m.put("credentials_cleared",true);save(c,j,state(j));
    }
    static synchronized void cancelPreparedMaintenance(Context c,String id)throws Exception{
        JSONObject j=read(c),m=j.getJSONObject("owner_maintenance");
        if(!id.equals(m.getString("requestId"))||!"PREPARED".equals(m.getString("phase")))
            throw new IllegalStateException("Maintenance may have executed");
        j.remove("owner_maintenance");save(c,j,state(j));
    }
    /** Employee code identifies a borrower, not an administrator. Offline
     * admission is provisional and reconciled against the central limit later. */
    static synchronized OfflineSessionState borrowLocal(Context c,String employee) throws Exception {
        if(RemoteApkInstall.removalInProgress(c))throw new IllegalStateException("APK removal in progress");
        if(LockController.gate(c))throw new IllegalStateException("PDA đang bị khóa");
        if(reapprovalPending(c)||maintenanceLocked(c))throw new IllegalStateException("Maintenance locked");
        JSONObject j=read(c);
        if(j.optBoolean("conflict")||j.has("return_ack")||j.has("discard_ack")||j.optLong("policy_rev",-1)<0)
            throw new IllegalStateException("Synchronization required");
        OfflineSessionState before=state(j);
        if(before.active())throw new IllegalStateException("Already borrowed");
        JSONArray pending=j.getJSONArray("pending");
        if(pending.length()>=MAX_PENDING)throw new IllegalStateException("Pending events must be synchronized");
        String canonical=ManagedCredential.localEmployee(c,before.deviceKey,employee);
        if(canonical==null)throw new IllegalArgumentException("Employee not in local directory");
        OfflineSessionState after=new OfflineSessionState(before.deviceKey,canonical,"",
            "offline:"+OfflineUnlockCode.newChallenge(),0,0,SystemClock.elapsedRealtime());
        long expected=nextPendingRevision(j,pending);
        // Chain A -> B -> C even while previous EXIT/borrow events are not yet
        // acknowledged: append the new borrow after them in the same atomic save.
        pending.put(new JSONObject().put("session",after.session).put("employee_code",canonical)
            .put("expected_revision",expected).put("kind","OFFLINE_BORROW"));
        save(c,j,after);
        return after;
    }
    static synchronized OfflineSessionState request(Context c,String employee) throws Exception {
        if(RemoteApkInstall.removalInProgress(c))throw new IllegalStateException("APK removal in progress");
        if(LockController.gate(c))throw new IllegalStateException("PDA đang bị khóa");
        if(reapprovalPending(c)||maintenanceLocked(c))throw new IllegalStateException("Maintenance locked");
        JSONObject j=read(c);
        if(j.optBoolean("conflict")||j.has("return_ack")||j.optLong("policy_rev",-1)<0)throw new IllegalStateException("Synchronization required");
        OfflineSessionState s=state(j).request(employee,SystemClock.elapsedRealtime());
        save(c,j,s);
        return s;
    }
    static synchronized OfflineSessionState verify(Context c,String response) throws Exception {
        if(RemoteApkInstall.removalInProgress(c))throw new IllegalStateException("APK removal in progress");
        if(LockController.gate(c))throw new IllegalStateException("PDA đang bị khóa");
        if(reapprovalPending(c)||maintenanceLocked(c))throw new IllegalStateException("Maintenance locked");
        JSONObject j=read(c);
        if(j.optBoolean("conflict")||j.has("return_ack")||j.optLong("policy_rev",-1)<0)throw new IllegalStateException("Synchronization required");
        OfflineSessionState before=state(j);
        JSONArray pending=j.getJSONArray("pending");
        if(!before.active()&&pending.length()>=MAX_PENDING)
            throw new IllegalStateException("Pending events must be synchronized");
        SecretKey key=(SecretKey)keyStore().getKey(ALIAS,null);
        if(key==null)throw new IllegalStateException("Missing device key");
        OfflineSessionState after=before.verify(key,response,SystemClock.elapsedRealtime());
        if(!before.active()&&after.active()) {
            long expected=nextPendingRevision(j,pending);
            pending.put(new JSONObject().put("session",after.session)
                .put("employee_code",after.employee).put("expected_revision",expected).put("kind","OFFLINE_BORROW"));
        }
        // One synchronous commit consumes challenge and creates event/session.
        save(c,j,after);
        return after;
    }
    private static java.util.Set<String> approvalSet(JSONObject j) throws Exception {
        java.util.Set<String> result=new java.util.HashSet<>();
        JSONArray a=j.optJSONArray("approved");
        if(a!=null)for(int i=0;i<a.length();i++)result.add(a.getString(i));
        return java.util.Collections.unmodifiableSet(result);
    }
    static java.util.Set<String> approved(Context c){
        try{current(c);return cachedApprovals==null?java.util.Collections.emptySet():cachedApprovals;}
        catch(Exception e){return java.util.Collections.emptySet();}
    }
    static synchronized JSONObject syncState(Context c)throws Exception{return read(c);}
    private static JSONArray localPolicyQueue(JSONObject j)throws Exception{
        JSONArray a=j.optJSONArray("pending_policy");
        return a==null?new JSONArray():new JSONArray(a.toString());
    }
    private static String ruleId(JSONObject rule)throws Exception{
        return rule.getString("package_name")+":"+rule.getString("cert_hash");
    }
    private static JSONArray policyWithLocal(JSONObject j,JSONArray server)throws Exception{
        JSONArray result=new JSONArray();java.util.Map<String,JSONObject> local=new java.util.LinkedHashMap<>();
        String device=j.getString("device");
        for(int i=0;i<server.length();i++){
            JSONObject rule=server.getJSONObject(i);
            if(device.equals(rule.getString("device_key")))local.put(ruleId(rule),rule);else result.put(rule);
        }
        JSONArray queue=localPolicyQueue(j);
        for(int i=0;i<queue.length();i++){
            JSONObject e=queue.getJSONObject(i);
            local.put(ruleId(e),new JSONObject().put("device_key",device).put("package_name",e.getString("package_name"))
                .put("cert_hash",e.getString("cert_hash")).put("allowed",e.getBoolean("allowed")?1:0));
        }
        for(JSONObject rule:local.values())result.put(rule);
        return result;
    }
    static synchronized void queueLocalPolicy(Context c,String pkg,boolean allowed)throws Exception{
        if(reapprovalPending(c)||maintenanceLocked(c))throw new IllegalStateException("Maintenance locked");
        if(!Prefs.isAdminSession(c))throw new IllegalStateException("Admin session required");
        JSONObject j=read(c);JSONArray queue=localPolicyQueue(j);
        if(queue.length()>=100)throw new IllegalStateException("Pending policy queue full");
        JSONArray apps=ManagedApps.snapshot(c);String cert="";
        for(int i=0;i<apps.length();i++){JSONObject a=apps.getJSONObject(i);
            if(pkg.equals(a.getString("package_name"))){cert=a.getString("cert_hash");break;}}
        if(cert.isEmpty())throw new IllegalArgumentException("Package not launchable");
        JSONArray effective=policyWithLocal(j,j.getJSONArray("policy"));int expected=-1;
        for(int i=0;i<effective.length();i++){JSONObject rule=effective.getJSONObject(i);
            if(j.getString("device").equals(rule.getString("device_key"))&&pkg.equals(rule.getString("package_name"))
                &&cert.equals(rule.getString("cert_hash")))expected=rule.getInt("allowed");}
        if(expected==(allowed?1:0))return;
        queue.put(new JSONObject().put("event_id",java.util.UUID.randomUUID().toString()).put("package_name",pkg)
            .put("cert_hash",cert).put("expected",expected).put("allowed",allowed));
        j.put("pending_policy",queue);
        j.put("approved",new JSONArray(ManagedApps.approved(j.getString("device"),policyWithLocal(j,j.getJSONArray("policy")),apps)));
        save(c,j,state(j));
    }
    static synchronized JSONArray pendingPolicy(Context c)throws Exception{return localPolicyQueue(read(c));}
    static synchronized void finishLocalPolicy(Context c,JSONObject event,boolean conflict,JSONObject remote,JSONArray apps)throws Exception{
        JSONObject j=read(c);JSONArray old=localPolicyQueue(j),next=new JSONArray();
        for(int i=0;i<old.length();i++){
            JSONObject e=old.getJSONObject(i);
            if(e.getString("event_id").equals(event.getString("event_id")))continue;
            if(conflict&&ruleId(e).equals(ruleId(event)))continue;
            next.put(e);
        }
        long revision=remote.getLong("policy_rev");
        JSONArray policy=remote.optJSONArray("policy");
        if(revision<j.getLong("policy_rev")||(policy==null&&revision!=j.getLong("policy_rev")))
            throw new IllegalStateException("Missing policy revision");
        if(policy==null)policy=j.getJSONArray("policy");
        j.put("pending_policy",next).put("policy",policy).put("policy_rev",revision)
            .put("approved",new JSONArray(ManagedApps.approved(j.getString("device"),policyWithLocal(j,policy),apps)));
        save(c,j,state(j));
    }
    static synchronized void applyPolicy(Context c,JSONObject response,JSONArray apps)throws Exception{
        JSONObject j=read(c);long rev=response.getLong("policy_rev");
        if(rev<j.optLong("policy_rev",-1))throw new IllegalStateException("Stale policy");
        JSONArray policy=response.optJSONArray("policy");
        if(policy==null){
            if(rev!=j.optLong("policy_rev",-1))throw new IllegalStateException("Missing policy");
            policy=j.getJSONArray("policy");
        }
        java.util.Set<String> allowed=ManagedApps.approved(j.getString("device"),policyWithLocal(j,policy),apps);
        if(rev==j.optLong("policy_rev",-1)&&allowed.equals(approvalSet(j)))return;
        j.put("policy",policy).put("policy_rev",rev).put("approved",new JSONArray(allowed));
        save(c,j,state(j));
    }
    static synchronized void markConflict(Context c)throws Exception{
        JSONObject j=read(c);j.put("conflict",true);save(c,j,state(j));
    }
    static synchronized void discardOfflineVerified(Context c,String session)throws Exception{
        JSONObject j=read(c);OfflineSessionState before=state(j);
        JSONArray pending=j.getJSONArray("pending");
        if(!before.session.equals(session)||pending.length()!=1||
            !session.equals(pending.getJSONObject(0).getString("session")))
            throw new IllegalStateException("Conflict discard mismatch");
        j.put("pending",new JSONArray()).put("discard_ack",session)
            .put("discarded_wait",true).put("conflict",true);
        save(c,j,OfflineSessionState.empty(before.deviceKey));
    }
    static synchronized void acknowledgeDiscard(Context c,String session)throws Exception{
        JSONObject j=read(c);
        if(!session.equals(j.optString("discard_ack")))throw new IllegalStateException("Conflict ACK mismatch");
        j.remove("discard_ack");save(c,j,state(j));
    }
    static synchronized long sessionRevision(Context c)throws Exception{
        return read(c).optLong("session_revision",0L);
    }
    /**
     * A newer server session_revision invalidates every journal entry from the
     * previous generation (pending offline borrows, return/discard ACKs, conflict
     * flags) so an old session can never be replayed after a forced completion,
     * deletion or server-side session change. Returns true when the stored
     * generation advanced.
     */
    static synchronized boolean applyServerRevision(Context c,JSONObject remote)throws Exception{
        if(remote==null||!remote.has("session_revision"))return false;
        long server=remote.optLong("session_revision",-1L);
        if(server<0)return false;
        JSONObject j=read(c);
        if(server<=j.optLong("session_revision",0L))return false;
        OfflineSessionState before=state(j);
        boolean deleted=remote.optBoolean("deleted",false);
        boolean full=remote.has("session")||deleted;
        long loanRev=j.optLong("loan_rev",0L);
        if(remote.has("loan_rev"))loanRev=Math.max(loanRev,remote.optLong("loan_rev",0L));
        j.put("session_revision",server).put("loan_rev",loanRev);
        JSONArray pending=j.optJSONArray("pending");
        boolean staleWork=(pending!=null&&pending.length()>0)||j.has("return_ack")||
            j.has("discard_ack")||j.has("discarded_wait")||j.optBoolean("conflict");
        if(!full){
            // Even without a full session snapshot, a newer generation must never
            // replay pending offline work from the previous session.
            if(staleWork){
                j.put("pending",new JSONArray()).put("conflict",false);
                j.remove("return_ack");j.remove("discard_ack");j.remove("discarded_wait");
                save(c,j,before);return true;
            }
            save(c,j,before);return true;
        }
        String serverSession=deleted?"":remote.optString("session","");
        if((before.active()&&!before.session.equals(serverSession))||deleted){
            j.put("pending",new JSONArray()).put("conflict",false);
            j.remove("return_ack");j.remove("discard_ack");j.remove("discarded_wait");
            save(c,j,OfflineSessionState.empty(before.deviceKey));
            return true;
        }
        if(staleWork){
            j.put("pending",new JSONArray()).put("conflict",false);
            j.remove("return_ack");j.remove("discard_ack");j.remove("discarded_wait");
        }
        save(c,j,before);
        return true;
    }
    static synchronized void applyServerSession(Context c,JSONObject remote)throws Exception{
        applyServerRevision(c,remote);
        JSONObject j=read(c);OfflineSessionState before=state(j);
        String session=remote.getString("session"), employee=remote.optString("employee_code");
        long revision=remote.getLong("loan_rev");
        if(revision<j.optLong("loan_rev",0))throw new IllegalStateException("Stale loan revision");
        JSONObject ack=j.optJSONObject("return_ack");
        if(ack!=null){
            if(session.isEmpty()&&revision>ack.getLong("revision")){
                j.remove("return_ack");j.put("loan_rev",revision).put("conflict",false);
                save(c,j,OfflineSessionState.empty(before.deviceKey));return;
            }
            if(!session.equals(ack.getString("session"))||!remote.optBoolean("return_pending")){
                j.put("conflict",true);save(c,j,before);return;
            }
            return;
        }
        if(j.getJSONArray("pending").length()>0||j.has("discard_ack"))return;
        if(remote.optBoolean("return_pending")&&!session.isEmpty()){
            if(before.active()&&!before.session.equals(session)){
                j.put("conflict",true);save(c,j,before);return;
            }
            j.put("return_ack",new JSONObject().put("session",session).put("revision",revision));
            j.remove("discarded_wait");j.put("loan_rev",revision).put("conflict",false);
            save(c,j,OfflineSessionState.empty(before.deviceKey));return;
        }
        boolean discardedWait=j.optBoolean("discarded_wait");
        if(discardedWait){
            if(!session.isEmpty()){j.put("conflict",true);save(c,j,before);return;}
            j.remove("discarded_wait");
        }
        if(before.active()&&!before.session.equals(session)){
            j.put("conflict",true);save(c,j,before);return;
        }
        if(!session.isEmpty()&&!employee.matches("[A-Za-z0-9._-]{1,64}"))
            throw new IllegalStateException("Invalid server employee");
        String name=session.isEmpty()?"":remote.optString("full_name",session.equals(before.session)?j.optString("employee_full_name",""):"");
        String ncc=session.isEmpty()?"":remote.optString("contractor",session.equals(before.session)?j.optString("employee_contractor",""):"");
        boolean sameMeta=name.equals(j.optString("employee_full_name",""))&&ncc.equals(j.optString("employee_contractor",""));
        if(sameMeta&&!discardedWait&&!j.optBoolean("conflict")&&revision==j.optLong("loan_rev",0)&&session.equals(before.session)&&(session.isEmpty()||employee.equals(before.employee)))return;
        j.put("employee_full_name",name).put("employee_contractor",ncc).put("employee_meta_session",session);
        j.put("loan_rev",revision).put("conflict",false);
        OfflineSessionState next=session.isEmpty()?before:new OfflineSessionState(before.deviceKey,employee,"",session,0,0,SystemClock.elapsedRealtime());
        save(c,j,next);
    }
    static synchronized void acknowledgeReturn(Context c,String session,long revision)throws Exception{
        JSONObject j=read(c);JSONObject ack=j.optJSONObject("return_ack");
        if(ack==null||!session.equals(ack.getString("session"))||revision!=ack.getLong("revision")+1)
            throw new IllegalStateException("Return ACK mismatch");
        j.remove("return_ack");j.put("loan_rev",revision).put("conflict",false);
        save(c,j,OfflineSessionState.empty(j.getString("device")));
    }
    static synchronized JSONArray pending(Context c) throws Exception {
        return new JSONArray(read(c).getJSONArray("pending").toString());
    }
    /** Next revision in an offline chain A -> B -> C; pending events must be
     * acknowledged sequentially (expected_revision, then +1 for each event). */
    private static long nextPendingRevision(JSONObject j,JSONArray pending){
        long revision=j.optLong("loan_rev",0L);
        for(int i=0;i<pending.length();i++){
            JSONObject event=pending.optJSONObject(i);
            if(event!=null)revision=Math.max(revision,event.optLong("expected_revision",0L)+1L);
        }
        return revision;
    }
    static synchronized void acknowledgeVerified(Context c,String session,long revision) throws Exception {
        JSONObject j=read(c);
        JSONArray old=j.getJSONArray("pending"), next=new JSONArray();
        boolean matched=false;
        for(int i=0;i<old.length();i++) {
            JSONObject event=old.getJSONObject(i);
            if(!session.equals(event.getString("session"))) next.put(event);
            else {if(revision!=event.getLong("expected_revision")+1)throw new IllegalStateException("Offline revision mismatch");matched=true;}
        }
        if(!matched)throw new IllegalStateException("Missing pending session");
        j.put("pending",next).put("loan_rev",revision).put("conflict",false);
        save(c,j,state(j));
    }
    static synchronized void returnVerified(Context c,String session) throws Exception {
        JSONObject j=read(c);
        save(c,j,state(j).returned(session,SystemClock.elapsedRealtime()));
    }
    private static JSONArray journal(JSONObject j){
        JSONArray a=j.optJSONArray("v2_journal");
        return a==null?new JSONArray():a;
    }
    private static JSONArray usedOtps(JSONObject j){
        JSONArray a=j.optJSONArray("used_otps");
        return a==null?new JSONArray():a;
    }
    private static boolean contains(JSONArray a,String value){
        if(a==null)return false;
        for(int i=0;i<a.length();i++)if(value.equals(a.optString(i)))return true;
        return false;
    }
    private static String otpHash(String value)throws Exception{
        java.security.MessageDigest md=java.security.MessageDigest.getInstance("SHA-256");
        byte[] d=md.digest(value.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        StringBuilder s=new StringBuilder(d.length*2);
        for(byte b:d)s.append(String.format(java.util.Locale.ROOT,"%02x",b&255));
        return s.toString();
    }
    static synchronized boolean offlineJournalPending(Context c){
        if(!enrolled(c))return false;
        try{return journal(read(c)).length()>0;}catch(Exception e){return false;}
    }
    static synchronized JSONArray offlineJournal(Context c)throws Exception{
        return new JSONArray(journal(read(c)).toString());
    }
    /** Remove APPLIED entries; PENDING_RECONCILIATION stays durable for a replay. */
    static synchronized void acknowledgeOfflineJournal(Context c,JSONObject response)throws Exception{
        JSONObject j=read(c);
        JSONArray current=journal(j), remaining=new JSONArray();
        JSONObject indexed=new JSONObject();
        JSONArray results=response.optJSONArray("entries");
        if(results!=null)for(int i=0;i<results.length();i++){
            JSONObject r=results.getJSONObject(i);
            if(r.has("entry_id"))indexed.put(r.getString("entry_id"),r);
        }
        long loanRev=j.optLong("loan_rev",0L);
        for(int i=0;i<current.length();i++){
            JSONObject entry=current.getJSONObject(i);
            JSONObject result=indexed.optJSONObject(entry.optString("entry_id"));
            if(result!=null&&"APPLIED".equals(result.optString("status"))){
                loanRev=Math.max(loanRev,result.optLong("loan_rev",0L));
            }else remaining.put(entry);
        }
        j.put("v2_journal",remaining).put("loan_rev",loanRev);
        save(c,j,state(j));
    }
    /** Prepare the one-time nonce, bound to the active loan session and holder. */
    static synchronized String exitChallenge(Context c)throws Exception{
        if(reapprovalPending(c)||maintenanceLocked(c)||LockController.gate(c))throw new IllegalStateException("Exit not allowed");
        JSONObject j=read(c);
        if(j.optBoolean("conflict")||j.has("return_ack"))throw new IllegalStateException("Synchronization required");
        OfflineSessionState s=state(j);
        if(!s.active())throw new IllegalStateException("No active loan");
        String current=j.optString("exit_challenge","");
        if(current.matches("[0-9]{16}")&&s.session.equals(j.optString("exit_session",""))
            &&s.employee.equals(j.optString("exit_employee","")))return current;
        String challenge=OfflineUnlockCode.newChallenge();
        j.put("exit_challenge",challenge).put("exit_session",s.session)
            .put("exit_employee",s.employee).put("exit_failures",0).remove("exit_blocked_until");
        save(c,j,s);
        return challenge;
    }
    /** Verify a 6-digit Authenticator TOTP or an 8-digit EXE response, then commit
     *  the EXIT journal entry and used_otps together with clearing the loan. */
    static synchronized boolean confirmOfflineExit(Context c,String supplied)throws Exception{
        if(reapprovalPending(c)||maintenanceLocked(c)||LockController.gate(c))throw new IllegalStateException("Exit not allowed");
        JSONObject j=read(c);
        if(j.optBoolean("conflict")||j.has("return_ack"))throw new IllegalStateException("Synchronization required");
        OfflineSessionState s=state(j);
        if(!s.active())throw new IllegalStateException("No active loan");
        String challenge=j.optString("exit_challenge","");
        if(!challenge.matches("[0-9]{16}")||!s.session.equals(j.optString("exit_session",""))
            ||!s.employee.equals(j.optString("exit_employee","")))throw new IllegalStateException("Exit challenge expired");
        if(j.optLong("exit_blocked_until",0L)>SystemClock.elapsedRealtime())return false;
        String code=supplied==null?"":supplied.trim();
        boolean challengeResponse=code.matches("[0-9]{8}"),totp=code.matches("[0-9]{6}");
        if(!challengeResponse&&!totp)return false;
        String usedKey=otpHash((challengeResponse?"EXE:"+challenge+":":"TOTP:")+code);
        if(contains(j.optJSONArray("used_otps"),usedKey))return false;
        boolean valid;
        if(challengeResponse){
            SecretKey key=(SecretKey)keyStore().getKey(ALIAS,null);
            if(key==null)throw new IllegalStateException("Missing device key");
            valid=java.security.MessageDigest.isEqual(
                OfflineUnlockCode.response(key,s.deviceKey,challenge,s.employee).getBytes(java.nio.charset.StandardCharsets.US_ASCII),
                code.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        }else valid=AdminOtp.verify(c,code,false);
        if(!valid){
            // AdminOtp has its own failure limit for TOTP; zero-knowledge challenge
            // responses also need a local anti-bruteforce limit.
            if(challengeResponse){
                int fails=j.optInt("exit_failures",0)+1;
                j.put("exit_failures",fails);
                if(fails>=3)j.put("exit_blocked_until",SystemClock.elapsedRealtime()+300_000L);
                save(c,j,s);
            }
            return false;
        }
        JSONArray pendingJournal=journal(j);
        long seq=j.optLong("journal_seq",0L);
        for(int i=0;i<pendingJournal.length();i++)
            seq=Math.max(seq,pendingJournal.getJSONObject(i).optLong("sequence",0L));
        seq++;
        pendingJournal.put(new JSONObject().put("entry_id",java.util.UUID.randomUUID().toString())
            .put("entry_type","EXIT").put("sequence",seq).put("at",System.currentTimeMillis())
            .put("session",s.session).put("employee_code",s.employee));
        JSONArray used=usedOtps(j);used.put(usedKey);
        while(used.length()>MAX_USED_OTPS)used.remove(0);
        j.put("v2_journal",pendingJournal).put("journal_seq",seq).put("used_otps",used);
        j.remove("exit_challenge");j.remove("exit_session");j.remove("exit_employee");
        j.remove("exit_failures");j.remove("exit_blocked_until");
        save(c,j,OfflineSessionState.empty(s.deviceKey));
        return true;
    }
    /** SECURITY/REASSIGN revocation: only clear the loan when the observed
     *  session and revision still match the command condition. */
    static synchronized boolean revokeSessionIfMatches(Context c,String expectedSession,long expectedRevision)throws Exception{
        JSONObject j=read(c);OfflineSessionState s=state(j);
        String observed=s.active()?s.session:"";
        String expected=expectedSession==null?"":expectedSession;
        if(!observed.equals(expected)||j.optLong("loan_rev",0L)!=expectedRevision)return false;
        j.remove("return_ack");j.remove("discard_ack");j.remove("discarded_wait");
        j.remove("exit_challenge");j.remove("exit_session");j.remove("exit_employee");
        j.remove("exit_failures");j.remove("exit_blocked_until");
        save(c,j,OfflineSessionState.empty(s.deviceKey));
        return true;
    }

}
