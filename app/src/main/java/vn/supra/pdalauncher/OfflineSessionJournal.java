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
    private static final int MAX_COMMAND_TOMBSTONES = 200;
    private static volatile OfflineSessionState cached;
    private static volatile java.util.Set<String> cachedApprovals;
    private static volatile java.util.Set<String> cachedPackageDeny;
    private static volatile boolean cachedConflict;
    static final class LocalPolicyOutcomeEvent {
        final String deviceKey;
        final String packageName;
        final String eventId;
        final boolean conflict;
        final long seq;
        LocalPolicyOutcomeEvent(String deviceKey, String packageName, String eventId, boolean conflict, long seq) {
            this.deviceKey = deviceKey == null ? "" : deviceKey;
            this.packageName = packageName == null ? "" : packageName;
            this.eventId = eventId == null ? "" : eventId;
            this.conflict = conflict;
            this.seq = seq;
        }
    }
    private static final java.util.concurrent.atomic.AtomicLong LOCAL_POLICY_SEQ = new java.util.concurrent.atomic.AtomicLong();
    private static volatile LocalPolicyOutcomeEvent lastLocalPolicyOutcome;
    static LocalPolicyOutcomeEvent lastLocalPolicyOutcome() { return lastLocalPolicyOutcome; }
    private static final LauncherUiDecisions.LocalPolicyOutcomeInbox localPolicyOutcomeInbox =
            new LauncherUiDecisions.LocalPolicyOutcomeInbox();
    static LauncherUiDecisions.LocalPolicyOutcomeInbox.Entry takeLocalPolicyOutcome(
            String deviceKey, String eventId, String packageName) {
        return localPolicyOutcomeInbox.take(deviceKey, eventId, packageName);
    }
    static boolean hasConflict(Context c) {
        if (!enrolled(c)) return false;
        try { current(c); return cachedConflict; } catch (Exception e) { return false; }
    }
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
        cached = null; cachedApprovals = null; cachedPackageDeny = null; cachedConflict = false;
        localPolicyOutcomeInbox.clear();
    }
    private static KeyStore keyStore() throws Exception {
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return ks;
    }
    static String offlineExitKeyAlias() {
        return ALIAS;
    }
    static SecretKey loadOfflineExitKey() throws Exception {
        return (SecretKey) keyStore().getKey(ALIAS, null);
    }
    static synchronized UnifiedOtpVerifier.LockoutState readLegacyExitLockout(Context c) {
        UnifiedOtpVerifier.LockoutState st = new UnifiedOtpVerifier.LockoutState();
        try {
            String raw = prefs(c).getString(RECORD, null);
            if (raw == null) return st;
            JSONObject record = new JSONObject(raw);
            st.failures = Math.max(0, record.optInt("exit_failures", 0));
            st.blockedUntilElapsed = Math.max(0L, record.optLong("exit_blocked_until", 0L));
        } catch (Exception ignored) { }
        return st;
    }
    static synchronized void clearLegacyExitLockout(Context c) {
        try {
            String raw = prefs(c).getString(RECORD, null);
            if (raw == null) return;
            JSONObject record = new JSONObject(raw);
            if (record.has("exit_failures") || record.has("exit_blocked_until")) {
                record.remove("exit_failures");
                record.remove("exit_blocked_until");
                prefs(c).edit().putString(RECORD, record.toString()).apply();
            }
        } catch (Exception ignored) { }
    }
    private static JSONObject read(Context c) throws Exception {
        String raw=prefs(c).getString(RECORD,null);
        if(raw==null)throw new IllegalStateException("Not enrolled");
        JSONObject record=new JSONObject(raw);
        if(!record.getString("device").equals(Prefs.getRegistryDeviceKey(c)))
            throw new IllegalStateException("Device identity changed");
        // Older builds kept offline borrows in a separate "pending" queue.
        // Fold them into the unified chronological journal queue once, keeping
        // each BORROW before its matching EXIT/HANDOVER (A -> B -> C order)
        // with one strictly increasing sequence shared by both event types.
        JSONArray legacy=record.optJSONArray("pending");
        if(legacy!=null&&legacy.length()>0){
            JSONArray old=orderedJournal(record);
            JSONArray merged=new JSONArray();
            long loanRev=record.optLong("loan_rev",0L);
            boolean[] used=new boolean[legacy.length()];
            java.util.Set<String> existingBorrows=new java.util.HashSet<>();
            for(int i=0;i<old.length();i++){
                JSONObject entry=old.getJSONObject(i);
                if("BORROW".equals(entry.optString("entry_type"))&&!isStaleLegacyBorrow(entry,loanRev))
                    existingBorrows.add(entry.optString("session",""));
            }
            for(int i=0;i<old.length();i++){
                JSONObject entry=old.getJSONObject(i);
                if(isStaleLegacyBorrow(entry,loanRev))continue;
                String entryType=entry.optString("entry_type");
                if(("EXIT".equals(entryType)||"HANDOVER".equals(entryType))&&
                        !existingBorrows.contains(entry.optString("session",""))){
                    String session=entry.optString("session","");
                    for(int p=0;p<legacy.length();p++){
                        if(used[p])continue;
                        JSONObject borrow=legacy.optJSONObject(p);
                        if(borrow==null||!session.equals(borrow.optString("session","")))continue;
                        if(isStaleLegacyBorrow(borrow,loanRev)){used[p]=true;continue;}
                        JSONObject migrated=legacyBorrow(record,borrow);
                        if(entry.has("at")){
                            long at=entry.optLong("at",0L);
                            migrated.put("at",at>1?at-1:at);
                        }
                        merged.put(migrated);
                        existingBorrows.add(session);
                        used[p]=true;break;
                    }
                }
                merged.put(entry);
            }
            for(int p=0;p<legacy.length();p++){
                if(used[p])continue;
                JSONObject borrow=legacy.optJSONObject(p);
                if(borrow==null)continue;
                if(isStaleLegacyBorrow(borrow,loanRev))continue;
                String session=borrow.optString("session","");
                if(existingBorrows.contains(session))continue;
                merged.put(legacyBorrow(record,borrow));
                existingBorrows.add(session);
            }
            long seq=0L;
            long expectedRev=loanRev;
            for(int i=0;i<merged.length();i++){
                JSONObject entry=merged.getJSONObject(i);
                String entryType=entry.optString("entry_type");
                entry.put("sequence",++seq);
                if(!entry.has("at"))entry.put("at",System.currentTimeMillis());
                if(!entry.has("session"))entry.put("session","");
                if(!entry.has("employee_code"))entry.put("employee_code","");
                // Rebase expected_revision continuously from loan_rev across the
                // entire merged queue so EXIT/HANDOVER/BORROW stays aligned with
                // Backend B2 (HANDOVER advances loan_rev by 2, others by 1).
                if("BORROW".equals(entryType)){
                    entry.put("expected_revision",expectedRev);
                    expectedRev+=1L;
                }else{
                    entry.remove("expected_revision");
                    expectedRev+="HANDOVER".equals(entryType)?2L:1L;
                }
            }
            record.put("v2_journal",merged).put("journal_seq",seq).put("pending",new JSONArray());
            if(!prefs(c).edit().putString(RECORD,record.toString()).commit())
                throw new IllegalStateException("Journal migration persist failed");
        }
        return record;
    }
    private static boolean isStaleLegacyBorrow(JSONObject borrow,long loanRev){
        // A borrow whose expected revision is already behind the acknowledged
        // loan revision was applied before; replaying it would desync the chain.
        return borrow.has("expected_revision")&&borrow.optLong("expected_revision",0L)<loanRev;
    }
    private static JSONObject legacyBorrow(JSONObject record,JSONObject borrow)throws Exception{
        JSONObject entry=new JSONObject(borrow.toString());
        String session=entry.optString("session",""),employee=entry.optString("employee_code","");
        long expected=entry.optLong("expected_revision",0L);
        entry.put("entry_type","BORROW");
        if(entry.optString("entry_id","").isEmpty())
            entry.put("entry_id",java.util.UUID.nameUUIDFromBytes(
                ("legacy-borrow:"+record.getString("device")+":"+session+":"+expected)
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8)).toString());
        if(!entry.has("at"))entry.put("at",System.currentTimeMillis());
        return entry.put("session",session).put("employee_code",employee)
            .put("expected_revision",expected);
    }
    private static OfflineSessionState state(JSONObject j) throws Exception {
        return new OfflineSessionState(j.getString("device"),j.getString("employee"),
                j.getString("challenge"),j.getString("session"),j.getInt("failures"),
                j.getLong("blocked"),j.getLong("elapsed"));
    }
    private static void save(Context c,JSONObject j,OfflineSessionState s) throws Exception {
        if(!s.active()||!s.session.equals(j.optString("employee_meta_session",""))){j.remove("employee_full_name");j.remove("employee_contractor");j.remove("employee_meta_session");}
        if(!s.active()){
            j.remove("shift_state");
        }else{
            JSONObject ss=j.optJSONObject("shift_state");
            if(ss!=null&&!s.session.equals(ss.optString("session",""))){j.remove("shift_state");}
        }
        j.put("device",s.deviceKey).put("employee",s.employee).put("challenge",s.challenge)
            .put("session",s.session).put("failures",s.failures)
            .put("blocked",s.blockedUntil).put("elapsed",s.lastElapsed);
        if(!prefs(c).edit().putString(RECORD,j.toString()).putBoolean("maintenance_lock",j.has("owner_maintenance")).commit())
            throw new IllegalStateException("Session state could not be persisted");
        OfflineSessionState prior=cached;boolean priorConflict=cachedConflict;
        cached=s;
        cachedApprovals=approvalSet(j);
        cachedPackageDeny=packageDenySet(j);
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
        long loanRev=initial.optLong("loan_rev",0L);
        long devPolicyRev=Math.max(0L,initial.optLong("device_policy_revision",0L));
        java.util.Set<String> deny=AppAccessDecision.parsePackageDeny(initial.optJSONArray("package_deny"));
        JSONArray policy=initial.getJSONArray("policy");
        if(revision<0||loanRev<0||!device.equals(initial.getString("device_key")))throw new IllegalArgumentException("Initial policy mismatch");
        java.util.Set<String> approved=ManagedApps.approved(device,policy,apps,deny);
        KeyStore ks=keyStore();
        try {
            ks.setEntry(ALIAS,new KeyStore.SecretKeyEntry(new SecretKeySpec(secret,"HmacSHA256")),
                    new KeyProtection.Builder(KeyProperties.PURPOSE_SIGN|KeyProperties.PURPOSE_VERIFY)
                        .setDigests(KeyProperties.DIGEST_SHA256).build());
            JSONObject record=new JSONObject();
            record.put("pending",new JSONArray()).put("policy",policy)
                .put("approved",new JSONArray(approved)).put("policy_rev",revision)
                .put("device_policy_revision",devPolicyRev).put("package_deny",new JSONArray(deny))
                .put("loan_rev",loanRev)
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
        if(value==null) {JSONObject j=read(c);value=state(j);cachedApprovals=approvalSet(j);cachedPackageDeny=packageDenySet(j);cachedConflict=j.optBoolean("conflict",false);cached=value;}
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
        cached=null;cachedApprovals=null;cachedPackageDeny=null;cachedConflict=false;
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
        if(reapprovalPending(c)||!id.matches("[a-f0-9-]{36}")||state(j).active()||j.getJSONArray("pending").length()!=0||journal(j).length()!=0||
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
        cached=null;cachedApprovals=null;cachedPackageDeny=null;cachedConflict=false;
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
        if(LauncherOperationalState.isDepartmentLentOut(c))throw new IllegalStateException("Thiết bị đang cho bộ phận khác mượn");
        JSONObject j=read(c);
        if(j.optBoolean("conflict")||j.has("return_ack")||j.has("discard_ack")||j.optLong("policy_rev",-1)<0)
            throw new IllegalStateException("Synchronization required");
        OfflineSessionState before=state(j);
        if(before.active())throw new IllegalStateException("Already borrowed");
        JSONArray queue=journal(j);
        if(queue.length()>=MAX_PENDING)throw new IllegalStateException("Pending events must be synchronized");
        String canonical=ManagedCredential.localEmployee(c,before.deviceKey,employee);
        if(canonical==null)throw new IllegalArgumentException("Employee not in local directory");
        OfflineSessionState after=new OfflineSessionState(before.deviceKey,canonical,"",
            "offline:"+OfflineUnlockCode.newChallenge(),0,0,SystemClock.elapsedRealtime());
        long expected=nextJournalRevision(j);
        // Chain A -> B -> C even while previous EXIT/borrow events are not yet
        // acknowledged: one monotonic queue keeps EXIT/BORROW order for the relay.
        appendBorrow(c,j,after.session,canonical,expected);
        j.remove("pending_closure_ack");j.remove("last_local_exit_session");
        j.put("shift_state",ShiftContract.ShiftState.pendingOffline(after.session).toJson());
        save(c,j,after);
        return after;
    }
    static synchronized OfflineSessionState request(Context c,String employee) throws Exception {
        if(RemoteApkInstall.removalInProgress(c))throw new IllegalStateException("APK removal in progress");
        if(LockController.gate(c))throw new IllegalStateException("PDA đang bị khóa");
        if(reapprovalPending(c)||maintenanceLocked(c))throw new IllegalStateException("Maintenance locked");
        if(LauncherOperationalState.isDepartmentLentOut(c))throw new IllegalStateException("Thiết bị đang cho bộ phận khác mượn");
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
        if(LauncherOperationalState.isDepartmentLentOut(c))throw new IllegalStateException("Thiết bị đang cho bộ phận khác mượn");
        JSONObject j=read(c);
        if(j.optBoolean("conflict")||j.has("return_ack")||j.optLong("policy_rev",-1)<0)throw new IllegalStateException("Synchronization required");
        OfflineSessionState before=state(j);
        if(!before.active()&&journal(j).length()>=MAX_PENDING)
            throw new IllegalStateException("Pending events must be synchronized");
        SecretKey key=(SecretKey)keyStore().getKey(ALIAS,null);
        if(key==null)throw new IllegalStateException("Missing device key");
        OfflineSessionState after=before.verify(key,response,SystemClock.elapsedRealtime());
        if(!before.active()&&after.active()) {
            long expected=nextJournalRevision(j);
            appendBorrow(c,j,after.session,after.employee,expected);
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
    private static java.util.Set<String> packageDenySet(JSONObject j) {
        return AppAccessDecision.parsePackageDeny(j.optJSONArray("package_deny"));
    }
    static java.util.Set<String> approved(Context c){
        try{current(c);return cachedApprovals==null?java.util.Collections.emptySet():cachedApprovals;}
        catch(Exception e){return java.util.Collections.emptySet();}
    }
    static java.util.Set<String> packageDeny(Context c){
        try{current(c);return cachedPackageDeny==null?java.util.Collections.emptySet():cachedPackageDeny;}
        catch(Exception e){return java.util.Collections.emptySet();}
    }
    static synchronized long devicePolicyRevision(Context c)throws Exception{
        return read(c).optLong("device_policy_revision",0L);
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
    static synchronized String queueLocalPolicy(Context c,String pkg,boolean allowed)throws Exception{
        if(reapprovalPending(c)||maintenanceLocked(c))throw new IllegalStateException("Maintenance locked");
        if(LauncherOperationalState.isDepartmentLentOut(c))throw new IllegalStateException("Thiết bị đang cho bộ phận khác mượn");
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
        if(expected==(allowed?1:0))return null;
        String eventId=java.util.UUID.randomUUID().toString();
        queue.put(new JSONObject().put("event_id",eventId).put("package_name",pkg)
            .put("cert_hash",cert).put("expected",expected).put("allowed",allowed));
        j.put("pending_policy",queue);
        j.put("approved",new JSONArray(ManagedApps.approved(j.getString("device"),policyWithLocal(j,j.getJSONArray("policy")),apps,packageDenySet(j))));
        save(c,j,state(j));
        return eventId;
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
        long prevDevRev=j.optLong("device_policy_revision",0L);
        long devRev=remote.has("device_policy_revision")?remote.optLong("device_policy_revision",prevDevRev):prevDevRev;
        if(devRev<prevDevRev)throw new IllegalStateException("Stale device policy");
        java.util.Set<String> deny=remote.has("package_deny")?AppAccessDecision.parsePackageDeny(remote.optJSONArray("package_deny")):packageDenySet(j);
        JSONArray policy=remote.optJSONArray("policy");
        if(revision<j.getLong("policy_rev")||(policy==null&&revision!=j.getLong("policy_rev")))
            throw new IllegalStateException("Missing policy revision");
        if(policy==null)policy=j.getJSONArray("policy");
        j.put("pending_policy",next).put("policy",policy).put("policy_rev",revision)
            .put("device_policy_revision",devRev).put("package_deny",new JSONArray(deny))
            .put("approved",new JSONArray(ManagedApps.approved(j.getString("device"),policyWithLocal(j,policy),apps,deny)));
        save(c,j,state(j));
        lastLocalPolicyOutcome = new LocalPolicyOutcomeEvent(
                j.getString("device"),
                event.optString("package_name",""),
                event.optString("event_id",""),
                conflict,
                LOCAL_POLICY_SEQ.incrementAndGet());
        LauncherUiDecisions.LocalPolicyOutcomeInbox.Entry out =
                new LauncherUiDecisions.LocalPolicyOutcomeInbox.Entry(
                        lastLocalPolicyOutcome.deviceKey,
                        lastLocalPolicyOutcome.packageName,
                        lastLocalPolicyOutcome.eventId,
                        lastLocalPolicyOutcome.conflict,
                        lastLocalPolicyOutcome.seq);
        localPolicyOutcomeInbox.record(out);
    }
    /** Re-evaluates local approved cache against the currently stored policy and installed apps.
     * Never changes revisions, pending queue, conflict flags, cert checks, or package_deny. */
    static synchronized boolean recomputeApprovedFromStoredPolicy(Context c,JSONArray apps)throws Exception{
        if(!enrolled(c)||revoked(c))return false;
        JSONObject j=read(c);
        java.util.Set<String> deny=packageDenySet(j);
        JSONArray effective=policyWithLocal(j,j.getJSONArray("policy"));
        java.util.Set<String> allowed=ManagedApps.approved(j.getString("device"),effective,apps,deny);
        if(allowed.equals(approvalSet(j)))return false;
        j.put("approved",new JSONArray(allowed));
        save(c,j,state(j));
        return true;
    }
    static synchronized void applyPolicy(Context c,JSONObject response,JSONArray apps)throws Exception{
        JSONObject j=read(c);long rev=response.getLong("policy_rev");
        if(rev<j.optLong("policy_rev",-1))throw new IllegalStateException("Stale policy");
        long prevDevRev=j.optLong("device_policy_revision",0L);
        long devRev=response.has("device_policy_revision")?response.optLong("device_policy_revision",prevDevRev):prevDevRev;
        if(devRev<prevDevRev)throw new IllegalStateException("Stale device policy");
        java.util.Set<String> prevDeny=packageDenySet(j);
        java.util.Set<String> deny=response.has("package_deny")?AppAccessDecision.parsePackageDeny(response.optJSONArray("package_deny")):prevDeny;
        JSONArray policy=response.optJSONArray("policy");
        if(policy==null){
            if(rev!=j.optLong("policy_rev",-1))throw new IllegalStateException("Missing policy");
            policy=j.getJSONArray("policy");
        }
        java.util.Set<String> allowed=ManagedApps.approved(j.getString("device"),policyWithLocal(j,policy),apps,deny);
        if(rev==j.optLong("policy_rev",-1)&&devRev==prevDevRev&&deny.equals(prevDeny)&&allowed.equals(approvalSet(j)))return;
        j.put("policy",policy).put("policy_rev",rev).put("device_policy_revision",devRev)
            .put("package_deny",new JSONArray(deny)).put("approved",new JSONArray(allowed));
        save(c,j,state(j));
    }
    static synchronized void markConflict(Context c)throws Exception{
        JSONObject j=read(c);j.put("conflict",true);save(c,j,state(j));
    }
    static synchronized void discardOfflineVerified(Context c,String session)throws Exception{
        JSONObject j=read(c);OfflineSessionState before=state(j);
        JSONArray queue=orderedJournal(j);
        if(!before.session.equals(session)||queue.length()!=1||
            !"BORROW".equals(queue.getJSONObject(0).optString("entry_type"))||
            !session.equals(queue.getJSONObject(0).optString("session")))
            throw new IllegalStateException("Conflict discard mismatch");
        j.put("pending",new JSONArray()).put("v2_journal",new JSONArray()).put("journal_seq",0L)
            .put("discard_ack",session).put("discarded_wait",true).put("conflict",true);
        save(c,j,OfflineSessionState.empty(before.deviceKey));
    }
    static synchronized void acknowledgeDiscard(Context c,String session)throws Exception{
        JSONObject j=read(c);
        if(!session.equals(j.optString("discard_ack")))throw new IllegalStateException("Conflict ACK mismatch");
        j.remove("discard_ack");save(c,j,state(j));
    }
    static final class ClosureAck {
        final long revision;
        final String session;
        ClosureAck(long revision, String session) {
            this.revision = revision;
            this.session = session;
        }
    }

    private static boolean hasJournalEntryForSession(JSONObject j, String session) throws Exception {
        if (session == null || session.isEmpty()) return false;
        JSONArray entries = orderedJournal(j);
        for (int i = 0; i < entries.length(); i++) {
            JSONObject e = entries.optJSONObject(i);
            if (e != null && session.equals(e.optString("session", ""))) return true;
        }
        return false;
    }

    private static boolean hasPendingBorrowForDifferentSession(JSONObject j, String closedSession) throws Exception {
        JSONArray entries = orderedJournal(j);
        for (int i = 0; i < entries.length(); i++) {
            JSONObject e = entries.optJSONObject(i);
            if (e != null && "BORROW".equals(e.optString("entry_type", ""))
                    && !closedSession.equals(e.optString("session", ""))) {
                return true;
            }
        }
        return false;
    }

    private static void pruneJournalForSession(JSONObject j, String closedSession) throws Exception {
        if (closedSession == null || closedSession.isEmpty()) return;
        JSONArray v2 = journal(j);
        JSONArray keptV2 = new JSONArray();
        for (int i = 0; i < v2.length(); i++) {
            JSONObject e = v2.optJSONObject(i);
            if (e == null || closedSession.equals(e.optString("session", ""))) continue;
            keptV2.put(e);
        }
        j.put("v2_journal", keptV2);
        JSONArray legacy = j.optJSONArray("pending");
        if (legacy != null && legacy.length() > 0) {
            JSONArray keptLegacy = new JSONArray();
            for (int i = 0; i < legacy.length(); i++) {
                JSONObject e = legacy.optJSONObject(i);
                if (e == null || closedSession.equals(e.optString("session", ""))) continue;
                keptLegacy.put(e);
            }
            j.put("pending", keptLegacy);
        }
    }

    /**
     * Pure authoritative server closure evaluator for B2 (server_immediate force-return).
     * Processes closure before stale borrow/journal replay while preserving conditional holds,
     * pending command results, security locks, and newer unrelated offline loans.
     */
    static boolean applyServerClosureToJournal(JSONObject j, JSONObject remote) throws Exception {
        if (j == null || remote == null || !remote.has("session_revision")) return false;
        if (V2Commands.hasConditionalRevocation(remote) || conditionalHolds(j).length() > 0) return false;
        JSONObject pendingResults = j.optJSONObject("v2_results");
        if (pendingResults != null && pendingResults.length() > 0) return false;

        long serverRev = remote.optLong("session_revision", -1L);
        if (serverRev <= 0L) return false;
        long localRev = j.optLong("session_revision", 0L);
        boolean hasSyncedRev = remote.has("session_synced_revision");
        long serverSyncedRev = remote.optLong("session_synced_revision", -1L);
        boolean deleted = remote.optBoolean("deleted", false);
        String serverSession = deleted ? "" : remote.optString("session", "").trim();
        String lastReturned = remote.optString("last_returned_session", "").trim();

        // 1. Reconcile any existing pending_closure_ack against the latest server snapshot.
        JSONObject existingAck = j.optJSONObject("pending_closure_ack");
        if (existingAck != null) {
            long ackRev = existingAck.optLong("revision", 0L);
            String ackSession = existingAck.optString("session", "");
            if (!serverSession.isEmpty()
                    || (hasSyncedRev && serverSyncedRev >= ackRev)
                    || (serverRev > ackRev && !ackSession.equals(lastReturned))) {
                j.remove("pending_closure_ack");
            }
        }

        // 2. Apply authoritative server closure if server is idle and reports a returned session.
        if (!serverSession.isEmpty() || lastReturned.isEmpty()) return false;
        if (hasSyncedRev && serverSyncedRev >= serverRev) {
            OfflineSessionState before = state(j);
            if (before.active() && lastReturned.equals(before.session) && serverRev >= localRev) {
                j.put("session_revision", Math.max(localRev, serverRev));
                if (remote.has("loan_rev")) {
                    j.put("loan_rev", Math.max(j.optLong("loan_rev", 0L), remote.optLong("loan_rev", 0L)));
                }
                pruneJournalForSession(j, lastReturned);
                clearSessionUiFields(j);
                writeStateToJson(j, OfflineSessionState.empty(before.deviceKey));
                j.remove("pending_closure_ack");
                return true;
            }
            return false;
        }

        OfflineSessionState before = state(j);
        boolean matchesActive = before.active() && lastReturned.equals(before.session);
        boolean matchesLocalExit = !before.active()
                && (lastReturned.equals(j.optString("last_local_exit_session", ""))
                || hasJournalEntryForSession(j, lastReturned));

        if (!matchesActive && !matchesLocalExit) {
            if (hasJournalEntryForSession(j, lastReturned) && serverRev >= localRev) {
                pruneJournalForSession(j, lastReturned);
                return true;
            }
            return false;
        }
        if (serverRev < localRev) return false;

        j.put("session_revision", Math.max(localRev, serverRev));
        if (remote.has("loan_rev")) {
            j.put("loan_rev", Math.max(j.optLong("loan_rev", 0L), remote.optLong("loan_rev", 0L)));
        }
        pruneJournalForSession(j, lastReturned);
        if (matchesActive) {
            clearSessionUiFields(j);
            writeStateToJson(j, OfflineSessionState.empty(before.deviceKey));
        } else {
            j.remove("return_ack");
            j.remove("discard_ack");
            j.remove("discarded_wait");
            j.put("conflict", false);
        }
        j.remove("last_local_exit_session");

        // Persist exact closure receipt only when locally idle with no newer offline borrow queued.
        if (!state(j).active() && !hasPendingBorrowForDifferentSession(j, lastReturned)) {
            j.put("pending_closure_ack", new JSONObject()
                    .put("revision", serverRev)
                    .put("session", lastReturned));
        }
        return true;
    }

    private static void writeStateToJson(JSONObject j, OfflineSessionState s) throws Exception {
        j.put("device", s.deviceKey).put("employee", s.employee).put("challenge", s.challenge)
                .put("session", s.session).put("failures", s.failures)
                .put("blocked", s.blockedUntil).put("elapsed", s.lastElapsed);
    }

    private static void clearSessionUiFields(JSONObject j) throws Exception {
        j.remove("return_ack");
        j.remove("discard_ack");
        j.remove("discarded_wait");
        j.put("conflict", false);
        j.remove("shift_state");
        j.remove("employee_full_name");
        j.remove("employee_contractor");
        j.remove("employee_meta_session");
        j.remove("exit_challenge");
        j.remove("exit_session");
        j.remove("exit_employee");
        j.remove("exit_failures");
        j.remove("exit_blocked_until");
    }

    static synchronized boolean applyServerClosure(Context c, JSONObject remote) throws Exception {
        if (remote == null || !enrolled(c)) return false;
        JSONObject j = read(c);
        String beforeJson = j.toString();
        boolean applied = applyServerClosureToJournal(j, remote);
        if (applied || !beforeJson.equals(j.toString())) {
            save(c, j, state(j));
        }
        return applied;
    }

    static synchronized ClosureAck pendingClosureAck(Context c) throws Exception {
        if (!enrolled(c)) return null;
        JSONObject j = read(c);
        OfflineSessionState s = state(j);
        if (s.active()) return null;
        if (journal(j).length() > 0) return null;
        JSONArray legacy = j.optJSONArray("pending");
        if (legacy != null && legacy.length() > 0) return null;
        JSONObject ack = j.optJSONObject("pending_closure_ack");
        if (ack == null) return null;
        long rev = ack.optLong("revision", 0L);
        String sess = ack.optString("session", "").trim();
        if (rev <= 0L || sess.isEmpty()) return null;
        if (rev != j.optLong("session_revision", 0L)) return null;
        return new ClosureAck(rev, sess);
    }

    static synchronized void reconcileClosureAckAfterSync(
            Context c, ClosureAck sent, JSONObject response) throws Exception {
        if (sent == null || response == null || !enrolled(c)) return;
        JSONObject j = read(c);
        JSONObject currentAck = j.optJSONObject("pending_closure_ack");
        if (currentAck == null) return;
        if (currentAck.optLong("revision", 0L) != sent.revision
                || !sent.session.equals(currentAck.optString("session", ""))) {
            return;
        }
        boolean hasSyncedRev = response.has("session_synced_revision");
        long syncedRev = response.optLong("session_synced_revision", -1L);
        String serverSession = response.optString("session", "").trim();
        if (!hasSyncedRev || syncedRev >= sent.revision || !serverSession.isEmpty()) {
            j.remove("pending_closure_ack");
            save(c, j, state(j));
        }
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
        JSONObject j=read(c);
        // Never advance/erase the local reconciliation state ahead of a
        // conditional REASSIGN_REVOKE_LOCK or RECALL_LOAN. Persisted holds also
        // protect the original session/revision while the relay defers the
        // command or a newer snapshot arrives first.
        if(V2Commands.hasConditionalRevocation(remote)||conditionalHolds(j).length()>0)return false;
        JSONObject pendingResults=j.optJSONObject("v2_results");
        if(pendingResults!=null&&pendingResults.length()>0)return false;
        long server=remote.optLong("session_revision",-1L);
        if(server<0)return false;
        if(server<=j.optLong("session_revision",0L))return false;
        OfflineSessionState before=state(j);
        boolean deleted=remote.optBoolean("deleted",false);
        boolean full=remote.has("session")||deleted;
        long loanRev=j.optLong("loan_rev",0L);
        if(remote.has("loan_rev"))loanRev=Math.max(loanRev,remote.optLong("loan_rev",0L));
        j.put("session_revision",server).put("loan_rev",loanRev);
        JSONArray pending=j.optJSONArray("pending");
        boolean staleWork=(pending!=null&&pending.length()>0)||journal(j).length()>0||j.has("return_ack")||
            j.has("discard_ack")||j.has("discarded_wait")||j.optBoolean("conflict");
        if(!full){
            // Even without a full session snapshot, a newer generation must never
            // replay pending offline work from the previous session.
            if(staleWork){
                j.put("pending",new JSONArray()).put("v2_journal",new JSONArray()).put("journal_seq",0L).put("conflict",false);
                j.remove("return_ack");j.remove("discard_ack");j.remove("discarded_wait");
                save(c,j,before);return true;
            }
            save(c,j,before);return true;
        }
        String serverSession=deleted?"":remote.optString("session","");
        if((before.active()&&!before.session.equals(serverSession))||deleted){
            j.put("pending",new JSONArray()).put("v2_journal",new JSONArray()).put("journal_seq",0L).put("conflict",false);
            j.remove("return_ack");j.remove("discard_ack");j.remove("discarded_wait");
            save(c,j,OfflineSessionState.empty(before.deviceKey));
            return true;
        }
        if(staleWork){
            j.put("pending",new JSONArray()).put("v2_journal",new JSONArray()).put("journal_seq",0L).put("conflict",false);
            j.remove("return_ack");j.remove("discard_ack");j.remove("discarded_wait");
        }
        save(c,j,before);
        return true;
    }
    static synchronized void applyServerCapabilities(Context c,JSONObject remote)throws Exception{
        if(remote==null||!enrolled(c))return;
        boolean shiftV1=remote.optBoolean("shift_v1",false);
        boolean permV1=remote.optBoolean("permission_report_v1",false);
        boolean noticeDispV1=remote.optBoolean("notice_display_v1",false);
        JSONObject j=read(c);
        boolean changed=j.optBoolean("cap_known",false)!=true
            ||j.optBoolean("cap_shift_v1",false)!=shiftV1
            ||j.optBoolean("cap_permission_report_v1",false)!=permV1
            ||j.optBoolean("cap_notice_display_v1",false)!=noticeDispV1;
        if(!changed)return;
        j.put("cap_known",true)
            .put("cap_shift_v1",shiftV1)
            .put("cap_permission_report_v1",permV1)
            .put("cap_notice_display_v1",noticeDispV1);
        save(c,j,state(j));
    }
    static boolean shiftV1Known(Context c){
        if(!enrolled(c))return false;
        try{return read(c).optBoolean("cap_known",false);}catch(Exception e){return false;}
    }
    static boolean shiftV1Supported(Context c){
        if(!enrolled(c))return false;
        try{return read(c).optBoolean("cap_shift_v1",false);}catch(Exception e){return false;}
    }
    static boolean permissionReportV1Supported(Context c){
        if(!enrolled(c))return false;
        try{return read(c).optBoolean("cap_permission_report_v1",false);}catch(Exception e){return false;}
    }
    static boolean noticeDisplayV1Supported(Context c){
        if(!enrolled(c))return false;
        try{return read(c).optBoolean("cap_notice_display_v1",false);}catch(Exception e){return false;}
    }
    static synchronized ShiftContract.ShiftState shiftState(Context c){
        if(!enrolled(c))return ShiftContract.ShiftState.empty();
        try{
            JSONObject j=read(c);
            OfflineSessionState s=state(j);
            if(!s.active())return ShiftContract.ShiftState.empty();
            ShiftContract.ShiftState st=ShiftContract.ShiftState.fromJson(j.optJSONObject("shift_state"));
            return s.session.equals(st.session)?st:ShiftContract.ShiftState.empty();
        }catch(Exception e){
            return ShiftContract.ShiftState.empty();
        }
    }
    static synchronized void applyShiftSnapshot(Context c,String expectedSession,JSONObject remote)throws Exception{
        if(remote==null||expectedSession==null||expectedSession.isEmpty()||!ShiftContract.ShiftState.hasShiftFields(remote))return;
        JSONObject j=read(c);
        OfflineSessionState s=state(j);
        if(!s.active()||!expectedSession.equals(s.session))return;
        ShiftContract.ShiftState prev=ShiftContract.ShiftState.fromJson(j.optJSONObject("shift_state"));
        ShiftContract.ShiftState next=ShiftContract.ShiftState.fromServer(expectedSession,remote);
        if(prev.sameSnapshot(next))return;
        j.put("shift_state",next.toJson());
        save(c,j,s);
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
        if(j.getJSONArray("pending").length()>0||journal(j).length()>0||j.has("discard_ack"))return;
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
        boolean hasShift=ShiftContract.ShiftState.hasShiftFields(remote);
        ShiftContract.ShiftState prevShift=ShiftContract.ShiftState.fromJson(j.optJSONObject("shift_state"));
        ShiftContract.ShiftState nextShift=(!session.isEmpty()&&hasShift)?ShiftContract.ShiftState.fromServer(session,remote):prevShift;
        boolean shiftChanged=!session.isEmpty()&&hasShift&&!prevShift.sameSnapshot(nextShift);
        boolean sameMeta=name.equals(j.optString("employee_full_name",""))&&ncc.equals(j.optString("employee_contractor",""));
        if(sameMeta&&!shiftChanged&&!discardedWait&&!j.optBoolean("conflict")&&revision==j.optLong("loan_rev",0)&&session.equals(before.session)&&(session.isEmpty()||employee.equals(before.employee)))return;
        j.put("employee_full_name",name).put("employee_contractor",ncc).put("employee_meta_session",session);
        if(session.isEmpty())j.remove("shift_state");
        else{
            j.remove("pending_closure_ack");j.remove("last_local_exit_session");
            if(hasShift)j.put("shift_state",nextShift.toJson());
        }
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
        JSONArray queue=orderedJournal(read(c)), result=new JSONArray();
        for(int i=0;i<queue.length();i++){
            JSONObject entry=queue.getJSONObject(i);
            if(!"BORROW".equals(entry.optString("entry_type")))continue;
            result.put(new JSONObject().put("session",entry.optString("session"))
                .put("employee_code",entry.optString("employee_code"))
                .put("expected_revision",entry.optLong("expected_revision",0L))
                .put("kind","OFFLINE_BORROW")
                .put("entry_id",entry.optString("entry_id"))
                .put("sequence",entry.optLong("sequence",0L)));
        }
        return result;
    }
    /** Next revision in the single offline chain A -> B -> C. Every queued
     * EXIT/BORROW advances loan_rev once; a HANDOVER advances it twice. */
    private static long nextJournalRevision(JSONObject j)throws Exception{
        long revision=j.optLong("loan_rev",0L);
        JSONArray queue=orderedJournal(j);
        for(int i=0;i<queue.length();i++){
            JSONObject event=queue.getJSONObject(i);
            String entryType=event.optString("entry_type");
            revision+="HANDOVER".equals(entryType)?2L:1L;
        }
        return revision;
    }
    private static long nextJournalSequence(JSONObject j){
        long seq=j.optLong("journal_seq",0L);
        JSONArray queue=journal(j);
        for(int i=0;i<queue.length();i++){
            JSONObject entry=queue.optJSONObject(i);
            if(entry!=null)seq=Math.max(seq,entry.optLong("sequence",0L));
        }
        return seq+1L;
    }
    private static void appendBorrow(Context c,JSONObject j,String session,String employee,long expected)throws Exception{
        long seq=nextJournalSequence(j);
        JSONArray queue=journal(j);
        JSONObject entry=new JSONObject().put("entry_id",java.util.UUID.randomUUID().toString())
            .put("entry_type","BORROW").put("sequence",seq)
            .put("session",session).put("employee_code",employee).put("expected_revision",expected);
        TrustedServerClock.stampEntry(c,entry);
        queue.put(entry);
        j.put("v2_journal",queue).put("journal_seq",seq);
    }
    static synchronized void acknowledgeVerified(Context c,String session,long revision) throws Exception {
        JSONObject j=read(c);
        JSONArray old=journal(j), next=new JSONArray();
        boolean matched=false;
        for(int i=0;i<old.length();i++) {
            JSONObject event=old.getJSONObject(i);
            if(!"BORROW".equals(event.optString("entry_type"))||!session.equals(event.optString("session"))) next.put(event);
            else {if(revision!=event.getLong("expected_revision")+1)throw new IllegalStateException("Offline revision mismatch");matched=true;}
        }
        if(!matched)throw new IllegalStateException("Missing pending session");
        j.put("v2_journal",next).put("loan_rev",revision).put("conflict",false);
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
    /** Chronological view of the single EXIT/BORROW/HANDOVER queue. */
    private static JSONArray orderedJournal(JSONObject j)throws Exception{
        JSONArray source=journal(j), ordered=new JSONArray();
        for(int i=0;i<source.length();i++){
            JSONObject entry=source.optJSONObject(i);if(entry==null)continue;
            long seq=entry.optLong("sequence",0L);int at=ordered.length();
            for(int p=0;p<ordered.length();p++){
                if(ordered.getJSONObject(p).optLong("sequence",0L)>seq){at=p;break;}
            }
            ordered.put(at,entry);
        }
        return ordered;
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
    /** Only the contiguous EXIT/HANDOVER prefix at the queue head is sent to
     * the journal endpoint; a BORROW in between must be applied first. */
    static synchronized JSONArray offlineJournal(Context c)throws Exception{
        JSONArray queue=orderedJournal(read(c)), out=new JSONArray();
        for(int i=0;i<queue.length()&&out.length()<100;i++){
            JSONObject entry=queue.getJSONObject(i);
            String entryType=entry.optString("entry_type");
            if(!"EXIT".equals(entryType)&&!"HANDOVER".equals(entryType))break;
            out.put(entry);
        }
        return out;
    }
    /** Head of the unified chronological offline queue, or null when clean. */
    static synchronized JSONObject offlineChainHead(Context c)throws Exception{
        JSONArray queue=orderedJournal(read(c));
        return queue.length()==0?null:new JSONObject(queue.getJSONObject(0).toString());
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
            .put("exit_employee",s.employee);
        save(c,j,s);
        return challenge;
    }
    /** Verify a 6-digit business/device TOTP (trusted time), purpose-bound REC4P
     *  (untrusted time), or an 8-digit EXE response via UnifiedOtpVerifier, then commit
     *  the EXIT journal entry and step/challenge replay digest atomically with clearing the loan. */
    static synchronized boolean confirmOfflineExit(Context c,String supplied)throws Exception{
        return confirmOfflineExitDetailed(c,supplied).valid;
    }
    /** Same atomic verification + commit as confirmOfflineExit, returning safe specific status/message. */
    static synchronized UnifiedOtpVerifier.Result confirmOfflineExitDetailed(Context c,String supplied)throws Exception{
        if(reapprovalPending(c)||maintenanceLocked(c)||LockController.gate(c)){
            return new UnifiedOtpVerifier.Result(false,UnifiedOtpVerifier.Status.LOCKED_OUT,"",-1L,"",
                "PDA đang bị khóa hoặc chờ duyệt lại, không thể thoát MNV.");
        }
        JSONObject j=read(c);
        if(j.optBoolean("conflict")||j.has("return_ack")){
            return new UnifiedOtpVerifier.Result(false,UnifiedOtpVerifier.Status.SESSION_CHANGED,"",-1L,"",
                "Phiên đang chờ đồng bộ với máy chủ. Vui lòng đồng bộ trước khi thoát.");
        }
        OfflineSessionState s=state(j);
        if(!s.active()){
            return new UnifiedOtpVerifier.Result(false,UnifiedOtpVerifier.Status.SESSION_CHANGED,"",-1L,"",
                "Phiên mượn máy đã kết thúc hoặc đã thay đổi.");
        }
        String challenge=j.optString("exit_challenge","");
        if(!challenge.matches("[0-9]{16}")||!s.session.equals(j.optString("exit_session",""))
            ||!s.employee.equals(j.optString("exit_employee",""))){
            return new UnifiedOtpVerifier.Result(false,UnifiedOtpVerifier.Status.CHALLENGE_EXPIRED,"",-1L,"",
                "Thử thách thoát máy đã hết hạn hoặc phiên đã thay đổi. Vui lòng mở lại.");
        }
        String code=supplied==null?"":supplied.trim();
        boolean challengeResponse=code.matches("[0-9]{8}");
        boolean clockUntrusted=UnifiedOtpVerifier.isClockUntrusted(c);
        UnifiedOtpVerifier.Result res=UnifiedOtpVerifier.verify(
            c,UnifiedOtpVerifier.Purpose.EXIT_SESSION,code,!challengeResponse&&clockUntrusted,
            s.session,s.employee,challenge);
        if(!res.valid)return res;
        JSONArray pendingJournal=journal(j);
        long seq=nextJournalSequence(j);
        JSONObject exitEntry=new JSONObject().put("entry_id",java.util.UUID.randomUUID().toString())
            .put("entry_type","EXIT").put("sequence",seq)
            .put("session",s.session).put("employee_code",s.employee)
            .put("otp_verified",true).put("auth_method","OTP");
        TrustedServerClock.stampEntry(c,exitEntry);
        pendingJournal.put(exitEntry);
        String usedKey=!res.replayDigest.isEmpty()?res.replayDigest
            :otpHash((challengeResponse?"EXE:"+challenge+":":"STEP:"+res.acceptedStep+":")+s.session);
        JSONArray used=usedOtps(j);used.put(usedKey);
        while(used.length()>MAX_USED_OTPS)used.remove(0);
        j.put("v2_journal",pendingJournal).put("journal_seq",seq).put("used_otps",used);
        j.put("last_local_exit_session",s.session);
        j.remove("shift_state");
        j.remove("exit_challenge");j.remove("exit_session");j.remove("exit_employee");
        j.remove("exit_failures");j.remove("exit_blocked_until");
        save(c,j,OfflineSessionState.empty(s.deviceKey));
        return res;
    }
    /** SECURITY/REASSIGN revocation: only clear the loan when the observed
     *  session and revision still match the command condition. Re-reads the
     *  durable state atomically at execution time, after the ACK round-trip. */
    static synchronized boolean revokeSessionIfMatches(Context c,String expectedSession,long expectedRevision)throws Exception{
        return revokeSessionIfMatches(c,null,expectedSession,expectedRevision,null);
    }
    /** Same atomic condition check, also persisting the command RESULT (and
     * releasing its conditional hold) in the same commit that clears the loan. */
    static synchronized boolean revokeSessionIfMatches(Context c,String commandId,String expectedSession,long expectedRevision,JSONObject result)throws Exception{
        JSONObject j=read(c);OfflineSessionState s=state(j);
        String observed=s.active()?s.session:"";
        String expected=expectedSession==null?"":expectedSession;
        if(!observed.equals(expected)||j.optLong("loan_rev",0L)!=expectedRevision)return false;
        if(commandId!=null&&!commandId.isEmpty()){
            if(result!=null){
                JSONObject results=j.optJSONObject("v2_results");
                if(results==null){results=new JSONObject();j.put("v2_results",results);}
                results.put(commandId,new JSONObject(result.toString()));
            }
            removeConditionalHold(j,commandId);
        }
        j.remove("return_ack");j.remove("discard_ack");j.remove("discarded_wait");
        j.remove("exit_challenge");j.remove("exit_session");j.remove("exit_employee");
        j.remove("exit_failures");j.remove("exit_blocked_until");
        save(c,j,OfflineSessionState.empty(s.deviceKey));
        return true;
    }
    private static JSONArray conditionalHolds(JSONObject j){
        JSONArray a=j.optJSONArray("conditional_holds");
        return a==null?new JSONArray():a;
    }
    private static void removeConditionalHold(JSONObject j,String commandId)throws Exception{
        if(commandId==null||commandId.isEmpty())return;
        JSONArray old=conditionalHolds(j), next=new JSONArray();
        for(int i=0;i<old.length();i++){
            JSONObject hold=old.optJSONObject(i);
            if(hold!=null&&!commandId.equals(hold.optString("command_id")))next.put(hold);
        }
        if(next.length()==old.length())return;
        if(next.length()==0)j.remove("conditional_holds");else j.put("conditional_holds",next);
    }
    /** Persist old-session expectations from conditional commands before any
     * snapshot revision is applied; survives a deferred command or lost RESULT. */
    static synchronized void noteConditionalCommands(Context c,JSONObject remote)throws Exception{
        if(remote==null)return;
        JSONArray commands=remote.optJSONArray("commands");if(commands==null)return;
        JSONObject j=read(c);JSONArray holds=conditionalHolds(j);boolean changed=false;
        for(int i=0;i<commands.length();i++){
            JSONObject command=commands.optJSONObject(i);
            if(command==null||!V2Commands.isConditionalRevocation(command))continue;
            String id=command.optString("command_id");if(id.isEmpty())continue;
            boolean exists=false;
            for(int h=0;h<holds.length();h++)
                if(id.equals(holds.optJSONObject(h)==null?"":holds.optJSONObject(h).optString("command_id"))){exists=true;break;}
            if(exists)continue;
            JSONObject observed=observedForCommand(command);
            holds.put(new JSONObject().put("command_id",id)
                .put("command_type",V2Commands.canonical(command.optString("command_type",command.optString("type",""))))
                .put("expected_session",observed.getString("session"))
                .put("expected_revision",observed.getLong("revision")));
            changed=true;
        }
        if(changed){j.put("conditional_holds",holds);save(c,j,state(j));}
    }
    private static JSONObject observedForCommand(JSONObject command)throws Exception{
        // The command itself owns the original condition; a hold must preserve
        // exactly that session/revision, not whatever the newer snapshot says.
        String session=command.optString("expected_loan_session_id",
            command.optString("current_loan_session_id",""));
        long revision=command.optLong("expected_revision",command.optLong("revision",0L));
        return new JSONObject().put("session",session).put("revision",revision);
    }
    static synchronized boolean conditionalHeld(Context c){
        if(!enrolled(c))return false;
        try{return conditionalHolds(read(c)).length()>0;}catch(Exception e){return true;}
    }
    static synchronized boolean hasPendingCommandResults(Context c){
        if(!enrolled(c))return false;
        try{
            JSONObject results=read(c).optJSONObject("v2_results");
            return results!=null&&results.length()>0;
        }catch(Exception e){return true;}
    }
    static boolean shouldReleaseConditionalHold(
            String commandId,
            java.util.Set<String> activeIds,
            boolean aligned,
            long localSessionRev,
            long remoteSessionRev,
            boolean hasPendingResult,
            boolean journalPending,
            boolean securityLocked
    ){
        if(activeIds.contains(commandId))return false;
        if(aligned)return true;
        return !journalPending&&!securityLocked&&!hasPendingResult&&remoteSessionRev>localSessionRev;
    }
    /** Drop holds whose command is gone once the snapshot agrees with local or
     *  server session_revision advanced past a superseded recall. */
    static synchronized void reconcileConditionalHolds(Context c,JSONObject remote)throws Exception{
        if(remote==null)return;
        JSONObject j=read(c);JSONArray holds=conditionalHolds(j);if(holds.length()==0)return;
        java.util.Set<String> activeIds=new java.util.HashSet<>();
        JSONArray commands=remote.optJSONArray("commands");
        if(commands!=null)for(int i=0;i<commands.length();i++){
            JSONObject command=commands.optJSONObject(i);
            if(command!=null&&!command.optString("command_id").isEmpty())activeIds.add(command.optString("command_id"));
        }
        OfflineSessionState s=state(j);
        String localSession=s.active()?s.session:"";
        boolean aligned=remote.has("session")&&localSession.equals(remote.optString("session",""))
            &&remote.has("loan_rev")&&j.optLong("loan_rev",0L)==remote.optLong("loan_rev",-1L);
        long localSessionRev=j.optLong("session_revision",0L);
        long remoteSessionRev=remote.optLong("session_revision",-1L);
        JSONObject pendingResults=j.optJSONObject("v2_results");
        JSONArray pendingBorrows=j.optJSONArray("pending");
        boolean journalPending=journal(j).length()>0||(pendingBorrows!=null&&pendingBorrows.length()>0);
        boolean securityLocked=LockController.securityLocked(c)||V2Commands.hasCommand(remote,"SECURITY_LOCK");
        JSONArray next=new JSONArray();boolean changed=false;
        for(int i=0;i<holds.length();i++){
            JSONObject hold=holds.getJSONObject(i);
            String id=hold.optString("command_id");
            boolean hasPendingResult=pendingResults!=null&&pendingResults.has(id);
            if(!shouldReleaseConditionalHold(id,activeIds,aligned,localSessionRev,remoteSessionRev,hasPendingResult,journalPending,securityLocked)){
                next.put(hold);continue;
            }
            changed=true;
        }
        if(changed){
            if(next.length()==0)j.remove("conditional_holds");else j.put("conditional_holds",next);
            save(c,j,state(j));
        }
    }
    /** All durable pending RESULT payloads keyed by command_id (for lost-response recovery). */
    static synchronized java.util.Map<String,JSONObject> pendingCommandResults(Context c)throws Exception{
        java.util.Map<String,JSONObject> out=new java.util.LinkedHashMap<>();
        if(!enrolled(c))return out;
        JSONObject results=read(c).optJSONObject("v2_results");
        if(results==null)return out;
        java.util.Iterator<String> keys=results.keys();
        while(keys.hasNext()){
            String id=keys.next();
            JSONObject stored=results.optJSONObject(id);
            if(stored!=null)out.put(id,new JSONObject(stored.toString()));
        }
        return out;
    }
    /** Durable RESULT for idempotent recovery when the RESULT packet is lost. */
    static synchronized JSONObject commandResult(Context c,String commandId)throws Exception{
        if(commandId==null||commandId.isEmpty())return null;
        JSONObject results=read(c).optJSONObject("v2_results");
        JSONObject stored=results==null?null:results.optJSONObject(commandId);
        return stored==null?null:new JSONObject(stored.toString());
    }
    static synchronized void clearCommandResult(Context c,String commandId)throws Exception{
        if(commandId==null||commandId.isEmpty())return;
        JSONObject j=read(c);JSONObject results=j.optJSONObject("v2_results");
        if(results==null||!results.has(commandId))return;
        results.remove(commandId);
        if(results.length()==0)j.remove("v2_results");else j.put("v2_results",results);
        save(c,j,state(j));
    }
    /** Durable tombstone set preventing replay of already-settled commands. */
    static synchronized boolean isCommandTombstoned(Context c,String commandId)throws Exception{
        if(commandId==null||commandId.isEmpty())return false;
        return contains(read(c).optJSONArray("v2_command_tombstones"),commandId);
    }
    static synchronized void recordCommandTombstone(Context c,String commandId)throws Exception{
        if(commandId==null||commandId.isEmpty())return;
        JSONObject j=read(c);
        JSONArray tombstones=j.optJSONArray("v2_command_tombstones");
        if(tombstones==null)tombstones=new JSONArray();
        boolean changed=false;
        if(!contains(tombstones,commandId)){
            tombstones.put(commandId);
            while(tombstones.length()>MAX_COMMAND_TOMBSTONES)tombstones.remove(0);
            j.put("v2_command_tombstones",tombstones);
            changed=true;
        }
        JSONObject results=j.optJSONObject("v2_results");
        if(results!=null&&results.has(commandId)){
            results.remove(commandId);
            if(results.length()==0)j.remove("v2_results");else j.put("v2_results",results);
            changed=true;
        }
        if(changed)save(c,j,state(j));
    }

}
