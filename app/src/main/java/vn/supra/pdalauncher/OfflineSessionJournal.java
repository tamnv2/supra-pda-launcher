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
    private static final String ALIAS = "supra_pda_manager_hmac_v1";
    private static final String RECORD = "state";
    private static final int MAX_PENDING = 100;
    private static volatile OfflineSessionState cached;
    private static volatile java.util.Set<String> cachedApprovals;
    private static volatile boolean cachedConflict;
    private OfflineSessionJournal() {}

    static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences(PREF, Context.MODE_PRIVATE);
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
        j.put("device",s.deviceKey).put("employee",s.employee).put("challenge",s.challenge)
            .put("session",s.session).put("failures",s.failures)
            .put("blocked",s.blockedUntil).put("elapsed",s.lastElapsed);
        if(!prefs(c).edit().putString(RECORD,j.toString()).commit())
            throw new IllegalStateException("Session state could not be persisted");
        cached=s;
        cachedApprovals=approvalSet(j);
        cachedConflict=j.optBoolean("conflict",false);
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
                .put("approved",new JSONArray(approved)).put("policy_rev",revision).put("loan_rev",0);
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
    /** Employee code identifies a borrower, not an administrator. Offline
     * admission is provisional and reconciled against the central limit later. */
    static synchronized OfflineSessionState borrowLocal(Context c,String employee) throws Exception {
        JSONObject j=read(c);
        if(j.optBoolean("conflict")||j.has("return_ack")||j.has("discard_ack")||j.optLong("policy_rev",-1)<0)
            throw new IllegalStateException("Synchronization required");
        OfflineSessionState before=state(j);
        if(before.active())throw new IllegalStateException("Already borrowed");
        JSONArray pending=j.getJSONArray("pending");
        if(pending.length()!=0)throw new IllegalStateException("Pending events must be synchronized");
        String canonical=ManagedCredential.localEmployee(c,before.deviceKey,employee);
        if(canonical==null)throw new IllegalArgumentException("Employee not in local directory");
        OfflineSessionState after=new OfflineSessionState(before.deviceKey,canonical,"",
            "offline:"+OfflineUnlockCode.newChallenge(),0,0,SystemClock.elapsedRealtime());
        pending.put(new JSONObject().put("session",after.session).put("employee_code",canonical)
            .put("expected_revision",j.getLong("loan_rev")).put("kind","OFFLINE_BORROW"));
        save(c,j,after);
        return after;
    }
    static synchronized OfflineSessionState request(Context c,String employee) throws Exception {
        JSONObject j=read(c);
        if(j.optBoolean("conflict")||j.has("return_ack")||j.optLong("policy_rev",-1)<0)throw new IllegalStateException("Synchronization required");
        OfflineSessionState s=state(j).request(employee,SystemClock.elapsedRealtime());
        save(c,j,s);
        return s;
    }
    static synchronized OfflineSessionState verify(Context c,String response) throws Exception {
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
            pending.put(new JSONObject().put("session",after.session)
                .put("employee_code",after.employee).put("expected_revision",j.getLong("loan_rev")).put("kind","OFFLINE_BORROW"));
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
    static synchronized void applyPolicy(Context c,JSONObject response,JSONArray apps)throws Exception{
        JSONObject j=read(c);long rev=response.getLong("policy_rev");
        if(rev<j.optLong("policy_rev",-1))throw new IllegalStateException("Stale policy");
        JSONArray policy=response.optJSONArray("policy");
        if(policy==null){
            if(rev!=j.optLong("policy_rev",-1))throw new IllegalStateException("Missing policy");
            policy=j.getJSONArray("policy");
        }
        java.util.Set<String> allowed=ManagedApps.approved(j.getString("device"),policy,apps);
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
    static synchronized void applyServerSession(Context c,JSONObject remote)throws Exception{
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
        if(j.optBoolean("discarded_wait")){
            if(!session.isEmpty()){j.put("conflict",true);save(c,j,before);return;}
            j.remove("discarded_wait");
        }
        if(before.active()&&!before.session.equals(session)){
            j.put("conflict",true);save(c,j,before);return;
        }
        if(!session.isEmpty()&&!employee.matches("[A-Za-z0-9_-]{1,64}"))
            throw new IllegalStateException("Invalid server employee");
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
}
