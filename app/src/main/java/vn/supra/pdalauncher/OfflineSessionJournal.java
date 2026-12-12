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
    private OfflineSessionJournal() {}

    private static SharedPreferences prefs(Context c) {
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
    }

    // Enrollment is intentionally not exposed until the relay verifies device
    // identity and administrator authorization. Existing sessions cannot be
    // overwritten by re-enrollment.
    static synchronized void provisionVerified(Context c,String device,byte[] secret) throws Exception {
        if(!device.equals(Prefs.getRegistryDeviceKey(c)) || secret==null || secret.length!=32)
            throw new IllegalArgumentException("Enrollment mismatch");
        if(prefs(c).contains(RECORD))throw new IllegalStateException("Already enrolled");
        KeyStore ks=keyStore();
        try {
            ks.setEntry(ALIAS,new KeyStore.SecretKeyEntry(new SecretKeySpec(secret,"HmacSHA256")),
                    new KeyProtection.Builder(KeyProperties.PURPOSE_SIGN|KeyProperties.PURPOSE_VERIFY)
                        .setDigests(KeyProperties.DIGEST_SHA256).build());
            JSONObject record=new JSONObject();
            record.put("pending",new JSONArray());
            save(c,record,OfflineSessionState.empty(device));
        } catch(Exception failure) {
            try { ks.deleteEntry(ALIAS); } catch(Exception cleanup) {failure.addSuppressed(cleanup);}
            throw failure;
        } finally {java.util.Arrays.fill(secret,(byte)0);}
    }
    static boolean enrolled(Context c) { return prefs(c).contains(RECORD); }

    static synchronized OfflineSessionState current(Context c) throws Exception {
        OfflineSessionState value=cached;
        if(value==null) {value=state(read(c));cached=value;}
        if(!value.deviceKey.equals(Prefs.getRegistryDeviceKey(c)))
            throw new IllegalStateException("Device identity changed");
        return value;
    }
    static boolean active(Context c) {
        if(!enrolled(c))return false;
        try {return current(c).active();} catch(Exception e){return false;}
    }
    static synchronized OfflineSessionState request(Context c,String employee) throws Exception {
        JSONObject j=read(c);
        OfflineSessionState s=state(j).request(employee,SystemClock.elapsedRealtime());
        save(c,j,s);
        return s;
    }
    static synchronized OfflineSessionState verify(Context c,String response) throws Exception {
        JSONObject j=read(c);
        OfflineSessionState before=state(j);
        JSONArray pending=j.getJSONArray("pending");
        if(!before.active()&&pending.length()>=MAX_PENDING)
            throw new IllegalStateException("Pending events must be synchronized");
        SecretKey key=(SecretKey)keyStore().getKey(ALIAS,null);
        if(key==null)throw new IllegalStateException("Missing device key");
        OfflineSessionState after=before.verify(key,response,SystemClock.elapsedRealtime());
        if(!before.active()&&after.active()) {
            pending.put(new JSONObject().put("session",after.session)
                .put("employee_code",after.employee).put("kind","OFFLINE_BORROW"));
        }
        // One synchronous commit consumes challenge and creates event/session.
        save(c,j,after);
        return after;
    }
    static synchronized JSONArray pending(Context c) throws Exception {
        return new JSONArray(read(c).getJSONArray("pending").toString());
    }
    static synchronized void acknowledgeVerified(Context c,String session) throws Exception {
        JSONObject j=read(c);
        JSONArray old=j.getJSONArray("pending"), next=new JSONArray();
        for(int i=0;i<old.length();i++) {
            JSONObject event=old.getJSONObject(i);
            if(!session.equals(event.getString("session"))) next.put(event);
        }
        j.put("pending",next);
        save(c,j,state(j));
    }
    static synchronized void returnVerified(Context c,String session) throws Exception {
        JSONObject j=read(c);
        save(c,j,state(j).returned(session,SystemClock.elapsedRealtime()));
    }
}
