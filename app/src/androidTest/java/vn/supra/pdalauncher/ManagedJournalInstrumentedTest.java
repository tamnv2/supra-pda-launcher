package vn.supra.pdalauncher;

import android.content.Context;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.util.Arrays;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class ManagedJournalInstrumentedTest {
    private static JSONObject remote(String device,String session,long revision,boolean returning)throws Exception{
        return new JSONObject().put("device_key",device).put("session",session)
            .put("employee_code",session.isEmpty()?"":"NV001").put("loan_rev",revision)
            .put("return_pending",returning).put("policy_rev",0).put("policy",new JSONArray());
    }
    @Test public void encryptedEnrollmentOfflineLoanReturnAndConflict()throws Exception{
        Context c=InstrumentationRegistry.getInstrumentation().getTargetContext();
        String device="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",token="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        Prefs.markRegistrySuccess(c,device,"synthetic",1,1L);
        assertFalse(OfflineSessionJournal.enrolled(c));
        ManagedCredential.store(c,device,token);
        assertEquals(token,ManagedCredential.load(c,device));
        try{ManagedCredential.load(c,"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");fail("wrong device accepted");}catch(IllegalStateException expected){}
        byte[] key=new byte[32];Arrays.fill(key,(byte)7);
        OfflineSessionJournal.provisionVerified(c,device,key.clone(),remote(device,"",0,false),new JSONArray());
        assertTrue(OfflineSessionJournal.enrolled(c));
        assertFalse(ManagedAccess.sessionAllows(c));
        OfflineSessionState request=OfflineSessionJournal.request(c,"NV001");
        String otp=OfflineUnlockCode.response(key,device,request.challenge,"NV001");
        OfflineSessionState borrowed=OfflineSessionJournal.verify(c,otp);
        assertTrue(borrowed.active());assertTrue(ManagedAccess.sessionAllows(c));
        TimedLock.accept(c,new JSONObject().put("revision",1).put("remaining_ms",60000));
        assertTrue(TimedLock.active(c));assertFalse(ManagedAccess.sessionAllows(c));assertTrue(OfflineSessionJournal.active(c));
        TimedLock.accept(c,new JSONObject().put("revision",0).put("remaining_ms",0));
        assertTrue("stale unlock rejected",TimedLock.active(c));
        TimedLock.accept(c,new JSONObject().put("revision",2).put("remaining_ms",0));
        assertFalse(TimedLock.active(c));assertTrue(ManagedAccess.sessionAllows(c));assertEquals(borrowed.session,OfflineSessionJournal.current(c).session);
        TimedLock.accept(c,new JSONObject().put("revision",3).put("remaining_ms",40));
        android.os.SystemClock.sleep(80);
        assertFalse("lease expires without a network request",TimedLock.active(c));assertTrue(ManagedAccess.sessionAllows(c));
        byte[] adminKey=new byte[32];Arrays.fill(adminKey,(byte)7);
        AdminOtp.observe(c,new JSONObject().put("fleet_version",1).put("fleet_secret",ManagedApps.hex(adminKey)).put("server_now_ms",System.currentTimeMillis()));
        String shortChallenge=AdminOtp.challenge(c);assertTrue(shortChallenge.matches("[0-9]{4}"));assertEquals(shortChallenge,AdminOtp.challenge(c));
        javax.crypto.Mac mac=javax.crypto.Mac.getInstance("HmacSHA256");mac.init(new javax.crypto.spec.SecretKeySpec(adminKey,"HmacSHA256"));
        byte[] digest=mac.doFinal(("SUPRA-PDA-ADMIN-RECOVERY-V2\n"+device+"\n"+shortChallenge).getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        long n=0;for(int ix=0;ix<8;ix++)n=(n*256+(digest[ix]&255))%1_000_000L;
        String response=String.format(java.util.Locale.ROOT,"%06d",n);
        TimedLock.accept(c,new JSONObject().put("revision",4).put("remaining_ms",60000));
        assertFalse("wrong lease cannot consume OTP",TimedLock.unlockWithOtp(c,3,response,true));
        assertTrue("local recovery clears current lease",TimedLock.unlockWithOtp(c,4,response,true));
        assertFalse(TimedLock.active(c));assertEquals(borrowed.session,OfflineSessionJournal.current(c).session);
        TimedLock.accept(c,new JSONObject().put("revision",4).put("remaining_ms",60000));
        assertFalse("same lease cannot relock",TimedLock.active(c));
        TimedLock.accept(c,new JSONObject().put("revision",5).put("remaining_ms",60000));
        assertTrue("new lease is accepted",TimedLock.active(c));
        assertFalse("recovery replay rejected",TimedLock.unlockWithOtp(c,5,response,true));
        TimedLock.accept(c,new JSONObject().put("revision",6).put("remaining_ms",0));
        assertNotEquals(shortChallenge,AdminOtp.challenge(c));
        String maintenanceId="11111111-1111-4111-8111-111111111111";
        try{OfflineSessionJournal.prepareMaintenance(c,maintenanceId);fail("active loan allowed maintenance");}catch(IllegalStateException expected){}
        assertFalse(OfflineSessionJournal.maintenanceLocked(c));
        assertEquals(0L,OfflineSessionJournal.pending(c).getJSONObject(0).getLong("expected_revision"));
        try{OfflineSessionJournal.acknowledgeVerified(c,borrowed.session,2);fail("wrong revision");}catch(IllegalStateException expected){}
        OfflineSessionJournal.acknowledgeVerified(c,borrowed.session,1);
        OfflineSessionJournal.applyServerSession(c,remote(device,borrowed.session,1,true));
        assertFalse(OfflineSessionJournal.active(c));assertTrue(OfflineSessionJournal.syncState(c).has("return_ack"));
        OfflineSessionJournal.acknowledgeReturn(c,borrowed.session,2);
        assertFalse(OfflineSessionJournal.active(c));assertEquals(2L,OfflineSessionJournal.syncState(c).getLong("loan_rev"));
        OfflineSessionState second=OfflineSessionJournal.request(c,"NV001");
        OfflineSessionState next=OfflineSessionJournal.verify(c,OfflineUnlockCode.response(key,device,second.challenge,"NV001"));
        OfflineSessionJournal.markConflict(c);assertFalse(OfflineSessionJournal.active(c));
        OfflineSessionJournal.discardOfflineVerified(c,next.session);
        assertEquals(next.session,OfflineSessionJournal.syncState(c).getString("discard_ack"));
        assertFalse(OfflineSessionJournal.active(c));
        OfflineSessionJournal.acknowledgeDiscard(c,next.session);
        OfflineSessionJournal.applyServerSession(c,remote(device,"",2,false));
        assertFalse(OfflineSessionJournal.syncState(c).optBoolean("conflict"));
        assertFalse(OfflineSessionJournal.active(c));assertEquals(0,OfflineSessionJournal.pending(c).length());
        OfflineSessionJournal.prepareMaintenance(c,maintenanceId);
        assertTrue(OfflineSessionJournal.maintenanceLocked(c));
        assertFalse(ManagedAccess.sessionAllows(c));
        try{OfflineSessionJournal.request(c,"NV001");fail("maintenance allows offline challenge");}catch(IllegalStateException expected){}
        try{OfflineSessionJournal.borrowLocal(c,"NV001");fail("maintenance allows offline borrow");}catch(IllegalStateException expected){}
        OfflineSessionJournal.cancelPreparedMaintenance(c,maintenanceId);
        assertFalse(OfflineSessionJournal.maintenanceLocked(c));
        assertFalse("LAB must not authorize live maintenance",OwnerMaintenance.eligible(c));
    }
}
