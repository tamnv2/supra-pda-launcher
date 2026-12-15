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
        OfflineSessionJournal.prepareMaintenance(c,maintenanceId,true);
        assertTrue(OfflineSessionJournal.maintenance(c).optBoolean("repair_v2"));
        try{OfflineSessionJournal.prepareMaintenance(c,maintenanceId,false);fail("repair mode changed");}catch(IllegalStateException expected){}
        try{OfflineSessionJournal.resetRetiredJournalForSetup(c);fail("unexecuted repair reset");}catch(IllegalStateException expected){}
        OfflineSessionJournal.cancelPreparedMaintenance(c,maintenanceId);
        assertFalse(OfflineSessionJournal.maintenanceLocked(c));
        assertFalse("LAB must not authorize live maintenance",OwnerMaintenance.eligible(c));
        // Exercise actual Android package inspection, the idle fence, and durable receipt retry
        // against the same wire manifest used by Manager and the relay (no production calls).
        android.content.pm.PackageInfo installed=c.getPackageManager().getPackageInfo("vn.supra.pkgstatefixture",
            android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES|android.content.pm.PackageManager.GET_SIGNATURES);
        java.io.File apk=new java.io.File(installed.applicationInfo.sourceDir);
        String id="12345678-1234-4321-abcd-123456789012";
        String cert=ManagedApps.cert(installed);
        JSONObject manifest=new JSONObject().put("job_id",id).put("package_name",installed.packageName)
            .put("version_code",installed.getLongVersionCode()).put("byte_size",apk.length()).put("sha256",RemoteApkInstall.fileHash(apk))
            .put("cert_hash",cert).put("chunk_bytes",98304).put("chunk_count",(apk.length()+98303)/98304)
            .put("remaining_ms",60000).put("expires_at",System.currentTimeMillis()+60000).put("status","pending");
        JSONObject wire=remote(device,"",2,false).put("server_now_ms",System.currentTimeMillis()).put("apk_jobs",new JSONArray().put(manifest));
        java.util.concurrent.atomic.AtomicInteger receipts=new java.util.concurrent.atomic.AtomicInteger();
        RemoteApkInstall.Transport transport=(op,body)->{
            assertEquals("apk-result",op);assertEquals(id,body.getString("job_id"));assertEquals("skipped",body.getString("status"));
            assertEquals(cert,body.getString("installed_cert"));assertEquals(installed.getLongVersionCode(),body.getLong("installed_version"));
            if(receipts.incrementAndGet()==1)throw new java.io.IOException("synthetic lost response");
            return new JSONObject().put("status","skipped");
        };
        TimedLock.accept(c,new JSONObject().put("revision",7).put("remaining_ms",60000));
        RemoteApkInstall.run(c,wire,transport);
        assertEquals("locked PDA must not acknowledge install",0,receipts.get());
        TimedLock.accept(c,new JSONObject().put("revision",8).put("remaining_ms",0));
        try{RemoteApkInstall.run(c,wire,transport);fail("lost receipt must be retried");}catch(java.io.IOException expected){}
        assertEquals(1,receipts.get());
        RemoteApkInstall.run(c,wire,transport);assertEquals(2,receipts.get());
        wire.put("apk_jobs",new JSONArray());
        RemoteApkInstall.run(c,wire,transport);assertEquals("receipt not repeated after ack",2,receipts.get());
        JSONObject remove=new JSONObject(manifest.toString()).put("action","REMOVE").put("package_name","vn.supra.synthetic.absent").put("job_id","87654321-4321-4321-abcd-123456789012").put("byte_size",0).put("chunk_count",0).put("sha256","0000000000000000000000000000000000000000000000000000000000000000");
        RemoteApkInstall.validateManifest(remove,c.getPackageName());
        assertTrue(RemoteApkInstall.protectedRemovalName("com.android.settings",c.getPackageName()));
        assertTrue(RemoteApkInstall.protectedRemovalName("com.newland.scanner",c.getPackageName()));
        assertFalse(RemoteApkInstall.protectedRemovalName("vn.supra.synthetic.absent",c.getPackageName()));
        wire.put("apk_jobs",new JSONArray().put(remove));
        RemoteApkInstall.run(c,wire,(op,body)->{assertEquals("apk-result",op);assertEquals("removed",body.getString("status"));assertTrue(body.getBoolean("absent_verified"));return new JSONObject().put("status","removed");});
        assertTrue(RemoteApkInstall.idleForDeletion(c));
        assertTrue(ManagedApps.reportReusable(299999,4,4));assertFalse(ManagedApps.reportReusable(300000,4,4));assertFalse(ManagedApps.reportReusable(1,4,5));
        // The deletion ACK must be bound to an idle, durable reapproval gate.
        long deletionRevision=91;
        JSONObject freshBackend=remote(device,"",2,false);
        if("true".equals(InstrumentationRegistry.getArguments().getString("relay_contract_required"))){
            JSONObject contract;
            try(java.io.InputStream in=InstrumentationRegistry.getInstrumentation().getContext().getAssets().open("pda-relay-contract.json");java.io.ByteArrayOutputStream out=new java.io.ByteArrayOutputStream()){
                byte[] buf=new byte[4096];int bytesRead;while((bytesRead=in.read(buf))!=-1){out.write(buf,0,bytesRead);}
                contract=new JSONObject(new String(out.toByteArray(),java.nio.charset.StandardCharsets.UTF_8));
            }
            assertEquals("e290e885081395a85d2715c8dce051ebfb8ce729",contract.getString("backend_sha"));
            JSONObject pending=contract.getJSONObject("pending"),receipt=contract.getJSONObject("receipt");
            assertTrue(pending.getBoolean("delete_pending"));assertTrue(pending.getBoolean("reapproval_pending"));
            assertTrue(receipt.getBoolean("deleted"));assertEquals(device,receipt.getString("device_key"));
            deletionRevision=pending.getLong("reapproval_revision");
            assertEquals(deletionRevision,receipt.getLong("delete_revision"));
            freshBackend=contract.getJSONObject("fresh");
            assertEquals(device,freshBackend.getString("device_key"));assertEquals(2L,freshBackend.getLong("loan_rev"));
        }
        OfflineSessionState challenge=OfflineSessionJournal.request(c,"NV001");
        OfflineSessionJournal.setReapproval(c,deletionRevision);
        assertTrue(OfflineSessionJournal.reapprovalLocalIdle(c));
        assertFalse(ManagedAccess.sessionAllows(c));
        try{OfflineSessionJournal.verify(c,OfflineUnlockCode.response(key,device,challenge.challenge,"NV001"));fail("old challenge bypassed deletion gate");}catch(IllegalStateException expected){}
        try{OfflineSessionJournal.request(c,"NV001");fail("new challenge bypassed deletion gate");}catch(IllegalStateException expected){}
        try{OfflineSessionJournal.queueLocalPolicy(c,"vn.supra.pkgstatefixture",true);fail("policy edit bypassed deletion gate");}catch(IllegalStateException expected){}
        try{OfflineSessionJournal.prepareMaintenance(c,maintenanceId);fail("maintenance bypassed deletion gate");}catch(IllegalStateException expected){}
        try{OfflineSessionJournal.beginDeletionReset(c,deletionRevision-1);fail("wrong deletion receipt accepted");}catch(IllegalStateException expected){}
        assertEquals(0L,OfflineSessionJournal.deletionResetRevision(c));
        OfflineSessionJournal.beginDeletionReset(c,deletionRevision);
        assertEquals(deletionRevision,OfflineSessionJournal.deletionResetRevision(c));
        ManagedCredential.clearForDeletion(c);AdminOtp.clearForDeletion(c);
        Prefs.resetRegistryForDeletion(c);
        // Simulate idempotent cleanup after interruption, before journal reset.
        ManagedCredential.clearForDeletion(c);AdminOtp.clearForDeletion(c);
        assertEquals(deletionRevision,OfflineSessionJournal.deletionResetRevision(c));
        OfflineSessionJournal.finishDeletionReset(c);
        assertFalse(OfflineSessionJournal.enrolled(c));
        assertTrue(OfflineSessionJournal.reapprovalPending(c));
        assertFalse(ManagedAccess.sessionAllows(c));
        assertFalse(AdminOtp.available(c));assertFalse(Prefs.isRegistryRegistered(c));
        try{ManagedCredential.load(c,device);fail("revoked credential survived");}catch(Exception expected){}
        // Only a new credential and authenticated enrollment can unlock the gate.
        String newToken="dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        Prefs.markRegistrySuccess(c,device,"synthetic-new",1,2L);
        ManagedCredential.store(c,device,newToken);
        assertEquals(newToken,ManagedCredential.load(c,device));
        OfflineSessionJournal.provisionVerified(c,device,key.clone(),freshBackend,new JSONArray());
        OfflineSessionJournal.applyServerSession(c,freshBackend);
        assertEquals(2L,OfflineSessionJournal.syncState(c).getLong("loan_rev"));
        assertFalse(ManagedAccess.sessionAllows(c));
        OfflineSessionJournal.setReapproval(c,0);
        OfflineSessionState fresh=OfflineSessionJournal.request(c,"NV001");
        OfflineSessionJournal.verify(c,OfflineUnlockCode.response(key,device,fresh.challenge,"NV001"));
        assertEquals(2L,OfflineSessionJournal.pending(c).getJSONObject(0).getLong("expected_revision"));
        assertTrue(OfflineSessionJournal.active(c));
        OfflineSessionJournal.acknowledgeVerified(c,OfflineSessionJournal.current(c).session,3);
        OfflineSessionJournal.applyServerSession(c,remote(device,OfflineSessionJournal.current(c).session,3,true));
        OfflineSessionJournal.acknowledgeReturn(c,OfflineSessionJournal.syncState(c).getJSONObject("return_ack").getString("session"),4);
        assertFalse(OfflineSessionJournal.active(c));

    }
}
