package vn.supra.pdalauncher;

import android.content.Context;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.util.Arrays;
import static org.junit.Assert.*;

/** Stale local sessions must not survive a newer server session generation. */
@RunWith(AndroidJUnit4.class)
public class SessionRevisionInstrumentedTest {
    private static final String DEVICE="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String TOKEN="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    private static final String REVOCATION_PREF="managed_revocation_v1";
    private Context c;

    @Before public void setUp()throws Exception{
        c=InstrumentationRegistry.getInstrumentation().getTargetContext();
        ChargeEvents.clearForTest(c);
        c.getSharedPreferences(REVOCATION_PREF,Context.MODE_PRIVATE).edit().clear().commit();
        OfflineSessionJournal.wipeForRevocation(c);
    }
    @After public void tearDown()throws Exception{
        ChargeEvents.clearForTest(c);
        c.getSharedPreferences(REVOCATION_PREF,Context.MODE_PRIVATE).edit().clear().commit();
        OfflineSessionJournal.wipeForRevocation(c);
    }

    private static JSONObject initial(long revision)throws Exception{
        return new JSONObject().put("device_key",DEVICE).put("session","").put("employee_code","")
            .put("loan_rev",0).put("return_pending",false).put("policy_rev",0)
            .put("policy",new JSONArray()).put("session_revision",revision);
    }
    private static JSONObject remote(String session,long loanRev,long sessionRev)throws Exception{
        return new JSONObject().put("device_key",DEVICE).put("session",session)
            .put("employee_code",session.isEmpty()?"":"NV001").put("loan_rev",loanRev)
            .put("return_pending",false).put("session_revision",sessionRev);
    }
    private byte[] enroll(long revision)throws Exception{
        Prefs.markRegistrySuccess(c,DEVICE,"synthetic",1,1L);
        ManagedCredential.store(c,DEVICE,TOKEN);
        byte[] key=new byte[32];Arrays.fill(key,(byte)7);
        OfflineSessionJournal.provisionVerified(c,DEVICE,key.clone(),initial(revision),new JSONArray());
        return key;
    }
    private OfflineSessionState borrowOffline(byte[] key)throws Exception{
        OfflineSessionState request=OfflineSessionJournal.request(c,"NV001");
        OfflineSessionState borrowed=OfflineSessionJournal.verify(c,
            OfflineUnlockCode.response(key,DEVICE,request.challenge,"NV001"));
        assertEquals(1,OfflineSessionJournal.pending(c).length());
        assertTrue(borrowed.active());
        return borrowed;
    }

    @Test public void provisioningStoresRevisionAndNewerRevisionDropsPendingLoan()throws Exception{
        byte[] key=enroll(5);
        assertEquals(5L,OfflineSessionJournal.sessionRevision(c));
        borrowOffline(key);
        JSONObject forced=remote("",1,6);
        assertTrue(OfflineSessionJournal.applyServerRevision(c,forced));
        assertEquals(6L,OfflineSessionJournal.sessionRevision(c));
        assertEquals(0,OfflineSessionJournal.pending(c).length());
        assertFalse("server ended the session",OfflineSessionJournal.active(c));
        assertEquals("",OfflineSessionJournal.current(c).session);
        assertFalse("same revision is a no-op",OfflineSessionJournal.applyServerRevision(c,forced));
        assertFalse(OfflineSessionJournal.applyServerRevision(c,remote("",1,5)));
    }

    @Test public void matchingServerSessionSurvivesNewerRevisionButPendingWorkDoesNot()throws Exception{
        byte[] key=enroll(1);
        OfflineSessionState borrowed=borrowOffline(key);
        JSONObject ack=remote(borrowed.session,1,2);
        assertTrue(OfflineSessionJournal.applyServerRevision(c,ack));
        assertEquals(2L,OfflineSessionJournal.sessionRevision(c));
        assertTrue("server still owns the same session",OfflineSessionJournal.active(c));
        assertEquals(borrowed.session,OfflineSessionJournal.current(c).session);
        assertEquals(0,OfflineSessionJournal.pending(c).length());
    }

    @Test public void deletionSnapshotClearsTheLocalIdleGate()throws Exception{
        byte[] key=enroll(3);
        borrowOffline(key);
        JSONObject deleted=new JSONObject().put("device_key",DEVICE).put("deleted",true)
            .put("session_revision",4).put("delete_revision",9);
        assertTrue(OfflineSessionJournal.applyServerRevision(c,deleted));
        assertEquals(4L,OfflineSessionJournal.sessionRevision(c));
        assertFalse(OfflineSessionJournal.active(c));
        assertEquals(0,OfflineSessionJournal.pending(c).length());
        assertTrue("deletion receipt can now reach the idle gate",OfflineSessionJournal.reapprovalLocalIdle(c));
    }
}
