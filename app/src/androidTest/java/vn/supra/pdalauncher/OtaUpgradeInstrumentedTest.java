package vn.supra.pdalauncher;

import android.content.Context;
import android.app.admin.DevicePolicyManager;
import android.os.Build;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.util.Arrays;
import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/** Run in two explicit instrumentation invocations around a same-signature
 * installation of the actual 0.4.3 baseline and the current candidate. */
@RunWith(AndroidJUnit4.class)
public class OtaUpgradeInstrumentedTest {
    private static final String DEVICE="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",TOKEN="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    private static Context context(){return InstrumentationRegistry.getInstrumentation().getTargetContext();}
    private static void phase(String expected){assumeTrue(expected.equals(InstrumentationRegistry.getArguments().getString("ota_phase")));}
    private static long version(Context c)throws Exception{
        android.content.pm.PackageInfo info=c.getPackageManager().getPackageInfo(c.getPackageName(),0);
        return Build.VERSION.SDK_INT>=28?info.getLongVersionCode():info.versionCode;
    }
    private static boolean owner(Context c){return ((DevicePolicyManager)c.getSystemService(Context.DEVICE_POLICY_SERVICE)).isDeviceOwnerApp(c.getPackageName());}
    @Test public void prepare()throws Exception{
        phase("prepare");Context c=context();assertEquals(403,version(c));assertTrue(owner(c));
        Prefs.markRegistrySuccess(c,DEVICE,"ota-fixture",1,1L);
        // Explicit disk barrier before killing the baseline process for an OTA.
        assertTrue(Prefs.preferences(c).edit().putString("registry_device_key",DEVICE).commit());
        ManagedCredential.store(c,DEVICE,TOKEN);
        byte[] key=new byte[32];Arrays.fill(key,(byte)7);
        JSONObject initial=new JSONObject().put("device_key",DEVICE).put("session","").put("employee_code","").put("loan_rev",0).put("return_pending",false).put("policy_rev",7).put("policy",new JSONArray());
        OfflineSessionJournal.provisionVerified(c,DEVICE,key.clone(),initial,new JSONArray());
        OfflineSessionState request=OfflineSessionJournal.request(c,"NV001");
        OfflineSessionState loan=OfflineSessionJournal.verify(c,OfflineUnlockCode.response(key,DEVICE,request.challenge,"NV001"));
        assertTrue(loan.active());assertTrue(c.getSharedPreferences("ota_fixture",0).edit().putString("session",loan.session).commit());
    }
    @Test public void verifyUpgrade()throws Exception{
        phase("verify");Context c=context();assertTrue(version(c)>=404);assertPreserved(c);
    }
    @Test public void verifyBeforeUpgrade()throws Exception{
        phase("before");Context c=context();assertEquals(403,version(c));assertPreserved(c);
    }
    private static void assertPreserved(Context c)throws Exception{
        assertTrue(owner(c));
        assertEquals(DEVICE,Prefs.getRegistryDeviceKey(c));assertEquals(TOKEN,ManagedCredential.load(c,DEVICE));
        assertTrue(OfflineSessionJournal.enrolled(c));assertTrue(OfflineSessionJournal.active(c));
        OfflineSessionState loan=OfflineSessionJournal.current(c);assertEquals("NV001",loan.employee);
        assertEquals(c.getSharedPreferences("ota_fixture",0).getString("session",""),loan.session);
        assertEquals(7,OfflineSessionJournal.syncState(c).getLong("policy_rev"));
        assertEquals(1,OfflineSessionJournal.pending(c).length());
    }
}
