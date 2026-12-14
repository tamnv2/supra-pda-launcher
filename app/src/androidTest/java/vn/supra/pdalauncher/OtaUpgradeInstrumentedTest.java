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
 * installation of the actual 0.4.3 or 0.4.5 baseline and the current candidate. */
@RunWith(AndroidJUnit4.class)
public class OtaUpgradeInstrumentedTest {
    private static final String DEVICE="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",TOKEN="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    private static Context context(){return InstrumentationRegistry.getInstrumentation().getTargetContext();}
    private static void phase(String expected){assumeTrue(expected.equals(InstrumentationRegistry.getArguments().getString("ota_phase")));}
    private static long baselineVersion(){
        String raw=InstrumentationRegistry.getArguments().getString("ota_baseline","403");
        long v=Long.parseLong(raw);
        assertTrue("unexpected test baseline",v==403||v==405);
        return v;
    }
    private static long version(Context c)throws Exception{
        android.content.pm.PackageInfo info=c.getPackageManager().getPackageInfo(c.getPackageName(),0);
        return Build.VERSION.SDK_INT>=28?info.getLongVersionCode():info.versionCode;
    }
    private static boolean owner(Context c){return ((DevicePolicyManager)c.getSystemService(Context.DEVICE_POLICY_SERVICE)).isDeviceOwnerApp(c.getPackageName());}
    @Test public void prepare()throws Exception{
        phase("prepare");Context c=context();assertEquals(baselineVersion(),version(c));assertTrue(owner(c));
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
        phase("verify");Context c=context();assertTrue(version(c)>baselineVersion());assertPreserved(c);
        assertTrue("HOME not restored after package replacement",EnterprisePolicy.isDefaultHome(c));
    }
    @Test public void verifyBeforeUpgrade()throws Exception{
        phase("before");Context c=context();assertEquals(baselineVersion(),version(c));assertPreserved(c);
        // Simulate the OEM installer leaving the device at Android HOME.
        android.content.Intent home=new android.content.Intent(android.content.Intent.ACTION_MAIN).addCategory(android.content.Intent.CATEGORY_HOME);
        DevicePolicyManager policy=(DevicePolicyManager)c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        android.content.ComponentName admin=new android.content.ComponentName(c,LauncherAdminReceiver.class);
        policy.clearPackagePersistentPreferredActivities(admin,c.getPackageName());
        android.content.ComponentName systemHome=null;
        for(android.content.pm.ResolveInfo r:c.getPackageManager().queryIntentActivities(home,0)){
            if(r.activityInfo==null||c.getPackageName().equals(r.activityInfo.packageName)||
                (r.activityInfo.applicationInfo.flags&android.content.pm.ApplicationInfo.FLAG_SYSTEM)==0)continue;
            systemHome=new android.content.ComponentName(r.activityInfo.packageName,r.activityInfo.name);break;
        }
        assertNotNull("System HOME fixture missing",systemHome);
        String command="cmd package set-home-activity --user 0 "+systemHome.flattenToShortString();
        try(java.io.InputStream in=new android.os.ParcelFileDescriptor.AutoCloseInputStream(
                InstrumentationRegistry.getInstrumentation().getUiAutomation().executeShellCommand(command))){
            byte[] buf=new byte[1024];while(in.read(buf)!=-1){}
        }
        android.content.pm.ResolveInfo selected=c.getPackageManager().resolveActivity(home,android.content.pm.PackageManager.MATCH_DEFAULT_ONLY);
        assertNotNull(selected);assertNotNull(selected.activityInfo);
        assertEquals("Ordinary Android HOME must be selected before replacement",systemHome.getPackageName(),selected.activityInfo.packageName);
    }
    /** Actual PackageInstaller session on an isolated Device Owner emulator.
     * Synthetic relay supplies bytes; no live backend or production credentials. */
    @Test public void verifyOwnerApkInstall()throws Exception{
        phase("owner-apk");Context c=context();assertPreserved(c);
        OfflineSessionState loan=OfflineSessionJournal.current(c);
        OfflineSessionJournal.acknowledgeVerified(c,loan.session,1);
        JSONObject returning=new JSONObject().put("device_key",DEVICE).put("session",loan.session)
            .put("employee_code","NV001").put("loan_rev",1).put("return_pending",true);
        OfflineSessionJournal.applyServerSession(c,returning);
        OfflineSessionJournal.acknowledgeReturn(c,loan.session,2);
        // Ensure callback-triggered normal sync cannot authenticate or contact production.
        assertTrue(c.getSharedPreferences("managed_relay_credential",0).edit().clear().commit());
        assertFalse(OfflineSessionJournal.active(c));
        String pkg="vn.supra.pkgstatefixture";
        try{c.getPackageManager().getPackageInfo(pkg,0);fail("Fixture must not be installed before job");}catch(android.content.pm.PackageManager.NameNotFoundException expected){}
        java.io.File source=new java.io.File(c.getCacheDir(),"owner-apk-fixture.apk");
        android.os.ParcelFileDescriptor fd=InstrumentationRegistry.getInstrumentation().getUiAutomation().executeShellCommand("cat /data/local/tmp/supra-owner-apk-fixture.apk");
        try(java.io.InputStream in=new android.os.ParcelFileDescriptor.AutoCloseInputStream(fd);java.io.OutputStream out=new java.io.FileOutputStream(source)){
            byte[] buffer=new byte[32768];int n;while((n=in.read(buffer))!=-1)out.write(buffer,0,n);
        }
        android.content.pm.PackageInfo p=c.getPackageManager().getPackageArchiveInfo(source.getAbsolutePath(),
            android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES|android.content.pm.PackageManager.GET_SIGNATURES);
        assertNotNull(p);assertEquals(pkg,p.packageName);
        assertEquals("Fixture must be an ordinary installable APK, not testOnly",0,p.applicationInfo.flags&android.content.pm.ApplicationInfo.FLAG_TEST_ONLY);
        String cert=ManagedApps.cert(p),id="bbaaaaaa-1234-4321-abcd-123456789012";
        byte[] bytes;
        try(java.io.InputStream in=new java.io.FileInputStream(source);java.io.ByteArrayOutputStream out=new java.io.ByteArrayOutputStream()){
            byte[] buffer=new byte[32768];int n;while((n=in.read(buffer))!=-1)out.write(buffer,0,n);bytes=out.toByteArray();
        }
        JSONObject m=new JSONObject().put("job_id",id).put("package_name",pkg).put("version_code",p.getLongVersionCode())
            .put("byte_size",bytes.length).put("sha256",RemoteApkInstall.fileHash(source)).put("cert_hash",cert)
            .put("chunk_bytes",98304).put("chunk_count",(bytes.length+98303)/98304).put("remaining_ms",120000)
            .put("expires_at",System.currentTimeMillis()+120000).put("status","pending");
        JSONObject wire=new JSONObject().put("device_key",DEVICE).put("server_now_ms",System.currentTimeMillis()).put("apk_jobs",new JSONArray().put(m));
        java.util.List<String> receipts=new java.util.ArrayList<>();
        java.util.List<String> errors=new java.util.ArrayList<>();
        java.util.concurrent.atomic.AtomicInteger chunks=new java.util.concurrent.atomic.AtomicInteger();
        RemoteApkInstall.Transport relay=(op,body)->{
            assertEquals(id,body.getString("job_id"));
            if(op.equals("apk-chunk")){
                int ix=body.getInt("chunk_index");assertEquals(chunks.getAndIncrement(),ix);
                return new JSONObject().put("chunk_index",ix).put("data",android.util.Base64.encodeToString(
                    Arrays.copyOfRange(bytes,ix*98304,Math.min(bytes.length,(ix+1)*98304)),android.util.Base64.NO_WRAP));
            }
            assertEquals("apk-result",op);String status=body.getString("status");receipts.add(status);errors.add(body.optString("error_code"));m.put("status",status);
            if(status.equals("installed")){assertEquals(cert,body.getString("installed_cert"));assertEquals(p.getLongVersionCode(),body.getLong("installed_version"));}
            return new JSONObject().put("status",status);
        };
        try{
            RemoteApkInstall.run(c,wire,relay);
            assertEquals(Arrays.asList("downloading","installing"),receipts);
            assertEquals(m.getInt("chunk_count"),chunks.get());
            long end=android.os.SystemClock.elapsedRealtime()+45000;
            while(!receipts.contains("installed")&&android.os.SystemClock.elapsedRealtime()<end){
                android.os.SystemClock.sleep(250);
                wire.put("server_now_ms",System.currentTimeMillis());
                RemoteApkInstall.run(c,wire,relay);
                assertFalse("Device Owner unexpectedly requested confirmation",receipts.contains("awaiting_confirmation"));
                assertFalse("Android install failed: "+errors,receipts.contains("failed"));
            }
            assertEquals(Arrays.asList("downloading","installing","installed"),receipts);
            android.content.pm.PackageInfo actual=c.getPackageManager().getPackageInfo(pkg,
                android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES|android.content.pm.PackageManager.GET_SIGNATURES);
            assertEquals(p.getLongVersionCode(),actual.getLongVersionCode());assertEquals(cert,ManagedApps.cert(actual));
            wire.put("apk_jobs",new JSONArray());RemoteApkInstall.run(c,wire,relay);assertEquals(3,receipts.size());
        }finally{source.delete();}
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
