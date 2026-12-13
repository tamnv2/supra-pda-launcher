package vn.supra.pdalauncher;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import java.io.File;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;
@RunWith(AndroidJUnit4.class)
public class RemoteApkInstallInstrumentedTest {
    @Test public void confirmationDeadlineIsExclusiveAndFailsClosed(){
        assertTrue(RemoteApkInstall.withinDeadline(100,101));
        assertFalse(RemoteApkInstall.withinDeadline(100,100));
        assertFalse(RemoteApkInstall.withinDeadline(100,99));
        assertFalse(RemoteApkInstall.withinDeadline(100,0));
    }
    @Test public void signedFixtureMustMatchExactManifestAndHash() throws Exception {
        Context c=InstrumentationRegistry.getInstrumentation().getTargetContext();
        PackageInfo p=c.getPackageManager().getPackageInfo("vn.supra.pkgstatefixture",PackageManager.GET_SIGNING_CERTIFICATES|PackageManager.GET_SIGNATURES);
        File f=new File(p.applicationInfo.sourceDir);
        JSONObject m=new JSONObject().put("job_id","12345678-1234-4321-abcd-123456789012").put("package_name",p.packageName)
            .put("version_code",p.getLongVersionCode()).put("byte_size",f.length()).put("sha256",RemoteApkInstall.fileHash(f))
            .put("cert_hash",ManagedApps.cert(p)).put("chunk_bytes",98304).put("chunk_count",(f.length()+98303)/98304)
            .put("remaining_ms",60000).put("status","pending");
        RemoteApkInstall.validateManifest(m,c.getPackageName());
        RemoteApkInstall.verifyArchive(c,f,m);
        m.put("sha256",new String(new char[64]).replace('\0','a'));
        try{RemoteApkInstall.verifyArchive(c,f,m);fail("Tampered APK accepted");}catch(RemoteApkInstall.Invalid expected){assertEquals("APK_HASH_MISMATCH",expected.getMessage());}
        m.put("package_name",c.getPackageName());
        try{RemoteApkInstall.validateManifest(m,c.getPackageName());fail("Launcher update bypass");}catch(RemoteApkInstall.Invalid expected){}
    }
}
