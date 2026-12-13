package vn.supra.pdalauncher;
import android.content.Context;
import android.os.ParcelFileDescriptor;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.io.InputStream;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class AndroidPackageStateInstrumentedTest {
    private static final String PKG="vn.supra.pkgstatefixture";
    private void shell(String command)throws Exception{
        ParcelFileDescriptor p=InstrumentationRegistry.getInstrumentation().getUiAutomation().executeShellCommand(command);
        try(InputStream in=new ParcelFileDescriptor.AutoCloseInputStream(p)){byte[] b=new byte[256];while(in.read(b)!=-1){}}
    }
    private void awaitState(Context c,boolean expected){
        for(int i=0;i<30;i++){
            if(AndroidAppState.hasEnabledLauncher(c,PKG)==expected)return;
            android.os.SystemClock.sleep(100);
        }
        assertEquals(expected,AndroidAppState.hasEnabledLauncher(c,PKG));
    }
    @Test public void actualAndroidDisableEnableDoesNotModifyApproval()throws Exception{
        Context c=InstrumentationRegistry.getInstrumentation().getTargetContext();
        java.util.Set<String> prior=Prefs.getAllowed(c);
        try{
            shell("pm enable --user 0 "+PKG);awaitState(c,true);
            assertTrue(AndroidAppState.launchable(c,PKG));
            shell("pm disable-user --user 0 "+PKG);awaitState(c,false);
            assertFalse(AndroidAppState.launchable(c,PKG));
            assertFalse(ManagedAccess.mayLaunch(c,PKG));
            assertFalse(ManagedAccess.policyPackages(c).contains(PKG));
            assertFalse(AndroidAppState.visibleApps(c).stream().anyMatch(a->PKG.equals(a.activityInfo.packageName)));
            assertEquals(prior,Prefs.getAllowed(c));
            shell("pm enable --user 0 "+PKG);awaitState(c,true);
            assertTrue(AndroidAppState.launchable(c,PKG));
        }finally{shell("pm enable --user 0 "+PKG);}
    }
}
