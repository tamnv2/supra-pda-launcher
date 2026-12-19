package vn.supra.pdalauncher;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.fail;

/** Regression guard: the old HHmm time-code verifier must stay removed. */
@RunWith(AndroidJUnit4.class)
public class TimeCodeGuardInstrumentedTest {
    @Test public void hhmmTimeCodeVerifierIsNotShipped(){
        try{
            Class.forName("vn.supra.pdalauncher.TimeCodeVerifier");
            fail("TimeCodeVerifier must not be present in the APK");
        }catch(ClassNotFoundException expected){}
    }
}
