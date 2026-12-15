package vn.supra.pdalauncher;

import org.junit.Test;
import static org.junit.Assert.*;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public class NightSyncPolicyInstrumentedTest {
    @Test public void siteWindowUsesVietnamTimeRegardlessOfDeviceZone() {
        long midnight=24*60*60_000L-7*60*60_000L;
        for(long day=0;day<7;day++){
            long t=midnight+day*24*60*60_000L;
            assertFalse(NightSyncPolicy.quietHours(t-1));
            assertTrue(NightSyncPolicy.quietHours(t));
            assertTrue(NightSyncPolicy.quietHours(t+5*60*60_000L-1));
            assertFalse(NightSyncPolicy.quietHours(t+5*60*60_000L));
        }
    }
}
