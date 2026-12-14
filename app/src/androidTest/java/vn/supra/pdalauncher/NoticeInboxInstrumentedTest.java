package vn.supra.pdalauncher;
import android.content.Context;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;
@RunWith(AndroidJUnit4.class)
public class NoticeInboxInstrumentedTest{
    @Test public void dismissedNoticeStaysDismissedAcrossSnapshotsAndDeviceChange()throws Exception{
        Context c=InstrumentationRegistry.getInstrumentation().getTargetContext();
        String a=new String(new char[64]).replace('\0','a'),b=new String(new char[64]).replace('\0','b');
        String id="11111111-aaaa-4bbb-8ccc-222222222222";
        JSONArray incoming=new JSONArray().put(new JSONObject().put("message_id",id).put("text","Synthetic notice").put("remaining_ms",60000).put("displayed",false));
        try{
            NoticeInbox.acceptForDevice(c,a,incoming);
            assertEquals(id,NoticeInbox.nextForDevice(c,a).getString("message_id"));
            assertTrue(NoticeInbox.markForDevice(c,a,id,1));
            assertTrue(NoticeInbox.markForDevice(c,a,id,2));
            NoticeInbox.acceptForDevice(c,a,incoming);
            assertNull(NoticeInbox.nextForDevice(c,a));
            assertNull(NoticeInbox.nextForDevice(c,b));
            NoticeInbox.acceptForDevice(c,a,new JSONArray());
            assertNull(NoticeInbox.nextForDevice(c,a));
        }finally{c.getSharedPreferences("managed_notice_v1",Context.MODE_PRIVATE).edit().clear().commit();}
    }
}
