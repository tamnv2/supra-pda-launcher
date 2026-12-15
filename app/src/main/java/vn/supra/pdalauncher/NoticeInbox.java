package vn.supra.pdalauncher;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.ArrayList;
import java.util.List;

/** Text-only inbox. A locally dismissed notice stays dismissed after process restart.
 * No execution, links, external intents, or network access on the main thread. */
final class NoticeInbox {
    private NoticeInbox(){}
    interface Transport{JSONObject call(String operation,JSONObject body)throws Exception;}
    private static SharedPreferences prefs(Context c){return c.getSharedPreferences("managed_notice_v1",Context.MODE_PRIVATE);}
    private static int boot(Context c){return android.provider.Settings.Global.getInt(c.getContentResolver(),"boot_count",-1);}
    private static String device(Context c){return OfflineSessionJournal.enrolled(c)?Prefs.getRegistryDeviceKey(c):"";}
    private static JSONArray read(Context c,String device){
        if(device.isEmpty()||!device.equals(prefs(c).getString("device","")))return new JSONArray();
        try{return new JSONArray(prefs(c).getString("items","[]"));}catch(Exception e){return new JSONArray();}
    }
    private static void save(Context c,String device,JSONArray rows)throws Exception{
        if(!prefs(c).edit().putString("device",device).putString("items",rows.toString()).commit())throw new IllegalStateException("Notice persistence failed");
    }
    private static JSONObject find(JSONArray items,String id){
        for(int i=0;i<items.length();i++){JSONObject r=items.optJSONObject(i);if(r!=null&&id.equals(r.optString("message_id")))return r;}
        return null;
    }
    private static boolean validId(String id){return id.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");}
    static synchronized void accept(Context c,JSONArray incoming)throws Exception{
        String key=device(c);if(!key.isEmpty()&&incoming!=null)acceptForDevice(c,key,incoming);
    }
    static synchronized void acceptForDevice(Context c,String key,JSONArray incoming)throws Exception{
        if(!key.matches("[0-9a-f]{64}")||incoming.length()>20)throw new IllegalArgumentException("Invalid notice snapshot");
        JSONArray prior=read(c,key),next=new JSONArray();long now=SystemClock.elapsedRealtime();int boot=boot(c);
        for(int i=0;i<incoming.length();i++){
            JSONObject row=incoming.getJSONObject(i);String id=row.getString("message_id"),text=row.getString("text");long remaining=row.getLong("remaining_ms");
            if(!validId(id)||text.trim().isEmpty()||text.length()>500||remaining<0||remaining>86400000L||find(next,id)!=null)throw new IllegalArgumentException("Invalid notice");
            if(remaining==0)continue;
            JSONObject old=find(prior,id);
            long deadline=now+remaining;
            if(old!=null&&old.optInt("boot",-2)==boot&&boot>=0)deadline=Math.min(deadline,old.optLong("deadline",deadline));
            int stage=old==null?0:old.optInt("stage",0);
            int ack=old==null?0:old.optInt("ack",0);
            if(row.optBoolean("displayed")){stage=Math.max(stage,1);ack=Math.max(ack,1);}
            next.put(new JSONObject().put("message_id",id).put("text",text).put("deadline",deadline).put("boot",boot).put("stage",stage).put("ack",ack));
        }
        save(c,key,next);
    }
    private static boolean live(Context c,JSONObject row){int current=boot(c);return current>=0&&row.optInt("boot",-2)==current&&SystemClock.elapsedRealtime()<row.optLong("deadline",0);}
    static synchronized JSONObject next(Context c){return nextForDevice(c,device(c));}
    static synchronized JSONObject nextForDevice(Context c,String key){
        JSONArray rows=read(c,key);
        for(int i=0;i<rows.length();i++){JSONObject r=rows.optJSONObject(i);if(r!=null&&r.optInt("stage")<2&&live(c,r))return r;}
        return null;
    }
    static synchronized boolean mark(Context c,String id,int stage){return markForDevice(c,device(c),id,stage);}
    static synchronized boolean markForDevice(Context c,String key,String id,int stage){
        if(key.isEmpty()||!validId(id)||stage<1||stage>2)return false;
        JSONArray rows=read(c,key);JSONObject r=find(rows,id);
        if(r==null||!live(c,r))return false;
        if(r.optInt("stage")>=stage)return true;
        try{r.put("stage",stage);save(c,key,rows);return true;}catch(Exception e){return false;}
    }
    private static synchronized List<JSONObject> pending(Context c,String key){
        List<JSONObject> out=new ArrayList<>();JSONArray rows=read(c,key);
        for(int i=0;i<rows.length();i++){JSONObject r=rows.optJSONObject(i);if(r!=null&&live(c,r)&&r.optInt("stage")>r.optInt("ack"))out.add(r);}
        return out;
    }
    private static synchronized void confirm(Context c,String key,String id,int stage)throws Exception{
        if(!key.equals(device(c)))return;
        JSONArray rows=read(c,key);JSONObject r=find(rows,id);if(r==null)return;
        r.put("ack",Math.max(stage,r.optInt("ack")));save(c,key,rows);
    }
    static boolean hasPendingReceipts(Context c){String key=device(c);return !key.isEmpty()&&!pending(c,key).isEmpty();}
    static void flush(Context c,Transport transport)throws Exception{
        String key=device(c);if(key.isEmpty())return;
        for(JSONObject r:pending(c,key)){
            String id=r.getString("message_id");
            for(int stage=r.optInt("ack")+1;stage<=r.optInt("stage");stage++){
                JSONObject answer=transport.call("notice-ack",new JSONObject().put("message_id",id).put("stage",stage==1?"displayed":"dismissed"));
                String status=answer.optString("status");
                if(!id.equals(answer.optString("message_id"))||!("dismissed".equals(status)||(stage==1&&"displayed".equals(status))))throw new IllegalStateException("Notice receipt mismatch");
                confirm(c,key,id,"dismissed".equals(status)?2:1);
                if("dismissed".equals(status))break;
            }
        }
    }
}
