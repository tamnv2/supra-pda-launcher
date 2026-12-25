package vn.supra.pdalauncher;
import android.content.Context;
import android.os.SystemClock;
import java.util.concurrent.TimeUnit;
import okhttp3.*;
/** Notification-only transport, single connection, bounded reconnect and HTTP fallback. */
final class ManagedEvents{
    private static final OkHttpClient HTTP=new OkHttpClient.Builder().connectTimeout(8,TimeUnit.SECONDS)
        .readTimeout(0,TimeUnit.SECONDS).pingInterval(25,TimeUnit.SECONDS).followRedirects(false).followSslRedirects(false).build();
    private static WebSocket socket;
    private static boolean live;
    private static long started,next;
    private static long retry=2_000;
    private static Runnable discovery;
    private static String device="";
    private ManagedEvents(){}
    static synchronized boolean connected(){return live;}
    static void tick(Context context,Runnable onDiscovery){
        Context c=context.getApplicationContext();
        // Inspect the local journal outside the socket monitor.
        if(OfflineSessionJournal.revoked(c)){stop();return;}
        tickOpen(c,onDiscovery);
    }
    private static synchronized void tickOpen(Context c,Runnable onDiscovery){
        if(OfflineSessionJournal.revoked(c)){stop();return;}
        if(onDiscovery!=null)discovery=onDiscovery;
        String key=Prefs.getRegistryDeviceKey(c);
        if(OwnerMaintenance.receiptConfirmed(c)||!key.matches("[0-9a-f]{64}")){stop();return;}
        long now=SystemClock.elapsedRealtime();
        if(socket!=null&&(!key.equals(device)||now-started>=480_000L))stop();
        if(socket!=null||now<next)return;
        if(!ManagedSync.networkAvailable(c))return;
        String credential;
        try{credential=ManagedCredential.load(c,key);}catch(Exception e){next=now+5_000;return;}
        device=key;started=now;
        Request request=new Request.Builder().url("wss://inventory.supra.cc.cd/api/pda/manager/v1/events")
            .header("x-pda-device-key",key).header("x-pda-device-token",credential).build();
        socket=HTTP.newWebSocket(request,new WebSocketListener(){
            @Override public void onOpen(WebSocket ws,Response response){
                synchronized(ManagedEvents.class){if(socket!=ws){ws.cancel();return;}live=true;retry=2_000;}
                BatteryTelemetry.sendOnOpen(c);
                ScreenPresence.sendOnOpen(c);
                hint(c);
            }
            @Override public void onMessage(WebSocket ws,String value){synchronized(ManagedEvents.class){if(socket!=ws)return;}if(value.contains("\"type\":\"changed\""))hint(c);}
            @Override public void onClosing(WebSocket ws,int code,String reason){ws.close(code,null);failed(ws);}
            @Override public void onClosed(WebSocket ws,int code,String reason){failed(ws);}
            @Override public void onFailure(WebSocket ws,Throwable error,Response response){if(response!=null)response.close();failed(ws);}
        });
    }
    private static void hint(Context c){
        if(OfflineSessionJournal.revoked(c))stop();
        else if(OfflineSessionJournal.enrolled(c))ManagedSync.invalidate(c);
        else{Runnable run;synchronized(ManagedEvents.class){run=discovery;}if(run!=null)run.run();}
    }
    /** Battery is best-effort over the live socket; HTTP telemetry remains the fallback. */
    static void sendBattery(org.json.JSONObject message){
        if(message==null)return;
        WebSocket ws;
        synchronized(ManagedEvents.class){if(socket==null||!live)return;ws=socket;}
        try{ws.send(message.toString());}catch(RuntimeException ignored){/* reconnect resends */}
    }
    /** Screen presence transition/renewal over the existing authenticated socket. */
    static boolean sendScreen(org.json.JSONObject message){
        if(message==null)return false;
        WebSocket ws;
        synchronized(ManagedEvents.class){if(socket==null||!live)return false;ws=socket;}
        try{return ws.send(message.toString());}catch(RuntimeException ignored){return false;}
    }
    private static synchronized void failed(WebSocket ws){if(socket!=ws)return;socket=null;live=false;next=SystemClock.elapsedRealtime()+retry+ManagedSync.failureJitter(retry);retry=Math.min(60_000L,retry*2);}
    static synchronized void clearDiscovery(){discovery=null;}
    static synchronized void stop(){WebSocket old=socket;socket=null;live=false;if(old!=null)old.cancel();next=0;discovery=null;}
}
