package vn.supra.pdalauncher;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.PixelFormat;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.provider.Settings;
import android.util.DisplayMetrics;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import org.json.JSONObject;

/** Realtime NoticeInbox surface: foreground overlay when allowed, notification fallback otherwise. */
public class NoticeOverlayService extends Service {
    private static final String CHANNEL_OVERLAY="pda_notice_overlay";
    private static final String CHANNEL_FALLBACK="pda_notice_alert";
    private static final String ACTION_ACK="vn.supra.pdalauncher.action.NOTICE_ACK";
    private static final int FGS_ID=9912,FALLBACK_ID=9913;
    private static final long POLL_MS=1000L;
    private final Handler handler=new Handler(Looper.getMainLooper());
    private WindowManager windowManager;
    private View overlay;
    private String shownId="",fallbackId="";

    /** Start/re-check the service when the inbox has a pending notice. */
    static void refresh(Context context){
        if(context==null)return;
        Context c=context.getApplicationContext();
        if(OfflineSessionJournal.revoked(c)||LockController.gate(c)||OfflineSessionJournal.maintenanceLocked(c))return;
        if(NoticeInbox.next(c)==null)return;
        try{
            Intent intent=new Intent(c,NoticeOverlayService.class);
            if(Build.VERSION.SDK_INT>=26)c.startForegroundService(intent);else c.startService(intent);
        }catch(RuntimeException ignored){ }
    }
    static void stop(Context context){
        if(context==null)return;
        try{context.getApplicationContext().stopService(new Intent(context.getApplicationContext(),NoticeOverlayService.class));}catch(RuntimeException ignored){ }
    }
    @Override public void onCreate(){
        super.onCreate();
        windowManager=(WindowManager)getSystemService(Context.WINDOW_SERVICE);
    }
    @Override public int onStartCommand(Intent intent,int flags,int startId){
        ensureForeground();
        String action=intent==null?"":intent.getAction();
        if(ACTION_ACK.equals(action)){
            String id=intent.getStringExtra("message_id");
            if(id!=null){
                if(NoticeInbox.mark(this,id,2))ManagedSync.invalidate(this);
                removeOverlay();cancelFallback();
            }
        }
        handler.removeCallbacks(tick);
        handler.post(tick);
        return START_NOT_STICKY;
    }
    private void ensureForeground(){
        NotificationManager manager=(NotificationManager)getSystemService(Context.NOTIFICATION_SERVICE);
        if(Build.VERSION.SDK_INT>=26){
            NotificationChannel channel=new NotificationChannel(CHANNEL_OVERLAY,"Thông báo từ Chuyên viên",NotificationManager.IMPORTANCE_LOW);
            if(manager!=null)manager.createNotificationChannel(channel);
        }
        Intent open=new Intent(this,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent content=PendingIntent.getActivity(this,0,open,PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder=Build.VERSION.SDK_INT>=26?new Notification.Builder(this,CHANNEL_OVERLAY):new Notification.Builder(this);
        builder.setSmallIcon(android.R.drawable.ic_dialog_info).setContentTitle("Thông báo từ Chuyên viên")
            .setContentText("Đang theo dõi thông báo mới").setOngoing(true).setContentIntent(content);
        startForeground(FGS_ID,builder.build());
    }
    private final Runnable tick=new Runnable(){public void run(){
        if(OfflineSessionJournal.revoked(NoticeOverlayService.this)){shutdown();return;}
        if(LockController.locked(NoticeOverlayService.this)||LockController.securityLocked(NoticeOverlayService.this)
                ||OfflineSessionJournal.maintenanceLocked(NoticeOverlayService.this)){
            removeOverlay();cancelFallback();stopSelf();return;
        }
        JSONObject next=NoticeInbox.next(NoticeOverlayService.this);
        if(next==null){removeOverlay();cancelFallback();stopSelf();return;}
        String id=next.optString("message_id"),text=next.optString("text","");
        if(Settings.canDrawOverlays(NoticeOverlayService.this)){
            cancelFallback();
            if(overlay!=null&&id.equals(shownId)){
                handler.postDelayed(this,POLL_MS);return;
            }
            if(showOverlay(id,text)){
                LauncherDiagnostics.recordOperationalEvent(NoticeOverlayService.this,"notice_surface","overlay_shown");
                if(NoticeInbox.mark(NoticeOverlayService.this,id,1))ManagedSync.invalidate(NoticeOverlayService.this);
            }else{
                // addView failed (for example the overlay token was revoked):
                // do not record the notice as shown; use the fallback surface.
                LauncherDiagnostics.recordOperationalEvent(NoticeOverlayService.this,"notice_surface","overlay_blocked_fallback");
                showFallbackIfNeeded(id,text);
            }
        }else{
            removeOverlay();
            showFallbackIfNeeded(id,text);
        }
        handler.postDelayed(this,POLL_MS);
    }};
    private void showFallbackIfNeeded(String id,String text){
        if(id.equals(fallbackId))return;
        if(showFallback(id,text)&&NoticeInbox.markFallbackNotified(NoticeOverlayService.this,id)){
            LauncherDiagnostics.recordOperationalEvent(NoticeOverlayService.this,"notice_surface","fallback_notification_sent");
            ManagedSync.invalidate(NoticeOverlayService.this);
        }
    }
    private boolean showOverlay(String id,String text){
        removeOverlay();
        if(windowManager==null)windowManager=(WindowManager)getSystemService(Context.WINDOW_SERVICE);
        if(windowManager==null)return false;
        LinearLayout root=new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16),dp(12),dp(16),dp(12));
        GradientDrawable background=new GradientDrawable();
        background.setColor(Color.WHITE);
        background.setCornerRadius(dp(14));
        background.setStroke(dp(1),Color.rgb(203,213,225));
        root.setBackground(background);
        root.setElevation(dp(10));
        TextView title=new TextView(this);
        title.setText("Thông báo từ Chuyên viên");title.setTextColor(0xFF152238);
        title.setTextSize(16f);title.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        root.addView(title,new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT));
        TextView body=new TextView(this);
        body.setText(text);body.setTextColor(0xFF263445);body.setTextSize(14f);
        body.setPadding(0,dp(5),0,dp(10));
        root.addView(body,new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT));
        LinearLayout actions=new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);actions.setGravity(Gravity.END);
        Button close=new Button(this);close.setAllCaps(false);close.setText("Đóng");
        close.setOnClickListener(v->acknowledge(id));
        actions.addView(close,new LinearLayout.LayoutParams(0,dp(44),1f));
        Button read=new Button(this);read.setAllCaps(false);read.setText("Đã đọc");
        read.setOnClickListener(v->acknowledge(id));
        LinearLayout.LayoutParams readLp=new LinearLayout.LayoutParams(0,dp(44),1f);
        readLp.leftMargin=dp(6);
        actions.addView(read,readLp);
        root.addView(actions,new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT));
        DisplayMetrics metrics=getResources().getDisplayMetrics();
        int width=Math.max(dp(240),Math.min(dp(420),metrics.widthPixels-dp(24)));
        int type=Build.VERSION.SDK_INT>=26?WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY:WindowManager.LayoutParams.TYPE_PHONE;
        WindowManager.LayoutParams params=new WindowManager.LayoutParams(width,
            WindowManager.LayoutParams.WRAP_CONTENT,type,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE|WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL|
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT);
        params.gravity=Gravity.TOP|Gravity.CENTER_HORIZONTAL;
        params.y=dp(12);
        try{
            windowManager.addView(root,params);
            overlay=root;shownId=id;
            return true;
        }catch(RuntimeException ignored){overlay=null;shownId="";return false;}
    }
    private boolean showFallback(String id,String text){
        NotificationManager manager=(NotificationManager)getSystemService(Context.NOTIFICATION_SERVICE);
        if(manager==null)return false;
        if(Build.VERSION.SDK_INT>=26){
            NotificationChannel channel=new NotificationChannel(CHANNEL_FALLBACK,"Thông báo từ Chuyên viên",NotificationManager.IMPORTANCE_HIGH);
            channel.setDescription("Dự phòng khi chưa có quyền hiển thị overlay");
            manager.createNotificationChannel(channel);
        }
        Intent open=new Intent(this,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent content=PendingIntent.getActivity(this,id.hashCode(),open,PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        Intent ack=new Intent(this,NoticeOverlayService.class).setAction(ACTION_ACK).putExtra("message_id",id);
        PendingIntent ackPending=Build.VERSION.SDK_INT>=26
            ?PendingIntent.getForegroundService(this,id.hashCode()+1,ack,PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE)
            :PendingIntent.getService(this,id.hashCode()+1,ack,PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder=Build.VERSION.SDK_INT>=26?new Notification.Builder(this,CHANNEL_FALLBACK):new Notification.Builder(this);
        builder.setSmallIcon(android.R.drawable.ic_dialog_info).setContentTitle("Thông báo từ Chuyên viên")
            .setContentText(text).setStyle(new Notification.BigTextStyle().bigText(text))
            .setAutoCancel(false).setOnlyAlertOnce(false).setContentIntent(content)
            .addAction(new Notification.Action.Builder(android.R.drawable.ic_menu_send,"Đã đọc",ackPending).build());
        try{
            manager.notify(FALLBACK_ID,builder.build());
            fallbackId=id;
            return true;
        }catch(RuntimeException ignored){return false;}
    }
    private void acknowledge(String id){
        if(NoticeInbox.mark(this,id,2))ManagedSync.invalidate(this);
        removeOverlay();cancelFallback();
        handler.removeCallbacks(tick);
        handler.post(tick);
    }
    private void removeOverlay(){
        if(overlay!=null&&windowManager!=null)try{windowManager.removeView(overlay);}catch(RuntimeException ignored){ }
        overlay=null;shownId="";
    }
    private void cancelFallback(){
        NotificationManager manager=(NotificationManager)getSystemService(Context.NOTIFICATION_SERVICE);
        if(manager!=null)try{manager.cancel(FALLBACK_ID);}catch(RuntimeException ignored){ }
        fallbackId="";
    }
    private void shutdown(){
        handler.removeCallbacks(tick);removeOverlay();cancelFallback();stopSelf();
    }
    @Override public void onDestroy(){
        handler.removeCallbacks(tick);
        removeOverlay();cancelFallback();
        if(Build.VERSION.SDK_INT>=24)stopForeground(STOP_FOREGROUND_REMOVE);else stopForeground(true);
        super.onDestroy();
    }
    @Override public IBinder onBind(Intent intent){return null;}
    private int dp(int value){return Math.round(value*getResources().getDisplayMetrics().density);}
}
