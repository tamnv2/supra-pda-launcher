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
    private static final int FGS_ID=9912;
    private static final long POLL_MS=1000L;
    private static volatile boolean launcherForeground;
    private static volatile NoticeOverlayService activeInstance;
    private final Handler handler=new Handler(Looper.getMainLooper());
    private WindowManager windowManager;
    private View overlay;
    private String shownId="",fallbackId="";
    private boolean foregroundStarted;

    static int fallbackNotificationId(String messageId){
        String canonical=NoticeInbox.canonicalMessageId(messageId);
        return 10000+(canonical.hashCode()&0x7FFF);
    }
    static void setLauncherForeground(Context context,boolean foreground){
        launcherForeground=foreground;
        if(foreground){
            stop(context);
        }else{
            refresh(context);
        }
    }
    static void cancelFallbackForId(Context context,String messageId){
        if(context==null||messageId==null||messageId.isEmpty())return;
        NotificationManager manager=(NotificationManager)context.getApplicationContext().getSystemService(Context.NOTIFICATION_SERVICE);
        if(manager!=null)try{manager.cancel(fallbackNotificationId(messageId));}catch(RuntimeException ignored){ }
    }
    static boolean notificationsAllowed(Context context){
        if(context==null)return false;
        NotificationManager manager=(NotificationManager)context.getSystemService(Context.NOTIFICATION_SERVICE);
        if(manager==null)return false;
        if(Build.VERSION.SDK_INT>=24&&!manager.areNotificationsEnabled())return false;
        if(Build.VERSION.SDK_INT>=33&&context.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=android.content.pm.PackageManager.PERMISSION_GRANTED)return false;
        return true;
    }
    /** Start/re-check the service when the inbox has a pending notice and Launcher is not foreground. */
    static void refresh(Context context){
        if(context==null)return;
        Context c=context.getApplicationContext();
        if(launcherForeground||OfflineSessionJournal.revoked(c)||LockController.gate(c)||LockController.locked(c)
                ||LockController.securityLocked(c)||LockActivity.isActive()||LockOverlayService.isActive()
                ||OfflineSessionJournal.maintenanceLocked(c))return;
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
    static void handleRevoked(Context context,java.util.List<String> revokedIds){
        if(context==null||revokedIds==null||revokedIds.isEmpty())return;
        for(String id:revokedIds)cancelFallbackForId(context,id);
        NoticeOverlayService svc=activeInstance;
        if(svc!=null){
            svc.handler.post(()->{
                for(String id:revokedIds){
                    if(id.equals(svc.shownId))svc.removeOverlay();
                    if(id.equals(svc.fallbackId))svc.cancelFallback(id);
                }
                svc.handler.removeCallbacks(svc.tick);
                svc.handler.post(svc.tick);
            });
        }
    }
    @Override public void onCreate(){
        super.onCreate();
        activeInstance=this;
        windowManager=(WindowManager)getSystemService(Context.WINDOW_SERVICE);
    }
    @Override public int onStartCommand(Intent intent,int flags,int startId){
        ensureForeground();
        String action=intent==null?"":intent.getAction();
        if(ACTION_ACK.equals(action)){
            String id=intent.getStringExtra("message_id");
            if(id!=null){
                if(NoticeInbox.mark(this,id,2))ManagedSync.invalidate(this);
                removeOverlay();cancelFallback(id);
            }
        }
        handler.removeCallbacks(tick);
        handler.post(tick);
        return START_NOT_STICKY;
    }
    private void ensureForeground(){
        if(foregroundStarted)return;
        NotificationManager manager=(NotificationManager)getSystemService(Context.NOTIFICATION_SERVICE);
        if(Build.VERSION.SDK_INT>=26){
            NotificationChannel channel=new NotificationChannel(CHANNEL_OVERLAY,"Thông báo từ Chuyên viên",NotificationManager.IMPORTANCE_LOW);
            channel.setSound(null,null);
            channel.enableVibration(false);
            if(manager!=null)manager.createNotificationChannel(channel);
        }
        Intent open=new Intent(this,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent content=PendingIntent.getActivity(this,0,open,PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder=Build.VERSION.SDK_INT>=26?new Notification.Builder(this,CHANNEL_OVERLAY):new Notification.Builder(this);
        builder.setSmallIcon(android.R.drawable.ic_dialog_info).setContentTitle("Thông báo từ Chuyên viên")
            .setContentText("Đang theo dõi thông báo mới").setOngoing(true).setOnlyAlertOnce(true).setContentIntent(content);
        startForeground(FGS_ID,builder.build());
        foregroundStarted=true;
    }
    private final Runnable tick=new Runnable(){public void run(){
        if(OfflineSessionJournal.revoked(NoticeOverlayService.this)){shutdown();return;}
        boolean locked=LockController.locked(NoticeOverlayService.this)||LockController.securityLocked(NoticeOverlayService.this)
            ||LockController.gate(NoticeOverlayService.this)||LockActivity.isActive()||LockOverlayService.isActive();
        JSONObject next=NoticeInbox.next(NoticeOverlayService.this);
        NoticeInbox.SurfaceDecision decision=NoticeInbox.decideSurface(
            next!=null,
            false,
            locked,
            OfflineSessionJournal.maintenanceLocked(NoticeOverlayService.this),
            launcherForeground,
            Settings.canDrawOverlays(NoticeOverlayService.this),
            notificationsAllowed(NoticeOverlayService.this)
        );
        if(decision==NoticeInbox.SurfaceDecision.SUPPRESSED_LOCK_OR_MAINTENANCE||decision==NoticeInbox.SurfaceDecision.IN_APP_DIALOG){
            removeOverlay();cancelFallback(fallbackId);stopSelf();return;
        }
        String id=next.optString("message_id"),text=next.optString("text","");
        if(!fallbackId.isEmpty()&&!id.equals(fallbackId))cancelFallback(fallbackId);
        if(decision==NoticeInbox.SurfaceDecision.OVERLAY){
            cancelFallback(id);
            if(overlay!=null&&id.equals(shownId)){
                handler.postDelayed(this,POLL_MS);return;
            }
            if(showOverlay(id,text)){
                LauncherDiagnostics.recordOperationalEvent(NoticeOverlayService.this,"notice_surface","overlay_shown");
                if(NoticeInbox.mark(NoticeOverlayService.this,id,1))ManagedSync.invalidate(NoticeOverlayService.this);
            }else{
                // addView failed (for example the overlay token was revoked):
                // do not record the notice as shown; use the fallback surface only if permitted.
                LauncherDiagnostics.recordOperationalEvent(NoticeOverlayService.this,"notice_surface","overlay_blocked_fallback");
                if(notificationsAllowed(NoticeOverlayService.this))showFallbackIfNeeded(id,text);
            }
        }else if(decision==NoticeInbox.SurfaceDecision.NOTIFICATION_FALLBACK){
            removeOverlay();
            showFallbackIfNeeded(id,text);
        }else{
            // Neither overlay nor notification permission is granted; never claim displayed or fallback_notified.
            removeOverlay();
            LauncherDiagnostics.recordOperationalEvent(NoticeOverlayService.this,"notice_surface","permission_restricted");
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
        Button read=new Button(this);read.setAllCaps(false);read.setText("Đã đọc");
        read.setOnClickListener(v->acknowledge(id));
        actions.addView(read,new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,dp(44)));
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
        if(!notificationsAllowed(this))return false;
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
            .setAutoCancel(false).setOnlyAlertOnce(true).setContentIntent(content)
            .addAction(new Notification.Action.Builder(android.R.drawable.ic_menu_send,"Đã đọc",ackPending).build());
        try{
            manager.notify(fallbackNotificationId(id),builder.build());
            fallbackId=id;
            return true;
        }catch(RuntimeException ignored){return false;}
    }
    private void acknowledge(String id){
        if(NoticeInbox.mark(this,id,2))ManagedSync.invalidate(this);
        removeOverlay();cancelFallback(id);
        handler.removeCallbacks(tick);
        handler.post(tick);
    }
    private void removeOverlay(){
        if(overlay!=null&&windowManager!=null)try{windowManager.removeView(overlay);}catch(RuntimeException ignored){ }
        overlay=null;shownId="";
    }
    private void cancelFallback(String id){
        NotificationManager manager=(NotificationManager)getSystemService(Context.NOTIFICATION_SERVICE);
        if(manager!=null&&id!=null&&!id.isEmpty())try{manager.cancel(fallbackNotificationId(id));}catch(RuntimeException ignored){ }
        if(id==null||id.equals(fallbackId))fallbackId="";
    }
    private void shutdown(){
        handler.removeCallbacks(tick);removeOverlay();cancelFallback(fallbackId);stopSelf();
    }
    @Override public void onDestroy(){
        if(activeInstance==this)activeInstance=null;
        handler.removeCallbacks(tick);
        removeOverlay();cancelFallback(fallbackId);
        foregroundStarted=false;
        if(Build.VERSION.SDK_INT>=24)stopForeground(STOP_FOREGROUND_REMOVE);else stopForeground(true);
        super.onDestroy();
    }
    @Override public IBinder onBind(Intent intent){return null;}
    private int dp(int value){return Math.round(value*getResources().getDisplayMetrics().density);}
}
