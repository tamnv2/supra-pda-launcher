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
import android.widget.ScrollView;
import android.widget.TextView;
import org.json.JSONObject;

/** Single-box NoticeInbox surface: uses overlay outside Launcher; never places notice text on status bar. */
public class NoticeOverlayService extends Service {
    private static final String CHANNEL_OVERLAY="pda_notice_overlay";
    private static final String CHANNEL_FALLBACK="pda_notice_alert";
    private static final String ACTION_ACK="vn.supra.pdalauncher.action.NOTICE_ACK";
    private static final int FGS_ID=9912;
    private static final long POLL_MS=1000L;
    private static final NetworkDiagnostics.RateLimiter REASON_LOG_LIMIT=new NetworkDiagnostics.RateLimiter(30_000L,12);
    private static volatile boolean launcherForeground;
    private static volatile NoticeOverlayService activeInstance;
    private final Handler handler=new Handler(Looper.getMainLooper());
    private WindowManager windowManager;
    private View overlay;
    private String shownId="";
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
    /** Cancel legacy fallback notifications strictly belonging to the old notice channel/IDs. */
    static void cleanupLegacyFallbacks(Context context){
        if(context==null)return;
        Context app=context.getApplicationContext();
        NotificationManager manager=(NotificationManager)app.getSystemService(Context.NOTIFICATION_SERVICE);
        if(manager==null)return;
        try{
            if(Build.VERSION.SDK_INT>=23){
                android.service.notification.StatusBarNotification[] active=manager.getActiveNotifications();
                if(active!=null){
                    for(android.service.notification.StatusBarNotification sbn:active){
                        if(sbn==null||sbn.getNotification()==null)continue;
                        boolean isLegacyChannel=Build.VERSION.SDK_INT>=26&&CHANNEL_FALLBACK.equals(sbn.getNotification().getChannelId());
                        boolean isLegacyRange=Build.VERSION.SDK_INT<26&&app.getPackageName().equals(sbn.getPackageName())
                            &&sbn.getId()>=10000&&sbn.getId()<=42767;
                        if(isLegacyChannel||isLegacyRange){
                            try{manager.cancel(sbn.getTag(),sbn.getId());}catch(RuntimeException ignored){}
                        }
                    }
                }
            }
            if(Build.VERSION.SDK_INT>=26){
                manager.deleteNotificationChannel(CHANNEL_FALLBACK);
            }
        }catch(RuntimeException ignored){}
    }
    private static void recordBlockedReason(Context c,String reason){
        NoticeInbox.setLastSurfaceReason(reason);
        if(c!=null&&REASON_LOG_LIMIT.allow(reason,android.os.SystemClock.elapsedRealtime())){
            LauncherDiagnostics.recordOperationalEvent(c,"notice_surface",reason);
        }
    }
    /** Start/re-check the overlay service when the inbox has a pending notice and Launcher is not foreground. */
    static void refresh(Context context){
        if(context==null)return;
        Context c=context.getApplicationContext();
        cleanupLegacyFallbacks(c);
        if(OfflineSessionJournal.revoked(c)){recordBlockedReason(c,"revoked");return;}
        if(OfflineSessionJournal.maintenanceLocked(c)){
            recordBlockedReason(c,"maintenance");
            JSONObject pending=NoticeInbox.next(c);
            if(pending!=null&&NoticeInbox.markDeferred(c,pending.optString("message_id",""),"maintenance","SUPPRESSED_LOCK_OR_MAINTENANCE"))ManagedSync.invalidate(c);
            return;
        }
        if(LockController.gate(c)||LockController.locked(c)||LockController.securityLocked(c)
                ||LockActivity.isActive()||LockOverlayService.isActive()){
            recordBlockedReason(c,"locked");
            JSONObject pending=NoticeInbox.next(c);
            if(pending!=null&&NoticeInbox.markDeferred(c,pending.optString("message_id",""),"locked","SUPPRESSED_LOCK_OR_MAINTENANCE"))ManagedSync.invalidate(c);
            return;
        }
        if(launcherForeground)return;
        JSONObject pending=NoticeInbox.next(c);
        if(pending==null){NoticeInbox.setLastSurfaceReason("idle");return;}
        if(Build.VERSION.SDK_INT>=23&&!Settings.canDrawOverlays(c)){
            // No overlay permission: keep notice pending in inbox; NEVER post status notification or spin service.
            recordBlockedReason(c,"overlay_permission_missing");
            if(NoticeInbox.markDeferred(c,pending.optString("message_id",""),"overlay_permission_missing","DEFERRED_NO_PERMISSION"))ManagedSync.invalidate(c);
            return;
        }
        try{
            Intent intent=new Intent(c,NoticeOverlayService.class);
            if(Build.VERSION.SDK_INT>=26)c.startForegroundService(intent);else c.startService(intent);
        }catch(RuntimeException ignored){
            recordBlockedReason(c,"fgs_start_blocked");
            if(NoticeInbox.markDeferred(c,pending.optString("message_id",""),"fgs_start_blocked","DEFERRED_NO_PERMISSION"))ManagedSync.invalidate(c);
        }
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
        cleanupLegacyFallbacks(this);
    }
    @Override public int onStartCommand(Intent intent,int flags,int startId){
        ensureForeground();
        String action=intent==null?"":intent.getAction();
        if(ACTION_ACK.equals(action)){
            // Ignore stale pre-upgrade notification PendingIntents so they can never ACK a notice incorrectly.
            String id=intent.getStringExtra("message_id");
            if(id!=null)cancelFallbackForId(this,id);
            recordBlockedReason(this,"legacy_ack_ignored");
        }
        handler.removeCallbacks(tick);
        handler.post(tick);
        return START_NOT_STICKY;
    }
    private void ensureForeground(){
        if(foregroundStarted)return;
        NotificationManager manager=(NotificationManager)getSystemService(Context.NOTIFICATION_SERVICE);
        if(Build.VERSION.SDK_INT>=26){
            NotificationChannel channel=new NotificationChannel(CHANNEL_OVERLAY,"Dịch vụ Launcher",NotificationManager.IMPORTANCE_MIN);
            channel.setSound(null,null);
            channel.enableVibration(false);
            channel.setShowBadge(false);
            if(manager!=null)manager.createNotificationChannel(channel);
        }
        Intent open=new Intent(this,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent content=PendingIntent.getActivity(this,0,open,PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder=Build.VERSION.SDK_INT>=26?new Notification.Builder(this,CHANNEL_OVERLAY):new Notification.Builder(this);
        builder.setSmallIcon(android.R.drawable.ic_dialog_info).setContentTitle("Launcher PDA")
            .setContentText("Dịch vụ hiển thị thông báo").setOngoing(true).setOnlyAlertOnce(true).setContentIntent(content);
        startForeground(FGS_ID,builder.build());
        foregroundStarted=true;
    }
    private final Runnable tick=new Runnable(){public void run(){
        if(OfflineSessionJournal.revoked(NoticeOverlayService.this)){recordBlockedReason(NoticeOverlayService.this,"revoked");shutdown();return;}
        boolean locked=LockController.locked(NoticeOverlayService.this)||LockController.securityLocked(NoticeOverlayService.this)
            ||LockController.gate(NoticeOverlayService.this)||LockActivity.isActive()||LockOverlayService.isActive();
        JSONObject next=NoticeInbox.next(NoticeOverlayService.this);
        boolean canOverlay=Build.VERSION.SDK_INT<23||Settings.canDrawOverlays(NoticeOverlayService.this);
        NoticeInbox.SurfaceDecision decision=NoticeInbox.decideSurface(
            next!=null,
            false,
            locked,
            OfflineSessionJournal.maintenanceLocked(NoticeOverlayService.this),
            launcherForeground,
            canOverlay,
            false
        );
        if(decision==NoticeInbox.SurfaceDecision.SUPPRESSED_LOCK_OR_MAINTENANCE){
            if(locked){
                recordBlockedReason(NoticeOverlayService.this,"locked");
                if(next!=null&&NoticeInbox.markDeferred(NoticeOverlayService.this,next.optString("message_id",""),"locked","SUPPRESSED_LOCK_OR_MAINTENANCE"))ManagedSync.invalidate(NoticeOverlayService.this);
            }else if(OfflineSessionJournal.maintenanceLocked(NoticeOverlayService.this)){
                recordBlockedReason(NoticeOverlayService.this,"maintenance");
                if(next!=null&&NoticeInbox.markDeferred(NoticeOverlayService.this,next.optString("message_id",""),"maintenance","SUPPRESSED_LOCK_OR_MAINTENANCE"))ManagedSync.invalidate(NoticeOverlayService.this);
            }else NoticeInbox.setLastSurfaceReason("idle");
            shutdown();return;
        }
        if(decision==NoticeInbox.SurfaceDecision.IN_APP_DIALOG){
            shutdown();return;
        }
        String id=next.optString("message_id"),text=next.optString("text","");
        cancelFallbackForId(NoticeOverlayService.this,id);
        if(decision==NoticeInbox.SurfaceDecision.OVERLAY){
            if(overlay!=null&&id.equals(shownId)){
                handler.postDelayed(this,POLL_MS);return;
            }
            if(showOverlay(id,text)){
                NoticeInbox.setLastSurfaceReason("shown_overlay");
                if(REASON_LOG_LIMIT.allow("overlay_shown",android.os.SystemClock.elapsedRealtime())){
                    LauncherDiagnostics.recordOperationalEvent(NoticeOverlayService.this,"notice_surface","overlay_shown");
                }
                if(NoticeInbox.markDisplayed(NoticeOverlayService.this,id,"shown_overlay","OVERLAY"))ManagedSync.invalidate(NoticeOverlayService.this);
                handler.postDelayed(this,POLL_MS);
            }else{
                // addView failed: keep notice pending, log filtered reason, stop cleanly (no fallback, no tight retry loop).
                recordBlockedReason(NoticeOverlayService.this,"add_view_failed");
                if(NoticeInbox.markDeferred(NoticeOverlayService.this,id,"add_view_failed","DEFERRED_NO_PERMISSION"))ManagedSync.invalidate(NoticeOverlayService.this);
                shutdown();
            }
        }else{
            // No overlay permission: keep notice pending, never claim displayed/read/fallback_notified, stop cleanly.
            recordBlockedReason(NoticeOverlayService.this,"overlay_permission_missing");
            if(NoticeInbox.markDeferred(NoticeOverlayService.this,id,"overlay_permission_missing","DEFERRED_NO_PERMISSION"))ManagedSync.invalidate(NoticeOverlayService.this);
            shutdown();
        }
    }};
    private boolean showOverlay(String id,String text){
        removeOverlay();
        if(windowManager==null)windowManager=(WindowManager)getSystemService(Context.WINDOW_SERVICE);
        if(windowManager==null)return false;
        DisplayMetrics metrics=getResources().getDisplayMetrics();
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
        ScrollView bodyScroll=new ScrollView(this);
        bodyScroll.setFillViewport(false);
        TextView body=new TextView(this);
        body.setText(text);body.setTextColor(0xFF263445);body.setTextSize(14f);
        body.setPadding(0,dp(6),0,dp(8));
        bodyScroll.addView(body,new ScrollView.LayoutParams(ScrollView.LayoutParams.MATCH_PARENT,ScrollView.LayoutParams.WRAP_CONTENT));
        int maxBodyHeight=Math.max(dp(80),Math.min(dp(220),Math.round(metrics.heightPixels*0.42f)));
        LinearLayout.LayoutParams bodyLp=new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT);
        if(text!=null&&text.length()>140)bodyLp.height=maxBodyHeight;
        root.addView(bodyScroll,bodyLp);
        LinearLayout actions=new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);actions.setGravity(Gravity.END);
        Button read=new Button(this);read.setAllCaps(false);read.setText("Đã đọc");
        read.setMinimumHeight(dp(48));
        read.setOnClickListener(v->acknowledge(id));
        LinearLayout.LayoutParams readLp=new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,dp(48));
        readLp.topMargin=dp(6);
        actions.addView(read,readLp);
        root.addView(actions,new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT));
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
    private void acknowledge(String id){
        if(id==null||!id.equals(shownId)||OfflineSessionJournal.revoked(this))return;
        if(NoticeInbox.mark(this,id,2))ManagedSync.invalidate(this);
        removeOverlay();cancelFallbackForId(this,id);
        handler.removeCallbacks(tick);
        handler.post(tick);
    }
    private void removeOverlay(){
        if(overlay!=null&&windowManager!=null)try{windowManager.removeView(overlay);}catch(RuntimeException ignored){ }
        overlay=null;shownId="";
    }
    private void shutdown(){
        handler.removeCallbacks(tick);removeOverlay();stopSelf();
    }
    @Override public void onDestroy(){
        if(activeInstance==this)activeInstance=null;
        handler.removeCallbacks(tick);
        removeOverlay();
        foregroundStarted=false;
        if(Build.VERSION.SDK_INT>=24)stopForeground(STOP_FOREGROUND_REMOVE);else stopForeground(true);
        super.onDestroy();
    }
    @Override public IBinder onBind(Intent intent){return null;}
    private int dp(int value){return Math.round(value*getResources().getDisplayMetrics().density);}
}
