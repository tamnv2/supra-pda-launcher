package vn.supra.pdalauncher;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.PixelFormat;
import android.os.Build;
import android.os.IBinder;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.LinearLayout;
import android.widget.TextView;

/** LIMITED_OVERLAY lock when Device Owner LockTask is unavailable. */
public class LockOverlayService extends Service {
    private static volatile boolean active;
    private static final String CHANNEL="pda_lock_overlay";
    private WindowManager windowManager;
    private View overlay;
    @Override public void onCreate(){super.onCreate();active=false;}
    @Override public int onStartCommand(Intent intent,int flags,int startId){
        try{show(intent==null?"":intent.getStringExtra("reason"));}catch(RuntimeException e){stopSelf();return START_NOT_STICKY;}
        return START_STICKY;
    }
    private void show(String reason){
        NotificationManager manager=(NotificationManager)getSystemService(Context.NOTIFICATION_SERVICE);
        if(Build.VERSION.SDK_INT>=26){
            NotificationChannel channel=new NotificationChannel(CHANNEL,"Khóa PDA",NotificationManager.IMPORTANCE_LOW);
            if(manager!=null)manager.createNotificationChannel(channel);
        }
        Notification.Builder builder=Build.VERSION.SDK_INT>=26?new Notification.Builder(this,CHANNEL):new Notification.Builder(this);
        builder.setSmallIcon(android.R.drawable.ic_lock_lock).setContentTitle("PDA đang bị khóa")
            .setContentText("Lớp phủ khóa đang hiển thị").setOngoing(true);
        startForeground(9911,builder.build());
        if(overlay!=null){active=true;return;}
        windowManager=(WindowManager)getSystemService(Context.WINDOW_SERVICE);
        if(windowManager==null)throw new IllegalStateException("No window manager");
        LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setGravity(Gravity.CENTER);
        root.setBackgroundColor(Color.rgb(16,20,24));
        TextView title=new TextView(this);title.setText("PDA ĐANG BỊ KHÓA");title.setTextColor(Color.WHITE);
        title.setTextSize(28);title.setGravity(Gravity.CENTER);
        TextView detail=new TextView(this);detail.setTextColor(Color.rgb(210,214,220));detail.setTextSize(16);
        detail.setGravity(Gravity.CENTER);detail.setPadding(48,32,48,0);
        detail.setText(reason==null||reason.trim().isEmpty()
            ?"Thiết bị đang bị khóa bởi quản trị.\nVui lòng liên hệ quản trị viên."
            :"Thiết bị đang bị khóa bởi quản trị.\n"+reason.trim());
        TextView instruction=new TextView(this);
        instruction.setText(LauncherUiDecisions.LOCK_INSTRUCTION_TEXT);
        instruction.setTextColor(Color.rgb(255,224,130));
        instruction.setTextSize(18);
        instruction.setTypeface(android.graphics.Typeface.DEFAULT,android.graphics.Typeface.BOLD);
        instruction.setGravity(Gravity.CENTER);
        instruction.setSingleLine(false);
        instruction.setPadding(48,28,48,0);
        root.addView(title);root.addView(detail);root.addView(instruction);
        int type=Build.VERSION.SDK_INT>=26?WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY:WindowManager.LayoutParams.TYPE_PHONE;
        WindowManager.LayoutParams params=new WindowManager.LayoutParams(WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.MATCH_PARENT,type,
            WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN|WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS|
                WindowManager.LayoutParams.FLAG_FULLSCREEN|WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED,
            PixelFormat.TRANSLUCENT);
        params.gravity=Gravity.CENTER;
        windowManager.addView(root,params);
        overlay=root;
        // Only report active after WindowManager really attached the view.
        active=true;
    }
    @Override public void onDestroy(){
        active=false;
        if(overlay!=null&&windowManager!=null)try{windowManager.removeView(overlay);}catch(RuntimeException ignored){ }
        overlay=null;super.onDestroy();
    }
    @Override public IBinder onBind(Intent intent){return null;}
    static void stop(Context c){
        active=false;
        try{c.getApplicationContext().stopService(new Intent(c.getApplicationContext(),LockOverlayService.class));}catch(RuntimeException ignored){ }
    }
    static boolean isActive(){return active;}
}
