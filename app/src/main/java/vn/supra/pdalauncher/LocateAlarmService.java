package vn.supra.pdalauncher;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;

/**
 * Foreground service ensuring the "Tắt chuông cảnh báo" stop action is always reachable
 * on the PDA (even when locked, screen off, or inside another app) within Android background limits.
 */
public class LocateAlarmService extends Service {
    static final String ACTION_START = "vn.supra.pdalauncher.ACTION_LOCATE_START";
    static final String ACTION_STOP_LOCAL = "vn.supra.pdalauncher.ACTION_LOCATE_STOP_LOCAL";
    private static final String CHANNEL_ID = "supra_pda_locate_alarm";
    private static final int NOTIFICATION_ID = 4901;
    private static volatile boolean foregroundStarted;

    static boolean isForegroundStarted() {
        return foregroundStarted;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        ensureChannel();
        startForeground(NOTIFICATION_ID, buildNotification());
        foregroundStarted = true;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        ensureChannel();
        startForeground(NOTIFICATION_ID, buildNotification());
        foregroundStarted = true;
        String action = intent != null ? intent.getAction() : null;
        if (ACTION_STOP_LOCAL.equals(action)) {
            LocateController.stopLocal(getApplicationContext());
            ManagedSync.invalidate(getApplicationContext());
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        if (!LocateController.isRinging(getApplicationContext())) {
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        return START_NOT_STICKY;
    }

    @Override
    public void onDestroy() {
        foregroundStarted = false;
        super.onDestroy();
        try {
            stopForeground(true);
        } catch (RuntimeException ignored) {}
    }

    private void ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null && nm.getNotificationChannel(CHANNEL_ID) == null) {
                NotificationChannel ch = new NotificationChannel(
                        CHANNEL_ID,
                        "Định vị PDA",
                        NotificationManager.IMPORTANCE_HIGH);
                ch.setSound(null, null); // Sound is managed by LocateController USAGE_ALARM player.
                nm.createNotificationChannel(ch);
            }
        }
    }

    private Notification buildNotification() {
        Intent stopIntent = new Intent(this, LocateAlarmService.class);
        stopIntent.setAction(ACTION_STOP_LOCAL);
        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M ? PendingIntent.FLAG_IMMUTABLE : 0);
        PendingIntent stopPi = PendingIntent.getService(this, 1, stopIntent, piFlags);

        Intent openIntent = new Intent(this, MainActivity.class);
        openIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent openPi = PendingIntent.getActivity(this, 2, openIntent, piFlags);

        Notification.Builder b = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        b.setSmallIcon(android.R.drawable.ic_lock_silent_mode_off)
                .setContentTitle("Đang phát chuông tìm PDA")
                .setContentText("Bấm Tắt chuông cảnh báo để dừng âm thanh.")
                .setOngoing(true)
                .setContentIntent(openPi)
                .addAction(new Notification.Action.Builder(
                        android.R.drawable.ic_media_pause,
                        "Tắt chuông cảnh báo",
                        stopPi).build());
        return b.build();
    }
}
