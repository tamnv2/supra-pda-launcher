package vn.supra.pdalauncher;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Foreground service ensuring the "Tắt chuông cảnh báo" stop action is always reachable
 * on the PDA (even when locked, screen off, or inside another app) within Android background limits.
 */
public class LocateAlarmService extends Service {
    static final String ACTION_START = "vn.supra.pdalauncher.ACTION_LOCATE_START";
    static final String ACTION_STOP_LOCAL = "vn.supra.pdalauncher.ACTION_LOCATE_STOP_LOCAL";
    private static final String CHANNEL_ID = "supra_pda_locate_alarm";
    private static final int NOTIFICATION_ID = 4901;
    private static final Handler mainHandler = new Handler(Looper.getMainLooper());
    private static final AtomicInteger pendingStarts = new AtomicInteger(0);
    private static volatile LocateAlarmService activeInstance;

    static void noteStartDispatched() {
        pendingStarts.incrementAndGet();
    }

    static void noteStartFailed() {
        pendingStarts.updateAndGet(n -> Math.max(0, n - 1));
    }

    /** Safely stop the foreground service only when no startForegroundService() call is in flight.
     *  If a start is still queued in AMS, onStartCommand() will satisfy startForeground() first
     *  and then immediately stopSelf() because LocateController.isRinging() is false. */
    static void requestStop() {
        mainHandler.post(() -> {
            LocateAlarmService svc = activeInstance;
            if (svc != null && pendingStarts.get() == 0 && !LocateController.isRinging(svc.getApplicationContext())) {
                try {
                    svc.stopForeground(true);
                } catch (RuntimeException ignored) {}
                svc.stopSelf();
            }
        });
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
        activeInstance = this;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        ensureChannel();
        startForeground(NOTIFICATION_ID, buildNotification());
        activeInstance = this;
        String action = intent != null ? intent.getAction() : null;
        if (ACTION_START.equals(action)) {
            pendingStarts.updateAndGet(n -> Math.max(0, n - 1));
        }
        if (ACTION_STOP_LOCAL.equals(action)) {
            LocateController.stopLocal(getApplicationContext());
            ManagedSync.invalidate(getApplicationContext());
        }
        if (!LocateController.isRinging(getApplicationContext()) && pendingStarts.get() == 0) {
            stopForeground(true);
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        return START_NOT_STICKY;
    }

    @Override
    public void onDestroy() {
        if (activeInstance == this) {
            activeInstance = null;
        }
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
