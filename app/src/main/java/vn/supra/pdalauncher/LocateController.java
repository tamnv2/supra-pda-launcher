package vn.supra.pdalauncher;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.media.AudioAttributes;
import android.media.AudioDeviceInfo;
import android.media.AudioFocusRequest;
import android.media.AudioManager;
import android.media.MediaPlayer;
import android.media.RingtoneManager;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import org.json.JSONObject;

/**
 * Independent Device Locate / Ring controller (S4).
 * - Completely separate revision & state from TimedLock and OfflineSessionJournal.
 * - Plays local alarm audio via USAGE_ALARM checking speaker output (never headset-only).
 * - 60-second monotonic timer starts when playback actually starts.
 * - Stop on PDA works offline without OTP, without unlocking TimedLock, exiting kiosk, or exiting MNV.
 * - Never replays an already-started revision after crash/reboot or duplicate sync.
 */
final class LocateController {
    private LocateController() {}

    static final long DEFAULT_DURATION_MS = 60_000L;
    private static final String PREFS = "managed_locate_v1";

    interface Clock {
        long elapsedRealtime();
    }

    enum PlayOutcome {
        STARTED,
        FAILED_NO_PERMISSION,
        FAILED_PLAYBACK,
        FAILED_NO_OUTPUT
    }

    interface AlarmPlayer {
        PlayOutcome start(Context c);
        void stop();
    }

    interface Listener {
        void onLocateStateChanged(boolean ringing);
    }

    private static volatile Clock clock = SystemClock::elapsedRealtime;
    private static volatile AlarmPlayer player = new DefaultAlarmPlayer();
    private static volatile Listener listener;
    private static final Handler mainHandler = new Handler(Looper.getMainLooper());

    private static boolean activeRinging;
    private static long activeRevision;
    private static long ringStartElapsed;
    private static PowerManager.WakeLock wakeLock;
    private static Runnable timeoutTask;

    private static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    static void setTestHooks(Clock testClock, AlarmPlayer testPlayer) {
        clock = testClock != null ? testClock : SystemClock::elapsedRealtime;
        player = testPlayer != null ? testPlayer : new DefaultAlarmPlayer();
    }

    static void setListener(Listener l) {
        listener = l;
    }

    static synchronized boolean isRinging(Context c) {
        return activeRinging;
    }

    static synchronized long revision(Context c) {
        return prefs(c).getLong("revision", 0L);
    }

    static synchronized long activeRevision() {
        return activeRevision;
    }

    static synchronized void onBoot(Context c) {
        // Never auto-replay a locate command that had already started before crash/reboot.
        stopPlaybackOnly(c);
        prefs(c).edit().putBoolean("in_flight", false).commit();
    }

    static synchronized void onLifecycleRevokedOrHandover(Context c) {
        if (activeRinging) {
            stopInternal(c, "STOPPED_LOCAL", "LIFECYCLE_REVOKED");
        }
    }

    static synchronized void populateSyncRequest(Context c, JSONObject req) throws Exception {
        SharedPreferences p = prefs(c);
        req.put("locate_v1", true);
        req.put("locate_received_revision", p.getLong("revision", 0L));
        String pendingState = p.getString("pending_ack_state", "");
        long pendingRev = p.getLong("pending_ack_revision", 0L);
        if (!pendingState.isEmpty() && pendingRev > 0L) {
            req.put("locate_state", pendingState);
            req.put("locate_state_revision", pendingRev);
            String reason = p.getString("pending_ack_reason", "");
            if (!reason.isEmpty()) req.put("locate_reason", reason);
        }
    }

    static synchronized void accept(Context c, JSONObject serverLocate) {
        if (serverLocate == null) return;
        if (OfflineSessionJournal.revoked(c) || OfflineSessionJournal.maintenanceLocked(c)) {
            onLifecycleRevokedOrHandover(c);
            return;
        }
        long rev = serverLocate.optLong("revision", 0L);
        String desired = serverLocate.optString("desired_state", "IDLE");
        long serverEndRev = serverLocate.optLong("end_revision", 0L);
        String serverStatus = serverLocate.optString("status", "IDLE");

        SharedPreferences p = prefs(c);
        long localRev = p.getLong("revision", 0L);
        long startedRev = p.getLong("started_revision", 0L);
        long endedRev = p.getLong("ended_revision", 0L);
        long pendingRev = p.getLong("pending_ack_revision", 0L);

        // Clear pending ACK once server reflects our terminal/ringing state for that revision.
        if (pendingRev > 0L && (serverEndRev >= pendingRev || (pendingRev == rev && serverStatus.equals(p.getString("pending_ack_state", ""))))) {
            p.edit().remove("pending_ack_state").remove("pending_ack_revision").remove("pending_ack_reason").commit();
        }

        if (rev < localRev) return;

        if ("IDLE".equals(desired)) {
            p.edit().putLong("revision", rev).commit();
            if (activeRinging && rev >= activeRevision) {
                stopInternalForRevision(c, rev, "STOPPED_REMOTE", "MANAGER_STOP");
            }
            return;
        }

        if ("RINGING".equals(desired)) {
            // Never replay an already-started or already-ended revision on retry/reconnect/reboot.
            if (rev <= startedRev || rev <= endedRev) {
                p.edit().putLong("revision", rev).commit();
                return;
            }
            if (activeRinging && activeRevision == rev) return;

            // Stop any prior player before starting new revision (never two players at once).
            if (activeRinging) {
                stopPlaybackOnly(c);
            }

            // Enforce ringer policy right before playing; do not block playback on best-effort policy warning.
            RingerPolicy.Result ringerRes = RingerPolicy.enforce(c, "locate_start", true);
            PlayOutcome outcome = player.start(c);
            if (outcome != PlayOutcome.STARTED) {
                String failState = outcome.name();
                String failReason = ringerRes.permissionMissing ? ringerRes.code : failState;
                p.edit()
                        .putLong("revision", rev)
                        .putLong("started_revision", rev)
                        .putLong("ended_revision", rev)
                        .putString("pending_ack_state", failState)
                        .putLong("pending_ack_revision", rev)
                        .putString("pending_ack_reason", failReason)
                        .commit();
                return;
            }

            activeRinging = true;
            activeRevision = rev;
            ringStartElapsed = clock.elapsedRealtime();
            acquireWakeLock(c);
            scheduleTimeout(c, rev, DEFAULT_DURATION_MS);

            p.edit()
                    .putLong("revision", rev)
                    .putLong("started_revision", rev)
                    .putBoolean("in_flight", true)
                    .putString("pending_ack_state", "RINGING")
                    .putLong("pending_ack_revision", rev)
                    .putString("pending_ack_reason", "")
                    .commit();

            startForegroundAlertService(c);
            notifyListener(true);
        }
    }

    /** Stop ringing locally on the PDA: works offline, no OTP, preserves TimedLock & MNV & ringer policy. */
    static synchronized void stopLocal(Context c) {
        if (!activeRinging) {
            stopForegroundAlertService(c);
            return;
        }
        stopInternal(c, "STOPPED_LOCAL", "USER_STOPPED");
    }

    /** Check monotonic timeout (called by timer or directly by unit tests with fake clock). */
    static synchronized void checkTimeout(Context c) {
        if (!activeRinging) return;
        long elapsed = clock.elapsedRealtime() - ringStartElapsed;
        if (elapsed >= DEFAULT_DURATION_MS) {
            stopInternal(c, "STOPPED_TIMEOUT", "TIMEOUT_60S");
        }
    }

    private static void stopInternal(Context c, String terminalState, String reason) {
        stopInternalForRevision(c, activeRevision, terminalState, reason);
    }

    private static void stopInternalForRevision(Context c, long ackRevision, String terminalState, String reason) {
        long rev = ackRevision > 0L ? ackRevision : activeRevision;
        stopPlaybackOnly(c);
        prefs(c).edit()
                .putLong("ended_revision", Math.max(prefs(c).getLong("ended_revision", 0L), rev))
                .putBoolean("in_flight", false)
                .putString("pending_ack_state", terminalState)
                .putLong("pending_ack_revision", rev)
                .putString("pending_ack_reason", reason)
                .commit();
        notifyListener(false);
    }

    private static void stopPlaybackOnly(Context c) {
        activeRinging = false;
        activeRevision = 0L;
        if (timeoutTask != null) {
            mainHandler.removeCallbacks(timeoutTask);
            timeoutTask = null;
        }
        try {
            player.stop();
        } catch (RuntimeException ignored) {}
        releaseWakeLock();
        stopForegroundAlertService(c);
    }

    private static void scheduleTimeout(Context c, long rev, long delayMs) {
        if (timeoutTask != null) mainHandler.removeCallbacks(timeoutTask);
        final Context appCtx = c.getApplicationContext();
        timeoutTask = () -> {
            synchronized (LocateController.class) {
                if (activeRinging && activeRevision == rev) {
                    checkTimeout(appCtx);
                }
            }
        };
        mainHandler.postDelayed(timeoutTask, delayMs);
    }

    private static void acquireWakeLock(Context c) {
        releaseWakeLock();
        try {
            PowerManager pm = (PowerManager) c.getSystemService(Context.POWER_SERVICE);
            if (pm != null) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "supra:locate_alarm");
                wakeLock.setReferenceCounted(false);
                wakeLock.acquire(DEFAULT_DURATION_MS + 5_000L);
            }
        } catch (RuntimeException ignored) {}
    }

    private static void releaseWakeLock() {
        try {
            if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
        } catch (RuntimeException ignored) {}
        wakeLock = null;
    }

    private static void startForegroundAlertService(Context c) {
        try {
            Intent i = new Intent(c, LocateAlarmService.class);
            i.setAction(LocateAlarmService.ACTION_START);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                c.startForegroundService(i);
            } else {
                c.startService(i);
            }
        } catch (RuntimeException ignored) {}
    }

    private static void stopForegroundAlertService(Context c) {
        if (!LocateAlarmService.isForegroundStarted()) {
            return;
        }
        try {
            c.stopService(new Intent(c, LocateAlarmService.class));
        } catch (RuntimeException ignored) {}
    }

    private static void notifyListener(boolean ringing) {
        Listener l = listener;
        if (l != null) {
            try {
                l.onLocateStateChanged(ringing);
            } catch (RuntimeException ignored) {}
        }
    }

    private static final class DefaultAlarmPlayer implements AlarmPlayer {
        private MediaPlayer mp;
        private AudioManager am;
        private AudioFocusRequest focusReq;

        @Override
        public synchronized PlayOutcome start(Context c) {
            stop();
            am = (AudioManager) c.getSystemService(Context.AUDIO_SERVICE);
            if (am == null) return PlayOutcome.FAILED_NO_OUTPUT;

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                AudioDeviceInfo[] outs = am.getDevices(AudioManager.GET_DEVICES_OUTPUTS);
                boolean hasSpeaker = false;
                for (AudioDeviceInfo dev : outs) {
                    if (dev.getType() == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER) {
                        hasSpeaker = true;
                        break;
                    }
                }
                if (!hasSpeaker && outs.length == 0) {
                    return PlayOutcome.FAILED_NO_OUTPUT;
                }
            }

            AudioAttributes attrs = new AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_ALARM)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                    .build();
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    focusReq = new AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT)
                            .setAudioAttributes(attrs)
                            .build();
                    am.requestAudioFocus(focusReq);
                } else {
                    am.requestAudioFocus(null, AudioManager.STREAM_ALARM, AudioManager.AUDIOFOCUS_GAIN_TRANSIENT);
                }
            } catch (SecurityException se) {
                return PlayOutcome.FAILED_NO_PERMISSION;
            } catch (RuntimeException ignored) {}

            Uri uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM);
            if (uri == null) uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE);
            if (uri == null) uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION);
            if (uri == null) return PlayOutcome.FAILED_PLAYBACK;

            try {
                mp = new MediaPlayer();
                mp.setAudioAttributes(attrs);
                mp.setLooping(true);
                mp.setDataSource(c, uri);
                mp.prepare();
                mp.start();
                return PlayOutcome.STARTED;
            } catch (SecurityException se) {
                stop();
                return PlayOutcome.FAILED_NO_PERMISSION;
            } catch (Exception e) {
                stop();
                return PlayOutcome.FAILED_PLAYBACK;
            }
        }

        @Override
        public synchronized void stop() {
            if (mp != null) {
                try {
                    if (mp.isPlaying()) mp.stop();
                } catch (RuntimeException ignored) {}
                try {
                    mp.release();
                } catch (RuntimeException ignored) {}
                mp = null;
            }
            if (am != null) {
                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && focusReq != null) {
                        am.abandonAudioFocusRequest(focusReq);
                    } else {
                        am.abandonAudioFocus(null);
                    }
                } catch (RuntimeException ignored) {}
                focusReq = null;
                am = null;
            }
        }
    }
}
