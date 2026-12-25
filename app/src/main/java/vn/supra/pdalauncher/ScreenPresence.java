package vn.supra.pdalauncher;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Build;
import android.os.PowerManager;
import android.os.SystemClock;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.json.JSONObject;

/**
 * Interactive screen presence emitter (1A/2A/3A).
 * Single process-wide receiver on ApplicationContext (works with or without GuardService),
 * monotonic sequence + per-boot session_id (immune to wall-clock jump after battery swap),
 * WS-first small event + HTTP sync fallback snapshot, zero extra polling/timers/wake locks.
 */
final class ScreenPresence {
    static final long ON_RENEWAL_INTERVAL_MS = 90_000L;
    static final long HTTP_ON_FALLBACK_COOLDOWN_MS = 5_000L;

    interface Transport {
        boolean isWsConnected();
        boolean sendWs(JSONObject message);
        void triggerHttpSync(Context context);
    }

    private static final Transport DEFAULT_TRANSPORT = new Transport() {
        @Override public boolean isWsConnected() { return ManagedEvents.connected(); }
        @Override public boolean sendWs(JSONObject message) { return ManagedEvents.sendScreen(message); }
        @Override public void triggerHttpSync(Context context) { ManagedSync.run(context, true, null); }
    };

    private static final AtomicBoolean REGISTERED = new AtomicBoolean(false);
    private static volatile BroadcastReceiver receiver;

    private static String sessionId = newSessionId();
    private static long seq = 0L;
    private static boolean hasState = false;
    private static boolean interactive = false;
    private static long changedMonoMs = 0L;
    private static long lastSentOnMonoMs = -ON_RENEWAL_INTERVAL_MS;
    private static long lastHttpOnTriggerMonoMs = -HTTP_ON_FALLBACK_COOLDOWN_MS;

    private ScreenPresence() {}

    private static String newSessionId() {
        return UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    }

    /** Reset internal state for unit tests. */
    static synchronized void resetForTest(String customSessionId) {
        sessionId = (customSessionId != null && !customSessionId.isEmpty()) ? customSessionId : newSessionId();
        seq = 0L;
        hasState = false;
        interactive = false;
        changedMonoMs = 0L;
        lastSentOnMonoMs = -ON_RENEWAL_INTERVAL_MS;
        lastHttpOnTriggerMonoMs = -HTTP_ON_FALLBACK_COOLDOWN_MS;
    }

    static void ensureRegistered(Context context) {
        if (context == null) return;
        Context app = context.getApplicationContext();
        if (app == null) return;
        if (!REGISTERED.compareAndSet(false, true)) return;
        BroadcastReceiver br = new BroadcastReceiver() {
            @Override public void onReceive(Context c, Intent intent) {
                if (intent == null) return;
                String action = intent.getAction();
                if (Intent.ACTION_SCREEN_ON.equals(action)) {
                    onInteractiveObserved(app, true, SystemClock.elapsedRealtime(), DEFAULT_TRANSPORT);
                } else if (Intent.ACTION_SCREEN_OFF.equals(action)) {
                    onInteractiveObserved(app, false, SystemClock.elapsedRealtime(), DEFAULT_TRANSPORT);
                }
            }
        };
        IntentFilter filter = new IntentFilter();
        filter.addAction(Intent.ACTION_SCREEN_ON);
        filter.addAction(Intent.ACTION_SCREEN_OFF);
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                app.registerReceiver(br, filter, Context.RECEIVER_NOT_EXPORTED);
            } else {
                app.registerReceiver(br, filter);
            }
            receiver = br;
        } catch (RuntimeException ignored) {
            REGISTERED.set(false);
        }
    }

    static boolean queryInteractive(Context context) {
        if (context == null) return false;
        try {
            PowerManager pm = (PowerManager) context.getApplicationContext().getSystemService(Context.POWER_SERVICE);
            return pm != null && pm.isInteractive();
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    /** Reconcile current PowerManager.isInteractive() during existing lifecycle hooks/ticks. */
    static void reconcile(Context context, boolean allowRenewal) {
        if (context == null) return;
        Context app = context.getApplicationContext();
        ensureRegistered(app);
        if (OfflineSessionJournal.revoked(app) || !OfflineSessionJournal.enrolled(app)) return;
        boolean current = queryInteractive(app);
        long nowMono = SystemClock.elapsedRealtime();
        reconcileAt(app, current, nowMono, allowRenewal, DEFAULT_TRANSPORT);
    }

    /** Send current interactive state immediately when WS opens. */
    static void sendOnOpen(Context context) {
        if (context == null) return;
        Context app = context.getApplicationContext();
        ensureRegistered(app);
        if (OfflineSessionJournal.revoked(app) || !OfflineSessionJournal.enrolled(app)) return;
        boolean current = queryInteractive(app);
        sendOnOpenAt(app, current, SystemClock.elapsedRealtime(), DEFAULT_TRANSPORT);
    }

    static synchronized void onInteractiveObserved(Context app, boolean nextInteractive, long nowMono, Transport transport) {
        boolean transitioned = !hasState || interactive != nextInteractive;
        if (!transitioned) return;
        hasState = true;
        interactive = nextInteractive;
        seq++;
        changedMonoMs = nowMono;
        JSONObject msg = buildWsMessage(nowMono);
        boolean sentWs = msg != null && transport.isWsConnected() && transport.sendWs(msg);
        if (nextInteractive) {
            if (sentWs) {
                lastSentOnMonoMs = nowMono;
            } else if (nowMono - lastHttpOnTriggerMonoMs >= HTTP_ON_FALLBACK_COOLDOWN_MS) {
                lastHttpOnTriggerMonoMs = nowMono;
                transport.triggerHttpSync(app);
            }
        }
    }

    static synchronized void reconcileAt(Context app, boolean currentInteractive, long nowMono, boolean allowRenewal, Transport transport) {
        if (!hasState || interactive != currentInteractive) {
            onInteractiveObserved(app, currentInteractive, nowMono, transport);
            return;
        }
        // While screen stays ON, periodically renew ON signal on existing ticks (no new timer!)
        if (allowRenewal && currentInteractive && (nowMono - lastSentOnMonoMs >= ON_RENEWAL_INTERVAL_MS)) {
            JSONObject msg = buildWsMessage(nowMono);
            if (msg != null && transport.isWsConnected() && transport.sendWs(msg)) {
                lastSentOnMonoMs = nowMono;
            }
        }
    }

    static synchronized void sendOnOpenAt(Context app, boolean currentInteractive, long nowMono, Transport transport) {
        if (!hasState || interactive != currentInteractive) {
            hasState = true;
            interactive = currentInteractive;
            seq++;
            changedMonoMs = nowMono;
        }
        JSONObject msg = buildWsMessage(nowMono);
        if (msg != null && transport.sendWs(msg) && currentInteractive) {
            lastSentOnMonoMs = nowMono;
        }
    }

    /** HTTP sync fallback snapshot (never sends stale ON if current screen is OFF). */
    static JSONObject snapshotForHttp(Context context) {
        if (context == null) return null;
        Context app = context.getApplicationContext();
        ensureRegistered(app);
        boolean current = queryInteractive(app);
        return snapshotForHttpAt(current, SystemClock.elapsedRealtime());
    }

    static synchronized JSONObject snapshotForHttpAt(boolean currentInteractive, long nowMono) {
        if (!hasState || interactive != currentInteractive) {
            hasState = true;
            interactive = currentInteractive;
            seq++;
            changedMonoMs = nowMono;
        }
        return buildPayload(nowMono);
    }

    private static JSONObject buildPayload(long nowMono) {
        try {
            long ageMs = Math.max(0L, nowMono - changedMonoMs);
            return new JSONObject()
                .put("interactive", interactive)
                .put("seq", seq)
                .put("session_id", sessionId)
                .put("age_ms", ageMs);
        } catch (Exception ignored) {
            return null;
        }
    }

    private static JSONObject buildWsMessage(long nowMono) {
        JSONObject payload = buildPayload(nowMono);
        if (payload == null) return null;
        try {
            return new JSONObject()
                .put("type", "screen")
                .put("screen_v1", payload);
        } catch (Exception ignored) {
            return null;
        }
    }
}
