package vn.supra.pdalauncher;

import java.util.Calendar;
import java.util.Locale;
import java.util.TimeZone;

/**
 * R3 Owner quiet window (2027-01-02) for the daily diagnostics upload.
 *
 * Between 00:00 (inclusive) and 05:00 (exclusive) Asia/Ho_Chi_Minh no NEW
 * log-upload request may be started by the Launcher. The window covers every
 * trigger path - startup, manual send, retry, flush, crash recovery, alarm,
 * JobScheduler and backlog replay - because the single gate sits in
 * LauncherDiagnostics.uploadFile(), immediately before the POST.
 *
 * Deliberately NOT gated: durable local recording (JSONL segments are written
 * before the gate), the GET /status receipt (an ACK for a request that already
 * left must still be applied), log view/export and all other work.
 *
 * Pure functions only so the window is unit-testable off-device, and the zone is
 * explicit: the device default zone never decides this. Nothing is queued and
 * nothing wakes at 05:00, so withheld work is delivered by the next ordinary
 * turn - no simultaneous flush and no per-missed-schedule replay.
 *
 * java.util.Calendar/TimeZone (not java.time) keeps this valid on the Launcher's
 * minSdk 23 floor without core-library desugaring.
 */
final class LogUploadQuietHours {

    static final String ZONE_ID = "Asia/Ho_Chi_Minh";
    static final TimeZone ZONE = TimeZone.getTimeZone(ZONE_ID);

    /** 00:00 inclusive. */
    static final int START_SECOND_OF_DAY = 0;
    /** 05:00 exclusive. */
    static final int END_SECOND_OF_DAY = 5 * 60 * 60;

    /** Test seam only; production always reads the system clock. */
    static volatile Long nowOverrideMs = null;

    private LogUploadQuietHours() {}

    static long nowMs() {
        Long override = nowOverrideMs;
        return override != null ? override.longValue() : System.currentTimeMillis();
    }

    static boolean isWithinWindow(long epochMillis) {
        Calendar calendar = Calendar.getInstance(ZONE, Locale.US);
        calendar.setTimeInMillis(epochMillis);
        int secondOfDay = calendar.get(Calendar.HOUR_OF_DAY) * 60 * 60
                + calendar.get(Calendar.MINUTE) * 60
                + calendar.get(Calendar.SECOND);
        return secondOfDay >= START_SECOND_OF_DAY && secondOfDay < END_SECOND_OF_DAY;
    }
}
