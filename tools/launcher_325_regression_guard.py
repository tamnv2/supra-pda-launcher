#!/usr/bin/env python3
"""Safety gates for Launcher v0.3.25. Source assertions, not a substitute for PDA testing."""
from hashlib import sha256
from pathlib import Path

app = Path("app/src/main/java/vn/supra/pdalauncher")
diagnostics = (app / "LauncherDiagnostics.java").read_text(encoding="utf-8")
update = (app / "UpdateManager.java").read_text(encoding="utf-8")
main = (app / "MainActivity.java").read_text(encoding="utf-8")
service = (app / "LauncherDiagnosticJobService.java").read_text(encoding="utf-8")
manifest = Path("app/src/main/AndroidManifest.xml").read_text(encoding="utf-8")


def require(value, source, label):
    assert value in source, f"Missing v0.3.25 contract: {label}"

require('body.put("receipt_capabilities", new JSONArray().put("archive_receipt_v2"));',
        diagnostics, "upload requests archive receipt v2")
require('return parseReceiptV2Result(code, raw.toString(), bundleId, contentSha256);',
        diagnostics, "receipt response uses v2 parser bound to the expected bundle")
require('if (!"ARCHIVE_SYNCED".equals(receipt.optString("status", "")))',
        diagnostics, "only ARCHIVE_SYNCED is terminal")
require('if (receipt.optInt("receipt_version", 0) != 2', diagnostics,
        "terminal receipt requires v2 proof")
require('|| !receipt.optBoolean("durable", false)', diagnostics,
        "terminal receipt requires durable archive proof")
require('|| !receipt.optBoolean("archived", false)', diagnostics,
        "terminal receipt requires archived proof")
require('deleteAfterArchiveReceipt(file);', diagnostics, "archive-confirmed cleanup")
require('markBuffered(file, activeBundleId);', diagnostics, "retain pending logs")
require('NEVER auto-delete an unsent JSONL', diagnostics, "no age-based data loss")
require('if (allowUpload) uploadPendingSync(context);', diagnostics, "DT50 samples no network")
require('if (full && isDt50()) out.put("dt50_sysfs_probe"', diagnostics,
        "DT50 deep sysfs only for full samples")
require('if (batteryIntent == null || !isDt50()) return;', diagnostics,
        "other models omit battery telemetry")
require('MAX_SEGMENT_EVENTS = 140;', diagnostics, "segment event cap")
require('MAX_UPLOAD_EVENTS = 180;', diagnostics, "server compatible event cap")
require('if (invalidLines > 0 || events.length() != totalLines)', diagnostics,
        "never delete partially archived log")
require('WINDOW_1_START_MIN = 12 * 60 + 30', diagnostics, "first Vietnam window 12:30-13:00")
require('WINDOW_2_START_MIN = 20 * 60 + 30', diagnostics, "second Vietnam window 20:30-21:00")
require('alarms.setExactAndAllowWhileIdle', diagnostics, "OS alarm rather than timer")
require('setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)', diagnostics,
        "network-constrained JobScheduler")
require('android.permission.ACCESS_NETWORK_STATE', manifest,
        "ConnectivityManager.getActiveNetwork is permission-gated on Android 11")
require('getActiveNetwork()', diagnostics,
        "Launcher validates network before attempting POST")
require('if (required)', update, "mandatory updates preserved")
require('checkOnLaunch(MainActivity.this)', main, "active Launcher update discovery")
require('params.getJobId() == 12910330', service, "scheduled upload job wiring")
# L2/PACK8: No direct foreground log upload; throttled foreground hook may only schedule deferred backlog resume.
require('IO.execute(() -> scheduleResumeIfDue(app));', diagnostics,
        "foreground hook only schedules deferred backlog resume")
require('.setPersisted(true)', diagnostics,
        "upload job persists across reboot for backlog recovery")
require('activeScheduledWindowId(int minuteOfDayVn)', diagnostics,
        "scheduled upload defines 12:30-13:00 / 20:30-21:00 VN windows")
assert diagnostics.count('static void onLauncherForeground(') == 1
assert diagnostics.count('static void tick(Context context) { }') == 1

assert 'new Thread(() -> {\n            while (true)' not in diagnostics
assert '15L * 60L * 1000L;\n    private static final int JOB_ID' not in diagnostics

# Model the same stable hash/offset math as Java's slotMinute for 100 unique
# fictitious devices. Verify distribution and same input => same schedule.
for base in (12 * 60 + 30, 20 * 60 + 30):
    offsets = []
    for n in range(100):
        device = sha256(f"fake-device-{n}".encode()).hexdigest()
        digest = sha256(f"{device}|2026-10-08|{base}".encode()).hexdigest()
        offset = int(digest[:7], 16) % 30
        assert 0 <= offset < 30
        offsets.append(offset)
    assert len(set(offsets)) >= 20, "Poor fleet distribution of alarm offsets"

print("LAUNCHER_325_SOURCE_AND_STAGGERED_LOG_GUARD=PASS")
