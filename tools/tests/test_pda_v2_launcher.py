import unittest
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
JAVA = ROOT / "app/src/main/java/vn/supra/pdalauncher"


class PdaV2LauncherTests(unittest.TestCase):
    def test_reconnect_priority_is_security_journal_then_commands(self):
        relay = (JAVA / "ManagedRelay.java").read_text()
        self.assertLess(relay.index("V2Commands.processSecurity"), relay.index("V2Commands.flushJournal"))
        self.assertLess(relay.index("V2Commands.flushJournal"), relay.index("V2Commands.processPending"))
        self.assertIn("if(!LockController.securityLocked(c)&&", relay)
        self.assertIn('request.put("journal_pending",true)', relay)

    def test_commands_ack_then_result_with_condition_gate(self):
        commands = (JAVA / "V2Commands.java").read_text()
        self.assertIn('put("stage","ACK")', commands)
        self.assertIn('put("stage","RESULT")', commands)
        self.assertIn("condition_matched", commands)
        self.assertIn("revokeSessionIfMatches", commands)
        self.assertIn("processUnlockOnly", commands)
        for command_type in ("LOCK", "UNLOCK", "SECURITY_LOCK", "REASSIGN_REVOKE_LOCK", "NOTIFY"):
            self.assertIn('"' + command_type + '"', commands)

    def test_battery_material_change_and_reconnect_resend(self):
        battery = (JAVA / "BatteryTelemetry.java").read_text()
        self.assertIn("Math.abs(oldPct-pct)>=5", battery)
        self.assertIn("(oldPct<=15)!=(pct<=15)", battery)
        self.assertIn("(oldPct<=10)!=(pct<=10)", battery)
        self.assertIn("(oldPct<100)!=(pct<100)", battery)
        self.assertIn("oldCharging!=charging", battery)
        self.assertIn("Math.max(p.getLong(\"revision\",0L)+1,System.currentTimeMillis())", battery)
        events = (JAVA / "ManagedEvents.java").read_text()
        self.assertIn("BatteryTelemetry.sendOnOpen(c)", events)
        self.assertIn("static void sendBattery", events)

    def test_exit_journal_and_used_otps_commit_atomically(self):
        journal = (JAVA / "OfflineSessionJournal.java").read_text()
        self.assertIn('AdminOtp.verify(c,code,false)', journal)
        self.assertIn("OfflineUnlockCode.response(key", journal)
        self.assertIn('j.put("v2_journal",pendingJournal).put("journal_seq",seq).put("used_otps",used)', journal)
        self.assertIn("OfflineSessionState.empty(s.deviceKey)", journal)
        self.assertIn('j.remove("exit_challenge")', journal)

    def test_manifest_declares_two_layer_lock(self):
        ns = "{http://schemas.android.com/apk/res/android}"
        root = ET.parse(ROOT / "app/src/main/AndroidManifest.xml").getroot()
        permissions = [x.get(ns + "name") for x in root.findall("uses-permission")]
        self.assertIn("android.permission.SYSTEM_ALERT_WINDOW", permissions)
        self.assertIn("android.permission.FOREGROUND_SERVICE_SPECIAL_USE", permissions)
        activity = next(x for x in root.findall("./application/activity") if x.get(ns + "name") == ".LockActivity")
        self.assertEqual(activity.get(ns + "exported"), "false")
        service = next(x for x in root.findall("./application/service") if x.get(ns + "name") == ".LockOverlayService")
        self.assertEqual(service.get(ns + "foregroundServiceType"), "specialUse")

    def test_notice_overlay_is_realtime_fallback_and_lock_safe(self):
        service = (JAVA / "NoticeOverlayService.java").read_text()
        self.assertIn("TYPE_APPLICATION_OVERLAY", service)
        self.assertIn("WindowManager", service)
        self.assertIn("startForeground", service)
        self.assertIn("NoticeInbox.next", service)
        self.assertIn("NoticeInbox.mark(NoticeOverlayService.this,id,1)", service)
        self.assertIn("NoticeInbox.mark(this,id,2)", service)
        self.assertIn("ManagedSync.invalidate", service)
        self.assertIn("Settings.canDrawOverlays", service)
        self.assertIn("showFallback", service)
        self.assertIn("LockController.locked", service)
        self.assertIn("LockController.securityLocked", service)
        self.assertIn("Đã đọc", service)
        self.assertIn("Đóng", service)

        ns = "{http://schemas.android.com/apk/res/android}"
        root = ET.parse(ROOT / "app/src/main/AndroidManifest.xml").getroot()
        notice_service = next(x for x in root.findall("./application/service")
                              if x.get(ns + "name") == ".NoticeOverlayService")
        self.assertEqual(notice_service.get(ns + "exported"), "false")
        self.assertEqual(notice_service.get(ns + "foregroundServiceType"), "specialUse")

        activity = (JAVA / "MainActivity.java").read_text()
        self.assertIn("if(Settings.canDrawOverlays(this)){NoticeOverlayService.refresh(this);return;}", activity)
        self.assertIn("LockController.securityLocked(this)||LockActivity.isActive()||LockOverlayService.isActive()", activity)
        relay = (JAVA / "ManagedRelay.java").read_text()
        self.assertIn("NoticeOverlayService.refresh(c)", relay)
        commands = (JAVA / "V2Commands.java").read_text()
        deliver = commands.index("private static void deliverNotice")
        self.assertIn("NoticeOverlayService.refresh(c)", commands[deliver:])
        lock = (JAVA / "LockController.java").read_text()
        self.assertIn("NoticeOverlayService.stop(app)", lock)
        self.assertLess(lock.index("NoticeOverlayService.stop(app)"), lock.index("String existing=level(app)"))
        self.assertIn("NoticeOverlayService.refresh(app)", lock)

    def test_menu_has_two_tiers_and_otp_gate(self):
        activity = (JAVA / "MainActivity.java").read_text()
        tier_one = ("Thông tin thiết bị", "Thoát / Đổi MNV", "Hộp thông báo", "Đồng bộ ngay", "Wi-Fi / Cài đặt nhanh")
        tier_two = ("Cài đặt Android", "Nhật ký chẩn đoán", "Bảo trì / Gỡ khóa", "Đặt lại liên kết")
        start = activity.index("private void showLauncherMenu")
        admin_otp = activity.index("private void showAdminOtpMenu")
        admin_menu = activity.index("private void showAdminMenu")
        tier_one_block = activity[start:admin_otp]
        otp_block = activity[admin_otp:admin_menu]
        tier_two_block = activity[admin_menu:activity.index("private void showDeviceInfoDialog")]
        for label in tier_one:
            self.assertIn('"' + label + '"', tier_one_block)
        for label in tier_two:
            self.assertIn('"' + label + '"', tier_two_block)
        self.assertIn('setNeutralButton("Quản trị (OTP)"', tier_one_block)
        self.assertIn("AdminOtp.available", otp_block)
        self.assertIn("showFleetAdminOtp", otp_block)
        self.assertIn("showAdminMenu()", otp_block)

    def test_machine_condition_label_is_cached_and_above_serial(self):
        activity = (JAVA / "MainActivity.java").read_text()
        condition = (JAVA / "DeviceCondition.java").read_text()
        self.assertIn('setText("Tình trạng máy: "+label)', activity)
        for label in ("Nguyên vẹn", "Vỡ màn hình", "Hư hỏng"):
            self.assertIn('"' + label + '"', condition)
        self.assertIn("SharedPreferences", condition)
        self.assertIn("INTACT", condition)
        self.assertIn("SCREEN_BROKEN", condition)
        self.assertIn("DAMAGED", condition)
        self.assertIn("accept(Context c,JSONObject server)", condition)
        barcode_pos = activity.index("deviceIdentityCard.addView(deviceBarcode,")
        condition_pos = activity.index("deviceConditionText = new TextView(this)")
        serial_pos = activity.index("deviceIdText = new TextView(this)")
        self.assertLess(barcode_pos, condition_pos)
        self.assertLess(condition_pos, serial_pos)
        relay = (JAVA / "ManagedRelay.java").read_text()
        self.assertIn("DeviceCondition.accept(c,value)", relay)
        self.assertIn("updateDeviceConditionUi()", activity)


if __name__ == "__main__":
    unittest.main()
