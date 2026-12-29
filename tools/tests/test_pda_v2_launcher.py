import unittest
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
JAVA = ROOT / "app/src/main/java/vn/supra/pdalauncher"


class PdaV2LauncherTests(unittest.TestCase):
    def test_admin_menu_opens_existing_physical_pairing(self):
        admin = (JAVA / "AdminActivity.java").read_text(encoding="utf-8")
        self.assertIn('"Ghép nối Offline OTP",v->showManagedPairing()', admin)
        pairing = admin.split("private void showManagedPairing()", 1)[1]
        self.assertLess(pairing.index("if(!Prefs.isAdminSession(this))return"),
                        pairing.index("if(OfflineSessionJournal.enrolled(this))"))
        self.assertLess(pairing.index("if(OfflineSessionJournal.enrolled(this))"),
                        pairing.index("EditText input"))
        self.assertIn('raw.matches("[0-9a-f]{64}:[0-9a-f]{64}")', pairing)
        self.assertIn("raw.substring(0,64),raw.substring(65)", pairing)

    def test_physical_repairing_accepts_and_applies_preserved_loan_revision(self):
        relay = (JAVA / "ManagedRelay.java").read_text(encoding="utf-8")
        pair = relay.split("static synchronized void pair(", 1)[1].split(
            "private static final class ReapprovalPending", 1
        )[0]
        self.assertIn("if(!Prefs.isAdminSession(c)||OfflineSessionJournal.enrolled(c))", pair)
        self.assertIn('!result.getString("session").isEmpty()', pair)
        self.assertIn('result.optInt("return_pending",0)!=0', pair)
        self.assertIn('!result.optString("conflict_session","").isEmpty()', pair)
        self.assertIn('result.getLong("loan_rev")<0', pair)
        self.assertNotIn('result.getLong("loan_rev")!=0', pair)
        self.assertLess(pair.index("OfflineSessionJournal.provisionVerified(c,device,key,result,apps)"),
                        pair.index("OfflineSessionJournal.applyServerSession(c,result)"))
        self.assertLess(pair.index("OfflineSessionJournal.applyServerSession(c,result)"),
                        pair.index("AdminOtp.observe(c,result)"))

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
        journal = (JAVA / "OfflineSessionJournal.java").read_text(encoding="utf-8")
        verifier = (JAVA / "UnifiedOtpVerifier.java").read_text(encoding="utf-8")
        exit_block = journal[
            journal.index("static synchronized UnifiedOtpVerifier.Result confirmOfflineExitDetailed"):
            journal.index("static synchronized boolean revokeSessionIfMatches")
        ]
        self.assertIn("UnifiedOtpVerifier.verify(", exit_block)
        self.assertIn("UnifiedOtpVerifier.Purpose.EXIT_SESSION", exit_block)
        self.assertIn('s.session.equals(j.optString("exit_session",""))', exit_block)
        self.assertIn('s.employee.equals(j.optString("exit_employee",""))', exit_block)
        self.assertLess(exit_block.index("if(!res.valid)return res;"),
                        exit_block.index('j.put("v2_journal",pendingJournal).put("journal_seq",seq).put("used_otps",used)'))
        self.assertIn('j.put("v2_journal",pendingJournal).put("journal_seq",seq).put("used_otps",used)', exit_block)
        self.assertIn("OfflineSessionState.empty(s.deviceKey)", exit_block)
        self.assertIn('j.remove("exit_challenge")', exit_block)
        self.assertIn('boolean is8DigitExe = (in.purpose == Purpose.EXIT_SESSION) && code.matches("[0-9]{8}");', verifier)
        self.assertIn("OfflineUnlockCode.response(", verifier)
        self.assertIn("exeReplayDigest(in.deviceKey, in.exeChallenge, in.activeEmployee)", verifier)
        self.assertIn("in.activeSession.equals(in.recoveryChallengeSession)", verifier)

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
        service = (JAVA / "NoticeOverlayService.java").read_text(encoding="utf-8")
        # Strip comments so assertions validate executable code only.
        def _strip_comments(code):
            out, i, n = [], 0, len(code)
            in_str = in_char = False
            while i < n:
                ch = code[i]
                nxt = code[i + 1] if i + 1 < n else ""
                if in_str:
                    out.append(ch)
                    if ch == "\\" and i + 1 < n: out.append(nxt); i += 2; continue
                    if ch == '"': in_str = False
                elif in_char:
                    out.append(ch)
                    if ch == "\\" and i + 1 < n: out.append(nxt); i += 2; continue
                    if ch == "'": in_char = False
                elif ch == "/" and nxt == "/":
                    while i < n and code[i] != "\n": i += 1
                    continue
                elif ch == "/" and nxt == "*":
                    i += 2
                    while i + 1 < n and not (code[i] == "*" and code[i + 1] == "/"): i += 1
                    i += 2
                    continue
                else:
                    if ch == '"': in_str = True
                    elif ch == "'": in_char = True
                    out.append(ch)
                i += 1
            return "".join(out)
        code = _strip_comments(service)
        self.assertIn("TYPE_APPLICATION_OVERLAY", code)
        self.assertIn("WindowManager", code)
        self.assertIn("startForeground", code)
        self.assertIn("CHANNEL_OVERLAY", code)
        self.assertIn("NoticeInbox.next", code)
        self.assertIn('NoticeInbox.markDisplayed(NoticeOverlayService.this,id,"shown_overlay","OVERLAY")', code)
        self.assertIn("NoticeInbox.mark(this,id,2)", code)
        self.assertEqual(code.count("NoticeInbox.mark("), 1)
        self.assertNotIn("NoticeInbox.mark(NoticeOverlayService.this,id,1)", code)
        self.assertNotIn("showFallback(", code)
        self.assertNotIn("showFallbackIfNeeded(", code)
        self.assertIn("ManagedSync.invalidate", code)
        self.assertIn("Settings.canDrawOverlays", code)
        self.assertIn("LockController.locked", code)
        self.assertIn("LockController.securityLocked", code)
        self.assertIn("Đã đọc", code)
        self.assertIn("handleRevoked", code)
        self.assertIn("cleanupLegacyFallbacks", code)

        ns = "{http://schemas.android.com/apk/res/android}"
        root = ET.parse(ROOT / "app/src/main/AndroidManifest.xml").getroot()
        notice_service = next(x for x in root.findall("./application/service")
                              if x.get(ns + "name") == ".NoticeOverlayService")
        self.assertEqual(notice_service.get(ns + "exported"), "false")
        self.assertEqual(notice_service.get(ns + "foregroundServiceType"), "specialUse")

        activity = (JAVA / "MainActivity.java").read_text()
        self.assertIn("NoticeOverlayService.setLauncherForeground(this,true);", activity)
        self.assertIn("LockActivity.isActive()||LockOverlayService.isActive()", activity)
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

    def test_p0_duplicate_command_never_skips_condition_gate(self):
        commands = (JAVA / "V2Commands.java").read_text()
        execute = commands[commands.index("private static void execute"):commands.index("private static void finish")]
        self.assertNotIn("boolean duplicate", execute)
        self.assertNotIn("!duplicate", execute)
        # Re-read the durable session/revision AFTER the ACK round-trip, then
        # re-check the command condition before any revocation.
        self.assertIn("JSONObject current=observed(c);", execute)
        self.assertLess(execute.index("transport.call(\"command-ack\",ack)"), execute.index("JSONObject current=observed(c);"))
        self.assertIn("if(!security&&!conditionMatches(command,current))", execute)
        self.assertLess(execute.index("!conditionMatches(command,current)"), execute.index("revokeSessionIfMatches"))
        self.assertIn("if(!revoked){", execute)
        self.assertIn("revokeSessionIfMatches(c,id,conditionSession,conditionRevision", execute)

    def test_p0_reassign_revoke_lock_keeps_old_session_until_command_runs(self):
        relay = (JAVA / "ManagedRelay.java").read_text()
        remote = relay[relay.index("private static JSONObject remote(Context c)"):relay.index("static String discoveryFingerprint")]
        self.assertIn("OfflineSessionJournal.noteConditionalCommands(c,value);", remote)
        self.assertIn("OfflineSessionJournal.reconcileConditionalHolds(c,value);", remote)
        self.assertIn("boolean conditionalHold=V2Commands.hasConditionalRevocation(value)||OfflineSessionJournal.conditionalHeld(c);", remote)
        self.assertIn("if(!conditionalHold&&!OfflineSessionJournal.offlineJournalPending(c)", remote)
        self.assertLess(remote.index("noteConditionalCommands"), remote.index("applyServerRevision(c,value)"))
        process = relay[relay.index("private static JSONObject processV2Commands"):relay.index("private static void syncApproved")]
        self.assertLess(process.index("V2Commands.processPending(c,server,transport)"),
                        process.index("V2Commands.hasConditionalRevocation(server)"))
        self.assertIn("snapshot.remove(\"commands\");", process)
        self.assertIn("OfflineSessionJournal.applyServerRevision(c,snapshot);", process)
        commands = (JAVA / "V2Commands.java").read_text()
        self.assertIn("static boolean hasConditionalRevocation(JSONObject server)", commands)
        self.assertIn('"REASSIGN_REVOKE_LOCK".equals(type)||"RECALL_LOAN".equals(type)', commands)
        journal = (JAVA / "OfflineSessionJournal.java").read_text()
        apply = journal[journal.index("static synchronized boolean applyServerRevision"):journal.index("static synchronized void applyServerSession")]
        self.assertIn("if(V2Commands.hasConditionalRevocation(remote)||conditionalHolds(j).length()>0)return false;", apply)
        self.assertIn("conditional_holds", journal)
        self.assertIn("noteConditionalCommands", journal)

    def test_p0_lock_reports_success_only_after_verified_two_layers(self):
        lock = (JAVA / "LockController.java").read_text()
        self.assertIn("getLockTaskModeState", lock)
        self.assertIn("getLockTaskModeState()==ActivityManager.LOCK_TASK_MODE_LOCKED", lock)
        self.assertNotIn("getLockTaskModeState()!=ActivityManager.LOCK_TASK_MODE_NONE", lock)
        self.assertNotIn("LOCK_TASK_MODE_PINNED)", lock)
        self.assertIn("private static boolean verified(", lock)
        self.assertIn("lockTaskRunning(c)&&LockActivity.isActive()&&LockOverlayService.isActive()", lock)
        self.assertIn("startOverlay(c,reason);", lock)
        self.assertIn("waitFor(()->LockOverlayService.isActive())", lock)
        self.assertNotRegex(lock, r'c\.startActivity\(intent\);\s*return FULL_DO;')
        overlay = (JAVA / "LockOverlayService.java").read_text()
        self.assertIn("windowManager.addView(root,params);", overlay)
        self.assertLess(overlay.index("windowManager.addView(root,params);"), overlay.rindex("active=true;"))
        self.assertNotIn("onCreate(){super.onCreate();active=true;}", overlay)

    def test_p0_security_lock_failure_keeps_gate_and_self_heals(self):
        lock = (JAVA / "LockController.java").read_text()
        self.assertIn('static boolean securityLocked(Context c){return prefs(c).getBoolean("security",false);}', lock)
        self.assertNotIn('getBoolean("security",false)&&locked(c)', lock)
        self.assertIn("static boolean gate(Context c){return locked(c)||securityLocked(c);}", lock)
        self.assertIn('boolean securityRequired=security||prefs(app).getBoolean("security",false);', lock)
        self.assertIn('putBoolean("security",securityRequired)', lock)
        # The durable security gate must be committed BEFORE any lock layer is started.
        before_show = lock[lock.index("static synchronized String lock"):lock.index("String applied=show(app,FULL_DO,reason);")]
        self.assertIn('putBoolean("security",true).commit()', before_show)
        self.assertLess(lock.index('putBoolean("security",true).commit()'), lock.index("String applied=show(app,FULL_DO,reason);"))
        reconcile = lock[lock.index("static synchronized void reconcile"):]
        self.assertIn("if(!securityLocked(c)&&!locked(c))return;", reconcile)
        self.assertIn("if(!verified(c,existing))", reconcile)
        self.assertIn("lock(c,securityLocked(c),commandId,reason);", reconcile)
        guard = (JAVA / "GuardService.java").read_text()
        self.assertIn("LockController.reconcile(GuardService.this)", guard)
        activity = (JAVA / "MainActivity.java").read_text()
        self.assertIn("LockController.reconcile(this)", activity)
        self.assertIn("LockController.gate(this)", activity)
        journal = (JAVA / "OfflineSessionJournal.java").read_text()
        self.assertIn("LockController.gate(c)", journal)

    def test_p0_offline_chain_ab_c_journals_and_revisions(self):
        journal = (JAVA / "OfflineSessionJournal.java").read_text()
        borrow = journal[journal.index("static synchronized OfflineSessionState borrowLocal"):journal.index("static synchronized OfflineSessionState request")]
        self.assertNotIn("journal(j).length()!=0", borrow)
        self.assertNotIn("pending.length()!=0", borrow)
        self.assertIn("queue.length()>=MAX_PENDING", borrow)
        self.assertIn("long expected=nextJournalRevision(j);", borrow)
        self.assertIn("appendBorrow(c,j,after.session,canonical,expected);", borrow)
        self.assertLess(borrow.index("appendBorrow("), borrow.index("save(c,j,after);"))
        helper = journal[journal.index("private static long nextJournalRevision"):journal.index("static synchronized void acknowledgeVerified")]
        self.assertIn('revision+="HANDOVER".equals(entryType)?2L:1L;', helper)
        self.assertIn("orderedJournal(j)", helper)
        borrow_helper = journal[journal.index("private static void appendBorrow"):journal.index("static synchronized void acknowledgeVerified")]
        self.assertIn('put("entry_type","BORROW").put("sequence",seq)', borrow_helper)
        exit_block = journal[journal.index("static synchronized boolean confirmOfflineExit"):journal.index("static synchronized boolean revokeSessionIfMatches")]
        self.assertIn('long seq=nextJournalSequence(j);', exit_block)
        self.assertIn('.put("entry_type","EXIT")', exit_block)
        self.assertIn('j.put("v2_journal",pendingJournal).put("journal_seq",seq).put("used_otps",used);', exit_block)
        self.assertIn("save(c,j,OfflineSessionState.empty(s.deviceKey));", exit_block)
        self.assertNotIn('j.put("pending",new JSONArray())', exit_block)

    def test_p1_totp_window_covers_minus_two_to_plus_two_steps(self):
        otp = (JAVA / "AdminOtp.java").read_text(encoding="utf-8")
        verifier = (JAVA / "UnifiedOtpVerifier.java").read_text(encoding="utf-8")
        self.assertIn("UnifiedOtpVerifier.verify(", otp)
        self.assertIn("UnifiedOtpVerifier.Purpose.ADMIN", otp)
        self.assertNotIn("for(long n=step-1;n<=step+1;n++)", otp)
        self.assertIn("static final long STEP_MS = 30_000L;", verifier)
        self.assertIn("static final long WINDOW_STEPS = 2L;", verifier)
        self.assertIn("long startStep = Math.max(0L, centerStep - WINDOW_STEPS);", verifier)
        self.assertIn("long endStep = centerStep + WINDOW_STEPS;", verifier)
        self.assertIn("for (long n = startStep; n <= endStep; n++)", verifier)
        self.assertNotIn("WINDOW_STEPS = 3L", verifier)
        self.assertIn("in.recoveryChallengeKeyVer == in.deviceKeyVersion", verifier)
        self.assertIn("in.recoveryChallengeBoot == in.currentBoot", verifier)
        self.assertIn("delta >= 0L && delta <= LOCK_MS", verifier)
        self.assertIn("mergeStrongestLockout(", verifier)
        self.assertIn("static final int MAX_FAILURES = 3;", verifier)
        self.assertIn("static final long LOCK_MS = 300_000L;", verifier)

    def test_p1_security_lock_reapplied_after_journal_flush(self):
        relay = (JAVA / "ManagedRelay.java").read_text()
        process = relay[relay.index("private static JSONObject processV2Commands"):relay.index("private static void syncApproved")]
        flush = process.index("V2Commands.flushJournal")
        pending = process.index("V2Commands.processPending")
        refreshed = process[flush:pending]
        self.assertIn("server=remote(c);", refreshed)
        self.assertIn("V2Commands.processSecurity(c,server,transport);", refreshed)
        self.assertIn("V2Commands.processUnlockOnly(c,server,transport);", refreshed)
        self.assertLess(process.index("server=remote(c);", flush),
                        process.index("V2Commands.processSecurity(c,server,transport);", flush))

    def test_p1_recall_loan_ack_condition_revoke_without_approval_or_lock(self):
        commands = (JAVA / "V2Commands.java").read_text()
        known = commands[commands.index("private static boolean known"):commands.index("private static JSONObject observed")]
        self.assertIn('"RECALL_LOAN".equals(type)', known)
        execute = commands[commands.index("private static void execute"):commands.index("private static void finish")]
        branch = execute[execute.index('}else if("RECALL_LOAN".equals(type)){'):execute.index('}else if("NOTIFY".equals(type)){')]
        self.assertIn("revokeSessionIfMatches(c,id,conditionSession,conditionRevision,committed)", branch)
        self.assertNotIn("LockController.lock", branch)
        self.assertNotIn("setReapproval", branch)
        self.assertLess(execute.index("!conditionMatches(command,current)"), execute.index('"RECALL_LOAN".equals(type)'))
        self.assertIn('put("stage","RESULT")', commands)
        # The RESULT (status=EXECUTED + observed_*) is stored atomically with
        # the local session revocation and replayed idempotently if lost.
        self.assertIn("JSONObject committed=resultPayload(id,type,true,\"\",LockController.NONE,current,true,false);", branch)
        self.assertIn("JSONObject stored=OfflineSessionJournal.commandResult(c,id);", execute)
        self.assertIn("transport.call(\"command-ack\",stored);", execute)
        self.assertIn("OfflineSessionJournal.recordCommandTombstone(c,id);", execute)
        self.assertLess(execute.index("if(stored!=null){"), execute.index("if(!security&&!conditionMatches(command,current))"))
        result = commands[commands.index("static JSONObject resultPayload"):commands.index("private static void finish")]
        self.assertIn('.put("status",executed?"EXECUTED":"FAILED")', result)
        self.assertIn('"observed_loan_session_id"', result)
        self.assertIn('"observed_revision"', result)
        journal = (JAVA / "OfflineSessionJournal.java").read_text()
        revoke = journal[journal.index("static synchronized boolean revokeSessionIfMatches(Context c,String commandId"):journal.index("private static JSONArray conditionalHolds")]
        self.assertIn('results.put(commandId,new JSONObject(result.toString()));', revoke)
        self.assertLess(revoke.index("results.put(commandId"), revoke.index("save(c,j,OfflineSessionState.empty(s.deviceKey));"))

    def test_p1_charge_state_telemetry_is_sent_after_debounce(self):
        activity = (JAVA / "MainActivity.java").read_text()
        guard = (JAVA / "GuardService.java").read_text()
        self.assertNotIn("BatteryTelemetry.observeIntent", activity)
        self.assertNotIn("BatteryTelemetry.observeIntent(MainActivity", activity)
        self.assertIn("ChargeEvents.observeIntent(MainActivity.this,intent,null);", activity)
        self.assertNotIn("BatteryTelemetry.observeIntent", guard)
        self.assertIn("ChargeEvents.observeIntent(getApplicationContext(),intent,null);", guard)
        # The GuardService polling tick must also enqueue a debounced observation
        # instead of publishing battery telemetry directly.
        self.assertIn("ChargeEvents.observeIntent(GuardService.this,BatteryTelemetry.sticky(GuardService.this),null);", guard)
        self.assertNotIn("publishCurrentIfChanged", guard)
        events = (JAVA / "ChargeEvents.java").read_text()
        observe_intent = events[events.index("static void observeIntent"):events.index("private static void finish")]
        self.assertNotIn("BatteryTelemetry.observeIntent", observe_intent)
        self.assertIn("observe(context,charging,source,intent,done)", observe_intent)
        settle = events[events.index("private static void settle"):events.index("static boolean record")]
        self.assertIn("BatteryTelemetry.observeIntent(c,intent)", settle)
        self.assertLess(settle.index("record(c,charging,source)"), settle.index("BatteryTelemetry.observeIntent"))
        self.assertIn("candidateIntent", events)
        # Battery percentage changes (same charging state) join the same 2.5s
        # debounce queue as plug/unplug, so every update settles through one path.
        observe_block = events[events.index("private static void observe"):events.index("private static void settle")]
        self.assertIn("BatteryTelemetry.materialChange(app,intent)", observe_block)
        self.assertIn("if(sameAsLast&&!batteryChanged){", observe_block)
        battery = (JAVA / "BatteryTelemetry.java").read_text()
        self.assertIn("static boolean materialChange(Context context,Intent intent){", battery)
        # No direct publish helper remains; the only direct send is the reconnect
        # snapshot allowed by the contract, and HTTP only reads durable state.
        self.assertNotIn("publishCurrentIfChanged", battery)
        self.assertEqual(battery.count("ManagedEvents.sendBattery"), 1)
        http_snapshot = battery[battery.index("static JSONObject telemetryForHttp"):]
        self.assertNotIn("observe(", http_snapshot)
        self.assertNotIn("send(", http_snapshot)
        self.assertNotIn("sendBattery", http_snapshot)
        self.assertIn("SharedPreferences p=prefs(context);", http_snapshot)
        # observeIntent is only reachable from ChargeEvents.settle; sendOnOpen is
        # the sole reconnect resend path.
        self.assertEqual(battery.count("send(context,message);"), 2)

    def test_p1_overlay_marked_shown_only_after_add_view_success(self):
        raw = (JAVA / "NoticeOverlayService.java").read_text(encoding="utf-8")
        def _strip_comments(code):
            out, i, n = [], 0, len(code)
            in_str = in_char = False
            while i < n:
                ch = code[i]
                nxt = code[i + 1] if i + 1 < n else ""
                if in_str:
                    out.append(ch)
                    if ch == "\\" and i + 1 < n: out.append(nxt); i += 2; continue
                    if ch == '"': in_str = False
                elif in_char:
                    out.append(ch)
                    if ch == "\\" and i + 1 < n: out.append(nxt); i += 2; continue
                    if ch == "'": in_char = False
                elif ch == "/" and nxt == "/":
                    while i < n and code[i] != "\n": i += 1
                    continue
                elif ch == "/" and nxt == "*":
                    i += 2
                    while i + 1 < n and not (code[i] == "*" and code[i + 1] == "/"): i += 1
                    i += 2
                    continue
                else:
                    if ch == '"': in_str = True
                    elif ch == "'": in_char = True
                    out.append(ch)
                i += 1
            return "".join(out)
        def _extract_block(text, marker):
            start = text.index(marker)
            brace = text.index("{", start)
            depth, i, n = 0, brace, len(text)
            in_str = in_char = False
            while i < n:
                ch = text[i]
                if in_str:
                    if ch == "\\": i += 2; continue
                    if ch == '"': in_str = False
                elif in_char:
                    if ch == "\\": i += 2; continue
                    if ch == "'": in_char = False
                else:
                    if ch == '"': in_str = True
                    elif ch == "'": in_char = True
                    elif ch == "{": depth += 1
                    elif ch == "}":
                        depth -= 1
                        if depth == 0:
                            return text[start:i + 1]
                i += 1
            raise AssertionError(f"Unclosed block for marker: {marker}")

        service = _strip_comments(raw)
        tick = _extract_block(service, "private final Runnable tick=new Runnable()")
        overlay = _extract_block(service, "private boolean showOverlay(String id,String text)")
        ack = _extract_block(service, "private void acknowledge(String id)")

        # No legacy status-bar fallback path containing notice content remains.
        self.assertNotIn("showFallback(", service)
        self.assertNotIn("showFallbackIfNeeded(", service)
        self.assertNotIn("fallback_notified", service)

        # Suppressed lock/maintenance branch defers without displayed/dismissed and shuts down.
        suppressed = _extract_block(tick, "if(decision==NoticeInbox.SurfaceDecision.SUPPRESSED_LOCK_OR_MAINTENANCE)")
        self.assertIn('"SUPPRESSED_LOCK_OR_MAINTENANCE"', suppressed)
        self.assertIn("NoticeInbox.markDeferred", suppressed)
        self.assertNotIn("markDisplayed", suppressed)
        self.assertNotIn("NoticeInbox.mark(", suppressed)
        self.assertIn("shutdown();return;", suppressed)

        # Overlay decision branch: keep same-ID active overlay separate; markDisplayed ONLY on showOverlay true.
        overlay_branch = _extract_block(tick, "if(decision==NoticeInbox.SurfaceDecision.OVERLAY)")
        same_id_guard = _extract_block(overlay_branch, "if(overlay!=null&&id.equals(shownId))")
        self.assertIn("handler.postDelayed(this,POLL_MS);return;", same_id_guard)
        self.assertNotIn("showOverlay(", same_id_guard)
        self.assertNotIn("markDisplayed", same_id_guard)
        shown_block = _extract_block(overlay_branch, "if(showOverlay(id,text))")
        self.assertIn('NoticeInbox.markDisplayed(NoticeOverlayService.this,id,"shown_overlay","OVERLAY")', shown_block)
        self.assertIn("ManagedSync.invalidate(NoticeOverlayService.this)", shown_block)
        self.assertNotIn("NoticeInbox.mark(", shown_block)
        add_view_fail = overlay_branch[overlay_branch.index(shown_block) + len(shown_block):]
        self.assertIn('"add_view_failed"', add_view_fail)
        self.assertIn('"DEFERRED_NO_PERMISSION"', add_view_fail)
        self.assertIn("NoticeInbox.markDeferred", add_view_fail)
        self.assertNotIn("markDisplayed", add_view_fail)
        self.assertIn("shutdown();", add_view_fail)
        self.assertEqual(tick.count("markDisplayed"), 1)

        # Missing overlay permission branch defers cleanly and shuts down without claiming displayed/read.
        no_perm_branch = overlay_branch_after = tick[tick.index(overlay_branch) + len(overlay_branch):]
        self.assertIn('"overlay_permission_missing"', no_perm_branch)
        self.assertIn('"DEFERRED_NO_PERMISSION"', no_perm_branch)
        self.assertIn("NoticeInbox.markDeferred", no_perm_branch)
        self.assertNotIn("markDisplayed", no_perm_branch)
        self.assertNotIn("NoticeInbox.mark(", no_perm_branch)
        self.assertIn("shutdown();", no_perm_branch)

        # showOverlay marks overlay/shownId ONLY after windowManager.addView succeeds.
        self.assertLess(overlay.index("windowManager.addView(root,params);"), overlay.index("overlay=root;shownId=id;"))
        self.assertIn("return true;", overlay)
        self.assertIn("overlay=null;shownId=\"\";return false;", overlay)

        # Only explicit acknowledge (Đã đọc button) records read status (mark(..., 2)), guarded by shownId & revoked.
        self.assertIn("id==null||!id.equals(shownId)||OfflineSessionJournal.revoked(this)", ack)
        self.assertIn("if(NoticeInbox.mark(this,id,2))ManagedSync.invalidate(this);", ack)
        self.assertIn("read.setOnClickListener(v->acknowledge(id));", overlay)

    def test_p0_offline_exit_and_borrow_share_one_ordered_queue(self):
        journal = (JAVA / "OfflineSessionJournal.java").read_text()
        # BORROW and EXIT are appended to the same v2_journal with one monotonic
        # sequence, so an offline chain A -> B -> C is never split into two queues.
        append = journal[journal.index("private static void appendBorrow"):journal.index("static synchronized void acknowledgeVerified")]
        self.assertIn('JSONObject entry=new JSONObject().put("entry_id"', append)
        self.assertIn('TrustedServerClock.stampEntry(c,entry);', append)
        self.assertIn('queue.put(entry);', append)
        self.assertIn('.put("entry_type","BORROW").put("sequence",seq)', append)
        self.assertIn('j.put("v2_journal",queue).put("journal_seq",seq);', append)
        exit_block = journal[journal.index("static synchronized boolean confirmOfflineExit"):journal.index("static synchronized boolean revokeSessionIfMatches")]
        self.assertIn('long seq=nextJournalSequence(j);', exit_block)
        self.assertIn('j.put("v2_journal",pendingJournal).put("journal_seq",seq)', exit_block)
        offline = journal[journal.index("static synchronized JSONArray offlineJournal"):journal.index("static synchronized JSONObject offlineChainHead")]
        self.assertIn('if(!"EXIT".equals(entryType)&&!"HANDOVER".equals(entryType))break;', offline)
        self.assertIn("orderedJournal(read(c))", offline)
        head = journal[journal.index("static synchronized JSONObject offlineChainHead"):journal.index("static synchronized void acknowledgeOfflineJournal")]
        self.assertIn("orderedJournal(read(c))", head)
        # ManagedRelay drains the single queue head-first: EXIT(A) -> BORROW(B)
        # -> EXIT(B) -> BORROW(C), never batching all EXITs before BORROWs.
        relay = (JAVA / "ManagedRelay.java").read_text()
        process = relay[relay.index("private static JSONObject processV2Commands"):relay.index("private static void syncApproved")]
        self.assertIn("JSONObject head=OfflineSessionJournal.offlineChainHead(c);", process)
        self.assertLess(process.index('if("BORROW".equals(head.optString("entry_type"))){'),
                        process.index("V2Commands.flushJournal(c,transport);"))
        self.assertIn('if(after!=null&&before.equals(after.optString("entry_id")))break;', process)
        # There must be exactly one flush path: neither syncApproved nor any other
        # helper may drain a later BORROW independently of the ordered head.
        self.assertEqual(relay.count('call(c,"offline-borrow"'), 1)
        self.assertEqual(relay.count("V2Commands.flushJournal(c,transport);"), 1)
        sync_approved = relay[relay.index("private static void syncApproved"):]
        self.assertNotIn("offlineChainHead(c)", sync_approved)
        self.assertNotIn('call(c,"offline-borrow"', sync_approved)
        self.assertIn("The ordered EXIT/BORROW chain is drained only by processV2Commands;", sync_approved)

    def test_fix5_legacy_pending_migrates_in_chronological_sequence_order(self):
        journal = (JAVA / "OfflineSessionJournal.java").read_text()
        migration = journal[journal.index("Older builds kept offline borrows"):journal.index("return record;")]
        # Existing EXIT/HANDOVER entries are merged in sequence order, never raw
        # array order, and each matching BORROW is placed before its EXIT.
        self.assertIn("JSONArray old=orderedJournal(record);", migration)
        self.assertNotIn('record.optJSONArray("v2_journal")', migration)
        self.assertLess(migration.index("merged.put(migrated);"), migration.index("merged.put(entry);"))
        # A pending BORROW already applied before the acknowledged loan revision
        # must not be replayed behind newer EXIT entries.
        self.assertIn('return borrow.has("expected_revision")&&borrow.optLong("expected_revision",0L)<loanRev;', journal)
        self.assertIn("if(isStaleLegacyBorrow(borrow,loanRev))", migration)
        # Deterministic entry ids keep migration retries idempotent, and every
        # migrated EXIT/BORROW receives one strictly increasing sequence.
        self.assertIn("java.util.UUID.nameUUIDFromBytes(", journal)
        self.assertIn('entry.put("sequence",++seq);', migration)
        self.assertIn('.put("v2_journal",merged).put("journal_seq",seq).put("pending",new JSONArray());', migration)

    def test_fix5_migration_rebases_expected_revision_without_stale_409(self):
        journal = (JAVA / "OfflineSessionJournal.java").read_text()
        migration = journal[journal.index("Older builds kept offline borrows"):journal.index("return record;")]
        # Stale entries must be filtered uniformly from both existing v2_journal
        # entries and legacy pending borrows before building existingBorrows/merged.
        self.assertIn('if("BORROW".equals(entry.optString("entry_type"))&&!isStaleLegacyBorrow(entry,loanRev))', migration)
        self.assertIn("if(isStaleLegacyBorrow(entry,loanRev))continue;", migration)
        # Migration must rebase expected_revision continuously from loan_rev
        # across the merged queue (BORROW +1, EXIT +1, HANDOVER +2) and clear
        # any stale expected_revision left on EXIT/HANDOVER entries.
        self.assertIn("long expectedRev=loanRev;", migration)
        self.assertIn('if("BORROW".equals(entryType)){', migration)
        self.assertIn('entry.put("expected_revision",expectedRev);', migration)
        self.assertIn("expectedRev+=1L;", migration)
        self.assertIn('entry.remove("expected_revision");', migration)
        self.assertIn('expectedRev+="HANDOVER".equals(entryType)?2L:1L;', migration)
        # Simulate the exact migration rules on a legacy A -> B -> C record with
        # stale entries and skewed expected_revision values, then replay against
        # a strict Backend B2 revision checker.
        def migrate(record):
            loan_rev = record.get("loan_rev", 0)
            old = sorted(record.get("v2_journal", []), key=lambda e: e.get("sequence", 0))
            legacy = record.get("pending", [])
            used = [False] * len(legacy)
            existing = {
                e.get("session", "")
                for e in old
                if e.get("entry_type") == "BORROW"
                and not ("expected_revision" in e and e["expected_revision"] < loan_rev)
            }
            merged = []
            for entry in old:
                if "expected_revision" in entry and entry["expected_revision"] < loan_rev:
                    continue
                entry_type = entry.get("entry_type")
                session = entry.get("session", "")
                if entry_type in ("EXIT", "HANDOVER") and session not in existing:
                    for p, borrow in enumerate(legacy):
                        if used[p] or borrow.get("session", "") != session:
                            continue
                        if "expected_revision" in borrow and borrow["expected_revision"] < loan_rev:
                            used[p] = True
                            continue
                        migrated = dict(borrow, entry_type="BORROW")
                        merged.append(migrated)
                        existing.add(session)
                        used[p] = True
                        break
                merged.append(dict(entry))
            for p, borrow in enumerate(legacy):
                if used[p]:
                    continue
                if "expected_revision" in borrow and borrow["expected_revision"] < loan_rev:
                    continue
                session = borrow.get("session", "")
                if session in existing:
                    continue
                merged.append(dict(borrow, entry_type="BORROW"))
                existing.add(session)
            seq = 0
            expected_rev = loan_rev
            for entry in merged:
                seq += 1
                entry["sequence"] = seq
                if entry.get("entry_type") == "BORROW":
                    entry["expected_revision"] = expected_rev
                    expected_rev += 1
                else:
                    entry.pop("expected_revision", None)
                    expected_rev += 2 if entry.get("entry_type") == "HANDOVER" else 1
            return merged

        record = {
            "loan_rev": 3,
            "v2_journal": [
                {"entry_type": "BORROW", "sequence": 1, "session": "old-v2", "expected_revision": 2},
                {"entry_type": "EXIT", "sequence": 2, "session": "A"},
                {"entry_type": "EXIT", "sequence": 3, "session": "B"},
            ],
            "pending": [
                {"session": "old-pending", "employee_code": "E0", "expected_revision": 1},
                {"session": "B", "employee_code": "E2", "expected_revision": 3},
                {"session": "C", "employee_code": "E3", "expected_revision": 4},
            ],
        }
        migrated = migrate(record)
        self.assertEqual(
            [(e["entry_type"], e["session"], e["sequence"]) for e in migrated],
            [("EXIT", "A", 1), ("BORROW", "B", 2), ("EXIT", "B", 3), ("BORROW", "C", 4)],
        )
        # Replay sequentially against Backend B2 revision rules starting at loan_rev=3.
        backend_rev = 3
        for entry in migrated:
            if entry["entry_type"] == "BORROW":
                self.assertEqual(entry["expected_revision"], backend_rev)
                backend_rev += 1
            else:
                self.assertNotIn("expected_revision", entry)
                backend_rev += 2 if entry["entry_type"] == "HANDOVER" else 1
        self.assertEqual(backend_rev, 7)

        # Also verify HANDOVER advances the chain by 2 before a following BORROW.
        handover_record = {
            "loan_rev": 1,
            "v2_journal": [
                {"entry_type": "HANDOVER", "sequence": 1, "session": "A", "expected_revision": 99},
                {"entry_type": "EXIT", "sequence": 2, "session": "B", "expected_revision": 1},
            ],
            "pending": [
                {"session": "B", "employee_code": "E2", "expected_revision": 1},
                {"session": "C", "employee_code": "E3", "expected_revision": 2},
            ],
        }
        migrated_ho = migrate(handover_record)
        self.assertEqual(
            [(e["entry_type"], e["session"], e.get("expected_revision")) for e in migrated_ho],
            [("HANDOVER", "A", None), ("BORROW", "B", 3), ("EXIT", "B", None), ("BORROW", "C", 5)],
        )

    def test_p1_nightsync_never_stops_socket_or_command_sync(self):
        events = (JAVA / "ManagedEvents.java").read_text()
        tick = events[events.index("static void tick"):events.index("private static synchronized void tickOpen")]
        self.assertNotIn("NightSyncPolicy", tick)
        self.assertIn("OfflineSessionJournal.revoked(c)", tick)
        sync = (JAVA / "ManagedSync.java").read_text()
        run = sync[sync.index("static boolean run"):]
        self.assertNotIn("NightSyncPolicy.pause(c)){ManagedEvents.stop()", run)
        self.assertNotIn("if(!NightSyncPolicy.pause(c))", run)
        self.assertIn("ManagedRelay.sync(c);", run)
        guard = (JAVA / "GuardService.java").read_text()
        self.assertNotIn("NightSyncPolicy.pause(GuardService.this))ManagedEvents.stop()", guard)
        night = (JAVA / "NightSyncPolicy.java").read_text()
        self.assertIn("telemetryAllowed", night)
        battery = (JAVA / "BatteryTelemetry.java").read_text()
        self.assertIn("NightSyncPolicy.telemetryAllowed(context)", battery)


if __name__ == "__main__":
    unittest.main()
