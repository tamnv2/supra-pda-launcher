"""Source regression checks; physical PDA validation remains required."""
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET
BASE=Path("app/src/main/java/vn/supra/pdalauncher")
def src(n): return (BASE/n).read_text(encoding="utf-8")
def _extract_block(text, marker):
    start = text.index(marker)
    brace = text.index("{", start)
    depth = 0
    i = brace
    n = len(text)
    in_str = False
    in_char = False
    in_line_comment = False
    in_block_comment = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
        elif in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 1
        elif in_str:
            if ch == "\\":
                i += 1
            elif ch == '"':
                in_str = False
        elif in_char:
            if ch == "\\":
                i += 1
            elif ch == "'":
                in_char = False
        else:
            if ch == "/" and nxt == "/":
                in_line_comment = True
                i += 1
            elif ch == "/" and nxt == "*":
                in_block_comment = True
                i += 1
            elif ch == '"':
                in_str = True
            elif ch == "'":
                in_char = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[start:i + 1]
        i += 1
    raise AssertionError(f"Unclosed block for marker: {marker}")

def _strip_comments(code):
    out = []
    i = 0
    n = len(code)
    in_str = False
    in_char = False
    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
        elif in_char:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_char = False
        elif ch == "/" and nxt == "/":
            while i < n and code[i] != "\n":
                i += 1
            continue
        elif ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (code[i] == "*" and code[i + 1] == "/"):
                i += 1
            i += 2
            continue
        else:
            if ch == '"':
                in_str = True
            elif ch == "'":
                in_char = True
            out.append(ch)
        i += 1
    return "".join(out)

class EnterpriseCandidate(unittest.TestCase):
    def test_mode_and_recovery(self):
        guard = _strip_comments(src("GuardService.java"))
        on_event = _extract_block(guard, "public void onAccessibilityEvent(AccessibilityEvent event)")
        owner_block = _extract_block(on_event, "if (EnterprisePolicy.isOwner(this))")
        # Owner branch may only enforce HOME during an active scoped permission-fix session,
        # after excluding own package and allowed system UI, clearing session state before HOME,
        # and returning before any standard HOME enforcement.
        perm_block = _extract_block(owner_block, "if (Prefs.isPermissionFixSession() && !pkg.equals(getPackageName()) && !isAlwaysAllowedSystem(pkg))")
        scope_block = _extract_block(perm_block, "if (!Prefs.allowsScopedSettingsScreen(this, pkg, className))")
        self.assertLess(scope_block.index("Prefs.clearPermissionFixSession();"), scope_block.index("performGlobalAction(GLOBAL_ACTION_HOME);"))
        self.assertEqual(owner_block.count("performGlobalAction(GLOBAL_ACTION_HOME)"), 1)
        self.assertTrue(owner_block.rstrip().endswith("return;\n        }") or owner_block.rstrip().replace(" ", "").endswith("return;\n}"))
        # Standard launcher code after the Owner block must return when not default HOME before any HOME call.
        after_owner = on_event[on_event.index(owner_block) + len(owner_block):]
        self.assertLess(after_owner.index("if (!EnterprisePolicy.isDefaultHome(this)) return;"), after_owner.index("performGlobalAction(GLOBAL_ACTION_HOME)"))
        # Combined Owner-or-not-default-HOME guard must precede HOME inside each enforcement helper.
        for sig in ("private void enforceTimedLock()", "private void enforceManagedRevocation()"):
            body = _extract_block(guard, sig)
            self.assertLess(
                body.index("if (EnterprisePolicy.isOwner(this) || !EnterprisePolicy.isDefaultHome(this)) return;"),
                body.index("performGlobalAction(GLOBAL_ACTION_HOME)"),
            )
        p=src("EnterprisePolicy.java")
        self.assertIn("isOwner(c) && prefs(c).getBoolean(ENABLED,false)",p)
        self.assertIn("if(!enabled(c))return;",p)
        self.assertIn("clearPackagePersistentPreferredActivities",p)
        self.assertIn("clearDeviceOwnerApp(c.getPackageName())",p)
        for prohibited in ("addUserRestriction(", "setLockTaskPackages(", "setUninstallBlocked(", "wipeData("):
            self.assertNotIn(prohibited,p)
        # Explicitly enabling the status bar is allowed; disabling it is not.
        self.assertNotIn("setStatusBarDisabled(",p.replace("setStatusBarDisabled(admin(c),false)",""))
    def test_managed_revocation_preserves_home_safety(self):
        guard=src("GuardService.java")
        method=guard.split("private void enforceManagedRevocation()",1)[1].split("@Override public boolean onUnbind",1)[0]
        for check in ("EnterprisePolicy.isOwner(this) || !EnterprisePolicy.isDefaultHome(this)", "Prefs.isGuardPaused(this)", "!ManagedAccess.mayLaunch(this,foreground)"):
            self.assertLess(method.index(check),method.index("performGlobalAction(GLOBAL_ACTION_HOME)"))
        relay=src("ManagedRelay.java")
        self.assertIn("requireLockedEnforcement(c);",relay)
        self.assertIn("if(!ManagedAccess.enforcementReady(c)||OfflineSessionJournal.active(c))",relay)
    def test_approved_targets_and_rollback(self):
        p=src("EnterprisePolicy.java")
        self.assertIn("eligible.retainAll(approved)",p)
        self.assertIn("Set<String> eligible = candidates(c);",p)
        self.assertIn("desired.retainAll(eligible);",p)
        self.assertIn("!AppAccessDecision.isProtectedPackage(pkg)",p)
        self.assertIn("if (safeEligible.contains(pkg)) safeDesiredSuspend.add(pkg);",p)
        self.assertIn("FLAG_SYSTEM|ApplicationInfo.FLAG_UPDATED_SYSTEM_APP",p)
        self.assertIn("getActiveAdmins()",p)
        self.assertIn("getInputMethodList()",p)
        core=p[p.index("static ReconcileResult reconcileCore("):p.index("static synchronized void sync(")]
        suspend_loop=core[core.index("// 3. Apply desired suspensions"):]
        self.assertIn("if (ops.isPackageSuspended(pkg))",suspend_loop)
        self.assertIn("continue;",suspend_loop)
        self.assertLess(suspend_loop.index("tracked.add(pkg);"),suspend_loop.index("ops.saveTracked(tracked);"))
        self.assertLess(suspend_loop.index("ops.saveTracked(tracked);"),suspend_loop.index("ops.setPackageSuspended(pkg, true)"))
        self.assertIn("tracked.remove(pkg);",suspend_loop)
        self.assertIn("failed.add(pkg);",suspend_loop)
        self.assertIn("boolean stillSuspended = ops.isPackageSuspended(pkg);",core)
        self.assertIn("externalSuspended.add(pkg);",core)
        self.assertIn("ops.saveDiagnostics(failed, externalSuspended, !failed.isEmpty());",core)
        self.assertIn(".putBoolean(ERROR, hadError)",p)
        self.assertIn("putBoolean(ENABLED,false)",p)
    def test_manifest(self):
        root=ET.parse("app/src/main/AndroidManifest.xml").getroot()
        ns="{http://schemas.android.com/apk/res/android}"
        receiver=next(x for x in root.findall("./application/receiver") if x.get(ns+"name")==".LauncherAdminReceiver")
        self.assertEqual(receiver.get(ns+"permission"),"android.permission.BIND_DEVICE_ADMIN")
        self.assertIn("android.permission.READ_PHONE_STATE",[x.get(ns+"name") for x in root.findall("uses-permission")])
    def test_existing_identity_order(self):
        p=src("DeviceIdentifier.java")
        self.assertIn('if (isUrovo && meid != null)',p)
        self.assertIn('serial = readNewlandSerial();',p)
if __name__=="__main__": unittest.main()
