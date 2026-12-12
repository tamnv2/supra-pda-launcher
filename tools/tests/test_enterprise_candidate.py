"""Source regression checks; physical PDA validation remains required."""
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET
BASE=Path("app/src/main/java/vn/supra/pdalauncher")
def src(n): return (BASE/n).read_text()
class EnterpriseCandidate(unittest.TestCase):
    def test_mode_and_recovery(self):
        guard=src("GuardService.java")
        self.assertLess(guard.index("EnterprisePolicy.isOwner(this) || !EnterprisePolicy.isDefaultHome(this)"), guard.index("performGlobalAction(GLOBAL_ACTION_HOME)"))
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
        self.assertIn("desired.retainAll(candidates(c))",p)
        self.assertIn("FLAG_SYSTEM|ApplicationInfo.FLAG_UPDATED_SYSTEM_APP",p)
        self.assertIn("getActiveAdmins()",p)
        self.assertIn("getInputMethodList()",p)
        self.assertIn("tracked.add(pkg);save(c,tracked)",p)
        self.assertIn("isPackageSuspended(pkg))continue",p)
        self.assertIn("putBoolean(ENABLED,false).putBoolean(ERROR,true)",p)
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
