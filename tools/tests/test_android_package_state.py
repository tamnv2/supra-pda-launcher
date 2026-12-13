import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]/"app/src/main/java/vn/supra/pdalauncher"
class AndroidPackageStateTests(unittest.TestCase):
    def test_actual_package_state_gates(self):
        for file,check in [("MainActivity.java","AndroidAppState.launchable(MainActivity.this,pkg)"),("AdminActivity.java","toggle.setEnabled(androidEnabled)"),("ManagedApps.java","AndroidAppState.hasEnabledLauncher(c,pkg)"),("ManagedAccess.java","AndroidAppState.launchable(c,pkg)")]:
            self.assertIn(check,(ROOT/file).read_text())
        state=(ROOT/"AndroidAppState.java").read_text()
        self.assertIn("getApplicationEnabledSetting",state)
        self.assertIn("getComponentEnabledSetting",state)
        self.assertNotIn("setApplicationEnabledSetting",state)
        for action in ("ADDED","CHANGED","REMOVED","REPLACED"):
            self.assertIn("ACTION_PACKAGE_"+action,state)
