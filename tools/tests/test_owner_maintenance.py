import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
JAVA=ROOT/"app/src/main/java/vn/supra/pdalauncher"
class OwnerMaintenanceTests(unittest.TestCase):
    def test_auth_and_local_lock_order(self):
        m=(JAVA/"OwnerMaintenance.java").read_text()
        self.assertLess(m.index("prepareMaintenance(c,id,repair)"),m.index('transport.call("maintenance-claim"'))
        self.assertLess(m.index('transport.call("maintenance-claim"'),m.index("EnterprisePolicy.releaseVerifiedMaintenance(c,id,start+ttl)"))
        self.assertIn("ttl<=elapsed",m)
        self.assertIn('grant.optBoolean("repair_v2")!=repair',m)
        self.assertIn("EnterprisePolicy.systemHomeVerified(c)",m)
        self.assertIn('put("system_home_verified",home)',m)
        self.assertIn("!EnterprisePolicy.ownerPresentVerified(c)&&!EnterprisePolicy.adminPresentVerified(c)&&guardReleased(c)",m)
        manifest=ROOT/"app/src/main/AndroidManifest.xml"
        self.assertNotIn("OwnerMaintenance",manifest.read_text())
        j=(JAVA/"OfflineSessionJournal.java").read_text()
        self.assertIn('state(j).active()||j.getJSONArray("pending").length()!=0',j)
    def test_no_owner_reactivation(self):
        p=(JAVA/"EnterprisePolicy.java").read_text()
        self.assertIn("if(!enabled(c))return;",p)
        self.assertIn("if(OfflineSessionJournal.maintenanceLocked(c))return;",p)
        self.assertIn("requireAdmin(c);",p)

    def test_cleanup_after_owner_clear_does_not_repeat_owner_mutation(self):
        m=(JAVA/"OwnerMaintenance.java").read_text()
        self.assertIn("EnterprisePolicy.finishReleasedMaintenance(c,id)",m)
        self.assertIn("GuardService.requestMaintenanceRelease()",m)
        self.assertIn('!cleanupPending(c,m)',m)
        p=(JAVA/"EnterprisePolicy.java").read_text().split("static synchronized void finishReleasedMaintenance",1)[1].split("static boolean hasSystemHome",1)[0]
        self.assertIn("ownerPresentVerified(c)",p)
        self.assertNotIn("clearDeviceOwnerApp",p)
        g=(JAVA/"GuardService.java").read_text()
        self.assertIn("if(releaseRequested()){disableSelf();return;}",g)
