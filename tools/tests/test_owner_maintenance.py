import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
JAVA=ROOT/"app/src/main/java/vn/supra/pdalauncher"
class OwnerMaintenanceTests(unittest.TestCase):
    def test_auth_and_local_lock_order(self):
        m=(JAVA/"OwnerMaintenance.java").read_text()
        self.assertLess(m.index("prepareMaintenance(c,id)"),m.index('transport.call("maintenance-claim"'))
        self.assertLess(m.index('transport.call("maintenance-claim"'),m.index("EnterprisePolicy.releaseVerifiedMaintenance(c,id)"))
        self.assertIn("ttl<=elapsed",m)
        self.assertIn("!EnterprisePolicy.ownerPresentVerified(c)&&!EnterprisePolicy.adminPresentVerified(c)&&guardReleased(c)",m)
        manifest=(JAVA.parents[4]/"AndroidManifest.xml") if False else ROOT/"app/src/main/AndroidManifest.xml"
        self.assertNotIn("OwnerMaintenance",manifest.read_text())
        j=(JAVA/"OfflineSessionJournal.java").read_text()
        self.assertIn('state(j).active()||j.getJSONArray("pending").length()!=0',j)
    def test_no_owner_reactivation(self):
        p=(JAVA/"EnterprisePolicy.java").read_text()
        self.assertIn("if(!enabled(c))return;",p)
        self.assertIn("if(OfflineSessionJournal.maintenanceLocked(c))return;",p)
        self.assertIn("requireAdmin(c);",p)
