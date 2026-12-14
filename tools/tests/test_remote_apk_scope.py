import unittest
from pathlib import Path
import xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parents[2]
JAVA=ROOT/"app/src/main/java/vn/supra/pdalauncher"
class RemoteApkScope(unittest.TestCase):
    def test_exact_existing_transport_and_no_polling(self):
        r=(JAVA/"ManagedRelay.java").read_text()
        self.assertIn('request.put("apk_v1",true)',r)
        self.assertIn('RemoteApkInstall.accept(c,server',r)
        a=(JAVA/"RemoteApkInstall.java").read_text()
        self.assertNotIn("postDelayed",a)
        self.assertNotIn("scheduleAtFixedRate",a)
        self.assertIn('t.call("apk-chunk"',a)
        self.assertIn('t.call("apk-result"',a)
        self.assertIn("verifyArchive(c,f,j)",a)
        self.assertIn("session.commit(pending.getIntentSender())",a)
        self.assertIn("USER_ACTION_REQUIRED",a)
        self.assertIn("USER_ACTION_NOT_REQUIRED",a)
    def test_result_receiver_private(self):
        ns="{http://schemas.android.com/apk/res/android}"
        root=ET.parse(ROOT/"app/src/main/AndroidManifest.xml").getroot()
        receiver=next(x for x in root.findall("./application/receiver") if x.get(ns+"name")==".RemoteApkResultReceiver")
        self.assertEqual(receiver.get(ns+"exported"),"false")
