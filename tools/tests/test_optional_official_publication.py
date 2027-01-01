import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from launcher_release_owner_gate import publication_status

class OptionalPublicationTest(unittest.TestCase):
    def test_separate_publication_and_field_acceptance(self):
        self.assertEqual(publication_status("0.4.6","OPTIONAL","OFFICIAL OPTIONAL 0.4.6"),"FIELD_PENDING")
        self.assertEqual(publication_status("0.4.6","OPTIONAL","FIELD TEST 0.4.6"),"MANUAL_FIELD_TEST")
        self.assertEqual(publication_status("0.4.6","REQUIRED","FIELD PASS 0.4.6"),"FIELD_PASS")
    def test_post_release_review_is_honest_pending_owner(self):
        for mode in ("REQUIRED","OPTIONAL"):
            with self.subTest(mode=mode):
                self.assertEqual(publication_status("0.4.24",mode,"POST_RELEASE_REVIEW 0.4.24"),"FIELD_PENDING_OWNER")
    def test_reject_wrong_version_and_required_before_field(self):
        for mode, confirmation in [("REQUIRED","OFFICIAL OPTIONAL 0.4.6"),("REQUIRED","FIELD TEST 0.4.6"),("OPTIONAL","OFFICIAL OPTIONAL 0.4.5"),("OPTIONAL",""),("OPTIONAL","FIELD PASS 0.4.5"),("REQUIRED","POST_RELEASE_REVIEW 0.4.5"),("REQUIRED","POST_RELEASE_REVIEW"),("REQUIRED","POST_RELEASE_REVIEW 0.4.6 "),("OPTIONAL","post_release_review 0.4.6")]:
            with self.subTest(mode=mode,confirmation=confirmation):
                with self.assertRaises(ValueError):
                    publication_status("0.4.6",mode,confirmation)
