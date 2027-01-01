"""D173-E564 step 2/3: Owner post-release acceptance (POST_RELEASE_REVIEW).

Exercises the real gate CLI (env in -> approval file -> signed receipt) and the
actual conditional branches inside .github/workflows/release.yml, not only the
helper functions.
"""
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
GATE = ROOT / "tools" / "launcher_release_owner_gate.py"
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"


def run_gate(args, env, cwd=None):
    merged = {k: v for k, v in os.environ.items()
              if not k.startswith(("RELEASE_", "ROLLOUT_", "OWNER_", "FIELD_", "GITHUB_"))}
    merged.update(env)
    return subprocess.run([sys.executable, str(GATE), *args], env=merged, cwd=cwd,
                          capture_output=True, text=True)


def base_env(**changes):
    env = {
        "RELEASE_VERSION": "0.4.24",
        "ROLLOUT_SCOPE": "ALL",
        "ROLLOUT_MODELS": "",
        "ROLLOUT_DEVICE_KEYS": "",
        "OWNER_CONFIRMATION": "DUYET 0.4.24 ALL REQUIRED",
        "ROLLOUT_UPDATE_MODE": "REQUIRED",
        "FIELD_CONFIRMATION": "POST_RELEASE_REVIEW 0.4.24",
        "GITHUB_ACTOR": "tamnv2",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_REPOSITORY": "tamnv2/supra-pda-launcher",
        "GITHUB_RUN_ID": "54000000000",
    }
    env.update(changes)
    return env


class PostReleaseReviewPublicationTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def approve(self, env):
        out = self.dir / "owner-approval.private.json"
        proc = run_gate(["--output", str(out)], env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return out, json.loads(out.read_text())

    def finalize(self, approval_path):
        apk = self.dir / "signed.apk"
        apk.write_bytes(b"owner-signed-launcher-apk-fixture")
        receipt = self.dir / "launcher-rollout-receipt.json"
        proc = run_gate(["--finalize", str(approval_path),
                         "--apk", str(apk), "--receipt", str(receipt)], {})
        return proc, apk, receipt

    def test_required_post_release_review_reaches_publish_as_pending_owner(self):
        approval_path, approval = self.approve(base_env())
        self.assertEqual(approval["field_status"], "FIELD_PENDING_OWNER")
        self.assertTrue(approval["required"])
        self.assertFalse(approval["enabled"])
        self.assertEqual(approval["approved_by"], "tamnv2")
        self.assertNotIn("FIELD PASS", approval_path.read_text())
        proc, apk, receipt_path = self.finalize(approval_path)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        receipt = json.loads(receipt_path.read_text())
        self.assertEqual(receipt["schema"], "supra.launcher.owner_receipt.v1")
        self.assertEqual(receipt["field_status"], "FIELD_PENDING_OWNER")
        self.assertTrue(receipt["required"])
        self.assertFalse(receipt["rollout_enabled"])
        self.assertEqual(receipt["sha256"], hashlib.sha256(apk.read_bytes()).hexdigest())
        self.assertEqual(receipt["approved_by"], "tamnv2")

    def test_optional_post_release_review_is_also_allowed(self):
        _, approval = self.approve(base_env(ROLLOUT_UPDATE_MODE="OPTIONAL",
                                          OWNER_CONFIRMATION="DUYET 0.4.24 ALL OPTIONAL"))
        self.assertEqual(approval["field_status"], "FIELD_PENDING_OWNER")
        self.assertFalse(approval["required"])

    def test_blank_or_arbitrary_confirmation_never_publishes(self):
        for value in ["", "POST_RELEASE_REVIEW", "POST_RELEASE_REVIEW 0.4.25",
                      "post_release_review 0.4.24", "POST_RELEASE_REVIEW 0.4.24 extra",
                      "POST_RELEASE_REVIEW 0.4.24 ", "FIELD PASS 0.4.25", "FIELD PASS"]:
            with self.subTest(field_confirmation=value):
                proc = run_gate(["--output", str(self.dir / "x.json")],
                                base_env(FIELD_CONFIRMATION=value))
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("EXPLICIT_PUBLICATION_STATUS_REQUIRED", proc.stderr)
                self.assertFalse((self.dir / "x.json").exists())

    def test_identity_scope_mode_and_ref_are_still_fail_closed(self):
        cases = [
            ("OWNER_IDENTITY_REQUIRED", {"GITHUB_ACTOR": "tamnv2supra"}),
            ("OWNER_IDENTITY_REQUIRED", {"GITHUB_REPOSITORY": "someone/fork"}),
            ("MANUAL_MAIN_RELEASE_ONLY", {"GITHUB_EVENT_NAME": "push"}),
            ("MANUAL_MAIN_RELEASE_ONLY", {"GITHUB_REF": "refs/tags/v0.4.24"}),
            ("OWNER_CONFIRMATION_VERSION_SCOPE_MISMATCH",
             {"OWNER_CONFIRMATION": "DUYET 0.4.24 ALL OPTIONAL"}),
            ("OWNER_MUST_SELECT_UPDATE_MODE", {"ROLLOUT_UPDATE_MODE": ""}),
            ("ALREADY_RELEASED_FOUNDATION_OR_OLDER",
             {"RELEASE_VERSION": "0.3.25", "OWNER_CONFIRMATION": "DUYET 0.3.25 ALL REQUIRED",
              "FIELD_CONFIRMATION": "POST_RELEASE_REVIEW 0.3.25"}),
        ]
        for expected, changes in cases:
            with self.subTest(expected=expected, changes=changes):
                proc = run_gate(["--output", str(self.dir / "y.json")], base_env(**changes))
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(expected, proc.stderr)

    def test_legacy_field_pending_still_cannot_be_forced(self):
        approval_path, approval = self.approve(
            base_env(ROLLOUT_UPDATE_MODE="OPTIONAL",
                     OWNER_CONFIRMATION="DUYET 0.4.24 ALL OPTIONAL",
                     FIELD_CONFIRMATION="OFFICIAL OPTIONAL 0.4.24"))
        self.assertEqual(approval["field_status"], "FIELD_PENDING")
        proc, _, _ = self.finalize(approval_path)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        forced = json.loads(approval_path.read_text())
        forced["required"] = True
        approval_path.write_text(json.dumps(forced))
        proc, _, _ = self.finalize(approval_path)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("OFFICIAL_RECEIPT_REQUIRES_EXPLICIT_PUBLICATION_STATUS", proc.stderr)

    def test_unknown_status_is_not_finalizable(self):
        approval_path, _ = self.approve(base_env())
        tampered = json.loads(approval_path.read_text())
        tampered["field_status"] = "FIELD PASS"
        approval_path.write_text(json.dumps(tampered))
        proc, _, _ = self.finalize(approval_path)
        self.assertNotEqual(proc.returncode, 0)

    def test_workflow_branches_accept_the_new_state(self):
        text = WORKFLOW.read_text()
        marker = "- name: Verify explicit owner identity, field acceptance and exact main CI"
        preflight = text.split(marker, 1)[1].split("verify_release_ci.py", 1)[0]
        self.assertIn('"$FIELD_CONFIRMATION" == "POST_RELEASE_REVIEW $RELEASE_VERSION"', preflight)
        self.assertIn('case "$ROLLOUT_UPDATE_MODE" in OPTIONAL|REQUIRED) ;; *) exit 1 ;; esac', preflight)
        self.assertIn('test "$FIELD_CONFIRMATION" = "FIELD PASS $RELEASE_VERSION"', preflight)
        self.assertIn("format('POST_RELEASE_REVIEW {0}', inputs.version)", text)
        self.assertIn('"$FIELD_STATUS" == FIELD_PENDING_OWNER', text)
        for line in text.splitlines():
            if 'TAG="$TAG-field-test"' in line:
                self.assertIn("FIELD TEST $VERSION", line)
            if "POST_RELEASE_REVIEW" in line:
                self.assertNotIn("-field-test", line)

    def test_post_release_branch_precedes_the_legacy_branches(self):
        body = GATE.read_text().split("def publication_status", 1)[1].split("def target_list", 1)[0]
        post = body.index('f"POST_RELEASE_REVIEW {version}"')
        self.assertLess(post, body.index('f"FIELD TEST {version}"'))
        self.assertLess(post, body.index('f"FIELD PASS {version}"'))
        self.assertLess(post, body.index('f"OFFICIAL OPTIONAL {version}"'))

    def test_echo_and_release_notes_declare_rollout_enabled_false(self):
        text = WORKFLOW.read_text()
        stamp = text.split("- name: Stamp signed APK SHA", 1)[1].split("- uses: actions/download-artifact", 1)[0]
        self.assertIn("rollout_enabled=false", stamp)
        self.assertIn("Inventory ROOT", stamp)
        notes = [line for line in text.splitlines()
                 if "--notes" in line and "Field status:" in line]
        self.assertEqual(len(notes), 1, notes)
        self.assertIn("rollout_enabled=false", notes[0])
        self.assertIn("Inventory ROOT", notes[0])

if __name__ == "__main__":
    unittest.main()
