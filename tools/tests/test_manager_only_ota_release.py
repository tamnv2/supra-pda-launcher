import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "release-manager.yml"


class ManagerOnlyOtaReleaseWorkflowTests(unittest.TestCase):
    def test_release_manager_workflow_generates_verifies_and_publishes_manifest_with_guards(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        # Owner, environment, CI, visual confirmation, anti-duplicate, latest=false guards preserved
        self.assertIn('test "$GITHUB_REPOSITORY" = tamnv2/supra-pda-launcher', text)
        self.assertIn('test "$GITHUB_ACTOR" = tamnv2', text)
        self.assertIn('test "$GITHUB_TRIGGERING_ACTOR" = tamnv2', text)
        self.assertIn('test "$OWNER_CONFIRM" = "DUYET MANAGER $VERSION"', text)
        self.assertIn('test "$UI_CONFIRM" = "UI PASS $VERSION"', text)
        self.assertIn("python3 tools/verify_release_ci.py", text)
        self.assertIn("environment: launcher-production", text)
        self.assertIn("--latest=false", text)
        # Generates and verifies manager-ota.json with supra.manager.ota.v1 schema from final EXE
        self.assertIn("supra.manager.ota.v1", text)
        self.assertIn("dist/manager-ota.json", text)
        self.assertIn('"dist/$NAME" "dist/$NAME.sha256" "dist/manager-ota.json"', text)
        # Never fabricates APK receipt
        self.assertNotIn("launcher-rollout-receipt.json", text)


if __name__ == "__main__":
    unittest.main()
