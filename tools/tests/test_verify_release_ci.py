import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("release_ci", Path(__file__).resolve().parents[1] / "verify_release_ci.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

class ExactReleaseTests(unittest.TestCase):
    def test_same_sha_and_latest_run(self):
        sha = "a" * 40
        run = {"id": 1, "head_sha": sha, "head_branch": "main", "event": "push", "status": "completed", "conclusion": "success"}
        self.assertEqual(gate.verify_run([run], sha), 1)
        with self.assertRaisesRegex(ValueError, "MISSING"):
            gate.verify_run([dict(run, event="pull_request")], sha)
        with self.assertRaisesRegex(ValueError, "MISSING"):
            gate.verify_run([run], "b" * 40)
        with self.assertRaisesRegex(ValueError, "NOT_PASS"):
            gate.verify_run([run, dict(run, id=2, status="in_progress", conclusion=None)], sha)

    def test_no_missing_or_failed_jobs(self):
        jobs = [{"name":n, "status":"completed", "conclusion":"success"} for n in sorted(gate.REQUIRED)]
        gate.verify_jobs(jobs)
        with self.assertRaisesRegex(ValueError, "REQUIRED_JOB"):
            gate.verify_jobs(jobs[:-1])
        with self.assertRaisesRegex(ValueError, "REQUIRED_JOB"):
            gate.verify_jobs([dict(jobs[0], conclusion="skipped"), *jobs[1:]])
        with self.assertRaisesRegex(ValueError, "OTHER_CI_JOB"):
            gate.verify_jobs(jobs+[{"name":"new-test","conclusion":"failure"}])

if __name__ == "__main__":
    unittest.main()
