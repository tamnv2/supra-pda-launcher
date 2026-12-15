#!/usr/bin/env python3
"""Fail closed unless the exact main source passed all six client CI jobs."""
import json
import os
import re
import subprocess

REQUIRED = {"build", "manager-core",
            "managed-emulator (29, 403)", "managed-emulator (29, 405)",
            "managed-emulator (30, 403)", "managed-emulator (30, 405)"}

def verify_run(runs, sha):
    eligible = [r for r in runs if r.get("head_sha") == sha
                and r.get("head_branch") == "main" and r.get("event") == "push"]
    if not eligible:
        raise ValueError("EXACT_MAIN_CI_MISSING")
    run = max(eligible, key=lambda r: int(r["id"]))
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        raise ValueError("LATEST_EXACT_MAIN_CI_NOT_PASS")
    return run["id"]

def verify_jobs(jobs):
    for name in REQUIRED:
        matches = [j for j in jobs if j.get("name") == name]
        if len(matches) != 1 or matches[0].get("status") != "completed" or matches[0].get("conclusion") != "success":
            raise ValueError("REQUIRED_JOB_NOT_PASS: " + name)
    if any(j.get("conclusion") not in ("success", "skipped") for j in jobs):
        raise ValueError("OTHER_CI_JOB_NOT_PASS")

def api(path):
    return json.loads(subprocess.check_output(["gh", "api", path], text=True))

def main():
    repo = os.environ.get("GITHUB_REPOSITORY")
    sha = os.environ.get("GITHUB_SHA", "")
    if repo != "tamnv2/supra-pda-launcher" or not re.fullmatch("[0-9a-f]{40}", sha):
        raise SystemExit("EXACT_RELEASE_SOURCE_REQUIRED")
    runs = api(f"repos/{repo}/actions/workflows/build.yml/runs?head_sha={sha}&event=push&branch=main&per_page=100")
    run_id = verify_run(runs["workflow_runs"], sha)
    jobs = api(f"repos/{repo}/actions/runs/{run_id}/jobs?filter=latest&per_page=100")
    if jobs.get("total_count", 0) > 100:
        raise SystemExit("CI_JOB_LIST_INCOMPLETE")
    verify_jobs(jobs["jobs"])
    print(f"EXACT_MAIN_CLIENT_CI_PASS run={run_id} sha={sha}")

if __name__ == "__main__":
    main()
