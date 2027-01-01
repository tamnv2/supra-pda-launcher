#!/usr/bin/env python3
"""Fail-closed owner authorization and scope specification for Launcher Releases.

No GitHub push/tag can create a Release; only a manually dispatched workflow
from the official repository by the owner can pass this verifier.

Device targeting uses existing PDA Registry's SHA-256 DeviceKey, NOT raw
Serial/MEID/IMEI.  The signed APK itself is the same for all supported PDA;
only the backend's explicit authorized policy enables rollout.

Owner decision D173-E564 (step 2/3) adds exactly one extra publication state:
the Owner may authorize publishing the final build and accept it on real
hardware afterwards (field_confirmation POST_RELEASE_REVIEW <version>). That
path keeps the honest status FIELD_PENDING_OWNER and is the only state that may
travel together with update_mode REQUIRED. It never produces a fictitious
FIELD PASS and it changes nothing for FIELD PASS, OPTIONAL or the historical
field-test flows.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path


OWNER_LOGIN = "tamnv2"
REPOSITORY = "tamnv2/supra-pda-launcher"
FOUNDATION_CODE = 325
MAX_TARGETS = 200
VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
MODEL = re.compile(r"^[A-Z0-9][A-Z0-9._-]{1,99}$")
DEVICE_KEY = re.compile(r"^[0-9a-f]{64}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
# Honest publication states. FIELD_PASS = accepted before release;
# FIELD_PENDING / FIELD_PENDING_OWNER = acceptance still open.
PUBLICATION_STATUSES = ("FIELD_PASS", "FIELD_PENDING", "FIELD_PENDING_OWNER")


def version_code(version: str) -> int:
    m = VERSION.fullmatch(version.strip())
    if not m:
        raise ValueError("VERSION_FORMAT_INVALID")
    major, minor, patch = map(int, m.groups())
    if minor > 99 or patch > 99 or major > 100_000:
        raise ValueError("VERSION_CODE_OVERLAP")
    code = major * 10000 + minor * 100 + patch
    if code <= FOUNDATION_CODE:
        raise ValueError("ALREADY_RELEASED_FOUNDATION_OR_OLDER")
    return code


def publication_status(version: str, update_mode: str, confirmation: str) -> str:
    # Owner-approved post-release acceptance: publish the signed artifact now,
    # Owner verifies on real hardware afterwards. Distinct from FIELD PASS and
    # the only state that may be REQUIRED without a prior field acceptance.
    # Checked first so the post-release path can never be shadowed by a legacy
    # branch; the legacy strings below are matched exactly and are unaffected.
    if confirmation == f"POST_RELEASE_REVIEW {version}" and update_mode in ("OPTIONAL", "REQUIRED"):
        return "FIELD_PENDING_OWNER"
    # The Owner may explicitly publish OPTIONAL builds before real-device
    # acceptance. Never translate approval to a fictitious FIELD PASS.
    if confirmation == f"FIELD TEST {version}" and update_mode == "OPTIONAL":
        # 0.4.10 is explicitly authorized for optional OTA while field testing.
        # Older manual-only candidates retain their original semantics.
        return "FIELD_PENDING" if version == "0.4.10" else "MANUAL_FIELD_TEST"
    if confirmation == f"FIELD PASS {version}" and update_mode in ("OPTIONAL", "REQUIRED"):
        return "FIELD_PASS"
    if confirmation == f"OFFICIAL OPTIONAL {version}" and update_mode == "OPTIONAL":
        return "FIELD_PENDING"
    raise ValueError("EXPLICIT_PUBLICATION_STATUS_REQUIRED")


def target_list(value: str) -> list[str]:
    return [s.strip() for s in re.split(r"[,\n;]+", value or "") if s.strip()]


def build_approval(
    *, version: str, scope: str, models: str, devices: str,
    confirmation: str, actor: str, event: str, ref: str,
    repository: str, run_id: str, update_mode: str,
) -> dict:
    if actor != OWNER_LOGIN or repository != REPOSITORY:
        raise ValueError("OWNER_IDENTITY_REQUIRED")
    if event != "workflow_dispatch" or ref != "refs/heads/main":
        raise ValueError("MANUAL_MAIN_RELEASE_ONLY")
    code = version_code(version)
    if scope not in ("ALL", "MODEL", "DEVICE"):
        raise ValueError("OWNER_MUST_SELECT_EXACT_SCOPE")
    if update_mode not in ("REQUIRED", "OPTIONAL"):
        raise ValueError("OWNER_MUST_SELECT_UPDATE_MODE")
    # Exact Owner-approved 0.4.9/0.4.10 launch policy: never publish a forced receipt.
    if version.strip() in ("0.4.9", "0.4.10") and update_mode != "OPTIONAL":
        raise ValueError("OWNER_049_OPTIONAL_ONLY")
    if confirmation.strip() != f"DUYET {version} {scope} {update_mode}":
        raise ValueError("OWNER_CONFIRMATION_VERSION_SCOPE_MISMATCH")

    model_values = target_list(models)
    device_values = target_list(devices)
    if scope == "ALL":
        if model_values or device_values:
            raise ValueError("ALL_MUST_NOT_HAVE_TARGETS")
        targets: list[str] = []
    elif scope == "MODEL":
        if device_values or not model_values:
            raise ValueError("MODEL_SCOPE_REQUIRES_MODELS_ONLY")
        targets = [x.upper() for x in model_values]
        if any(not MODEL.fullmatch(x) for x in targets):
            raise ValueError("INVALID_PDA_MODEL")
    else:
        if model_values or not device_values:
            raise ValueError("DEVICE_SCOPE_REQUIRES_KEYS_ONLY")
        targets = [x.lower() for x in device_values]
        if any(not DEVICE_KEY.fullmatch(x) for x in targets):
            raise ValueError("INVALID_PDA_DEVICE_KEY_USE_REGISTRY_NOT_RAW_SERIAL")
    if len(targets) > MAX_TARGETS or len(set(targets)) != len(targets):
        raise ValueError("TOO_MANY_OR_DUPLICATE_TARGETS")

    return {
        "schema": "supra.launcher.owner_approval.v1",
        "version": version,
        "version_code": code,
        "scope": scope,
        "targets": targets,
        "required": update_mode == "REQUIRED",
        # Publishing a signed APK is distinct from activating its rollout.
        # The root-only Inventory policy must be set to enabled=true
        # for the exact approved scope after the signed SHA is verified.
        "enabled": False,
        "sha256": None,
        "policy_id": f"owner-v{version.replace('.', '-')}-{scope.lower()}",
        "approved_by": OWNER_LOGIN,
        "approved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "approval_event": "workflow_dispatch",
        "approval_run": (
            f"https://github.com/{REPOSITORY}/actions/runs/{run_id}"
            if run_id.isdecimal() else None
        ),
        "scope_sha256": hashlib.sha256(
            json.dumps({"version": version, "scope": scope, "targets": targets},
                       ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        "release_state": "SIGNED_ARTIFACT_APPROVED__ROLLOUT_REQUIRES_MATCHING_ROOT_POLICY",
    }


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--output", type=Path, help="Write approved rollout descriptor")
    p.add_argument("--finalize", type=Path, help="Fill SHA-256 after APK signing")
    p.add_argument("--apk", type=Path, help="Signed APK, used with --finalize")
    p.add_argument("--receipt", type=Path, help="Public receipt without device keys")
    args = p.parse_args()
    if args.finalize:
        if not args.apk or not args.apk.is_file() or not args.finalize.is_file():
            p.error("Finalization requires an existing signed APK and approval file")
        approval = json.loads(args.finalize.read_text())
        if approval.get("schema") != "supra.launcher.owner_approval.v1":
            raise SystemExit("RELEASE_APPROVAL_SCHEMA_INVALID")
        status = approval.get("field_status")
        if status not in PUBLICATION_STATUSES:
            raise SystemExit("OFFICIAL_RECEIPT_REQUIRES_EXPLICIT_PUBLICATION_STATUS")
        # FIELD_PENDING still requires a non-forced (OPTIONAL) publication.
        # FIELD_PENDING_OWNER is the sole post-release state allowed to be REQUIRED.
        if status == "FIELD_PENDING" and approval.get("required") is not False:
            raise SystemExit("OFFICIAL_RECEIPT_REQUIRES_EXPLICIT_PUBLICATION_STATUS")
        approval["sha256"] = hashlib.sha256(args.apk.read_bytes()).hexdigest()
        if not SHA256.fullmatch(approval["sha256"]):
            raise SystemExit("SIGNATURE_APK_SHA_INVALID")
        args.finalize.write_text(json.dumps(approval, indent=2, ensure_ascii=False) + "\n")
        if not args.receipt:
            p.error("Signed releases require --receipt")
        public = {
            "schema": "supra.launcher.owner_receipt.v1",
            "version": approval["version"],
            "version_code": approval["version_code"],
            "scope": approval["scope"],
            "target_count": len(approval["targets"]),
            "scope_sha256": approval["scope_sha256"],
            "sha256": approval["sha256"],
            "required": approval["required"],
            "policy_id": approval["policy_id"],
            "approved_by": approval["approved_by"],
            "approved_at": approval["approved_at"],
            "approval_run": approval["approval_run"],
            "rollout_enabled": False,
            "field_status": approval["field_status"],
        }
        args.receipt.write_text(json.dumps(public, indent=2) + "\n")
        print("OWNER_APPROVED_SCOPED_APK_DIGEST=PASS")
        return

    if args.output is None:
        p.error("--output required")
    approval = build_approval(
        version=os.environ.get("RELEASE_VERSION", ""),
        scope=os.environ.get("ROLLOUT_SCOPE", ""),
        models=os.environ.get("ROLLOUT_MODELS", ""),
        devices=os.environ.get("ROLLOUT_DEVICE_KEYS", ""),
        confirmation=os.environ.get("OWNER_CONFIRMATION", ""),
        actor=os.environ.get("GITHUB_ACTOR", ""),
        event=os.environ.get("GITHUB_EVENT_NAME", ""),
        ref=os.environ.get("GITHUB_REF", ""),
        repository=os.environ.get("GITHUB_REPOSITORY", ""),
        run_id=os.environ.get("GITHUB_RUN_ID", ""),
        update_mode=os.environ.get("ROLLOUT_UPDATE_MODE", ""),
    )
    approval["field_status"] = publication_status(approval["version"], "REQUIRED" if approval["required"] else "OPTIONAL", os.environ.get("FIELD_CONFIRMATION", ""))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(approval, indent=2, ensure_ascii=False) + "\n")
    print(
        f"OWNER_RELEASE_SCOPE_APPROVED=PASS version={approval['version']} "
        f"scope={approval['scope']} devices_or_models={len(approval['targets'])} "
        f"required={approval['required']} rollout_enabled=false"
    )


if __name__ == "__main__":
    main()

