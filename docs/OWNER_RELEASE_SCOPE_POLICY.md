# Owner authorization policy — Launcher v0.3.26 onward

**Effective immediately for every version after v0.3.25. Never infer scope from the previous release.**

## Required question before ANY version publication

The assistant or release operator MUST ask the owner for the following decision **for each new version**:

> Phiên bản Launcher vX.Y.Z cần cập nhật phạm vi nào?
>
> 1. **ALL** — toàn bộ PDA.
> 2. **MODEL** — các dòng PDA cụ thể (ví dụ `DT50`, `NLS-MT90`).
> 3. **DEVICE** — danh sách Serial/MEID cụ thể (cần owner liệt kê).
>
> Sau khi chốt đối tượng, xác nhận có bắt buộc cập nhật không (mặc định bản Launcher hiện tại là bắt buộc).
> Chỉ thực hiện phát hành sau khi owner xác nhận phiên bản và danh sách đối tượng cuối cùng.

- Do not assume `ALL` if the owner gives no scope; do not inherit from a previous release.
- If `MODEL`, enumerate each exact model in the PDA Registry, preview matching fleet.
- If `DEVICE`, look up the requested raw Serial/MEID in the authorized `PDA_Devices` Registry and use its existing 64-character `DeviceKey`. **Never put raw Serial, MEID or IMEI into the public repository or GitHub Release.** Reject unknown or duplicate devices; resolve mismatches with the owner.
- Owner decisions are version-specific. An approval for v0.3.26 is invalid for v0.3.27, and changing scope or targets requires owner to approve again.
- New signed releases must not change the fleet-wide `launcher-channel` (pinned to v0.3.25).
- Honor the explicitly approved REQUIRED or OPTIONAL update mode; never force updates under an OPTIONAL approval or outside the approved scope.

## Enforced GitHub release procedure

1. Validate APK changes and CI; produce owner-facing proposed `version`, selected model list or resolved device list, affected count, release notes, and any operational risk. **Ask owner and obtain explicit approval.**
2. Owner logs in to GitHub as `tamnv2` and opens **Actions → Release APK (Owner scope approval required) → Run workflow** on `main`, with:
   - `version`: a version strictly newer than v0.3.25.
   - `rollout_scope`: exactly `ALL`, `MODEL`, or `DEVICE`.
   - `rollout_models`: exact Registry model list, only for MODEL.
   - `rollout_device_keys`: 64-character SHA-256 DeviceKeys, only for DEVICE.
   - `rollout_update_mode`: `REQUIRED` or `OPTIONAL`, as explicitly approved by the owner.
   - `owner_confirmation`: `DUYET 0.3.27 ALL OPTIONAL` (matching the version/scope/mode exactly).
3. The release workflow checks actual GitHub actor `tamnv2`, `workflow_dispatch`, and `refs/heads/main`, rejects invalid/empty/conflicting selectors, duplicates, release versions <=0.3.25, and existing release tags **before restoring signing credentials**.
4. Builds and verifies the signed APK. Creates a publicly safe `launcher-rollout-receipt.json` with `version`, `scope`, count and SHA-256 digest of the exact authorized target list; the raw keys are intentionally absent. Publishes a version-specific GitHub Release **without activating rollout**.
5. Authenticated Inventory ROOT reviews the same owner decision and publishes the corresponding rule with `enabled:true`, `required` matching the receipt (false for OPTIONAL), exact `version_code`, SHA-256 of the signed APK, policy ID, scope and targets at `PUT /api/admin/launcher/update-policies`. Backend verifies every enabled rule against the owner's public release receipt before accepting. **Fail closed** if the receipt is missing, scope/target hash/version/SHA/required mismatches, or the owner hasn't approved.
6. Test the target cohort and nonmembers through `GET /downloads/launcher/manifest?device_key=<registered-key>`. A model/device not included must still be served baseline v0.3.25 or its separately authorized more specific applicable policy.
7. Log decision and release run; keep the policy revision for rollback. Pausing/deactivating a policy is permitted without another release; **releasing a new version or expanding its audience requires renewed owner approval**.

## Release separation: build vs rollout

A GitHub Release is only a signed downloadable artifact. It does not update anyone by itself.
The `launcher-channel` remains pinned to v0.3.25 and serves the previous v0.3.24 baseline.
Only an owner-approved, authenticated server policy enables v0.3.26+ targeting. Never update the shared channel to a newer version for model/device-targeted rollouts.

The `launcher-production` GitHub Environment should have `tamnv2` configured as a required reviewer by the repository owner in GitHub Settings → Environments. **This extra Environment protection is not automatically configured by committing YAML.** The workflow itself also independently checks the actual GitHub actor.

## Rollback and safety

- Disable/revoke the relevant rule with Root policy revision control. The Launcher can clear previously cached required-update gates after a successful manifest refresh; offline devices cannot refresh instantly.
- Do not invoke any special background polling or push merely to advertise new versions. Existing Launcher update cadence and stability constraints remain.
- CI validates source/workflow and signing, but a new PDA hardware/ROM behavior requires field testing.

## Official OTA delivery (Launcher and Manager)

- FIELD TEST prereleases are manual-test artifacts only. Never advertise or activate them through either OTA client.
- Official publication (FIELD PASS or explicitly authorized OFFICIAL OPTIONAL) includes the signed APK, owner rollout receipt, Manager EXE, checksums, and `manager-ota.json` (Manager version, exact asset, byte size, SHA-256, and release tag). Manager reads the public release list, not GitHub's /latest endpoint, because official scoped releases intentionally use --latest=false.
- Treat Launcher production rollout as incomplete until Inventory ROOT activates the exact previously authorized policy and verifies the manifest for target and non-target devices. No generic GitHub fallback or shared-channel update may bypass this. The existing hourly manifest check offers OPTIONAL updates automatically on a visible Launcher; explicit REQUIRED approval retains its existing semantics.
- Manager checks when its main window is opened, and on manual request; a visible instance may recheck every six hours. Downloads and self-test run outside the UI thread. The operator confirms restart; do not restart during ADB operations or with unsaved policy drafts. The updater verifies size and SHA-256, preserves the previous portable EXE, waits for the old process to exit, and replaces the original path. The EXE is currently verified by official release metadata and checksum over HTTPS, not by a separate Authenticode signing identity.
- First migration from a version lacking the new OTA UI may require manual download or, on Launcher, the existing manual update action. No automatic fleet rollout or automatic production publication is authorized by adding OTA capability.
- Acceptance: verify official vs FIELD TEST filtering, strict newer-version selection, checksum rejection, offline failure, cancelled update, active operation blocking, restart/single-instance, preserved user state, and recovery/rollback on Windows. On Android verify authorized target vs non-target, optional reminder and manual checks, wrong package/signer/version rejection, normal installation and field-device behavior.

### Owner decision 2026-12-14: official optional before field acceptance

For Launcher 0.4.6 / Manager 1.0.6, Owner approved ALL / OPTIONAL official publication before hardware acceptance. `OFFICIAL OPTIONAL 0.4.6` is a distinct exact manual input, not a FIELD PASS claim. Receipt and release notes record `FIELD_PENDING`. Exact main CI, Owner identity, signing, and independent authenticated ROOT policy verification remain mandatory. The FIELD TEST channel stays prerelease/manual-only. REQUIRED still demands `FIELD PASS`. Never activate or advertise a mandatory update from a FIELD_PENDING receipt. No automatic deployment or expansion of scope is authorized by this policy text.

### Owner decision 2026-12-16: PDA Google Authenticator release

Manager 1.0.12 and Launcher 0.4.9 carry the merged PR #56 source. The Owner authorizes official OPTIONAL publication, not a FIELD PASS or a forced installation. Use the existing **Release APK (Owner scope approval required)** workflow from protected release source on main after its exact CI passes: version 0.4.9, rollout scope ALL, update mode OPTIONAL, field confirmation `OFFICIAL OPTIONAL 0.4.9`, and owner confirmation `DUYET 0.4.9 ALL OPTIONAL`. Other selectors remain empty for ALL. The combined workflow publishes the signed APK, Manager EXE, SHA-256 checksums and both receipts. The existing authenticated Inventory ROOT activation remains separate and must match the signed receipt, with `required:false`. Do not advertise old-version artifacts or override either Owner gate.
