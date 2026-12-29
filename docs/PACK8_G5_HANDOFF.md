# PACK8 · G5 Integrated Acceptance & Release Readiness Handoff

## 1. Worktrees, Branches, Versions & Scope
- **Backend (`tamnv2/supra-inventory`)**:
  - Worktree: `C:\Users\Admin\Documents\GitHub\_wt_pack8_g2\supra-inventory`
  - Branch: `feat/pack8-g2-pda-backend` (base `origin/main` `f71b99293ad4748eb59d4c751548041c00779dd1`, zero upstream drift)
  - Scope: PDA Manager relay, Launcher diagnostic logs, runtime log retention, DO alarm recovery (D172/OBPP, Agent, Web, Stable untouched).
- **Launcher + Manager (`tamnv2/supra-pda-launcher`)**:
  - Worktree: `C:\Users\Admin\Documents\GitHub\_wt_pack8_g3\supra-pda-launcher`
  - Branch: `feat/pack8-g3-launcher` (base `origin/main` `677a679bc014f990bebc91e531d690a041ccc0e8`, zero upstream drift)
  - Target versions bumped: Android Launcher `0.4.23` (`versionCode 423`, `release/version.txt` + `app/build.gradle`), Windows Manager `1.0.28` (`manager/Cargo.toml` + `manager/src/gui.rs`).
- **Owner Decisions Locked**: A1 (admin-authorized offline Bluetooth ZIP export, `<=5m` bounded lease), B2 (immediate Service close + Launcher sync ACK + Báo hàng 1291 revoke), C1 (Manager/Business GA OTP compatibility + trusted clock + recovery/lockout preservation). OTA strictly `OPTIONAL`.

## 2. P0 Integration Defects Found & Fixed in G5
1. **B2 Crash-Boundary Alarm Durability (`supra-inventory/service/src/pda-manager-relay.ts`)**:
   - `processDuePickerRevokes` previously scheduled the DO alarm only *after* awaiting external Firestore/WS I/O. Fixed to persist `scheduleAlarm()` **before** external I/O and re-schedule after completion/backoff so a mid-I/O crash/eviction never strands `PENDING`/`FENCE_PENDING` items while preserving earlier SLA/meal/overdue alarms.
2. **B2 `/realtime/close-user` Field Name & Generation Mismatch (`supra-inventory/service/src/core.ts`, `pda-manager-relay.ts`)**:
   - `core.ts` previously sent `channel: "ANDROID"` (ignored by `read-model-core.ts`, which expects `client_type`) and passed `revoked_generation` (`boundGen + 1`) instead of the revoked session's bound `android_session_generation` (`boundGen`). Fixed to pass `client_type: "ANDROID"` and `session_generation: target.android_session_generation`.
3. **B2 Monotonic Firestore Generation Fence (`supra-inventory/service/src/core.ts`)**:
   - Switched from unconditional `PATCH` (`publishPickerSessionRevocation`) to existing atomic `maximum` transform (`publishPickerShiftCutoffRevocation`) so stale `FENCE_PENDING` retries can never lower a newer `revoked_generation` in `picker_session_controls/<firebase_uid>`.
4. **B2 Bounded Dead-Letter on Unconfigured Fence Publisher (`supra-inventory/service/src/pda-manager-relay.ts`)**:
   - Incremented `attempts` when `publishFence` is unconfigured so rows terminate cleanly at `FAILED_PERMANENT` after `MAX_PICKER_REVOKE_ATTEMPTS` (10) instead of looping infinitely.
5. **Manager Native UI Preview & Polish (`supra-pda-launcher/manager/src/main.rs`, `gui.rs`)**:
   - Added missing `--ui-preview-*` flags to `main.rs` allowlist, fixed `--ui-preview-notice-active`/`--ui-preview-notice-error` `notice_session_gen` mismatch, added `--ui-preview-main` / `--ui-preview-shift` / `--ui-preview-notice-send`, fixed `--ui-review-1920` size in `run_ui_preview()`, and labeled custom TTL `"Tùy chỉnh:"` next to preset chips.

## 3. Verification Evidence (Local)
- **Backend (`supra-inventory`)**:
  - `node --test` across 10 PDA/log/alarm/D172 isolation suites (`pack8-g2-backend`, `launcher-diagnostics-regression`, `pda-v21-backend`, `pda-manager-relay-regression`, `pda-manager-v2-core`, `obpp1291-d172-regression`, etc.): **153/153 PASS** (0 fail, 0 skip), including new G5 crash-boundary fault-injection test.
  - TypeScript check (`tsc -p service/tsconfig.json --noEmit`): **PASS (exit 0)**.
- **Android Launcher (`0.4.23` / `versionCode 423`)**:
  - `gradle :app:testDebugUnitTest :app:assembleDebug --offline --no-daemon`: **128/128 PASS** (0 fail, 0 error, 0 skip) + `:app:assembleDebug` **BUILD SUCCESSFUL**.
- **Manager Rust (`1.0.28`)**:
  - `cargo test --offline -- --test-threads=1`: **363/363 PASS** (156 lib + 173 bin + 24 pack6_g3c + 10 v21; 0 fail; 3 pre-existing CI-fixture ignored tests).
  - Production build + `SUPRA-PDA-Manager.exe --self-test`: **PASS (exit 0)**.
  - End-to-end live G2 candidate backend -> Manager wire contract (`tools/pda-relay-pack6-contract.mjs` + `pack6_g3c_backend_wire_contract`): **PASS**.
  - Note: Legacy Pack 1 `tools/pda-relay-contract.mjs --candidate` line 74 still asserts `pdam_picker_revoke_outbox == 0` for `RECALL_LOAN` (pre-B2 invariant intentionally superseded by Owner B2); original Pack 1 fixture preserved untouched.

## 4. Native Windows UI Acceptance (11/11 Captured & Verified)
- Evidence folder (outside git tree): `C:\Users\Admin\Documents\GitHub\_pack5_work\g5_screenshots\`
- Verified real native captures (not blank, not Setup CMD, clean Vietnamese, aligned controls, top-right `X` on all closable business modals, non-dismissible security lock):
  - `main_1920.png`, `main_1366.png` (plain-text version cell, `"Bật hiển thị chỉ PDA đang chọn"`, B2 3-state closure strip)
  - `notice_send.png`, `notice_active.png`, `shift_change.png`, `recall_b2.png` (Service-first B2 default), `manual_assets.png`, `otp_dialog.png`, `policy_batch.png`, `lock_dialog.png`, `security_lock.png` (non-dismissible).
- **UI Owner Approval**: Pending Owner visual sign-off (`UI PASS 1.0.28`).

## 5. Physical Device Status (`FIELD_PENDING`)
- `adb devices`: 0 devices attached. Physical OEM testing on Newland MT90 (Android 10/11) and Urovo DT50 (Android 11) is **FIELD_PENDING**.
- **Short Owner Field Test Steps (when hardware is available)**:
  1. Log delivery: verify scheduled 12:30/20:30 VN upload + Drive receipt verification, offline backlog drain, and Admin Bluetooth ZIP export + `<=5m` `DISALLOW_BLUETOOTH` policy restoration on cancel/expiry/reboot.
  2. B2 exit MNV: verify Manager `server_immediate` closes Service immediately, Launcher syncs ACK online/on-reconnect, Báo hàng 1291 logs out via `picker_session_controls`, and immediate reborrow is not revoked.
  3. App policy: disable/re-enable legitimate app, reboot/refresh, verify DPM unsuspend readback vs external OEM suspension.
  4. OTP & Notice: verify 6-digit Manager/Business GA OTP on both models, untrusted `REC4P` purpose separation, replay/lockout, notice explicit `READ` vs `SHOWN`, and upgrade from `0.4.22` without data loss.

## 6. Release Gate Notes (Before Step 5)
- **Backend (`deploy-beta.yml`)**: `tools/pda_manager_generic_release_gate.py` `ALLOWED_PREFIXES` currently excludes `service/src/launcher-diagnostics.ts`, `service/src/runtime-logs-core.ts`, `service/src/sla-automation.ts`, and `service/tests/pack8-g2-backend.test.mjs`. Owner must choose either: (a) dynamic `workflow_dispatch` with `release_marker` + `owner_confirmation: CONFIRM OWNER <40-char merge SHA>`, OR (b) approve expanding `ALLOWED_PREFIXES` for PDA log/alarm/test paths before `PDA_GENERIC` dispatch.
- **Launcher + Manager (`release.yml`)**: After exact main CI PASS (6/6 jobs), dispatch combined `release.yml` with `version=0.4.23`, `rollout_update_mode=OPTIONAL`, confirmed `rollout_scope` (`ALL` recommended after representative device test, or `MODEL`/`DEVICE`), `owner_confirmation="DUYET 0.4.23 <scope> OPTIONAL"`, and truthful `field_confirmation` (`FIELD PASS 0.4.23` after physical PASS, or `OFFICIAL OPTIONAL 0.4.23` if knowingly publishing optional while `FIELD_PENDING`), plus Manager approval (`DUYET MANAGER 1.0.28` / `UI PASS 1.0.28`).
- **OTA Policy Activation**: Separate ROOT-authenticated Inventory Launcher OTA policy call required after official release (`versionCode=423`, `enabled=true`, `required=false`, exact signed APK SHA-256/URL, optimistic revision).
