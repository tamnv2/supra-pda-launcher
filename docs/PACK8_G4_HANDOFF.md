# PACK8 · G4/5 · Manager EXE & Bounded Android OTP Compatibility Handoff

## 1. Base, Worktree & Scope
- **Worktree**: `C:\Users\Admin\Documents\GitHub\_wt_pack8_g3\supra-pda-launcher`
- **Branch**: `feat/pack8-g3-launcher` (uncommitted G3 + G4 diff; no commit/push/PR/merge/release)
- **Base SHA (`origin/main`)**: `677a679bc014f990bebc91e531d690a041ccc0e8`
- **Versions**: APK `0.4.22`, Manager `1.0.27` (unchanged; planned `0.4.23` / `1.0.28` deferred to G5)
- **G2 Contract Reference (READ ONLY)**: `C:\Users\Admin\Documents\GitHub\_wt_pack8_g2\supra-inventory\docs\PACK8_G2_CONTRACT.md` (base `f71b99293ad4748eb59d4c751548041c00779dd1`)
- **Preserved Handoffs**: `docs/PACK8_G3_HANDOFF.md` untouched.

## 2. Exact File Diff Separation (G4 vs G3)

### A. Bounded G3 Android OTP Compatibility Correction (5 files modified on top of G3)
1. `app/src/main/java/vn/supra/pdalauncher/OfflineSessionJournal.java`:
   - Added single shared accessor `offlineExitKeyAlias()` / `loadOfflineExitKey()` reusing existing AndroidKeyStore alias `"supra_pda_manager_hmac_v1"` (never creates/rotates another key).
   - Added `readLegacyExitLockout()` / `clearLegacyExitLockout()`; stopped `exitChallenge()` from resetting legacy `exit_failures` / `exit_blocked_until`.
   - Added `confirmOfflineExitDetailed()` returning safe specific `UnifiedOtpVerifier.Result` (using shared `UnifiedOtpVerifier.isClockUntrusted(c)`), preserving atomic EXIT journal commit and replay digest.
2. `app/src/main/java/vn/supra/pdalauncher/UnifiedOtpVerifier.java`:
   - Fixed production 8-digit EXE key lookup to call `loadExeDeviceKey()` -> `OfflineSessionJournal.loadOfflineExitKey()` (`"supra_pda_manager_hmac_v1"`, not `"supra_pda_offline_exit_v1"`), with testable `KeyAliasLoader` seam.
   - Added single authoritative `resolveTrustedTimeMs(Context)` / `isClockUntrusted(Context)` shared across all prompts and `verify()`.
   - Added cross-purpose `mergeStrongestLockout(...)` migrating strongest active/reboot-rearmed lockout across unified prefs, `adminPrefs`, `v21Prefs` (general + `_admin` + `_exit`), and legacy journal `exit_failures`/`exit_blocked_until`.
   - Fixed V2.1 key load failure: keeps `deviceV21Available=true` with `deviceV21Key=null` so untrusted recovery returns `KEY_MISSING` (never silently falls back to legacy unscoped recovery) while trusted-time Fleet/Business GA TOTP remains accepted.
3. `app/src/main/java/vn/supra/pdalauncher/AdminOtp.java`:
   - Delegated `clockUntrusted(Context)` to `UnifiedOtpVerifier.isClockUntrusted(c)` so Admin, TimedLock, Bluetooth, and Exit prompts use identical trusted-clock resolution.
4. `app/src/main/java/vn/supra/pdalauncher/MainActivity.java`:
   - `showManagedExitDialog()` now uses `UnifiedOtpVerifier.isClockUntrusted(this)`: shows 6-digit Manager/Business GA OTP + 8-digit EXE challenge in trusted mode, purpose-bound 4-digit recovery + 8-digit EXE challenge in untrusted mode.
   - `submitManagedExit()` calls `confirmOfflineExitDetailed()` and surfaces safe specific status messages without exposing secrets.
5. `app/src/test/java/vn/supra/pdalauncher/Pack8G3LauncherTest.java`:
   - Added `g4OtpExeKeyAliasWiringAndRustVectorCompatibility` (verifies real alias `"supra_pda_manager_hmac_v1"` + Rust `offline_otp.rs` 8-digit vector `00370867`) and `g4OtpLegacyCrossPurposeAndJournalLockoutMigrationAndV21KeyFailNoLegacyFallback`.

### B. Manager Rust Changes (5 files modified + 1 new handoff)
- `manager/src/v2_contract.rs`: Added `LauncherCapabilities::verified_owner_mode(&self, row) -> Option<bool>` (distinguishes verified Owner, verified Normal, and unknown).
- `manager/src/dashboard_model.rs`: Added `VersionTone` + `version_cell_display`, `B2TrackedClosure` / `B2ClosureStatusView` / `reconcile_b2_closure`, `NoticeSummary` / `extract_notice_summary` / `NoticeBlinkTracker`, plus unit tests.
- `manager/src/store.rs`: Updated `execute_durable_force_return_batch` detail wording to compact Vietnamese B2 3-state summary (`Service đã đóng • Launcher ... • Báo hàng: ...`).
- `manager/src/dashboard_worker.rs`: Added `b2_closure_updates` to `Update` populated from `force_return_immediate` responses.
- `manager/src/gui.rs`:
  1. **P0 B2 Default**: `open_exit_mnv_for_rows` & admin menu default `recall_mode_immediate = self.server_supports_immediate_force_return`; old backend clearly shows unsupported and allows explicit legacy Launcher recall only; removed obsolete L11 copy; added compact live-reconciled B2 status strip + Detail modal B2 section tied to exact `closed_session`.
  2. **Notice Blink & Double-Click Mute**: Shared blink phase on target PDA message icon only; 280ms deferred single-click vs double-click discrimination; double-click locally mutes current unread IDs (never sends READ/revoke); new message ID reactivates blink; cancels pending click on session/page/row change; old backend uses accepted-send fallback without fake READ.
  3. **Selection-Only View**: Added compact toggle immediately beside `"Đã chọn: N PDA"` with exact labels `"Bật hiển thị chỉ PDA đang chọn"` / `"Tắt hiển thị chỉ PDA đang chọn"`; preserves search/KPI/MNV/sort/selection; clear empty state when zero selected.
  4. **All Business Dialogs Redesign**: Added reliable top-right `X` (`.open(&mut open)`) and stable egui IDs to all 9 modals that previously lacked it; removed duplicate inner titles, raw UUIDs, and technical revisions from primary UI; added `--ui-preview-*` flags.
  5. **Remove Row Tooltip & Minimal Version Cell**: Removed `row_tip` and whole-row `on_hover_text(row_tip)`; Version cell shows version text only (`v0.4.22` / `Chưa cài` / `—`), green for fresh verified OTA target, orange for older, neutral for unknown/stale/ahead/uninstalled; Version cell hover ONLY shows `"Launcher Owner"`, `"Launcher thường"`, or `"Chưa xác minh"` (none for `Chưa cài`).
  6. **OTP Compatibility**: Verified Manager Rust `offline_otp.rs` vectors match Android `UnifiedOtpVerifier` (SHA-256 fleet, SHA-1 Business GA, V2.1/V2.2 REC4P, 8-digit EXE); added concise trusted/untrusted guidance in `"Cấp Offline OTP"`.
- **New file**: `docs/PACK8_G4_HANDOFF.md`.

## 3. Manager Business Dialog Inventory

| Dialog / Panel | Location (`manager/src/`) | Shared Frame + ID | Top-Right `X` & Close Behavior | Verification |
| :--- | :--- | :--- | :--- | :--- |
| Bật/Tắt ứng dụng hàng loạt | `gui.rs:policy_batch_dialog` | `centered_window` (`v21-policy-batch`) | `.open(&mut open)` closes cleanly, preserves background job | Headless tests PASS |
| Ghép nối Offline OTP | `gui.rs:otp_pairing_dialog` | `centered_window` | `.open(&mut open)` clears pairing secret | Headless tests PASS |
| Liên kết Google Authenticator | `gui.rs:authenticator_dialog` | `centered_window` | `.open(&mut open)` zeroizes proof/code | Headless tests PASS |
| Duyệt / Khôi phục PDA | `gui.rs:approval_dialog` | `centered_window` (`device-approval`) | `.open(&mut open)` + Hủy | Headless tests PASS |
| Sửa tình trạng máy (OTP) | `gui.rs:condition_target` | `centered_window` | `.open(&mut open)` zeroizes OTP | Headless tests PASS |
| Quản trị PDA (Menu) | `gui.rs:admin_menu` | `centered_window` | `.open(&mut open)` | Headless tests PASS |
| Thao tác cưỡng chế (`force_target`) | `gui.rs:force_target` | `centered_window` (`v21-force-op`) | `.open(&mut open)` + Hủy; removed raw rev | Headless tests PASS |
| Sửa tình trạng (không OTP) | `gui.rs:condition_review_target` | `centered_window` | `.open(&mut open)` + Hủy | Headless tests PASS |
| Tài sản nhập tay | `gui.rs:manual_open` | `centered_window` (`v21-manual-assets`) | `.open(&mut open)` + Đóng; cleaned duplicate title | Headless tests PASS |
| Thêm PDA thủ công | `gui.rs:manual_add_open` | `centered_window` (`v21-manual-add`) | `.open(&mut open)` + Hủy; cleaned duplicate title | Headless tests PASS |
| Nhật ký quản trị | `gui.rs:audit_open` | `centered_window` (`v21-audit-log`) | `.open(&mut open)` (removed redundant Close & raw UUIDs) | Headless tests PASS |
| Xuất nhật ký | `gui.rs:export_result` | `centered_window` | `.open(&mut open)` | Headless tests PASS |
| Cập nhật Manager (OTA) | `gui.rs:ota_open` | `centered_window` | `.open(&mut open)` | Headless tests PASS |
| Xóa / Thu hồi khẩn cấp PDA (OWNER) | `gui.rs:delete_target` | `centered_window` (`v21-delete-single`) | **Added `.open(&mut open)`** + Hủy; removed session UUID | Headless tests PASS |
| Chuyển nhiều PDA về chờ duyệt | `gui.rs:reapproval_batch` | `centered_window` (`v21-reapproval-batch`) | **Added `.open(&mut open)`** + Hủy | Headless tests PASS |
| Chuyển PDA về chờ duyệt | `gui.rs:reapproval_target` | `centered_window` (`v21-reapproval-single`) | **Added `.open(&mut open)`** + Hủy | Headless tests PASS |
| Khôi phục OTP (legacy) | `gui.rs:row_action` | `centered_window` (`device-otp`) | `.open(&mut open)` clears challenge/recovery | Headless tests PASS |
| Thông báo PDA (Gửi / Thu hồi) | `gui.rs:notice_open` | `centered_window` (`notice-dialog`) | **Added `.open(&mut open)`** + Đóng; hid raw UUID | Headless + native PNG PASS |
| Xác nhận trả PDA (legacy) | `gui.rs:return_targets` | `centered_window` (`v21-return-confirm`) | **Added `.open(&mut open)`** + Hủy | Headless tests PASS |
| Cứu hộ Offline OTP | `gui.rs:rescue_active` | `centered_window` (`v21-rescue-otp`) | **Added `.open(&mut open)`** + Đóng cứu hộ (zeroizes) | Headless tests PASS |
| Khóa toàn bộ APP (legacy) | `gui.rs:lock_targets` | `centered_window` (`v21-lock-targets`) | **Added `.open(&mut open)`** + Hủy | Headless tests PASS |
| Quyền Launcher (Maintenance) | `gui.rs:maintenance_target` | `centered_window` | `.open(&mut open)` zeroizes proof | Headless tests PASS |
| Cấp Offline OTP | `gui.rs:offline_otp_open` | `centered_window` (`v2-offline-otp`) | `.open(&mut open)` + Đóng; clean OTP guidance | Headless tests PASS |
| Khóa bảo mật thiết bị | `gui.rs:sec_lock_targets` | `centered_window` (`v2-sec-lock`) | **Added `.open(&mut open)`** + Hủy | Headless tests PASS |
| Nhật ký chẩn đoán Manager | `gui.rs:diag_log_open` | `centered_window` (`manager-diag-log`) | `.open(&mut open)` + Đóng | Headless tests PASS |
| Khóa / Mở khóa PDA | `gui.rs:lock_unlock_dialog` | `centered_window` (`v21-lock-unlock`) | `.open(&mut open)` + Hủy | Headless tests PASS |
| Xác nhận Định vị PDA | `gui.rs:locate_confirm` | `centered_window` (`locate-confirm-dialog`) | `.open(&mut open)` + Esc + outside-click + Hủy | Headless tests PASS |
| Đổi Ca làm việc | `gui.rs:shift_change_dialog` | `centered_window` (`pack6-shift-change-modal`) | `.open(&mut open)` + uncertain-close confirm | Headless tests PASS |
| Chi tiết PDA | `gui.rs:detail_target` | `centered_window` (`v21-detail-modal`) | `.open(&mut open)` + Đóng + B2 section | Headless tests PASS |
| Xem trước xóa hàng loạt (OWNER) | `gui.rs:delete_batch_targets` | `centered_window` (`v21-delete-batch`) | `.open(&mut open)` + Đóng (zeroizes proof) | Headless tests PASS |
| Thoát MNV (B2 / Launcher) | `gui.rs:recall_preview_targets` | `centered_window` (`v2-recall`) | **Added `.open(&mut open)`** + Hủy; B2 default | Headless tests PASS |
| Chuyển máy cưỡng chế | `gui.rs:reassign_from` | `centered_window` (`v2-reassign`) | `.open(&mut open)` + Hủy | Headless tests PASS |
| Cập nhật tài sản (Đơn & Hàng loạt) | `gui.rs:asset_update_dialog` | `centered_window` (`v21-asset-update`) | `.open(&mut open)` + Hủy/Đóng | Headless tests PASS |
| Cập nhật tình trạng máy (V2 OTP) | `gui.rs:v2_cond_target` | `centered_window` | `.open(&mut open)` + Hủy (zeroizes OTP) | Headless tests PASS |
| Popup khóa tự động (Idle) | `gui.rs:idle_popup_open` | `egui::Area` popover | Esc + outside-click + Hủy | Headless tests PASS |
| Ghép nối PDA bằng QR (ADB) | `adb_panel.rs:799` | `egui::Window` | `.open(&mut open)` | Static/compile PASS |
| Màn hình khóa Manager (Security Gate) | `gui.rs:lock_screen` | Non-dismissible `CentralPanel` | Intentionally non-dismissible (security invariant) | Headless tests PASS |

## 4. Test, Build & Screenshot Evidence
- **Android (`gradle :app:testDebugUnitTest :app:assembleDebug --offline`)**:
  - **128/128** unit tests PASS (0 failures, 0 errors, 0 skipped across all XML suites including 12 tests in `Pack8G3LauncherTest`).
  - `:app:assembleDebug`: **BUILD SUCCESSFUL**.
- **Manager Rust (`cargo test --offline -- --test-threads=1` with `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_PROFILE_TEST_DEBUG=0`)**:
  - `lib` (`supra-pda-manager-core`): **156 passed**, 0 failed, 2 ignored (pre-existing).
  - `bin` (`SUPRA-PDA-Manager`): **173 passed**, 0 failed.
  - `tests/pack6_g3c_wire_contract.rs`: **24 passed**, 0 failed, 1 ignored (pre-existing CI fixture).
  - `tests/v21_contract_tests.rs`: **10 passed**, 0 failed.
  - **Total Manager Rust**: **363 passed, 0 failed**.
- **Native UI-Preview Build (`cargo build --offline --features ui-preview`)**: **BUILD SUCCESSFUL**.
- **Native Windows Preview Screenshots** (saved outside git tree in `C:\Users\Admin\Documents\GitHub\_pack5_work\g4_screenshots\`):
  - Captured: `main_1920.png` (527,991 bytes), `notice_active.png` (962,939 bytes).
  - Pending for G5 visual capture (timed out waiting on background window focus in non-interactive shell; layouts verified via 173 headless egui tests): `recall_b2.png`, `otp_dialog.png`, `manual_assets.png`, `policy_batch.png`, `lock_dialog.png`, `shift_dialog.png`.
- **Hygiene**: `git diff --check` exited `0`; untracked `manager/target` and `manager/Cargo.lock` cleaned.

## 5. Pending G5 Field / Integration Verification (NOT claimed PASS here)
- Owner visual UI sign-off on Windows for all redesigned dialogs (including capturing remaining 6 native screenshots interactively).
- Live end-to-end B2 verification across Manager EXE + Backend + Android Launcher + physical Báo hàng 1291 APK (Firestore `picker_session_controls` logout reception & rapid reborrow fencing).
- Physical OEM PDA (NLS-MT90 / DT50) testing for G3 Android OTP key alias lookup with real `AndroidKeyStore`, Bluetooth OPP export, and DPM suspension readback.
- Version bump (`0.4.23` / `1.0.28`), release signing, GitHub CI, and deployment remain deferred to G5.
