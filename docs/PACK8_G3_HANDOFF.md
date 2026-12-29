# PACK8 · G3/5 · Android Launcher Handoff

## 1. Base & Worktree
- **Worktree**: `C:\Users\Admin\Documents\GitHub\_wt_pack8_g3\supra-pda-launcher`
- **Branch**: `feat/pack8-g3-launcher` (uncommitted diff, no push/PR/merge/release)
- **Base SHA (`origin/main`)**: `677a679bc014f990bebc91e531d690a041ccc0e8` (APK `0.4.22`, Manager `1.0.27` — version unchanged)
- **G2 Contract Reference (READ ONLY)**: `C:\Users\Admin\Documents\GitHub\_wt_pack8_g2\supra-inventory\docs\PACK8_G2_CONTRACT.md` (base `f71b99293ad4748eb59d4c751548041c00779dd1`)

## 2. Wire & Crypto Contracts for G4 / G5
1. **Durable Log Delivery (`v1`)**:
   - Canonical `bundle_id`: `SHA-256(UTF-8("${device_key}|${date_vn}|${segment_id}|${content_sha256}"))` (64 lowercase hex), independently verified against G2 synthetic vectors A & B.
   - `segment_id` preserves part suffixes (`s1230`, `s1230-p000`, `s1230-sp000`, `s2030`, `late`, `main`); high-water mark per `date+slot` prevents recycling archived part IDs.
   - Oversized segments (`>180` events or `>140KB`) split atomically into `-spNNN.jsonl` chunks (`<=140` events, `<=70KB`) with full line-count verification before removing parent.
   - Legacy `.sent`/`.buffered`/`.conflict`/`.failed`/`.retry` probe `GET /status` with legacy 32-hex ID + `content_sha256` first; `503`/timeout retries same ID; `MISSING_STORED_HASH` performs idempotent POST replay on same legacy ID; `404`/`409` transitions once to canonical 64-hex ID (`.meta` atomic JSON).
   - Raw log deletion occurs ONLY after exact `GET /status` confirms `status="DRIVE_SYNCED"` + `archived=true` + `content_verified=true` (and `drive_evidence="DRIVE_SYNCED"` when present). `429 Retry-After` pauses drain and schedules `JobScheduler` deferred drain.
2. **B2 Immediate MNV Close & Closure ACK**:
   - Authenticated WS `{"type":"changed"}` -> immediate coalesced `ManagedSync.invalidate()` (no fixed delay) + UI refresh via `ManagedSync.setOnSyncCompleted`.
   - `POST /api/pda/manager/v1/sync` reads `last_returned_session`, `session_revision`, `session_synced_revision`; processes authoritative server closure before stale borrow/journal replay while preserving conditional holds, pending command results, security locks, and newer offline loans.
   - Persists `pending_closure_ack = { revision, session }` atomically with closure; sends `session_ack_revision` + `closed_session_ack` ONLY while idle with verified policy enforcement (`ManagedAccess.enforcementReady && !EnterprisePolicy.hasPendingPolicyError`), retiring cleanly once `session_synced_revision >= revision` or on legacy server without `session_synced_revision`.
3. **App Dim/Suspended Reconciliation**:
   - `EnterprisePolicy.reconcileCore` is epoch-serialized; for Owner devices, calls `dpm.setPackagesSuspended(admin, [pkg], false)` on eligible allowed packages even when local tracking was lost, then verifies via `pm.isPackageSuspended(pkg)` readback.
   - Distinguishes `ALLOWED`, `ANDROID_SUSPENDED_BY_LAUNCHER` (tracked/own policy failed), `ANDROID_SUSPENDED_EXTERNAL` (verified still suspended after owner unsuspend), and `ANDROID_SUSPENDED_UNKNOWN` (unknown source; never assumes external authority from `PackageManager` alone).
4. **A1 Offline Bluetooth Export**:
   - Admin diagnostics dialog adds **"Gửi log qua Bluetooth"** beside manual Drive upload, gated by fresh `UnifiedOtpVerifier` (`ADMIN` TOTP or offline `REC4P ADMIN`).
   - Exports re-scrubbed ZIP (`manifest.json` with `drive_archived: false` + redacted `logs/*.jsonl`) via narrow `FileProvider` cache (`cache-path name="bt_diag_export"`), strict Bluetooth OPP intent (no fallback to generic share apps), and bounded `<=5 min` monotonic+boot+process lease lifting ONLY `DISALLOW_BLUETOOTH`. Restores CURRENT policy on finish/cancel/timeout/logout/boot.
5. **C1 Unified OTP Verifier**:
   - `UnifiedOtpVerifier` evaluates all eligible schemes side-effect-free and commits at most one lockout/replay transition atomically (`commit()` before granting).
   - Trusted time: accepts active-key `Device V2.1 TOTP`, `Manager Fleet TOTP` (HMAC-SHA256), and `Business Google Authenticator TOTP` (HMAC-SHA1 `SUPRA-PDA-AUTHENTICATOR-FLEET-V1`) for BOTH `ADMIN` and `EXIT_SESSION`.
   - Untrusted time: strict purpose-bound `REC4P` (`ADMIN` vs `EXIT_SESSION`) on V2.1 devices; legacy `AdminOtp.recovery` on legacy-only devices; 8-digit EXE challenge response preserved for `EXIT_SESSION`.
   - Replay uses high-entropy step/device/purpose/challenge SHA-256 digests (no raw-code-only false positives across unrelated steps); unified lockout migrates strongest existing lockout and increments `+1` per wrong submit (format errors do not penalize). No Rust issuer changes needed; wire/crypto matches `manager/src/offline_otp.rs`.
6. **Notice READ Semantics**:
   - `NoticeInbox` sends `stage="dismissed"` (`READ`) ONLY when explicitly acknowledged by user (`explicit_user_read=true`) on a live, non-revoked, non-expired notice; displayed/hidden/revoked/expired/destroy never emit false `READ`. Durable retry persists across offline/reconnect.

## 3. Changed Files
- **New**:
  - `app/src/main/java/vn/supra/pdalauncher/BluetoothDiagnosticExport.java`
  - `app/src/main/java/vn/supra/pdalauncher/UnifiedOtpVerifier.java`
  - `app/src/test/java/vn/supra/pdalauncher/Pack8G3LauncherTest.java`
  - `docs/PACK8_G3_HANDOFF.md`
- **Modified**:
  - `app/src/main/java/vn/supra/pdalauncher/LauncherDiagnostics.java`
  - `app/src/main/java/vn/supra/pdalauncher/OfflineSessionJournal.java`
  - `app/src/main/java/vn/supra/pdalauncher/ManagedRelay.java`
  - `app/src/main/java/vn/supra/pdalauncher/ManagedSync.java`
  - `app/src/main/java/vn/supra/pdalauncher/EnterprisePolicy.java`
  - `app/src/main/java/vn/supra/pdalauncher/ManagedAccess.java`
  - `app/src/main/java/vn/supra/pdalauncher/LauncherUiDecisions.java`
  - `app/src/main/java/vn/supra/pdalauncher/DeviceSettingsEnforcer.java`
  - `app/src/main/java/vn/supra/pdalauncher/BootReceiver.java`
  - `app/src/main/java/vn/supra/pdalauncher/AdminActivity.java`
  - `app/src/main/java/vn/supra/pdalauncher/MainActivity.java`
  - `app/src/main/java/vn/supra/pdalauncher/AdminOtp.java`
  - `app/src/main/java/vn/supra/pdalauncher/DeviceOtpV21.java`
  - `app/src/main/java/vn/supra/pdalauncher/TimedLock.java`
  - `app/src/main/java/vn/supra/pdalauncher/NoticeInbox.java`
  - `app/src/main/res/xml/file_paths.xml`
  - `app/src/test/java/vn/supra/pdalauncher/LauncherDiagnosticsQueueTest.java`

## 4. Test & Build Evidence
- Command: `gradle :app:testDebugUnitTest :app:assembleDebug --offline`
- Result: **126/126 unit tests PASS** (`0` failures, `0` errors, `0` skipped across 20 test suites including `LauncherDiagnosticsQueueTest` 9/9 and `Pack8G3LauncherTest` 10/10) + `:app:assembleDebug` **BUILD SUCCESSFUL**.

## 5. Field / G5 Verification Checklist (Pending Real Hardware & Live Backend)
- **OEM MT90 / DT50 (Android 10/11)**:
  - Verify DPM `setPackagesSuspended(..., false)` readback on untracked suspended packages vs external/OEM suspension.
  - Verify Bluetooth OPP transfer UX to nearby phone/PC, `DISALLOW_BLUETOOTH` temporary lift & exact policy restoration after finish/cancel/5-min expiry/reboot.
  - Verify `JobScheduler` persisted deferred drain across Doze/reboot/network recovery.
- **Live Backend + Báo hàng 1291 (G5 — NOT claimed PASS here)**:
  - True DO `alarm()` recovery when request/worker dies immediately after close or before external fence.
  - Concurrent fence ordering / `android_session_generation` fencing under rapid reborrow.
  - Mixed-version client behavior (legacy APK `0.4.22` + new G3 APK + Manager `1.0.27` / G4 Manager).
  - Real end-to-end Firestore `picker_session_controls` logout reception on physical Báo hàng 1291 APK.
