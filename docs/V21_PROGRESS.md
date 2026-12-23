# V2.1 Android Launcher — Step 3A Progress

Branch: `feat/v21-launcher` (branched from `feat/v21-contract` @ `89bd88fe655b6da9667329af2b49e40e84980e27`)

## Step 3A/6 — Core Launcher V2.1

- [x] **Mục 1 (L1, L4) — Command ACK/RESULT, Tombstone & Merge Notice**:
  - Xử lý đầy đủ phản hồi `command-ack` (`condition_matched`, `execute_allowed`, `duplicate`, terminal states).
  - Bổ sung `v2_command_tombstones` bền vững trong `OfflineSessionJournal` chống chạy lặp lệnh cũ.
  - Trả đủ `{ session_revoked, lock_applied }` cho `RECALL_LOAN` và `REASSIGN_REVOKE_LOCK`.
  - Chuẩn hóa `message_id` canonical, giữ `dismissed` là trạng thái terminal bền vững (`dismissed_ids`), bỏ qua notice có `remaining_ms <= 0`, và merge notice đơn lẻ từ `NOTIFY` không ghi đè notice khác.
- [x] **Mục 2 (L5) — AppAccessDecision & Package-level Deny**:
  - Bổ sung lưu trữ/đồng bộ `device_policy_revision` và `package_deny` trong `OfflineSessionJournal`, `ManagedRelay`, và `ManagedApps`.
  - Áp dụng nguyên tắc `deny` thắng `allow` ở cả tính toán `approved` và kiểm tra quyền mở app.
  - Khóa cứng danh sách `PROTECTED_PACKAGES` trong `AppAccessDecision` (và đồng bộ sang `EnterprisePolicy.candidates`), chặn tự khóa Launcher và các gói hệ thống/bảo vệ ngay cả khi nhận payload sai.
  - Tách logic quyết định mở app thuần vào `AppAccessDecision` (không phụ thuộc UI/Context) kèm unit test.
- [x] **Mục 3 (L6) — Zero-touch Offline OTP Provisioning & Crypto**:
  - Thêm `DeviceOtpV21` lưu khóa 32 bytes raw vào Android Keystore (`supra_device_otp_v21_<ver>`), zero-fill buffer ngay sau import, đồng bộ zero-touch `otp-provision` / `otp-provision-ack` trong `ManagedRelay`, và quản lý vòng đời `PENDING | PROVISIONED | ACTIVE | RETIRING | REVOKED`.
  - Cài đặt V2.1 Device TOTP (6 số, ±2 bước, `step > last_step`, padding `0` đầu) và 4-to-6 Recovery (`CLOCK_UNTRUSTED`, bind phiên, khóa 5 phút sau 3 lần sai, giữ nguyên đường `AdminOtp` & `OfflineUnlockCode` cũ).
  - Bổ sung `OtpVectorsV21Test` đối chiếu trực tiếp 100% vector trong `contracts/pda-v21/otp-vectors.json` (`totp`, `offline_exit`, `legacy_admin_recovery`, `v21_device_totp`, `v21_recovery_4to6`).

## Step 3B/6 — Hoàn thiện Launcher Android V2.1

- [x] **Mục 4 (L2, L3 + nối L6 vào giao diện) — UI & Luồng vận hành Launcher**:
  - Nối `DeviceOtpV21.recoveryChallenge` và kiểm tra đồng hồ tin cậy (`AdminOtp.clockUntrusted` / `AdminOtp.recoveryChallenge`) vào dialog quản trị (`showFleetAdminOtp`) và bảng khóa tạm thời (`TimedLock` trong `MainActivity`); tự động hiển thị mã thử thách 4 số khi đồng hồ chưa đồng bộ, vẫn giữ fallback tương thích ngược cho máy chưa provision khóa mới.
  - Thêm `LauncherOperationalState` đồng bộ và hiển thị trạng thái vận hành (`ota_outdated`, `launcher_locked`, `recall_state`, thông báo chưa đọc) bằng tiếng Việt sạch trên banner gọn (mặc định ẩn khi bình thường, không vỡ layout PDA MT90/DT50) và hộp thoại thông tin thiết bị.
  - Chuẩn hóa chuỗi bản quyền bắt buộc `"Phát triển hệ thống bởi tamnv2 - Pick Pack 1291"`.
- [x] **Mục 5 (L7, L8, L9) — Telemetry, Offline Journal, Session Link & Concurrency Tầng 1**:
  - Thêm `TrustedServerClock` đồng bộ mốc giờ máy chủ (`trusted_server_time` / `server_now_ms`) neo theo `elapsedRealtime` + `boot_count`, gắn cờ `trusted` và mốc giờ `at` vào bản ghi `offline-journal` (`BORROW`/`EXIT`), mở rộng xử lý retry/backpressure an toàn (`409` priority/mismatch/trusted_time, `429`, `503`) trong `V2Commands.flushJournal`, và gửi `launcher_version` / `client_version` trong `ManagedRelay`.
  - Thêm `SessionRevokeHandoff` (L8) gửi tín hiệu thu hồi phiên không chứa credential tới App Báo hàng (`cd.cc.supra.inventory.beta`) và gói QA khi `RECALL_LOAN` / `REASSIGN_REVOKE_LOCK` thu hồi phiên cục bộ; fail-soft hoàn toàn khi app chưa cài hoặc không chạy.
  - Thêm `SingleFlightCoordinator` (L9) trong `ManagedSync` tuần tự hóa đồng bộ định kỳ, tín hiệu realtime và thao tác người dùng theo cơ chế single-flight + coalescing, không drop tín hiệu dirty và không gây deadlock trên UI thread.
- [x] **Mục 6 — Version Capability (`0.4.14`), Unit Tests mở rộng, Lint & Build APK**:
  - Cập nhật mặc định `versionName = 0.4.14` và `versionCode = 414` (`+1` từ `413`) trong `app/build.gradle` (không sửa `release/version.txt` hay manifest OTA production).
  - Bổ sung 3 bộ unit test Java (`OperationalStateAndOtpUiTest`, `TrustedClockAndJournalTest`, `SessionRevokeAndConcurrencyTest`) phủ L2/L3 UI & recovery challenge, L7 trusted clock & `offline-journal`, L8 revoke handoff, và L9 single-flight concurrency.
  - Xác minh thực tế `:app:testDebugUnitTest --rerun-tasks --no-daemon` PASS, `:app:assembleDebug --no-daemon` PASS (`app/build/outputs/apk/debug/app-debug.apk`), `:app:lintDebug --no-daemon` có 0 Error mới trong code V2.1 (28 Error / 100 Warning là tồn đọng sẵn từ baseline `0.4.13` trên `minSdk 23`, `DeviceIdentifier`, `AndroidManifest`).
  - `NOT VERIFIED`: `androidTest` trên thiết bị thật (MT90/DT50) và ký bản release (`assembleRelease` / keystore).

## Step 3C/6 — Siết Launcher Android (`0.4.14`) & `setup/` khớp Backend `ed1581b8f`

- [x] **Mục 1 — Vá triệt để HTTP 409 `error_code` khi mượn PDA**:
  - Thêm `BorrowErrorMapper` ánh xạ chính xác đủ 7 `error_code` HTTP 409 (`PDA_ALREADY_BORROWED`, `LOAN_REVISION_CONFLICT`, `OFFLINE_CONFLICT_PENDING`, `PDA_DAMAGED`, `EMPLOYEE_LIMIT_REACHED`, `APK_REMOVE_IN_PROGRESS`, `MAINTENANCE_IN_PROGRESS`) sang thông báo tiếng Việt vận hành sạch sẽ, giữ fallback tương thích ngược cho Backend cũ.
  - Bổ sung phân tích `error_code`, `current_loan_revision`, `expected_loan_revision` trong `ManagedRelay.Rejected`, tự động đồng bộ trạng thái & `loan_revision` khi gặp `LOAN_REVISION_CONFLICT` với giới hạn tối đa 1 lần thử lại, và ghi log chẩn đoán cục bộ đã redact (`http`, `code`, `rev`).
- [x] **Mục 2 — Đồng bộ năng lực `L7` & siết `DeviceControlAdapter`**:
  - Thêm `DeviceControlAdapter` gửi đầy đủ object `launcher_capabilities` (`launcher_mode`, `enforcement_health`, `lock_level`, `home_verified`, `guard_connected`) trong `ManagedRelay` (`sync` & `completeEnrollment`) khớp `pda-manager-relay.ts`.
  - Tách rạch ròi fail-safe chế độ `OWNER` và `NORMAL`, chặn tuyệt đối gọi API đặc quyền `DevicePolicyManager` ở chế độ Thường trong `LockController` và `MainActivity`.
- [x] **Mục 3 — Siết giao diện MT90/DT50, Đa nhiệm Tầng 1, Cài đặt gộp & Maintenance Lease**:
  - Chuẩn hóa cụm **5 icon chuẩn** trên thanh trên cùng (`☰`, Cập nhật, Đồng bộ, Bảo trì/Tạm hoãn, Cài đặt gộp) và bố cục **3 ô thông tin nhân viên** trải đủ chiều rộng với trọng số cân đối trên màn hình MT90/DT50, không cắt/đè chữ khi tên dài.
  - Thêm `MaintenanceLease` neo theo `elapsedRealtime` + `BOOT_COUNT` (kết hợp `BootReceiver.onReceive` thu hồi ngay khi khởi động lại máy), hiển thị đếm ngược thời hạn bảo trì và tự khóa lại an toàn trong `AdminActivity` & `Prefs`.
  - Đồng bộ nhãn `"Bộ phận khác mượn"` cho `LENT_OUT` trong `LauncherOperationalState` và hộp thoại thông tin thiết bị.
- [x] **Mục 4 — Siết thư mục `setup/`**:
  - Cập nhật `setup/SETUP_PDA.cmd`, `setup/SETUP_PDA.ps1`, `setup/PDA_OWNER_MAINTENANCE.ps1`, `setup/README.txt` tương thích APK `0.4.14`, gửi đủ `serial` và `model` (`setup-ticket` + `ManagedRelay.enrollFromSetup` -> `setup/redeem`) để Backend ghép manual asset cũ và điền bù `model`, thông báo tiếng Việt rõ ràng và dừng fail-closed khi ADB gặp lỗi.
- [x] **Unit Tests & Verification**:
  - Thêm `Step3CHardeningTest` phủ 7 mã lỗi 409 + retry giới hạn 1 lần + fallback, `launcher_capabilities` (`L7`), `DeviceControlAdapter` (Owner/Normal), `MaintenanceLease` (hết hạn & reboot), và nhãn `LENT_OUT`.

## Step 4A/6 — Lõi Desktop Manager Rust V2.1 (`feat/v21-manager`)

- [x] **Mục 1 (M2) — Wire Contract, Tài sản canonical `pdam_asset` & `kpi_v21`**:
  - Bổ sung serde structs/enums `AssetState`, `Exterior`, `RecallState`, `CanonicalAsset`, `KpiV21`, `AssetUpdateRequest`, `AssetUpdateResponse` trong `manager/src/v2_contract.rs` với fallback an toàn cho backend cũ (chưa có trường V2.1).
  - Mở rộng `SyncPage` & `decode` trong `manager/src/relay.rs` (hỗ trợ `kpi_v21`, `global_policy_revision`, `global_package_deny`, và mã lỗi `error_code` V2.1) cùng tích hợp fallback `parse_kpi_v21` trong `manager/src/dashboard_model.rs`.
  - Triển khai `V2Client::asset_update` (`POST /api/agent/pda-manager/v1/asset/update`) hỗ trợ CAS `expected_asset_revision` cho cả máy đã enroll lẫn manual asset, xử lý rõ `ApiError::RevisionConflict` (yêu cầu tải lại trạng thái mới nhất) và nhận `recall_state`.
- [x] **Mục 2 (L6) — Zero-touch Offline OTP Provisioning & Recovery 4-to-6**:
  - Triển khai `V2Client::otp_provision` (`POST /api/agent/pda-manager/v1/otp/provision`) hỗ trợ đầy đủ vòng đời (`prepare`, `rotate`, `revoke`, lấy khóa `ACTIVE` thuần in-memory trong `Zeroizing<[u8; 32]>`, redact `Debug`, không ghi log/file tạm secret).
  - Cài đặt thuật toán `v21_device_totp`, `v21_device_totp_at_ms`, `verify_v21_device_totp` (±2 bước, `step > last_step`) và `v21_recovery_4to6` (padding `%06d`) trong `manager/src/offline_otp.rs`, giữ nguyên hoàn toàn các đường `totp`, `offline_exit`, `legacy_admin_recovery` cho máy `0.4.13`.
  - Bổ sung unit test đối chiếu 100% toàn bộ 5 mảng vector trong `contracts/pda-v21/otp-vectors.json` (`totp`, `offline_exit`, `legacy_admin_recovery`, `v21_device_totp`, `v21_recovery_4to6`).
- [x] **Mục 3 (M5) — Batch Policy 2 pha & Package-level Deny + Contract Tests**:
  - Triển khai `V2Client::policy_batch` (`POST /api/agent/pda-manager/v1/policy/batch`) cùng bộ quản lý trạng thái 2 pha `PolicyBatchSession` (`PREVIEW` -> `APPLY`, sinh và giữ nguyên `request_id` idempotent khi retry, xử lý partial success, revision conflict, và `UNSUPPORTED` cho máy Launcher `< 0.4.14`).
  - Khóa cứng danh sách `PROTECTED_PACKAGES` (10 gói khớp Spec/Backend/Launcher) và cài đặt guard phía client (`validate_package_deny`, `ApiError::ProtectedPackageForbidden`) chặn đưa gói bảo vệ vào `package_deny` hoặc rule `allowed=false` trước khi gọi mạng.
  - Bổ sung integration/contract tests trong `manager/tests/v21_contract_tests.rs` đối chiếu trực tiếp fixtures trong `contracts/pda-v21/fixtures/` cho M2 (`asset_update`), M5 (`policy_batch`), `kpi_v21`, và các case conflict/fallback.

## Step 4B/6 — Giao diện Desktop Manager Rust V2.1 & Quality Gate (`feat/v21-manager`)

- [x] **Mục 4 (M1, M2, M3, M4) — Giao diện KPI V2.1, Bảng tài sản & Form cập nhật tài sản**:
  - Nối dải chỉ số `kpi_v21` (`total`, `available`, `in_use`, `damaged_at_dc`, `sent_for_repair`, `launcher_locked`, `ota_outdated`) vào khu vực tổng quan với fallback an toàn cho backend cũ, hiển thị gọn gàng trên 1280/1366/1600 ở cả Light/Dark theme.
  - Hiển thị cột/badge tiếng Việt tự nhiên cho trạng thái tài sản (`asset_state`), tình trạng ngoại hình (`exterior`) và trạng thái thu hồi (`recall_state`) trên bảng thiết bị và danh sách tài sản nhập tay.
  - Nối hộp thoại cập nhật tài sản cho cả thiết bị đã đăng ký và tài sản nhập tay gọi `V2Client::asset_update`; xử lý xung đột phiên bản (`ApiError::RevisionConflict`) bằng cảnh báo rõ ràng và nút tải lại dữ liệu mới nhất thay vì ghi đè mù.
  - Hiển thị cố định dòng bản quyền `"Phát triển hệ thống bởi tamnv2 - Pick Pack 1291"` ở thanh chân trang.
- [x] **Mục 5 (L6, M5) — Giao diện Offline OTP Zero-touch & Batch Policy 2 pha**:
  - Nối `V2Client::otp_provision` (chuẩn bị / xoay khóa / thu hồi / lấy khóa in-memory và zeroize ngay) vào hộp thoại cấp mã mở khóa ngoại tuyến & khôi phục 4→6 số; tự động chọn luồng mới khi thiết bị có khóa hoạt động và tự fallback luồng cũ cho thiết bị `0.4.13`, không hiển thị/sao chép/ghi log secret.
  - Nối `PolicyBatchSession` vào hộp thoại áp dụng chính sách hàng loạt 2 pha: Xem trước → bảng kết quả phân nhóm tiếng Việt rõ ràng (Sẵn sàng áp dụng / Phiên bản Launcher cũ chưa hỗ trợ / Xung đột cấu hình) → Áp dụng với nút thử lại giữ nguyên `request_id` và tóm tắt kết quả từng phần.
  - Cho phép cấu hình danh sách ứng dụng bị chặn (`package_deny`) theo thiết bị/nhóm, khóa cứng các gói hệ thống được bảo vệ kèm cảnh báo tiếng Việt trực quan ở cả bảng ứng dụng và hộp thoại chính sách hàng loạt.
- [x] **Mục 6 — Nâng Version `1.0.17`, Rà soát chuỗi UI/Bản quyền & Rust Quality Gate**:
  - Cập nhật version Manager từ `1.0.16` lên `1.0.17` trong `manager/Cargo.toml` (không đụng `release/`).
  - Rà soát và giữ nguyên chuỗi bản quyền `"Phát triển hệ thống bởi tamnv2 - Pick Pack 1291"` trên UI; làm sạch hoàn toàn thuật ngữ kỹ thuật/raw enum lộ ra giao diện.
  - Bổ sung 6 unit test mới (mapping nhãn tiếng Việt sạch, `AssetUpdateDialogState` enrolled/manual + reload sau `RevisionConflict`, khóa cứng `PROTECTED_PACKAGES` trên UI, fallback `0.4.13` và redact mã OTP trong `Debug`, kiểm tra bản quyền & version `1.0.17`).
  - Xác minh đủ 5 lệnh Rust Quality Gate trong `manager/`: `cargo fmt --check` (chỉ còn diff baseline toàn repo theo style gọn sẵn có, không refactor thừa ngoài phạm vi), `cargo check` PASS, `cargo clippy --all-targets` PASS (0 lỗi, 0 warning mới; tồn đọng baseline: 28 lib / 82 bin), `cargo test` PASS (`131 lib + 99 bin + 5 contract = 235 passed`, 0 failed, 1 ignored baseline), `cargo build --release` PASS (`manager/target/release/SUPRA-PDA-Manager.exe`, `21,417,984` bytes / `20.43 MB`).
  - `NOT VERIFIED`: kiểm thử runtime E2E nối trực tiếp Backend V2.1 và kiểm thử giao diện thủ công trên Windows ở các độ phân giải 1280/1366/1600 (Light/Dark).

## Step 4C/6 — Khóa UI Spec & Đại tu toàn diện Desktop Manager Rust (`feat/v21-manager`)

- [x] **Phần 1 — Khóa tài liệu đặc tả UI (`docs/PDA_UI_SPEC_V21_LOCKED.md`):**
  - Lưu khóa đầy đủ 6 mục đặc tả giao diện, nghiệp vụ M1–M5, L6 và đồng bộ wire Backend `d94766825` làm căn cứ kiểm thử và nghiệm thu.
- [x] **Mục 1 — Top Header (~38px), Bản quyền & Xóa hoàn toàn Footer đáy:**
  - Đặt chính xác `"Phát triển hệ thống bởi tamnv2 - Pick Pack 1291"` ngay cạnh tiêu đề `SUPRA PDA Manager` trên thanh Top Header (bỏ pill `Pick Pack 1291` trùng lặp, không ghi `V2.1`).
  - Xóa hoàn toàn `TopBottomPanel::bottom("copyright-footer")` và dòng `Phiên bản 1.0.17` thừa ở góc dưới phải; phiên bản `v1.0.17` chỉ còn tại thẻ `ĐĂNG NHẬP QUẢN TRỊ`.
- [x] **Mục 2 — Dải 4 thẻ hàng trên & 12 ô KPI / 6 cụm màu (M2, M3):**
  - Bố cục 1 hàng ngang 4 thẻ tỷ lệ `15.5% | 52.5% | 15.0% | 17.0%` trên màn hình rộng (tự chuyển bố cục 2 hàng khi hẹp/DPI cao).
  - Khối `THỐNG KÊ PDA` 12 ô (2×6) chia 6 cụm màu nền riêng biệt kèm chú giải 6 cụm màu, pill lọc đang bật + nút `×`, lọc bảng PDA khớp 100% số lượng KPI và đảm bảo đủ 5 đẳng thức cứng M2 (bao gồm fallback backend cũ và loại trừ manual asset khỏi `Khóa Launcher` & `Chưa cập nhật OTA`).
- [x] **Mục 3 — Vùng chia đôi 71% | 29% & Bảng `DANH SÁCH PDA` đúng 10 cột (M3):**
  - Xóa hoàn toàn cột `Thao tác` trên từng dòng; giữ chính xác 10 cột (`[Checkbox]`, `Serial / ID`, `Tài sản`, `Ngoại quan`, `Tình trạng`, `Launcher & Version`, `Kết nối & Pin`, `Mã nhân viên`, `NCC`, `Họ và tên`).
  - Cột `Ngoại quan` tuyệt đối không hiện `Hư hỏng`, hiển thị `Cần đối soát` khi `review_required=true`; cột `Launcher & Version` parse `launcher_capabilities` (`launcher_mode`, `enforcement_health`, `lock_level`, `home_verified`, `guard_connected`) với fallback an toàn cho backend cũ.
  - Panel phải `ỨNG DỤNG TRÊN PDA` (29%): nút chính `Bật/Tắt hàng loạt` góc trên phải, thanh đối tượng đang chọn, tìm app, bảng 4 cột (`✓ | Tên ứng dụng | Package | Quyền`), chân panel (`Chờ lưu` / `Hủy` / `Lưu thay đổi`).
- [x] **Mục 4 — Selection định danh `asset_id` & Thanh thao tác theo năng lực (M4):**
  - Dùng `asset_id` (fallback `device_key`/`manual:<serial>`) làm khóa chọn; click dòng khi đã tích checkbox không xóa tập checkbox; cảnh báo rõ số máy đang chọn nằm ngoài bộ lọc.
  - Thanh thao tác phía trên bảng (`Khóa / Mở khóa`, `Gửi thông báo`, `Thoát MNV`, `Cấp Offline OTP`, menu `Nghiệp vụ ▾`) sáng/mờ đúng năng lực từng loại thiết bị; `Khóa / Mở khóa` luôn mở hộp thoại chọn rõ `Khóa Launcher` / `Mở khóa Launcher`; thao tác phá hủy hiển thị rõ danh sách & số máy bị tác động.
- [x] **Mục 5 — Modal Batch Policy 2 pha (`d94766825`) & Bảo mật Offline OTP (L6):**
  - `policy/batch` pha `APPLY` gửi kèm đúng `preview_id` từ pha `PREVIEW`, giữ nguyên `request_id` khi thử lại, xử lý rõ `PREVIEW_EXPIRED`, `PREVIEW_PAYLOAD_MISMATCH`, `SKIPPED_SCOPE_CHANGED`, và tách bạch `Đã lưu trên hệ thống` với `Đã áp dụng trên PDA` (`policy_applied_rev`).
  - Modal `Bật/Tắt ứng dụng hàng loạt` có đủ Bước 1 (chọn app + BẬT/TẮT, khóa cứng gói bảo vệ) và Bước 2 (phạm vi `Toàn bộ PDA` + `Bỏ qua máy Không khả dụng` / `Các PDA đang có MNV` / `Danh sách tích chọn`).
  - Offline OTP (L6) giữ DPAPI `CurrentUser`, hỗ trợ cả TOTP 6 số và khôi phục 4→6 số, nạp khóa đúng PDA đang chọn và zeroize ngay khi khóa/đăng xuất.
- [x] **Mục 6 — Windows Hello gắn HWND an toàn (M1 — `manager/src/hello.rs` & `gui.rs`):**
  - Dùng `IUserConsentVerifierInterop::RequestVerificationForWindowAsync(hwnd, ...)` trên Windows 11 khi có HWND hợp lệ, fallback an toàn trên Windows 10; tạm hạ và khôi phục `WS_EX_TOPMOST`; không dùng `AllowSetForegroundWindow(ASFW_ANY)`.
  - `HelloAttemptTracker` giới hạn tối đa 1 yêu cầu active mỗi phiên khóa và gắn kết quả với `(unlock_attempt_id, lock_generation)`.
- [x] **Kiểm thử & Quality Gate Rust:**
  - `cargo check --all-targets`, `cargo clippy --all-targets`, `cargo test`, `cargo build --release` (`manager/target/release/SUPRA-PDA-Manager.exe`, version `1.0.17`) đều PASS.
  - `NOT VERIFIED`: kiểm thử trực quan thủ công trên màn hình Windows 1366×768 / 1600×900 / 1920×1080 (DPI 100/125/150%, Light/Dark) và E2E nối trực tiếp Backend `d94766825`.

## Step 4D/6 — Tinh chỉnh giao diện & UX Desktop Manager Rust theo 10 yêu cầu kiểm thử EXE v1.0.17 (`feat/v21-manager`)

- [x] **1. OTP nghiệp vụ PDA:** bỏ nút làm mới, thay bằng nút `Sao chép` (đưa mã 6 số hiện hành vào clipboard, báo `Đã sao chép mã OTP`).
- [x] **2. Bỏ hộp thông tin PDA** nổi khi rê chuột vào dòng bảng `DANH SÁCH PDA`.
- [x] **3. Bảng 11 cột:** tách `Kết nối` | `Pin`; khi đang sạc vẽ tia sét bằng Painter cạnh số `%`, không có dữ liệu hiện `—`.
- [x] **4. Bố cục bền vững:** kéo mép cột (nhấp đúp để đặt lại) cho cả 2 bảng; thanh chia 2 cụm co giãn cột theo tỷ lệ; lưu `layout.json` (`schema_version = 1`) ở `%APPDATA%\SUPRA-PDA-Manager\` (module `ui_prefs`), ghi đè `.exe` vẫn giữ.
- [x] **5. Một bộ font** cho toàn giao diện (bỏ monospace trong bảng/OTP); bỏ ký tự `▾`, biểu tượng 🔒/● — thay bằng hình vẽ Painter (mũi tên, khóa, chấm OTA, tia sét).
- [x] **6. `Cho mượn` → `Bộ phận khác mượn`** (KPI, lọc nhanh, bảng, modal tài sản, cảnh báo chính sách hàng loạt, spec); wire `LENT_OUT` giữ nguyên.
- [x] **7. Nút `Khóa` / `Mở khóa` / `Khóa / Mở khóa`** đổi nhãn theo trạng thái thực của các PDA đã cài Launcher đang chọn.
- [x] **8. Chọn thời gian khóa ở hộp thoại `Khóa`:** 5 / 10 / 15 / 30 phút, `Tự điền` (1–60 phút), hoặc `Không giới hạn`; bỏ `Khóa hẹn giờ` khỏi menu `Nghiệp vụ`.
- [x] **9. `Nghiệp vụ` luôn sáng** kể cả khi chưa chọn PDA; thêm `Thêm PDA thủ công` (route `add-asset`, rồi `asset/update` theo serial nếu trạng thái khác `Khả dụng`).
- [x] **10. Màn hình khóa:** một thẻ gọn căn giữa (~420px), xóa toàn bộ chữ kỹ thuật thừa.
- [x] **11. `Ngoại quan` khi nối Backend cũ:** `Cần đối soát` chỉ hiện khi Backend V2.1 trả `review_required = true` kèm trường tài sản; Backend cũ hiện `Nguyên vẹn` / `Vỡ màn hình`, khớp số lượng hai ô KPI.
- **Ghi chú:** repo `supra-inventory` không đọc được từ phiên này nên chưa đối chiếu `pda-manager-relay.ts`; biên độ `timed-lock` lấy theo kiểm tra của Manager (`minutes` ≤ 60, `0` = mở khóa) và route thêm tài sản theo client hiện có. `Model` chưa có trường riêng ở route `add-asset` nên được ghi vào đầu Ghi chú.
- `NOT VERIFIED`: kiểm thử trực quan trên màn hình thật và E2E nối Backend production.

## Bước 4E/6 — Sửa lưu bố cục, modal và endpoint kiểm thử (`feat/v21-manager`)

- [x] Lưu bố cục tại `%LOCALAPPDATA%\SUPRA-PDA-Manager\layout.json`, thay thế file nguyên tử và retry ngắn trên Windows; chỉ lưu sau khi nhả chuột. Nguyên nhân gốc: `fs::rename(tmp, path)` không thay file đích tồn tại theo semantics Windows; thao tác lặp khi drag kết hợp lỗi này gây `os error 5`.
- [x] Modal thủ công bỏ Model; trạng thái 2×2, badge tình trạng, chữ trắng khi chọn. Lỗi bước cập nhật nêu PDA đã tạo nhưng trạng thái chưa cập nhật.
- [x] Bố trí hai panel theo hai hàng cố định, bỏ banner riêng và hai nút icon tròn chân panel ứng dụng.
- [x] Feature `test-endpoint` tùy chọn giữ mặc định production; nhận HTTPS hoặc HTTP loopback có cổng, cảnh báo khi URL khác production.
- [x] Đối chiếu backend chỉ-đọc: `add-asset` không bắt buộc Model và không nhận trạng thái tài sản nguyên tử; merge serial thủ công ở `mergeManualAsset` trong các luồng enroll/redeem. Nhánh borrow trả 409 khi session hiện có, revision lệch, PDA hỏng, vượt hạn mức nhân viên, xung đột offline, bảo trì đang chạy hoặc gỡ ứng dụng chưa xong.
- `NOT VERIFIED`: kiểm thử trực quan ở 1366×768 / 1600×900 và E2E staging/loopback.

## Bước 4E-3b — Khởi tạo worker và Store SQLite (`feat/v21-manager`)

- [x] `Store::open` dùng `%LOCALAPPDATA%\SUPRA PDA Manager\manager.sqlite` (tạo thư mục trước khi mở); giữ nguyên đường dẫn hiện hữu để tránh làm rơi DB của bản cũ. Không có kiểm chứng runtime về quyền ACL/khóa DB trên máy AnyDesk.
- [x] Lỗi mở Store/worker được ghi fail-soft vào `%LOCALAPPDATA%\SUPRA-PDA-Manager\worker-startup.log` sau redact; UI giữ nguyên nguyên nhân đã phân loại và chỉ dẫn nhật ký thay vì thông báo kênh chung.
- [x] Unit regression tests cho lỗi UI và redact startup log.

## Gate G2 (`BLOCKER-1`) — `add-asset` nguyên tử & tương thích ngược (`feat/v21-client`)

- [x] Mở rộng `Relay::add_asset` (`add_asset_payload`) gửi trực tiếp `asset_state` và `exterior` nguyên tử trong `POST /api/agent/pda-manager/v1/add-asset` kèm `model: ""`, chuẩn hóa `condition_state` khớp quy tắc Backend `ed1581b8f` (tránh 400 `INVALID_ASSET_STATE` / `INVALID_EXTERIOR`).
- [x] Cập nhật nhánh `Cmd::AddAsset` (`reconcile_add_asset_fallback`) trong `dashboard_worker.rs`: bỏ qua bước 2 khi response `add-asset` đã khớp `asset_state`, dùng `expected_asset_revision >= 1` (mặc định `1`) khi fallback với Backend cũ, xử lý an toàn trường hợp `ed1581b8f` đã ghi nguyên tử (`CAS_CONFLICT` trên tài sản mới tạo) và trả thông báo tiếng Việt sạch nếu Backend cũ chưa hỗ trợ.
- [x] Bổ sung contract/unit tests (`g2_add_asset_payload_atomic_for_all_four_states_and_valid_exteriors` + 3 unit test fallback trong `dashboard_worker.rs`); xác minh `cargo test --all-targets` (default + `test-endpoint`), `cargo clippy --all-targets`, `cargo build --release` đều PASS (0 FAILED, 0 clippy error). Chốt **12/12 Gate PASS (`GO FOR STEP 6`)**.
