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
