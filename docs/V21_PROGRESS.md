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
