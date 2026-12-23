# V2.1 Android Launcher — Step 3A Progress

Branch: `feat/v21-launcher` (branched from `feat/v21-contract` @ `89bd88fe655b6da9667329af2b49e40e84980e27`)

## Step 3A/6 — Core Launcher V2.1

- [x] **Mục 1 (L1, L4) — Command ACK/RESULT, Tombstone & Merge Notice**:
  - Xử lý đầy đủ phản hồi `command-ack` (`condition_matched`, `execute_allowed`, `duplicate`, terminal states).
  - Bổ sung `v2_command_tombstones` bền vững trong `OfflineSessionJournal` chống chạy lặp lệnh cũ.
  - Trả đủ `{ session_revoked, lock_applied }` cho `RECALL_LOAN` và `REASSIGN_REVOKE_LOCK`.
  - Chuẩn hóa `message_id` canonical, giữ `dismissed` là trạng thái terminal bền vững (`dismissed_ids`), bỏ qua notice có `remaining_ms <= 0`, và merge notice đơn lẻ từ `NOTIFY` không ghi đè notice khác.
- [ ] **Mục 2 (L5) — AppAccessDecision & Package-level Deny**
- [ ] **Mục 3 (L6) — Zero-touch Offline OTP Provisioning & Crypto**
