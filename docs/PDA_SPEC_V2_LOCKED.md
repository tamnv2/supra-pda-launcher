# SUPRA PDA — CONTRACT & SPEC V2 (LOCKED)

## Nguyên tắc
- Ưu tiên: Usage -> Ổn định -> Tốc độ. Kiến trúc: Local-first, WebSocket-first + HTTP Fallback.
- Cô lập tuyệt đối Báo hàng (D173), OBPP1291 (D172), Stable; giữ nguyên Release Gate.
- Bỏ hoàn toàn tự login/logout App Báo hàng theo Launcher. Giữ tương thích ngược trong quá trình chuyển đổi.

## 15 mục chốt
01. Idle Lock (Manager EXE): Bật/tắt trong Cài đặt, mốc 5/10/15/30 phút, Ctrl+L khóa tay. Chỉ đếm rảnh khi không thao tác chuột/phím và không chạy tác vụ dài; khóa không dừng Setup ADB; thu nhỏ quá ngưỡng -> khóa khi mở lại. Mở khóa 100% cục bộ (0 Usage Service): Windows Hello (vân tay/PIN) + nhập đủ 6 số đúng tự mở (không khóa cứng khi nhập sai). Overlay che kín 100%, hiện tên tài khoản + nút Đổi tài khoản/Đăng xuất.
02. Trạng thái, Tình trạng máy & KPI:
    - Tình trạng máy (3 giá trị): Nguyên vẹn | Vỡ màn hình | Hư hỏng.
    - Trạng thái (loại trừ lẫn nhau): Chờ duyệt | Khả dụng | Đang mượn | Hư hỏng | Gửi sửa chữa.
    - KPI: Tổng PDA = Khả dụng + Đang mượn + Hư hỏng + Gửi sửa chữa (tách riêng: Chờ duyệt, Online/Offline, Đang khóa, Vỡ màn hình).
    - Bỏ chặn PDA_ACTIVE_LOAN_CANNOT_DAMAGE khi cập nhật Vỡ màn hình lúc Đang mượn. Sang Hư hỏng / Gửi sửa chữa phải thu hồi MNV (hoặc lệnh thu hồi điều kiện nếu offline). Cột Người giữ (MNV), Kết nối (Online/Offline), Đang khóa hiển thị độc lập.
03. Setup ADB Full & Cấp quyền: File Permission Policy có version cho 5 APK (vn.supra.pdalauncher, cd.cc.supra.inventory.beta, com.ov.ov_sunday_wms_flow_through.prod, com.ov.sft_rural.prod, com.supra.fulfillment.prod). Kiểm tra SHA-256 chữ ký trước khi cấp quyền. Cơ chế kép: ADB (pm grant + appops + whitelist pin + xử lý OEM DuraSpeed/Newland PowerSave trên MT90) + DO (setPermissionGrantState). Tự động disable app Google không dùng trong kho (youtube, youtube.music, googleassistant, docs, videos, photos, calendar, contacts...; KHÔNG disable gms, gsf, vending, webview, LatinIME). Báo cáo tách install_status và permission_results (GRANTED / UNSUPPORTED_BY_ADB / USER_ACTION_REQUIRED / FAILED); sửa parser storage Inspector; fail-soft từng APK; song song 3 PDA.
04. Overlay & Khóa 2 lớp (Launcher): Thông báo qua ForegroundService + WindowManager (TYPE_APPLICATION_OVERLAY) dùng hàng đợi NoticeInbox + nút Đã đọc gửi notice-ack. Khóa 2 lớp: có DO (Lock Task + LockActivity + Overlay -> Khóa toàn phần); mất DO còn Overlay -> Khóa hạn chế; thiếu cả hai -> Thất bại. Không sửa App Báo hàng.
05. OTP: Hiển thị trực tiếp số ở mọi ô OTP (bỏ che dấu *), vẫn che mật khẩu cố định; tắt autocomplete, không log/clipboard, xóa trắng sau dùng.
06. Thoát / Đổi MNV khi lỗi Service hoặc mất mạng (Local-first, bỏ SSO Báo hàng): Nút Thoát MNV bắt buộc nhập OTP Manager EXE (challenge-response) hoặc OTP Google Authenticator (±60s) -> đúng mã thoát ngay, ghi OfflineSessionJournal local-first, tự retry khi thông Service. Cho bàn giao nối tiếp A->B->C (MNV ngoài cache gắn cờ Chờ đối soát); lưu used_otps chống replay; lệch giờ nặng ưu tiên Challenge-Response EXE. Cấm vượt Khóa bảo mật. Reconnect ưu tiên: (1) SECURITY_LOCK -> (2) Flush OfflineSessionJournal -> (3) Thực thi lệnh tồn đọng.
07. Online/Offline & Pin/Sạc: DO Hibernation dùng WS Tags (manager, pda:<id>) + ws.serializeAttachment() + AutoResponse ping/pong 30s. webSocketClose phát device_disconnecting (kèm connection_generation) -> Manager grace 15-20s. Dọn zombie socket (90-120s) theo phương án chốt ở GĐ 0 (không đụng D070 SLA Alarm). Pin đổi >=5% hoặc <=15%/<=10%/100%; cắm/rút sạc debounce 2s (giữ ChargeEvents); flush pin xuống SQLite chỉ khi onClose (check revision). Giữ HTTP Fallback (adaptive backoff, offline 5-10p) và NightSyncPolicy (00:00-05:00 chỉ tiết giảm telemetry).
08. Chuẩn hóa tên nghiệp vụ (UI & Nhật ký, giữ API/Enum cũ): Tab: Danh sách PDA | Ứng dụng PDA | Cài đặt ADB | Nhật ký | Hệ thống. Nghiệp vụ: Cấp phát MNV | Thu hồi MNV | Khóa thiết bị | Mở khóa | Gửi thông báo | Cập nhật tình trạng | Duyệt thiết bị | Đặt lại liên kết | Xóa thiết bị.
09. Realtime, ACK & 1 MNV - 1 PDA: Tách trạng thái lệnh (Chờ gửi -> Đã gửi -> Đã nhận -> Đã thực thi / Thất bại / Hết hạn / Bị thay thế) khỏi trạng thái máy. Delta + Batch API. Chuyển máy cưỡng chế khi máy cũ offline: 1 SQLite transaction (thu hồi cũ + cấp máy mới + 1 lệnh điều kiện nguyên tử Thu hồi + Khóa chuyển máy gắn expected_loan_session_id + revision). Ngoại lệ nhiều PDA phân quyền riêng có thời hạn.
10. Menu Launcher 2 tầng: Phổ thông (Thông tin thiết bị | Thoát / Đổi MNV | Hộp thông báo | Đồng bộ ngay | Wi-Fi / Cài đặt nhanh); Quản trị có OTP (Cài đặt Android | Nhật ký chẩn đoán | Bảo trì / Gỡ khóa | Đặt lại liên kết).
11. Dòng "Tình trạng máy:" trên Launcher: Bám đúng vị trí cụm Serial hiện có (không đổi vị trí mới), đặt ngay trên dòng Serial. Hiển thị "Tình trạng máy: Nguyên vẹn / Vỡ màn hình / Hư hỏng", chữ to rõ, màu nhấn khi lỗi, cache offline, không để icon/thư mục chèn đè trên MT90/DT50.
12. Bỏ cài APK từ xa qua Service: GĐ 1 ẩn UI APK từ xa, giữ route cũ; GĐ 4 xóa hẳn remote_apk.rs, RemoteApkInstall.java, route apk-*. Giữ Setup ADB, OTA EXE, OTA tùy chọn Launcher.
13. Danh sách PDA & Ứng dụng PDA: Giữ nguyên chức năng hiện tại; chỉ cập nhật KPI (Mục 02), cột Trạng thái/Tình trạng máy và nhãn (Mục 08).
14. Tối ưu Launcher <-> Service <-> Manager PDA: Bỏ SSO Báo hàng; tập trung bền vững mất mạng/mất Service/mất nguồn, nhật ký append-only.
15. Đồng nhất Contract v2: Nâng cấp pda-spec-0-15-contract.md + test hợp đồng liên repo.

## Tiến độ
- [ ] B0: Nạp Spec & Xác minh
- [ ] B1: Setup ADB + Contract v2 + Ẩn UI APK từ xa — Manager đã xong Permission Policy v1 (5 APK, kiểm tra chữ ký, 4 trạng thái GRANTED/UNSUPPORTED_BY_ADB/USER_ACTION_REQUIRED/FAILED), disable đủ 17 app Google (bảo vệ gms/gsf/vending/webview/LatinIME), sửa parser storage, ẩn UI APK từ xa (giữ route cũ); còn Contract v2 và nhánh DO setPermissionGrantState (Launcher/Device Owner).
- [ ] B2: Backend Realtime, WS Hibernation, ACK, Chuyển máy nguyên tử
- [ ] B3: Launcher Android
- [ ] B4: Manager EXE
- [ ] B5: Phát hành Worker -> OTA EXE -> OTA tùy chọn Launcher -> Dọn APK từ xa
