# B2 — UI Manager & Setup CMD (spec khóa cho Phiên 3)

Tài liệu này ghi lại toàn bộ G1–G10, S1–S9, S10? Không: chỉ G1–G10 và S1–S9, cùng các invariant/vùng cấm bắt buộc. Mọi thay đổi trong PR B2 phải đối chiếu file này.

## Nền tảng bắt buộc
- Manager desktop: Rust/egui (không webview, không ảnh nền bitmap); Setup CMD là panel native trong EXE.
- Không sửa `Cargo.toml`, không thêm dependency; không tạo hạ tầng/Cloud/dịch vụ mới.
- `docs/MANAGER_108_APPROVED_UI.md`: tiêu đề và credit cùng dòng, không bottom bar, 3 card căn hàng, tìm kiếm nội tuyến, 3 nút theme chỉ icon, OTP actions ngang, nhãn mã nhân viên đầy đủ; Setup dùng 3 panel đều nhau, phần còn lại cho log; giữ toàn bộ guard thao tác; Auto theme theo giờ địa phương 06:00–18:00 sáng; chụp cả 2 tab, 2 theme ở 1600x900 và 1280x800.
- `docs/PDA_MANAGER_UI_AUTHENTICATOR_SCOPE_2026-12-16.md`: QR Google Authenticator cho Supra Manager PDA / Supra OTP PDA, hai key domain; TOTP nền tin cậy cho OTP nghiệp vụ; không xuất recovery secret.

## G1–G10 — Manager desktop
- **G1 Theme**: bỏ palette thứ ba (contrast); chỉ Light/Dark/Auto. Auto theo giờ địa phương: 06:00–18:00 sáng, ngoài khoảng đó tối. Tương thích registry cũ: `UiMode=contrast` đọc thành Auto; lưu Auto là `auto`. Tooltip Auto: tự động theo giờ.
- **G2 Bố cục**: giảm chiều cao 4 thẻ đầu (đăng nhập, thống kê, OTP, Google Authenticator), tăng diện tích bảng PDA/Ứng dụng; giữ đọc được ở 1280–1366px.
- **G3 Icon OTP**: Khôi phục OTP có icon riêng; Bàn giao / thu hồi Launcher tiếp tục dùng icon chìa khóa; thêm icon vào bộ vẽ icon hiện có.
- **G4 Hover/focus**: icon và nút dòng đồng nhất stroke, kích thước, nền hover, viền focus; vẫn giữ tooltip tiếng Việt.
- **G5 Export**: sau khi xuất Excel thành công hiển thị modal kết quả với nút Mở file / Mở thư mục / Đóng; không chỉ ghi status.
- **G6 Header**: tên sản phẩm và dòng credit 'Phát triển hệ thống bởi tamnv2 - Pick Pack 1291' cùng một dòng, giữ tên nổi bật, bố cục v1.0.14.
- **G7 Thống kê**: 8 ô giữ nguyên; sắp 4 ô điều kiện (Không vỡ, Vỡ, Hư hỏng, Chờ sửa) thành hàng/nhóm riêng; Hư hỏng luôn độc lập; tổng/không vỡ/vỡ/hư hỏng không cộng trùng; giữ fallback backend `stats.damaged`, `stats.available`, `pending_repair`.
- **G8 Thao tác dòng**: 4 thao tác thường dùng + 1 menu quản trị. 4 thao tác: Khóa/Mở khóa PDA, Trả PDA, Thông báo, Khôi phục OTP. Menu quản trị: Chuyển về chờ duyệt, Xóa thông tin PDA (OWNER), Sửa tình trạng máy, Bàn giao / thu hồi Launcher; giữ đủ điều kiện, xác thực và hộp thoại hiện hữu.
- **G9 Khóa giao diện**: khóa màn hình EXE bằng TOTP nghiệp vụ đã chốt (FleetClock `verify_business_code`, chấp nhận mã legacy/authenticator đã chuyển đổi). Khi khóa: chặn mọi thao tác quản trị mới, ẩn dashboard và hộp thoại quản trị; worker đồng bộ nền, realtime và Setup CMD vẫn chạy. Mở khóa bằng TOTP 6 số. Nếu phiên TOTP hết hạn thì không mở khóa cục bộ được; phải khởi động lại để đăng nhập lại. Không lưu khóa vĩnh viễn.
- **G10 Thông tin PDA**: chỉ hiển thị dữ liệu thực có nguồn (serial/model/Android/Launcher từ `device_info`; nhân sự; liên lạc/pin từ telemetry). Bỏ Device Owner, IP, Wi-Fi và khối 'Ứng dụng nghiệp vụ' (không có nguồn thực trong contract hiện tại).
- **N3 Hiệu năng**: không đổi hằng số mạng khi chưa có số đo; rà vòng lặp 5s/100ms và các lệnh `pm list packages`/PackageManager lặp lại; chỉ tối ưu vòng lặp lặp thực sự không cần thiết.

## S1–S9 — Setup CMD / ADB
- **S1 Tiến trình**: tiến trình thời gian thực theo từng bước/từng APK với RUN/WAIT/SUCCESS/FAIL; cài `-r --user 0`; timeout 180s; nhận diện Play Protect/xác minh bị chặn; xác minh version sau cài; không hạ cấp; cùng version khác SHA256 ⇒ Blocked.
- **S2 Đa thiết bị**: tối đa 3 PDA song song; kết quả/log theo từng serial; lỗi một thiết bị không chặn thiết bị khác; lựa chọn đích vẫn theo xác minh preview.
- **S3 Toolchain**: không bắt cấu hình JAVA_HOME/Android SDK thủ công; tự tìm Java và build-tools/apksigner sẵn có; Rust đọc metadata APK (AAPT chỉ tùy chọn); tiếp tục xác minh signer đầy đủ bằng apksigner.
- **S4 Platform-Tools**: 'Tự tìm' tự tìm ADB; nếu thiếu thì tự tải/giải nén Platform-Tools chính thức từ nguồn Google HTTPS vào thư mục ứng dụng, xác minh trước khi dùng; không tải tự động trong test.
- **S5 Setup 8 bước**: S5.1 quyền theo profile từng package, không cấp tràn lan; S5.2 tắt app thừa theo allowlist, bảo vệ app vận hành; S5.3 tối ưu pin/hệ thống và kiểm tra ảnh hưởng GPS/Wi-Fi/app vận hành; S5.4 cài APK độc lập, ưu tiên Launcher, lỗi APK không chặn APK khác; S5.5 chọn versionCode cao nhất, phát hiện xung đột signer/hash; S5.6 preflight ngắn trước setup + profile đầy đủ sau setup; S5.7 hậu kỳ Wi-Fi/Wireless Debugging/Developer Options bắt buộc: có SSID xóa mạng cũ và kết nối mạng chỉ định, SSID trống xóa mạng lưu; không gửi chuỗi ADB rời sau khi tự ngắt kết nối; nếu MT90 chưa chứng minh an toàn thì giữ kết nối, báo `CHƯA HOÀN TẤT HẬU KỲ`, chuyển USB/thao tác thủ công, không báo PASS giả; S5.8 Launcher chính thức đủ gate mới REQUIRED; DO ưu tiên silent, non-DO xác nhận Android.
- **S6 QR Connect**: state machine sinh QR + mã ghép nối → tìm đúng mDNS pairing service → `adb pair` + xác minh → xác minh connect endpoint → chủ động `adb connect` → xác minh transport + serial + trạng thái `device` → PASS. Có timeout tổng, hủy, timeline từng bước; log bắt buộc `adb mdns services`, `adb devices -l`, `adb version`, kết quả pair/connect, thời gian từng bước. Không ghép nhầm PDA; không kết luận nguyên nhân mDNS/GUID khi chưa có log thiết bị thật.
- **S7 Launcher OTA/UPDATE**: `official_launcher_apk()` chấp nhận cả OPTIONAL và REQUIRED hợp lệ; hạ REQUIRED→OPTIONAL không cần build lại APK; tải về đúng thư mục `setup-apk`; DO silent (xác minh version), Android hỏi chờ xác nhận & báo Manager, Play Protect/OS chặn hiện nguyên nhân; ADB fallback khi cần; OPTIONAL bỏ khóa bắt buộc; không khóa PDA vô thời hạn, không retry liên tục.
- **S8 Nhóm nghiệp vụ**: gom 18 nút thành 12 nhóm, giữ toàn bộ nghiệp vụ.
- **S9 Tooltip**: mỗi nút nghiệp vụ có tooltip tiếng Việt nêu chức năng, điều kiện, tác động.

## Invariant bắt buộc giữ nguyên
- `model::condition_text`, `model::damaged`, `model::condition_known`; hai checkbox `broken`/`damaged` độc lập.
- Top stats 8 ô (`stats.damaged`/`available`/`pending_repair` fallback).
- Màn hình thu hồi + kiểm tra `releaseRevokedOwner()` (chặn mở installer và báo tiếng Việt nếu false).
- `apk_delivery_v2` fail-closed + fallback v1.
- `UpdateManager.java` mặc định `required:false`; 0.4.9/0.4.10 luôn OPTIONAL; `session_link_allowed` chỉ cho PICKER.

## Vùng cấm
- Không sửa `D167`, `D172 HOLD`, `D173`, `D172-E064-R3`, `hard_guards`, `pda_manager_*`.
- Không viết lại kiến trúc, không sửa Cargo.toml, không thêm dependency, không tạo dịch vụ Cloud/hạ tầng mới.
- Không sửa PR #61, không tạo tag/release/OTA trong PR này.

## Mục cần Field Test MT90 thật
- S5.7 hậu kỳ Wi-Fi/Wireless Debugging/Developer Options: trong PR chỉ báo an toàn `CHƯA HOÀN TẤT HẬU KỲ` và giữ kết nối; lệnh chính xác khóa sau field test.
- S6: cần log thiết bị thật cho mDNS/GUID/connect endpoint trước khi kết luận nguyên nhân.
- S5.8 silent/non-DO, S7 Android xác nhận/Play Protect: phụ thuộc firmware/OS thật.
