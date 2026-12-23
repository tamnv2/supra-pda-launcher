HƯỚNG DẪN CÀI ĐẶT SUPRA PDA LAUNCHER (Windows — v0.4.14)

1. Giải nén gói phát hành đã ký vào một thư mục cục bộ. Cần có ADB (thư mục platform-tools đi kèm hoặc tải Android SDK Platform-Tools chính thức):
   https://developer.android.com/tools/releases/platform-tools
2. Chạy SETUP_PDA.cmd. Chọn kết nối USB/ADB có sẵn hoặc Gỡ lỗi không dây (lưu ý cổng ghép nối và cổng kết nối khác nhau trên Android).
3. Script tự động đọc và xác minh cả Serial (ro.serialno) và Model (ro.product.model), cài APK 0.4.14, bật Device Owner/Guard, đặt Màn hình chính mặc định và đăng ký PDA qua phiếu setup/redeem (tự động ghép với tài sản nhập tay theo Serial và điền bù Model trên hệ thống).
4. Đăng nhập tài khoản quản trị một lần khi được hỏi để cấp phiếu đăng ký ngắn hạn gắn chặt với Serial. Không lưu hoặc ghi log mật khẩu/token/phiếu cài đặt.
5. Kiểm tra nhật ký trong thư mục setup-logs\*.log:
   - Mã thoát 0: tất cả kiểm tra đều đạt.
   - Mã thoát 1: lỗi nghiêm trọng (ADB ngắt kết nối, sai checksum APK, thiếu Serial/Model...) — script dừng an toàn (fail-closed).
   - Mã thoát 2: một hoặc nhiều mục chưa xác nhận (ví dụ Device Owner chưa khả dụng hoặc chưa hoàn tất đăng ký mạng).
6. Không tự ý gỡ ứng dụng cũ, không reset máy, không xóa tài khoản hay tắt cơ chế bảo mật.

Tham số nâng cao:
- Chỉ cài đặt/kiểm tra không đăng ký: SETUP_PDA.cmd -SkipEnrollment
- Chọn file APK cụ thể: SETUP_PDA.cmd -Apk "C:\duong\dan\SUPRA-PDA-Launcher-v0.4.14.apk"
- Chạy không tương tác trên ADB đã cấp quyền: SETUP_PDA.cmd -Silent -SkipEnrollment -Device <SERIAL>
- Kết nối thẳng IP:Port đã biết: SETUP_PDA.cmd -Connect <IP:PORT>
