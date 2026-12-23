# SUPRA PDA Manager — Đặc Tả Giao Diện & Nghiệp Vụ Khóa Cứng (UI Spec Locked)

- **Phiên bản áp dụng:** Desktop Manager Rust `v1.0.17` (`manager/`)
- **Đồng bộ Backend wire:** `d94766825` (`pda-manager-relay.ts`)
- **Nguyên tắc ngôn ngữ:** 100% chữ hiển thị trên giao diện là tiếng Việt vận hành sạch sẽ. Tuyệt đối không hiển thị chuỗi kỹ thuật/enum thô (`V2.1`, `KPI V2.1`, `CAS`, `RevisionConflict`, `payload`, `ACTIVE`, `READY`, `UNSUPPORTED`, `PROTECTED_PACKAGES`) lên UI.
- **Bước 4E:** Bố cục lưu tại `%LOCALAPPDATA%\SUPRA-PDA-Manager\layout.json`; không ghi cạnh `.exe`.

---

## 1. Thanh tiêu đề trên cùng (Top Header ~38px), Bản quyền & Xóa chân trang thừa

1. **Vị trí chuỗi bản quyền:** Đặt chính xác chuỗi `"Phát triển hệ thống bởi tamnv2 - Pick Pack 1291"` ngay cạnh tiêu đề `SUPRA PDA Manager` trên thanh Top Header. Không lặp pill `Pick Pack 1291`, không hiển thị `V2.1`.
2. **Các thành phần trên cùng 1 hàng Top Header (~38px):**
   - Trái: Tiêu đề `SUPRA PDA Manager` + chuỗi bản quyền `"Phát triển hệ thống bởi tamnv2 - Pick Pack 1291"`.
   - Giữa: 3 tab điều hướng (`Vận hành PDA`, `Setup CMD`, `Nhật ký`), nút chọn giao diện Sáng / Tối / Tự động, bộ chọn `Tự khóa`.
   - Phải: Trạng thái đăng nhập & thông báo nhanh, nút khóa phiên nhanh (`Ctrl+L`), nút làm mới dữ liệu, trạng thái kết nối trực tiếp (`Trực tiếp` / `Đồng bộ định kỳ`) + độ trễ (`ms`).
3. **Xóa hoàn toàn chân trang (Footer):** Không còn `TopBottomPanel::bottom` ở đáy cửa sổ, không còn chữ `Phiên bản 1.0.17` thừa ở góc dưới phải. Phiên bản `v1.0.17` chỉ hiển thị duy nhất tại thẻ `ĐĂNG NHẬP QUẢN TRỊ`.

---

## 2. Dải 4 thẻ hàng trên & 12 ô KPI chia 6 cụm màu (M2, M3)

1. **Bố cục 4 thẻ 1 hàng ngang (màn hình rộng):**
   - `ĐĂNG NHẬP QUẢN TRỊ` (~15–15.5%) | `THỐNG KÊ PDA` (~52–53%) | `OTP NGHIỆP VỤ PDA` (~15–15.5%) | `GOOGLE AUTHENTICATOR` (~17%).
   - Đáp ứng tốt ở các độ phân giải `1366×768`, `1600×900`, `1920×1080` và DPI `100% / 125% / 150%`. Khi chiều rộng hẹp hơn ngưỡng tối thiểu, tự động cuộn ngang hoặc chuyển bố cục 2 hàng; không ép chữ quá nhỏ hoặc cắt tên KPI.
2. **Khối `THỐNG KÊ PDA` (12 ô = 2 hàng × 6 cột, 6 cụm màu nền riêng biệt):**
   - **Hàng 1:**
     - **Cụm 1 (Tổng quan tài sản):** `Tổng PDA`, `Khả dụng`, `Không khả dụng`
     - **Cụm 2 (Không khả dụng chi tiết):** `Bộ phận khác mượn`, `Hư hỏng tại DC`, `Hư hỏng gửi đi sửa chữa`
   - **Hàng 2:**
     - **Cụm 3 (Ngoại quan):** `Nguyên vẹn`, `Vỡ màn hình`
     - **Cụm 4 (Vận hành khả dụng):** `Đang rảnh`, `Đang sử dụng`
     - **Cụm 5 (Trạng thái khóa):** `Khóa Launcher`
     - **Cụm 6 (Cập nhật phần mềm):** `Chưa cập nhật OTA`
   - Có dòng chú giải 6 cụm màu và pill bộ lọc đang bật kèm nút `×` để bỏ lọc nhanh.
3. **Lọc bảng khớp 100% số lượng KPI:** Bấm bất kỳ ô nào trong 12 ô KPI sẽ lọc bảng `DANH SÁCH PDA` hiển thị đúng số lượng máy khớp với con số trên ô KPI đó ở cùng snapshot.
4. **5 đẳng thức cứng M2 (bao gồm fallback khi nối Backend cũ):**
   1. `Khả dụng = Đang rảnh + Đang sử dụng`
   2. `Không khả dụng = Bộ phận khác mượn + Hư hỏng tại DC + Hư hỏng gửi đi sửa chữa`
   3. `Tổng PDA = Khả dụng + Không khả dụng`
   4. `Nguyên vẹn + Vỡ màn hình = Tổng PDA`
   5. Tài sản nhập tay chưa cài Launcher (`unenrolled`) vẫn được tính vào `Khả dụng`/`Đang rảnh` (hoặc `Không khả dụng` nếu hư hỏng/bộ phận khác mượn), nhưng **tuyệt đối không** tính vào `Khóa Launcher` và `Chưa cập nhật OTA`.

---

## 3. Vùng chia đôi (71% Trái | 29% Phải) & Bảng `DANH SÁCH PDA` đúng 11 cột (M3, tinh chỉnh 4D)

1. **Tỷ lệ chia đôi mặc định:** `71%` trái (`DANH SÁCH PDA`) | `29%` phải (`ỨNG DỤNG TRÊN PDA`), thanh kéo ở giữa (nhấp đúp để về mặc định); khi kéo, độ rộng cột của cả hai bảng co giãn theo tỷ lệ. Kéo mép cột trên thanh tiêu đề để chỉnh từng cột (nhấp đúp mép cột để đặt lại mặc định). Tỷ lệ chia và độ rộng cột lưu ở `%APPDATA%\SUPRA-PDA-Manager\layout.json` (`schema_version = 1`), nên mở lại hoặc ghi đè `.exe` mới vẫn giữ nguyên.
2. **Bảng `DANH SÁCH PDA` — BỎ HOÀN TOÀN cột `Thao tác` trên từng dòng, đúng 11 cột theo thứ tự:**
   1. `[Checkbox]`
   2. `Serial / ID` (đủ rộng không cắt mã `NLS-MT90`)
   3. `Tài sản` (`Khả dụng` / `Không khả dụng`)
   4. `Ngoại quan` (`Nguyên vẹn` / `Vỡ màn hình` — tuyệt đối không hiển thị `Hư hỏng` ở cột này; dữ liệu hư hỏng cũ chỉ hiện `Cần đối soát` khi Backend V2.1 trả rõ `review_required = true` kèm trường tài sản; Backend cũ luôn ánh xạ `Nguyên vẹn` / `Vỡ màn hình`, khớp 100% hai ô KPI cùng tên)
   5. `Tình trạng` (`Đang dùng` / `Đang rảnh` / `Bộ phận khác mượn` / `Hư hỏng tại DC` / `Hư hỏng gửi sửa` — không cắt chữ)
   6. `Launcher & Version` (ví dụ `Owner_v0.4.14`, `Thường_v0.4.14`, `Chưa cài`; chấm vàng OTA khi bản cũ hợp lệ nâng cấp; biểu tượng khóa vẽ bằng Painter khi đang khóa; phản ánh đúng `launcher_capabilities` / `enforcement_health` khi có)
   7. `Kết nối`
   8. `Pin` (số `%`; khi đang sạc vẽ tia sét cạnh số, không có dữ liệu hiện `—`)
   9. `Mã nhân viên`
   10. `NCC`
   11. `Họ và tên`
   - Không có hộp thông tin nổi khi rê chuột lên dòng PDA. Cả bảng dùng một bộ font tiếng Việt, không dùng monospace; mũi tên, tia sét, khóa, sao chép đều vẽ bằng Painter hoặc dùng ký tự có chắc trong font.
3. **Panel phải `ỨNG DỤNG TRÊN PDA` (29%):**
   - Tiêu đề + nút chính `Bật/Tắt hàng loạt` ở góc trên phải
   - Thanh đối tượng đang chọn (tóm tắt số PDA + trạng thái áp dụng)
   - Ô tìm ứng dụng
   - Bảng 4 cột (`✓ | Tên ứng dụng | Package | Quyền`)
   - Chân panel (`Chờ lưu` / `Hủy` / `Lưu thay đổi`)

---

## 4. Selection định danh `asset_id` & Thanh thao tác sáng/mờ theo năng lực (M4)

1. **Khóa chọn định danh `asset_id`:**
   - Dùng `asset_id` (fallback `device_key` hoặc khóa chuẩn `manual:<serial>`) làm khóa chọn, tuyệt đối không dùng chỉ số dòng (row index).
   - Click dòng khi chưa tích checkbox → chọn đơn (focused); khi đã tích checkbox → tập checkbox là nguồn chính, click dòng khác không âm thầm xóa tập checkbox.
   - Khi lọc, đổi ô KPI, làm mới hoặc kết nối lại → đối soát lại tập đang chọn theo `asset_id` tồn tại trong snapshot và hiển thị cảnh báo rõ số máy đang chọn nằm ngoài bộ lọc hiện tại.
2. **Thanh thao tác phía trên bảng:**
   - Trái: `[Có MNV]` + trạng thái số máy đang chọn + nút `Bỏ chọn`.
   - Phải: nút `Khóa` / `Mở khóa` / `Khóa / Mở khóa` (nhãn đổi theo các PDA đã cài Launcher đang chọn: tất cả đang mở → `Khóa`; tất cả đang khóa → `Mở khóa`; lẫn lộn → `Khóa / Mở khóa`; chưa chọn hoặc chỉ tài sản nhập tay → mờ, nhãn `Khóa / Mở khóa`), `Gửi thông báo`, `Thoát MNV`, `Cấp Offline OTP`, menu thả xuống `Nghiệp vụ` (luôn sáng, mở được khi chưa chọn PDA) gồm:
     - Thêm PDA thủ công (luôn sáng)
     - Cập nhật Tài sản & Tình trạng
     - Cập nhật Ngoại quan
     - Đồng bộ ngay
     - Gỡ ứng dụng từ xa
     - Đặt lại phê duyệt
     - Xem chi tiết & Nhật ký
     - Xóa thiết bị
   - Hộp thoại `Khóa`: chọn `5 phút` / `10 phút` / `15 phút` / `30 phút` / `Tự điền` (số nguyên 1–60 phút theo biên độ `timed-lock` của Manager) hoặc `Không giới hạn` (khóa bảo mật, tách riêng). `Mở khóa` chỉ hỏi xác nhận ngắn rồi gửi `timed-lock` với `minutes = 0`.
   - Hộp thoại `Thêm PDA thủ công`: Serial / ID (bắt buộc), Tình trạng máy (`Hư hỏng tại DC`, `Hư hỏng gửi đi sửa chữa`, `Bộ phận khác mượn`, `Khả dụng`), Ngoại quan (`Nguyên vẹn`, `Vỡ màn hình`), Ghi chú; không yêu cầu Model. `add-asset` nhận model rỗng; trạng thái khác `Khả dụng` gọi tiếp `asset/update`, và phải báo rõ khi PDA đã tạo nhưng bước cập nhật thất bại.
3. **Quy tắc sáng/mờ theo năng lực thiết bị:**
   - **Tài sản nhập tay chưa cài Launcher (`unenrolled`):** CHỈ sáng `Cập nhật Tài sản & Tình trạng`, `Cập nhật Ngoại quan`, `Xem chi tiết & Nhật ký`, `Xóa thiết bị`. MỜ `Khóa / Mở khóa`, `Gửi thông báo`, `Thoát MNV`, `Cấp Offline OTP`, `Đồng bộ ngay`, `Gỡ ứng dụng từ xa`, `Đặt lại phê duyệt`.
   - **`Cấp Offline OTP`:** CHỈ sáng khi chọn đúng 1 PDA đã cài Launcher (`enrolled`).
   - **`Khóa` / `Mở khóa`:** Nhãn nút theo thực tế PDA đang chọn; chỉ khi chọn lẫn cả máy khóa và máy mở mới hiện `Khóa / Mở khóa` và hộp thoại bắt chọn rõ một hành động.
   - **Thao tác phá hủy (`Xóa thiết bị`, `Đặt lại phê duyệt`, `Gỡ ứng dụng từ xa`, `Thoát MNV` hàng loạt):** Hộp thoại xác nhận bắt buộc hiển thị rõ số lượng và danh sách Serial các máy bị tác động.

---

## 5. Modal Batch Policy 2 pha (M5) & Bảo mật Offline OTP (L6)

1. **Modal `Bật/Tắt ứng dụng hàng loạt` (M5 — đồng bộ wire `d94766825`):**
   - Bước 1: Chọn ứng dụng + hành động `BẬT` / `TẮT` (khóa cứng 10 gói bảo vệ hệ thống kèm thông báo tiếng Việt).
   - Bước 2: Chọn phạm vi (`Toàn bộ PDA` kèm tùy chọn `Bỏ qua máy Không khả dụng` / `Các PDA đang có MNV` / `Danh sách tích chọn`).
   - Pha 1 (`Xem trước` / `PREVIEW`): nhận `preview_id` và bảng phân nhóm + tổng hợp kết quả từng máy.
   - Pha 2 (`Áp dụng` / `APPLY`): bắt buộc gửi kèm đúng `preview_id` từ pha `PREVIEW`, giữ nguyên `request_id` khi thử lại; xử lý rõ các mã lỗi `PREVIEW_EXPIRED`, `PREVIEW_PAYLOAD_MISMATCH`, và trạng thái từng máy `SKIPPED_SCOPE_CHANGED` bằng tiếng Việt rõ ràng.
   - Tách bạch rõ trạng thái **Đã lưu trên hệ thống** và **Đã áp dụng trên PDA** (dựa vào `policy_applied_rev` / `policy_delivery`).
2. **Modal `Cấp Offline OTP` (L6):**
   - Hỗ trợ cả mã TOTP 6 số theo giờ và mã khôi phục 4→6 số khi lệch giờ (kèm luồng mã thoát phiên 8 số).
   - Lưu trữ cục bộ khóa cứng DPAPI `CurrentUser` (tuyệt đối không dùng `LocalMachine`).
   - Không giải mã toàn bộ seed của cả đội máy cho Dashboard; chỉ nạp khóa đúng PDA đang chọn khi mở hộp thoại và xóa khỏi RAM ngay khi tự khóa, đăng xuất hoặc đổi tài khoản.
   - Tuyệt đối không ghi log hay hiển thị khóa bí mật (`secret`).

---

## 6. Windows Hello gắn HWND an toàn (M1)

1. **Gắn HWND tương thích:**
   - Windows 11 / môi trường hỗ trợ `IUserConsentVerifierInterop::RequestVerificationForWindowAsync`: gắn trực tiếp HWND cửa sổ Manager hiện hành.
   - Windows 10 hoặc máy không hỗ trợ interop / Hello chưa bật: fallback an toàn sang luồng xác thực chuẩn hoặc xác thực cục bộ (TOTP 6 số / mật khẩu quản trị).
2. **An toàn luồng & vòng đời:**
   - Không chạy WinRT blocking trên UI thread.
   - Chỉ cho phép tối đa 1 yêu cầu Windows Hello đang hoạt động trong mỗi phiên khóa.
   - Gắn kết quả với cả `unlock_attempt_id` và `lock_generation` hiện hành; nếu người dùng đăng xuất hoặc khóa lại trong lúc chờ → hủy bỏ hoàn toàn kết quả cũ.
   - Khôi phục trạng thái cửa sổ / always-on-top sau khi hộp thoại hoàn tất; tuyệt đối không dùng `AllowSetForegroundWindow(ASFW_ANY)` làm mặc định.
