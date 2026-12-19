# Hướng dẫn Tuân thủ Google Play (Play Store Compliance)

Dự án **OpenFreeVPN** đã được thiết kế sẵn theo các yêu cầu quan trọng nhất của Google Play Console cho ứng dụng VPN (2025–2026).

---

## 1. Những gì đã được cấu hình sẵn trong mã nguồn

| Yêu cầu Google Play | Trạng thái trong dự án |
| :--- | :--- |
| Khai báo `BIND_VPN_SERVICE` trên `<service>` | Có (`SingBoxVpnService` & `GoBackend$VpnService`) |
| `FOREGROUND_SERVICE_SPECIAL_USE` + `PROPERTY_SPECIAL_USE_FGS_SUBTYPE=vpn_tunnel` | Có (Android 14/15+) |
| Prominent Disclosure dialog trước `VpnService.prepare()` | Có (`VpnDisclosureDialog.kt`) |
| KHÔNG chặn/chèn/thao túng quảng cáo bên thứ 3 | Đã đảm bảo (`SingBoxConfigBuilder.kt` không có rule adblock) |
| Tránh quyền nhạy cảm `QUERY_ALL_PACKAGES` | Đã thay bằng `<queries>` `ACTION_MAIN`/`CATEGORY_LAUNCHER` |
| `targetSdk = 35` (Android 15) | Có |
| Hỗ trợ **16 KB memory page size** (`useLegacyPackaging = false`) | Có (kèm bước kiểm tra `readelf` trong GitHub Actions) |
| `usesCleartextTraffic="false"` & `allowBackup="false"` | Có |

---

## 2. Mẫu trả lời khai báo `VpnService` trên Play Console

1. **Chức năng cốt lõi (Core functionality):**
   - Chọn **Yes** — VPN là chức năng chính của ứng dụng.
2. **Mô tả ngắn (gợi ý tiếng Anh cho reviewer Google):**
   > OpenFreeVPN provides device-level encrypted VPN tunneling using Android's `VpnService`. Users can connect to public community VPN relays or import their own proxy/WireGuard configurations (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, WireGuard). The app does not block, inject, or manipulate ads, and does not log or sell user browsing history.
3. **Prominent Disclosure:**
   - Quay video ngắn (~30 giây) mở app → nhấn Connect → hiện `VpnDisclosureDialog` → nhấn Đồng ý → hiện popup hệ thống `VpnService.prepare()`.
4. **Chính sách quyền riêng tư (Privacy Policy):**
   - Bắt buộc host công khai (có thể dùng GitHub Pages `docs/privacy.html`).
   - Nêu rõ:
     - Ứng dụng dùng `VpnService` để tạo đường hầm mã hóa.
     - Không lưu lịch sử duyệt web, không thu thập dữ liệu cá nhân.
     - Lưu lượng đi qua máy chủ VPN công cộng bên thứ 3 (VPNGate / nguồn cộng đồng) hoặc server do người dùng tự nhập.
5. **Data Safety Form:**
   - Khai báo rõ loại dữ liệu (nếu không có Analytics/Ads: chọn "No data collected", hoặc khai báo Crash logs nếu bạn tự thêm Firebase Crashlytics).

---

## 3. Lưu ý quan trọng trước khi gửi duyệt CH Play

- **Kiểm tra 16 KB page size cho native `.so`:**
  Khi đóng gói `libbox.aar` và `wireguard-android:tunnel`, hãy kiểm tra mọi file `.so` trong `lib/arm64-v8a/` bằng `readelf -l <file.so>` đảm bảo `LOAD` segment align ở `0x4000` (16384 bytes) trở lên. GitHub Actions workflow `.github/workflows/build-android.yml` đã có sẵn bước log kiểm tra này.
  Nếu `wireguard-android:tunnel:1.0.20230706` bản cũ báo chưa align 16 KB trên Play Console, hãy nâng lên bản `wireguard-android:tunnel` mới nhất hoặc build lại native library bằng NDK r27+.
- **Rủi ro nội dung/pháp lý của máy chủ cộng đồng miễn phí:**
  - Người dùng cuối có thể kết nối tới IP của tình nguyện viên/cộng đồng; cần giữ cảnh báo trong `VpnDisclosureDialog` rằng **không nên truyền thông tin cực nhạy cảm qua server miễn phí công cộng**.
  - Nên đặt điều khoản sử dụng rõ ràng và lọc nguồn uy tín (ví dụ ưu tiên VPNGate chính thức của ĐH Tsukuba và các nguồn bạn tự kiểm soát/kiểm duyệt).
- **Ký bản Release AAB:**
  Trước khi upload lên CH Play, tạo Upload Keystore riêng bằng script sẵn có:
  ```powershell
  .\scripts\create-release-keystore.ps1
  ```
  `android-app/app/build.gradle.kts` tự động đọc `android-app/keystore.properties` (hoặc biến môi trường CI `KEYSTORE_FILE`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`) để ký file `.aab`. **Không bao giờ commit file `*.jks` hoặc `keystore.properties` lên Git** (đã thêm vào `.gitignore`).
- **Hạ tầng Oracle Singapore (`129.221.129.210`):**
  - Đã bật TLS pinning, rate-limit `10 req/phút/IP`, và tự thu hồi peer không handshake quá 7 ngày (`openfreevpn-api.service`).
  - **Khuyến nghị trước khi mở Public rộng:** nâng cấp IP `129.221.129.210` từ **Ephemeral → Reserved Public IP** (hoặc trỏ domain riêng) và đổi `applicationId` từ `com.openfreevpn.app` sang package riêng của bạn.
  - Bật **GitHub Pages** trỏ tới [privacy.html](privacy.html) và thay email `support@example.com` bằng email thật.
- **Closed Testing (tài khoản cá nhân mới sau 11/2023):**
  - Mời tối thiểu **12 tester** cài bản `.aab` liên tục trong **14 ngày** trước khi bấm mở Production trên Play Console.
