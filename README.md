# OpenFreeVPN — Ứng dụng VPN Android tổng hợp đa giao thức (Sẵn sàng lên CH Play)

Monorepo gồm 2 phần:
1. **`aggregator/` (Python + GitHub Actions — Chi phí server 0đ):** Tự động thu thập, giải mã, lọc trùng, kiểm tra sống (TCP health-check) và xuất danh sách máy chủ ra `public/servers.json` mỗi 2 giờ.
2. **`android-app/` (Kotlin + Jetpack Compose + Material 3):** App Android sử dụng `VpnService`, hỗ trợ đa giao thức (`VLESS`, `VMess`, `Trojan`, `Shadowsocks`, `Hysteria2`, `WireGuard`, `OpenVPN/VPNGate`), đo ping thực tế trên thiết bị, Split Tunneling, nhập URI/subscription riêng, tuân thủ chính sách Google Play & Android 15 (16 KB page size).

---

## Cấu trúc thư mục

```text
openfree-vpn/
├── .github/workflows/
│   ├── aggregate-servers.yml   # Tự gom & lọc server mỗi 2 giờ -> public/servers.json
│   └── build-android.yml       # Build Debug APK + Release AAB + kiểm tra 16 KB ELF
├── aggregator/                 # Python CLI thu thập nguồn cộng đồng (VPNGate + V2Ray/Sing-box)
├── vps-api/                    # API cấp phát peer WireGuard đa thiết bị trên Oracle Singapore VPS
│   ├── wg_provisioner.py       # TLS + rate-limit + tự thu hồi peer cũ + quản lý dải 10.77.29.3..254
│   ├── openfreevpn-api.service # Systemd unit
│   └── tests/test_provisioner.py
├── android-app/                # Dự án Android Studio (Kotlin + Jetpack Compose + Sing-box libbox)
├── scripts/
│   ├── create-release-keystore.ps1 # Tạo Upload Keystore & keystore.properties ký CH Play
│   ├── fetch-libbox.ps1        # Tải libbox.aar (Windows PowerShell)
│   └── fetch-libbox.sh         # Tải libbox.aar (Linux/macOS/CI)
└── docs/
    ├── PLAY_STORE_COMPLIANCE.md
    └── privacy.html            # Trang Privacy Policy song ngữ Việt–Anh (bật GitHub Pages)
```

---

## Bước 1: Chạy thử Aggregator trên máy (Python 3.11+)

```powershell
# Chạy unit test
python -m unittest discover -s aggregator/tests -v

# Chạy tổng hợp thực tế và xuất file public/servers.json
python aggregator/main.py --sources aggregator/sources.json --output-dir public --timeout 2.5
```

> Lưu ý: Nguồn có thể thêm/bớt hoặc bật/tắt tùy ý trong `aggregator/sources.json`.

---

## Bước 2: Triển khai Backend miễn phí trên GitHub Actions

1. Tạo một repository mới trên GitHub và push toàn bộ thư mục `openfree-vpn` lên nhánh `main`.
2. Vào **Settings → Actions → General → Workflow permissions** → chọn **Read and write permissions**.
3. Vào tab **Actions** → chạy thử workflow **Aggregate Free VPN Servers**.
4. Sau khi chạy xong, repo sẽ có sẵn file:
   - `https://raw.githubusercontent.com/<YOUR_USER>/<YOUR_REPO>/main/public/servers.json`
   - `https://raw.githubusercontent.com/<YOUR_USER>/<YOUR_REPO>/main/public/servers_singbox.json`
   - `https://raw.githubusercontent.com/<YOUR_USER>/<YOUR_REPO>/main/public/servers_vpngate.json`
5. Mở `android-app/app/build.gradle.kts` và thay `YOUR_GITHUB_USER` trong `DEFAULT_FEED_URL` bằng GitHub username của bạn (hoặc đổi trực tiếp trong màn hình **Cài đặt** của app).

---

## Bước 3: Build APK / AAB

### Cách A: Build tự động trên GitHub Actions (Không cần cài Android Studio)
- Push code lên GitHub → vào tab **Actions → Build Android APK & AAB** → tải artifact `openfreevpn-debug-apk` hoặc `openfreevpn-release-aab`.

### Cách B: Build bằng Android Studio trên máy
1. Tải nhân Sing-box (`libbox.aar`):
   ```powershell
   .\scripts\fetch-libbox.ps1
   ```
   (Nếu bản release mới nhất của `SagerNet/sing-box` không đính kèm `libbox.aar` rời, tải từ `SagerNet/sing-box-for-android` hoặc build bằng `gomobile`, sau đó đặt vào `android-app/app/libs/libbox.aar`).
2. Mở thư mục `android-app/` bằng **Android Studio Ladybug / Meerkat** trở lên (JDK 17, Android SDK 35).
3. Chờ Gradle Sync → bấm **Run** hoặc **Build → Generate Signed Bundle / APK**.

---

## Bước 4: Đưa lên CH Play

Đọc kỹ checklist, mẫu khai báo `VpnService`, và lưu ý pháp lý tại [docs/PLAY_STORE_COMPLIANCE.md](docs/PLAY_STORE_COMPLIANCE.md).

> **Lưu ý về OpenVPN:** App đã tải, lưu cache và xuất được file `.ovpn` từ VPNGate. Để kết nối OpenVPN trực tiếp bên trong app mà không cần app OpenVPN Connect ngoài, bạn có thể bổ sung module `ics-openvpn` AAR vào `android-app/app/libs/`.
