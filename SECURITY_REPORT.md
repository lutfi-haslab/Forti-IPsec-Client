# Laporan Audit Keamanan & Hardening Aplikasi Android

- **Project:** FortiIPsec (`com.hasdev.fortiipsec`)
- **Versi:** `0.1.0`
- **Tanggal:** 2026-11-28
- **Output APK:** `app/build/outputs/apk/release/FortiIPsec-v0.1.0-release.apk`

---

## 1. Ringkasan Eksekutif

Audit keamanan dan hardening telah dilakukan pada kode sumber Kotlin, konfigurasi Android Manifest/Gradle, serta layer native C/C++ (JNI + strongSwan `libcharon`). Hasil build release (`assembleRelease`) dan pemeriksaan statis Android Lint (`lintRelease`) selesai tanpa error (`BUILD SUCCESSFUL`).

---

## 2. Cakupan Audit

| Area | File |
| :--- | :--- |
| Build & Signing | `app/build.gradle.kts`, `app/proguard-rules.pro` |
| Manifest & VPN Service | `app/src/main/AndroidManifest.xml`, `FortiIpsecVpnService.kt` |
| Penyimpanan Kredensial | `ProfileRepository.kt` |
| UI & Proteksi Layar | `MainActivity.kt`, `HomeScreen.kt`, `ProfileEditorScreen.kt`, `VpnState.kt` |
| Native Bridge & CMake | `app/src/main/cpp/CMakeLists.txt`, `forti_ipsec_jni.cpp`, `strongswan_bridge.c` |

---

## 3. Temuan & Kontrol Keamanan yang Diterapkan

### A. Penyimpanan Kredensial & Privasi Data
- **Enkripsi Lokal:** Pre-Shared Key (PSK), username, dan password disimpan terenkripsi di `SharedPreferences` privat menggunakan **Android Keystore** (`AES/GCM/NoPadding`, kunci 256-bit, IV acak per operasi enkripsi).
- **Pencegahan Ekstraksi Backup:** `android:allowBackup="false"` diterapkan pada `<application>` di `AndroidManifest.xml` untuk mencegah ekstraksi data melalui ADB backup.
- **Proteksi Layar Edit Kredensial:** `MainActivity` mengaktifkan `WindowManager.LayoutParams.FLAG_SECURE` saat layar *Edit VPN Connection* terbuka, sehingga input PSK dan password tidak dapat di-screenshot atau terekam di thumbnail *Recent Apps*.

### B. Keamanan Jaringan & Komponen Android
- **Pembatasan Traffic Cleartext:** `android:usesCleartextTraffic="false"` diterapkan pada `AndroidManifest.xml`.
- **Isolasi Komponen Service:** `FortiIpsecVpnService` diset `android:exported="false"` dan dilindungi permission `android.permission.BIND_VPN_SERVICE`.
- **Pencegahan Routing Loop & Kebocoran IPv6:**
  - Socket UDP milik strongSwan diproteksi via `VpnService.protect(fd)` (`bypass_socket` dipasang sebelum `charon->initialize`) serta ditambah `addDisallowedApplication(packageName)`.
  - Traffic IPv6 ditangkap pada TUN (`fd00::2`, `::/0`) dan paket non-IPv4 dibuang di `tun_read_loop` agar tidak bocor keluar tunnel IPv4.
- **Resolusi DNS Internal:** Mode Config meminta `INTERNAL_IP4_DNS` dari gateway dan menerapkannya ke `VpnService.Builder` (dengan fallback `8.8.8.8` / `1.1.1.1` jika server tidak mengirimkan DNS).

### C. Hardening Native C/C++ & JNI
- **Proteksi Memori Rahasia:** String `pskStr` dan `passStr` pada `forti_ipsec_jni.cpp` langsung di-zeroing (`secureZero`) segera setelah diteruskan ke `libcharon`.
- **Validasi Input:** `isValidGateway()` memvalidasi format gateway (non-empty, panjang `<= 253`, tanpa whitespace atau karakter kontrol) sebelum masuk ke layer native.
- **Sanitasi Log & Pembatasan File Log:**
  - `cb_on_log` menyaring byte non-ASCII agar tidak memicu abort JNI Modified UTF-8.
  - File `vpn_last.log` disimpan di `filesDir` privat aplikasi dengan batas ukuran maksimal 128 KB.
- **Flag Keamanan Compiler & Linker (`CMakeLists.txt`):** `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, dan `-Wl,-z,relro,-z,now` (Full RELRO).

---

## 4. Catatan Risiko Protokol (Konfigurasi Server)

- **Data Plane (Phase 2 / ESP):** Menggunakan `AES_CBC_256 + HMAC_SHA1_96 + PFS MODP_1536` (DH Group 5).
- **Control Plane (Phase 1):** Jika gateway target memilih proposal fallback `DES_CBC + HMAC_SHA1 + MODP_1536` dalam *IKEv1 Aggressive Mode*, secara kriptografi kombinasi *Aggressive Mode PSK* + *DES* rentan terhadap serangan *offline brute-force* PSK apabila lalu lintas handshake disadap.
- **Rekomendasi:** Apabila sisi server FortiGate di-upgrade ke **IKEv2** atau **IKEv1 Main Mode (`AES-256 + SHA-256`)**, profil pada aplikasi dapat langsung disesuaikan melalui menu **Config** tanpa perlu rebuild APK.

---

## 5. Verifikasi Build & Lint

- **Perintah:** `./gradlew assembleRelease lintRelease --no-daemon`
- **Status:** `BUILD SUCCESSFUL`
- **Artefak:** `app/build/outputs/apk/release/FortiIPsec-v0.1.0-release.apk` (signed dengan `release.keystore`, R8 minify & `shrinkResources` aktif)
