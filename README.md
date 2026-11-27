# FortiIPsec (Android)

Lightweight Android IPsec VPN client (Kotlin + Jetpack Compose + NDK) targeting **FortiGate IPsec IKEv1 Aggressive Mode + PSK + XAuth + Mode Config**.

## Stack Ringan yang Dipakai
- **UI**: Kotlin + Jetpack Compose + Material 3 (tanpa DI framework/database berat)
- **Storage**: `SharedPreferences` terenkripsi **Android Keystore (AES-256-GCM)**
- **VPN Layer**: Android `VpnService` + Foreground Service
- **Native Engine**: JNI bridge (`CMake`) ke `strongSwan` (`libcharon` + `kernel-libipsec`) untuk IKEv1 Aggressive Mode, XAuth, PSK, NAT-T, DPD, dan DH Group 5 (`modp1536`)

## Struktur Proyek
- `app/src/main/java/com/hasdev/fortiipsec/data/` — `VpnProfile` & `ProfileRepository`
- `app/src/main/java/com/hasdev/fortiipsec/vpn/` — `FortiIpsecVpnService`, `NativeVpnEngine`, `VpnStatusStore`
- `app/src/main/java/com/hasdev/fortiipsec/ui/` — `HomeScreen`, `ProfileEditorScreen`, `VpnViewModel`
- `app/src/main/cpp/` — `CMakeLists.txt` & `forti_ipsec_jni.cpp`
- `scripts/build-strongswan-android.sh` — Script cross-compile OpenSSL + strongSwan untuk Android ABI

## Cara Build
1. Build APK debug (dengan JNI stub terlebih dahulu untuk verifikasi UI/service):
   ```bash
   JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home" ./gradlew assembleDebug
   ```
2. Build APK release (otomatis di-sign menggunakan `keystore.properties` & `app/keystores/release.keystore`):
   ```bash
   JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home" ./gradlew assembleRelease
   ```
3. Untuk mengaktifkan engine IPsec penuh (`libcharon.so`), jalankan:
   ```bash
   chmod +x scripts/build-strongswan-android.sh
   ./scripts/build-strongswan-android.sh
   ```
   Lalu jalankan `./gradlew assembleDebug` atau `./gradlew assembleRelease` lagi.

## Signing / Keystore
- `app/keystores/debug.keystore` dan `app/keystores/release.keystore` dikonfigurasi melalui `keystore.properties` (sudah di-gitignore).
- Template tersedia di `keystore.properties.example`.
