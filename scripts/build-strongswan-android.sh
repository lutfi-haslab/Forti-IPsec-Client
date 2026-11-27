#!/usr/bin/env bash
set -euo pipefail

# Cross-compiles OpenSSL + strongSwan (libcharon + kernel-libipsec) for Android ABIs
# and installs libcharon.so / libstrongswan.so into app/src/main/jniLibs/<abi>/.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="$ROOT_DIR/.native-build"
JNI_LIBS_DIR="$ROOT_DIR/app/src/main/jniLibs"

NDK_DIR="${ANDROID_NDK_HOME:-/Users/hy4-mac-002/Library/Android/sdk/ndk/28.0.12674087}"
API_LEVEL=26
STRONGSWAN_VERSION="${STRONGSWAN_VERSION:-5.9.14}"
OPENSSL_VERSION="${OPENSSL_VERSION:-3.3.2}"

if [[ ! -d "$NDK_DIR" ]]; then
  echo "Android NDK not found at: $NDK_DIR"
  exit 1
fi

HOST_TAG="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
if [[ "$(uname -s)" == "Darwin" ]]; then
  HOST_TAG="darwin-x86_64"
  [[ -d "$NDK_DIR/toolchains/llvm/prebuilt/darwin-arm64" ]] && HOST_TAG="darwin-arm64"
fi
TOOLCHAIN="$NDK_DIR/toolchains/llvm/prebuilt/$HOST_TAG"

mkdir -p "$BUILD_DIR"

download_and_extract() {
  local name="$1"
  local url="$2"
  local archive="$BUILD_DIR/${name}.tar.gz"
  local target_dir="$BUILD_DIR/$name"
  if [[ ! -d "$target_dir" ]]; then
    echo "Downloading $name..."
    curl -fSL "$url" -o "$archive"
    mkdir -p "$target_dir"
    tar -xzf "$archive" -C "$target_dir" --strip-components=1
  fi
}

download_and_extract "openssl-$OPENSSL_VERSION" \
  "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz"
download_and_extract "strongswan-$STRONGSWAN_VERSION" \
  "https://download.strongswan.org/strongswan-$STRONGSWAN_VERSION.tar.gz"

build_abi() {
  local abi="$1"
  local triple="$2"
  local openssl_target="$3"
  local extra_openssl_flags="${4:-}"
  local prefix="$BUILD_DIR/out/$abi"
  mkdir -p "$prefix" "$JNI_LIBS_DIR/$abi"

  if [[ -f "$JNI_LIBS_DIR/$abi/libcharon.so" && -f "$JNI_LIBS_DIR/$abi/libstrongswan.so" && "${FORCE:-0}" != "1" ]]; then
    echo "=== Skipping $abi (already installed in jniLibs) ==="
    return 0
  fi

  export ANDROID_NDK_ROOT="$NDK_DIR"
  export PATH="$TOOLCHAIN/bin:$PATH"
  export CC="$TOOLCHAIN/bin/${triple}${API_LEVEL}-clang"
  export AR="$TOOLCHAIN/bin/llvm-ar"
  export RANLIB="$TOOLCHAIN/bin/llvm-ranlib"
  export STRIP="$TOOLCHAIN/bin/llvm-strip"

  if [[ ! -f "$prefix/lib/libcrypto.a" ]]; then
    echo "=== Building OpenSSL for $abi ==="
    pushd "$BUILD_DIR/openssl-$OPENSSL_VERSION" >/dev/null
    make distclean >/dev/null 2>&1 || true
    ./Configure "$openssl_target" -D__ANDROID_API__=$API_LEVEL --prefix="$prefix" no-shared no-tests -fPIC $extra_openssl_flags
    make -j"$(sysctl -n hw.ncpu 2>/dev/null || nproc)"
    make install_sw
    popd >/dev/null
  else
    echo "=== Skipping OpenSSL for $abi (already built) ==="
  fi

  echo "=== Building strongSwan for $abi ==="
  pushd "$BUILD_DIR/strongswan-$STRONGSWAN_VERSION" >/dev/null
  # Android NDK sysroot provides linux/udp.h and netinet/udp.h; strongSwan's bundled copy conflicts
  rm -f src/include/linux/udp.h
  make distclean >/dev/null 2>&1 || true
  ./configure \
    --host="$triple" \
    --prefix="$prefix" \
    ac_cv_header_glob_h=no \
    --disable-defaults \
    --enable-monolithic \
    --enable-charon \
    --enable-ikev1 \
    --enable-ikev2 \
    --enable-xauth-generic \
    --enable-nonce \
    --enable-random \
    --enable-openssl \
    --enable-des \
    --enable-aes \
    --enable-sha1 \
    --enable-sha2 \
    --enable-pem \
    --enable-pkcs1 \
    --enable-pubkey \
    --enable-hmac \
    --enable-kernel-libipsec \
    --enable-socket-default \
    --enable-updown \
    CFLAGS="-I$prefix/include -Os -fPIC -DNO_CHECK_MEMWIPE" \
    LDFLAGS="-L$prefix/lib"
  make -j"$(sysctl -n hw.ncpu 2>/dev/null || nproc)"
  make install
  popd >/dev/null

  cp "$prefix/lib/ipsec/libcharon.so" "$JNI_LIBS_DIR/$abi/"
  cp "$prefix/lib/ipsec/libstrongswan.so" "$JNI_LIBS_DIR/$abi/"
  cp "$prefix/lib/ipsec/libipsec.so" "$JNI_LIBS_DIR/$abi/"
  echo "Installed strongSwan libs for $abi -> $JNI_LIBS_DIR/$abi"
}

build_abi "arm64-v8a" "aarch64-linux-android" "android-arm64"
build_abi "armeabi-v7a" "armv7a-linux-androideabi" "android-arm" "no-asm"

echo "Done! Rebuild the Android app with ./gradlew assembleDebug"
