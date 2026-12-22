#!/usr/bin/env bash
# Build the ARM64 APK with Cargo and the Android SDK, without Flutter or Gradle.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"

# SlipNet's key for its slipnet-enc:// links (net/src/tunnel_links.rs), kept out of git
SLIPNET_KEY=$(sed -n 's/^slip-enc-key="\{0,1\}\([0-9a-fA-F]\{64\}\)"\{0,1\}[[:space:]]*$/\1/p' ../.env 2>/dev/null || true)
[ -n "$SLIPNET_KEY" ] && export SLIPNET_KEY || echo "No slip-enc-key in ../.env: this build asks for the key of slipnet-enc:// links" >&2
export ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/30.0.16248370}"
export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"
tools="$ANDROID_HOME/build-tools/${BUILD_TOOLS:-36.0.0}"
platform="$ANDROID_HOME/platforms/android-34/android.jar"
bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
export PATH="$bin:$PATH"
export CC_aarch64_linux_android="$bin/aarch64-linux-android26-clang"
export CXX_aarch64_linux_android="$bin/aarch64-linux-android26-clang++"
export AR_aarch64_linux_android="$bin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
export BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android="--sysroot=$bin/../sysroot --target=aarch64-linux-android26"

target="${CARGO_TARGET_DIR:-$PWD/target}"
mkdir -p "$target" dist/android
target="$(cd "$target" && pwd)"
export JIYU_ANDROID_GO_LIB_DIR="$target/android-psiphon"
mkdir -p "$JIYU_ANDROID_GO_LIB_DIR"
GOOS=android GOARCH=arm64 CGO_ENABLED=1 CC="$CC_aarch64_linux_android" CXX="$CXX_aarch64_linux_android" \
    go -C ../hiddify-app-main/hiddify-core/hiddify-sing-box build -p "${CARGO_BUILD_JOBS:-4}" -trimpath \
    -tags with_utls -buildmode=c-shared -gcflags=all=-l \
    -ldflags='-w -s -checklinkname=0 -extldflags=-Wl,--pack-dyn-relocs=android' \
    -o "$JIYU_ANDROID_GO_LIB_DIR/libjiyu_psiphon.so" ./cmd/jiyu-psiphon
work=$(mktemp -d "$target/apk.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
libs="$work/lib/arm64-v8a"
mkdir -p "$work"/{classes,gen,res/drawable-nodpi} "$libs"
cp -r android/res/. "$work/res/"
cp assets/icon.png "$work/res/drawable-nodpi/icon.png"
cp assets/tray.png "$work/res/drawable-nodpi/tile.png"
"$tools/aapt2" compile --dir "$work/res" -o "$work/res.zip"
"$tools/aapt2" link -I "$platform" --manifest android/AndroidManifest.xml --java "$work/gen" \
    -o "$work/unsigned.apk" "$work/res.zip"
javac -encoding UTF-8 --release 8 -classpath "$platform" -d "$work/classes" \
    "$work/gen/app/hiddify/com/R.java" android/java/*.java
jar cf "$work/classes.jar" -C "$work/classes" .
"$tools/d8" --min-api 26 --lib "$platform" --output "$work" "$work/classes.jar"

cargo build --locked --release --target aarch64-linux-android -p jiyu-android
lib=libjiyu_android.so
cp "$target/aarch64-linux-android/release/$lib" "$libs/"
cp "$JIYU_ANDROID_GO_LIB_DIR/libjiyu_psiphon.so" "$libs/"
"$bin/llvm-nm" -D --defined-only "$libs/$lib" > "$work/exports"
grep -q ' ANativeActivity_onCreate$' "$work/exports"
grep -q ' Java_com_hiddify_hiddify_JiyuVpn_runTunnel$' "$work/exports"
if "$bin/llvm-readelf" -d "$libs/$lib" | grep 'NEEDED.*libc++_shared.so'; then
    "$bin/llvm-strip" -o "$libs/libc++_shared.so" "$bin/../sysroot/usr/lib/aarch64-linux-android/libc++_shared.so"
fi
(cd "$work" && zip -q -9 unsigned.apk classes.dex lib/arm64-v8a/*.so)
"$tools/zipalign" -f -P 16 4 "$work/unsigned.apk" "$work/aligned.apk"
apk=dist/android/Jiyu-arm64-v8a.apk
if [[ -n "${JIYU_KEYSTORE:-}" ]]; then
    signing=(--ks "$JIYU_KEYSTORE" --ks-key-alias "${JIYU_KEY_ALIAS:?Please set JIYU_KEY_ALIAS}")
else
    signing=(--ks "$HOME/.android/debug.keystore" --ks-key-alias androiddebugkey --ks-pass pass:android --key-pass pass:android)
fi
"$tools/apksigner" sign "${signing[@]}" --v4-signing-enabled false --out "$apk" "$work/aligned.apk"
"$tools/apksigner" verify --verbose "$apk"
"$tools/zipalign" -c -P 16 4 "$apk"
echo "Built $apk"
