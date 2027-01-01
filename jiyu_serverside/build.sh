#!/bin/sh
# Builds the servers into dist/server/, with all that goes to the server (INSTALL.md): each one file that needs nothing of the server's system: static, so an older glibc there is no matter.
# Usage: jiyu_serverside/build.sh [jiyu-stealth|jiyu-vmess-ws|jiyu-vmess-grpc|jiyu-mhr]
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
target=x86_64-unknown-linux-gnu
# the target named, or the flag were for the build's own programs too; a folder of its own, or the app's build would begin anew
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target $target --target-dir target/server -p jiyu-serverside ${1:+--bin "$1"}
mkdir -p dist/server
for one in ${1:-jiyu-stealth jiyu-vmess-ws jiyu-vmess-grpc jiyu-mhr}; do
  install -m755 "target/server/$target/release/$one" dist/server/
  ! ldd "dist/server/$one" 2>/dev/null | grep -q '=>' || { echo "$one is not static" >&2; exit 1; }
done
install -m644 jiyu_serverside/INSTALL.md jiyu_serverside/worker.js dist/server/
(cd dist/server && sha256sum jiyu-* >SHA256SUMS)
ls -l dist/server
