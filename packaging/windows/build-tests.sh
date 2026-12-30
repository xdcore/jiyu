#!/bin/bash
# build-tests.sh: what test.ps1 runs on a real Windows, into target/windows-tests; quick to build, not what is given to users
set -euo pipefail
cd "$(dirname "$0")/../.."
. packaging/windows/env.sh
packaging/windows/parts.sh
to=target/windows-tests
rm -rf "$to" && mkdir -p "$to"
cargo build --target "$target" -p jiyu -p jiyu-service --bins --example probe
cp "target/$target/debug/"{jiyu,jiyu-service}.exe "target/$target/debug/examples/probe.exe" build/windows/parts/*.{dll,sys} "$to/"
tests() { # name, what cargo is told: the one test program it makes
  local made
  made=$(cargo test --no-run --target "$target" "${@:2}" --message-format=json-render-diagnostics |
    python3 -I -c 'import json, sys; print(*(m["executable"] for m in map(json.loads, sys.stdin) if m.get("executable") and m["profile"]["test"]))')
  cp "$made" "$to/test-$1.exe"
}
tests net -p jiyu-net --lib
tests service -p jiyu-service --bin jiyu-service
tests app -p jiyu --bin jiyu
alone "$to"/*.exe
ls -la "$to"
