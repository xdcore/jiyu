#!/bin/bash
# build-tests.sh: what test.ps1 runs on a real Windows, into target/windows-tests; quick to build, not what is given to users
set -eu
cd "$(dirname "$0")/../.."
. packaging/windows/env.sh
packaging/windows/parts.sh
cargo build --target "$target" -p jiyu -p jiyu-service --bins --example probe
to=target/windows-tests
rm -rf "$to" && mkdir -p "$to"
cargo test --no-run --target "$target" -p jiyu-net --lib -p jiyu-service -p jiyu --bins --message-format=json 2>/dev/null |
  python3 -I -c '
import json, shutil, sys
names = {"jiyu_net": "net", "jiyu-service": "service", "jiyu": "app"}
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("executable") and m["profile"]["test"]:
        shutil.copy(m["executable"], f"{sys.argv[1]}/test-{names[m["target"]["name"]]}.exe")
' "$to"
cp "target/$target/debug/"{jiyu,jiyu-service}.exe "target/$target/debug/examples/probe.exe" build/windows/parts/*.{dll,sys} "$to/"
ls -la "$to"
