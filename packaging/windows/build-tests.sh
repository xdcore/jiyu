#!/bin/bash
# build-tests.sh: what test.ps1 runs on a real Windows, into target/windows-tests; quick to build, not what is given to users
set -euo pipefail
cd "$(dirname "$0")/../.."
. packaging/windows/env.sh
packaging/windows/parts.sh
to=target/windows-tests
rm -rf "$to" && mkdir -p "$to"
# all in one, or cargo makes BoringSSL and OpenVPN anew for each
cargo build --target "$target" -p jiyu -p jiyu-service -p jiyu-net --lib --bins --tests --example probe --message-format=json-render-diagnostics >"$to/made"
cp "target/$target/debug/"{jiyu,jiyu-service}.exe "target/$target/debug/examples/probe.exe" build/windows/parts/*.{dll,sys} "$to/"
python3 -I - "$to" <<'P'
import json, shutil, sys
names = {"jiyu_net": "net", "jiyu-service": "service", "jiyu": "app"}
for made in map(json.loads, open(sys.argv[1] + "/made")):
    if made.get("executable") and made["profile"]["test"]:
        shutil.copy(made["executable"], f"{sys.argv[1]}/test-{names.pop(made['target']['name'])}.exe")
assert not names, f"no tests of {names}"
P
rm "$to/made"
alone "$to"/*.exe
ls -la "$to"
