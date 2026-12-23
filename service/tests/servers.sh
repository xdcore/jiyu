#!/bin/sh
# Puts the servers the tests run against into target/servers, where any is missing: sing-box as this project had it while it
# spoke every protocol, amneziawg-go, Xray, Psiphon's own, the DNS tunnels', Tor and what its bridges run (lyrebird, WebTunnel,
# meek, Conjure, Snowflake with its broker and volunteer); and from servers/*.go an SSH server that changes its keys often, a CDN,
# Conduit's broker and volunteer, Conjure's station and a WebRTC volunteer. Programs that are not Jiyu's: kept built, in the outer
# folder's build/ (not in git), as their sources are no longer here.
set -eu
cd "$(dirname "$0")/../.."
out="${1:-$PWD/target/servers}" kept="$PWD/../build/test-servers.tar.zst"
for one in JiyuCli awg ssh xray psiphond cdn conduit station volunteer tor lyrebird snowflake-broker; do [ -x "$out/$one" ] || missing=1; done
[ "${missing:-}" ] || exit 0
[ -f "$kept" ] || { echo "The tests' servers are missing, and so is $kept" >&2; exit 1; }
mkdir -p "$out"
tar -C "$out" --strip-components=1 --zstd -xf "$kept"
