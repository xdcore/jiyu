#!/bin/sh
# Builds Xray into target/xray, the server Trojan is tested against: from the module cache, which has it for the
# core (its go.mod), so nothing is downloaded.
set -eu
cd "$(dirname "$0")/../.."
out="$PWD/target"
[ -x "$out/xray" ] && exit
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd ../hiddify-app-main/hiddify-core
cp go.mod go.sum "$work"
GOPROXY=off GOFLAGS="-p=6 -mod=mod" go build -modfile="$work/go.mod" -trimpath -ldflags="-s -w" -o "$out/xray" github.com/xtls/xray-core/main
