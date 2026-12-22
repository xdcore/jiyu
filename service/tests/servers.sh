#!/bin/sh
# Builds the servers the tests run against into target/servers, those that are missing: sing-box as this project had it
# while it spoke every protocol (the outer repository's commit below), amneziawg-go, an SSH server that changes its keys
# often, and Xray. All of it is from git and Go's module cache: nothing is downloaded.
set -eu
cd "$(dirname "$0")/../.."
out="${1:-$PWD/target/servers}" sources="$PWD/service/tests/servers"
[ -x "$out/JiyuCli" ] && [ -x "$out/awg" ] && [ -x "$out/ssh" ] && [ -x "$out/xray" ] && exit
commit=7f3ef9d core=hiddify-app-main/hiddify-core list=hiddify-sing-box/protocol/psiphon/builtin_server_list
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git -C .. archive "$commit" "$core" | tar x -C "$work"
cp "../$core/$list" "$work/$core/$list"
mkdir -p "$out"
cd "$work/$core"
export GOPROXY=off GOFLAGS="-p=6 -mod=mod"
for one in awg ssh; do
  mkdir "cmd-$one"
  cp "$sources/$one.go" "cmd-$one/main.go"
  [ -x "$out/$one" ] || go build -trimpath -ldflags="-s -w" -o "$out/$one" "./cmd-$one"
done
[ -x "$out/xray" ] || go build -trimpath -ldflags="-s -w" -o "$out/xray" github.com/xtls/xray-core/main
[ -x "$out/JiyuCli" ] || make linux-amd64 NAIVE=0 SERVICE_TITLE=Jiyu SERVICE_PORT=18030 BINDIR="$out"
