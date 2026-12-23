#!/bin/sh
# Builds the servers the tests run against into target/servers, those that are missing: sing-box as this project had it
# while it spoke every protocol (the outer repository's commit below), amneziawg-go, an SSH server that changes its keys
# often, Xray, Psiphon's own server and a CDN before it. All of it is from git and Go's module cache: nothing is downloaded.
set -eu
cd "$(dirname "$0")/../.."
out="${1:-$PWD/target/servers}" sources="$PWD/service/tests/servers"
for one in JiyuCli awg ssh xray psiphond cdn; do [ -x "$out/$one" ] || missing=1; done
[ "${missing:-}" ] || exit 0
commit=7f3ef9d core=hiddify-app-main/hiddify-core list=hiddify-sing-box/protocol/psiphon/builtin_server_list
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git -C .. archive "$commit" "$core" | tar x -C "$work"
cp net/src/psiphon/server_list "$work/$core/$list"
mkdir -p "$out"
cd "$work/$core"
export GOPROXY=off GOFLAGS="-p=6 -mod=mod"
for one in awg ssh; do
  mkdir "cmd-$one"
  cp "$sources/$one.go" "cmd-$one/main.go"
  [ -x "$out/$one" ] || go build -trimpath -ldflags="-s -w" -o "$out/$one" "./cmd-$one"
done
[ -x "$out/xray" ] || go build -trimpath -ldflags="-s -w" -o "$out/xray" github.com/xtls/xray-core/main
cd hiddify-sing-box
for one in psiphond cdn; do
  mkdir "cmd/$one"
  cp "$sources/$one.go" "cmd/$one/main.go"
done
# a dependency of psiphond's from before modules had all of theirs in go.mod
nfqueue="$(go env GOMODCACHE)/github.com/florianl/go-nfqueue@v1.1.1-0.20200829120558-a2f196e98ab0"
cp -r "$nfqueue" nfqueue && chmod -R u+w nfqueue
printf 'module github.com/florianl/go-nfqueue\n\ngo 1.17\n\nrequire (\n\tgithub.com/mdlayher/netlink v1.11.2\n\tgolang.org/x/sys v0.49.0\n)\n' >nfqueue/go.mod
cp go.mod go.mod.before
go mod edit -replace github.com/florianl/go-nfqueue=./nfqueue
for one in psiphond cdn; do [ -x "$out/$one" ] || go build -trimpath -ldflags="-s -w -checklinkname=0" -o "$out/$one" "./cmd/$one"; done
mv go.mod.before go.mod
cd ..
[ -x "$out/JiyuCli" ] || make linux-amd64 NAIVE=0 SERVICE_TITLE=Jiyu SERVICE_PORT=18030 BINDIR="$out"
