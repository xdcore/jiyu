#!/bin/bash
# Builds dist/Jiyu-<version>-setup.exe on Linux: the app, its VPN service, the drivers and the installer (packaging/windows/jiyu.nsi), which
# asks for an administrator once and then nobody does: the service starts with Windows
set -eu
cd "$(dirname "$0")/.."
. packaging/windows/env.sh

# SlipNet's key for its slipnet-enc:// links (net/src/tunnel_links.rs), kept out of git
SLIPNET_KEY=$(sed -n 's/^slip-enc-key="\{0,1\}\([0-9a-fA-F]\{64\}\)"\{0,1\}[[:space:]]*$/\1/p' .env 2>/dev/null || true)
[ -n "$SLIPNET_KEY" ] && export SLIPNET_KEY || echo "No slip-enc-key in .env: this build asks for the key of slipnet-enc:// links" >&2

version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
packaging/windows/parts.sh
cargo build --release --target "$target" -p jiyu -p jiyu-service
files=target/windows-setup
rm -rf "$files" && mkdir -p "$files" dist
cp "target/$target/release/jiyu.exe" "target/$target/release/jiyu-service.exe" build/windows/parts/*.{dll,sys,txt} "$files/"
alone "$files/jiyu.exe" "$files/jiyu-service.exe"
makensis -V2 -NOCD "-DVERSION=$version" "-DFILES=$files" "-DOUT=dist/Jiyu-$version-setup.exe" packaging/windows/jiyu.nsi
echo "dist/Jiyu-$version-setup.exe"
