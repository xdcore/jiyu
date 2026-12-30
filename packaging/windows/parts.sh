#!/bin/bash
# parts.sh: what Jiyu for Windows has that is not ours, each of one version and with the hash it had on 2026-12-30, into build/windows/parts:
# Wintun (the TUN), WinDivert (the spoof's packets; both drivers are signed by their makers) and the loader of WebView2 (Proton's CAPTCHA)
set -eu
cd "$(dirname "$0")/../.."
to=build/windows/parts
[ -f "$to/done" ] && exit 0
work=$(mktemp -d) && trap 'rm -rf "$work"' EXIT
rm -rf "$to" && mkdir -p "$to"
get() { # name, address, hash
  curl -fsSL --retry 3 -o "$work/$1.zip" "$2"
  echo "$3  $work/$1.zip" | sha256sum -c --quiet
  mkdir "$work/$1" && python3 -I -m zipfile -e "$work/$1.zip" "$work/$1"
}
get wintun https://www.wintun.net/builds/wintun-0.14.1.zip 07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
get windivert https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip 63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15
get webview2 https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/1.0.3967.48/microsoft.web.webview2.1.0.3967.48.nupkg c66357ac7f324ec9bcafe5241706a023b4122d8c22300c31de4b0eb220db689e
cp "$work/wintun/wintun/bin/amd64/wintun.dll" "$to/"
cp "$work/wintun/wintun/LICENSE.txt" "$to/LICENSE-wintun.txt"
cp "$work"/windivert/WinDivert-2.2.2-A/x64/{WinDivert.dll,WinDivert64.sys} "$to/"
cp "$work/windivert/WinDivert-2.2.2-A/LICENSE" "$to/LICENSE-WinDivert.txt"
cp "$work/webview2/build/native/x64/WebView2Loader.dll" "$to/"
cp "$work/webview2/LICENSE.txt" "$to/LICENSE-WebView2.txt"
touch "$to/done"
