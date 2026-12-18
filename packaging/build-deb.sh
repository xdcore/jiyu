#!/bin/sh
# Builds dist/jiyu_<version>_amd64.deb: the release binary, its menu entry and icon, its own core
# (/opt/jiyu) and its own VPN service, JiyuAdminBG on port 18030 (service/, Rust; it starts the core's
# engine as a module at a connect), beside Hiddify's.
# Install: sudo apt install ./dist/jiyu_<version>_amd64.deb (apt's password installs the service;
# without systemd then, Jiyu asks for it at the first connect)
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"

# Cargo takes three numbers: its 0.9.7-1 is 0.9.7.1
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1 | tr - .)
name="jiyu_${version}_amd64"
root="target/deb/$name"

cargo build --release -p jiyu -p jiyu-service
# the core, named for Jiyu: its service, port, data folder and kill switch are Jiyu's (hcore/serviceid)
make -C ../hiddify-app-main/hiddify-core linux-amd64 SERVICE_TITLE=Jiyu SERVICE_PORT=18030 BINDIR="$PWD/target/core"

rm -rf "$root"
install -Dm755 target/release/jiyu "$root/usr/bin/jiyu"
install -Dm644 packaging/jiyu.desktop "$root/usr/share/applications/jiyu.desktop"
install -Dm644 assets/icon.png "$root/usr/share/icons/hicolor/256x256/apps/jiyu.png"
install -Dm755 target/release/jiyu-service "$root/opt/jiyu/jiyu-service"
install -Dm755 target/core/JiyuCli "$root/opt/jiyu/JiyuCli"
install -Dm644 target/core/lib/jiyu-core.so "$root/opt/jiyu/lib/jiyu-core.so"

# the shared libraries the binary and the core link, as packages (dpkg-shlibdeps wants a debian/control beside it)
work="target/deb/shlibdeps"
rm -rf "$work" && mkdir -p "$work/debian"
printf 'Source: jiyu\n\nPackage: jiyu\nArchitecture: amd64\n' >"$work/debian/control"
libs=$(cd "$work" && dpkg-shlibdeps -O -e"../../../$root/usr/bin/jiyu" -e"../../../$root/opt/jiyu/jiyu-service" -e"../../../$root/opt/jiyu/lib/jiyu-core.so" 2>/dev/null | sed -n 's/^shlibs:Depends=//p')

# what winit opens at run time (dlopen), which dpkg-shlibdeps cannot see: Wayland, X11 and the keyboard's
windowing="libwayland-client0, libxkbcommon0, libxkbcommon-x11-0, libx11-6, libx11-xcb1, libxcursor1, libxi6"

mkdir -p "$root/DEBIAN"
cat >"$root/DEBIAN/control" <<EOF
Package: jiyu
Version: $version
Architecture: amd64
Maintainer: Jiyu personal build <noreply@localhost>
Depends: ${libs:+$libs, }$windowing, pkexec | policykit-1
Recommends: xdg-utils, nftables, libwebkit2gtk-4.1-0
Installed-Size: $(du -sk "$root/usr" "$root/opt" | awk '{s += $1} END {print s}')
Section: net
Priority: optional
Description: Proxy and VPN client
 Jiyu, the Rust UI replacing Hiddify's Flutter one, screen by screen. It brings its own core and
 VPN service (JiyuAdminBG, in Rust), beside Hiddify's.
EOF

# the VPN service, installed as root by the package as Hiddify's is (its linux/packaging/vpn-service.sh),
# so connecting asks for no password: systemd starts it at a connect, and it stops when idle. Its
# control secret belongs to the user who installs (sudo, pkexec), or to the one it belonged to.
service='jiyu_vpn_service() {
  [ -d /run/systemd/system ] || return 0
  if [ "$1" = install ]; then
    owner="${SUDO_USER:-}"
    [ "$owner" = root ] && owner=
    [ -z "$owner" ] && [ -n "${PKEXEC_UID:-}" ] && [ "$PKEXEC_UID" != 0 ] && owner="$PKEXEC_UID"
    [ -z "$owner" ] && owner="$(stat -c %u /var/lib/jiyu-admin-bgservice/control.secret 2>/dev/null || true)"
    set -- install "$owner"
  fi
  /opt/jiyu/jiyu-service "$@" >/dev/null 2>&1 ||
    echo "Jiyu: the VPN service could not be ${1}ed; Jiyu does it at the first connect" >&2
}'
# dpkg runs postinst configure on every install and upgrade, prerm remove only on a removal
printf '#!/bin/sh\nset -e\n%s\n[ "$1" = configure ] && jiyu_vpn_service install\nexit 0\n' "$service" >"$root/DEBIAN/postinst"
printf '#!/bin/sh\nset -e\n%s\n[ "$1" = remove ] && jiyu_vpn_service uninstall\nexit 0\n' "$service" >"$root/DEBIAN/prerm"
printf '#!/bin/sh\nset -e\n[ "$1" = purge ] && rm -rf /var/lib/jiyu-admin-bgservice\nexit 0\n' >"$root/DEBIAN/postrm"
chmod 755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm" "$root/DEBIAN/postrm"
chmod -R go-w "$root" # the build user's umask may leave /opt and /usr group-writable

mkdir -p dist
dpkg-deb --root-owner-group -Zxz --build "$root" "dist/$name.deb"
echo "dist/$name.deb"
