#!/bin/sh
# Makes dist/jiyu-<version>-1-x86_64.pkg.tar.zst for Arch Linux out of the deb that build-deb.sh made: the same binaries.
# Install: sudo pacman -U jiyu-<version>-1-x86_64.pkg.tar.zst
# shortcut: no .MTREE, so `pacman -Qkk jiyu` has nothing to compare with; makepkg's bsdtar makes one where that is wanted
set -eu
cd "$(dirname "$0")/.."

version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1 | tr - .)
deb="dist/jiyu_${version}_amd64.deb"
[ -f "$deb" ] || { echo "No $deb: run packaging/build-deb.sh first" >&2; exit 1; }
name="jiyu-$version-1-x86_64"
root="target/arch/$name"

rm -rf "$root"
mkdir -p "$root"
dpkg-deb -x "$deb" "$root"

{
  cat <<INFO
pkgname = jiyu
pkgbase = jiyu
pkgver = $version-1
pkgdesc = Proxy and VPN client with its own VPN service (JiyuAdminBG)
builddate = $(stat -c %Y "$deb")
packager = XD and Claude <noreply@localhost>
size = $(du -sb "$root/usr" "$root/opt" | awk '{s += $1} END {print s}')
arch = x86_64
INFO
  # the deb's libraries by Arch's names; the binaries are linked with the glibc of the machine that built them
  glibc=$(dpkg-deb -f "$deb" Depends | sed -n 's/.*libc6 (>= \([0-9.]*\)).*/\1/p')
  for one in "glibc>=$glibc" libgcc libstdc++ fontconfig wayland libxkbcommon libxkbcommon-x11 libx11 libxcursor libxi polkit; do
    echo "depend = $one"
  done
  echo "optdepend = xdg-utils: opens links in the browser"
  echo "optdepend = nftables: the kill switch and faster TCP"
  echo "optdepend = webkit2gtk-4.1: Proton's CAPTCHA window"
} >"$root/.PKGINFO"

# the VPN service is set up as the deb does it, by the function of its postinst
{
  dpkg-deb --ctrl-tarfile "$deb" | tar -xO ./postinst | sed -n '/^jiyu_vpn_service() {$/,/^}$/p'
  printf 'post_install() {\n  jiyu_vpn_service install\n}\npost_upgrade() {\n  jiyu_vpn_service install\n}\npre_remove() {\n  jiyu_vpn_service uninstall\n}\n'
} >"$root/.INSTALL"
grep -q '^jiyu_vpn_service() {$' "$root/.INSTALL" || { echo "No jiyu_vpn_service in the deb's postinst" >&2; exit 1; }
chmod 644 "$root/.PKGINFO" "$root/.INSTALL"

tar -C "$root" --sort=name --owner=0 --group=0 --numeric-owner -cf - .PKGINFO .INSTALL opt usr | zstd -q -19 -T4 -f -o "dist/$name.pkg.tar.zst"
echo "dist/$name.pkg.tar.zst"
