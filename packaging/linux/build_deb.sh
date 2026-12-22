#!/usr/bin/env bash
# Build a Debian/Ubuntu package (.deb) from the PyInstaller folder.
#
#   packaging/linux/build_deb.sh <version> [dist_dir] [output.deb]
#
# Layout of the package:
#   /opt/asgard/                     the PyInstaller folder (program, Qt, guide PDF)
#   /usr/bin/asgard                  link to /opt/asgard/asgard
#   /usr/share/applications/asgard.desktop
#   /usr/share/icons/hicolor/256x256/apps/asgard.png
#   /usr/share/doc/asgard/           copyright and the user guide
# Install with:  sudo apt install ./asgard-linux-amd64.deb
set -euo pipefail

version="${1:?usage: build_deb.sh <version> [dist_dir] [output.deb]}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
dist="${2:-$repo/packaging/dist/asgard}"
output="${3:-$repo/asgard-linux-amd64.deb}"

[ -x "$dist/asgard" ] || { echo "no PyInstaller build in $dist" >&2; exit 1; }

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT

install -d "$root/DEBIAN" "$root/opt" "$root/usr/bin" "$root/usr/share/applications" \
  "$root/usr/share/icons/hicolor/256x256/apps" "$root/usr/share/doc/asgard"
cp -a "$dist" "$root/opt/asgard"
ln -s /opt/asgard/asgard "$root/usr/bin/asgard"
install -m 0644 "$here/asgard.desktop" "$root/usr/share/applications/asgard.desktop"
install -m 0644 "$repo/src/asgard/resources/branding/icon.png" \
  "$root/usr/share/icons/hicolor/256x256/apps/asgard.png"
install -m 0644 "$repo/LICENSE" "$root/usr/share/doc/asgard/copyright"
install -m 0644 "$repo/NOTICE.md" "$root/usr/share/doc/asgard/NOTICE.md"
if [ -f "$dist/Asgard-Kullanim-Kilavuzu.pdf" ]; then
  ln -s /opt/asgard/Asgard-Kullanim-Kilavuzu.pdf \
    "$root/usr/share/doc/asgard/Asgard-Kullanim-Kilavuzu.pdf"
fi

# Files must not be writable by others; directories 755, files keep their x bit.
chmod -R u+rwX,go+rX,go-w "$root/opt" "$root/usr"

size_kb="$(du -sk --exclude=DEBIAN "$root" | cut -f1)"
# Qt and Python ship inside /opt/asgard; these are the system libraries they need.
sed -e "s/@VERSION@/$version/" -e "s/@SIZE@/$size_kb/" "$here/control.in" > "$root/DEBIAN/control"
install -m 0755 "$here/postinst" "$root/DEBIAN/postinst"
install -m 0755 "$here/postrm" "$root/DEBIAN/postrm"

dpkg-deb --root-owner-group -Zxz --build "$root" "$output"
dpkg-deb --info "$output"
echo "built $output"
