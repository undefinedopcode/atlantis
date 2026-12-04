#!/usr/bin/env bash
# Packages an atlantis binary (built by scripts/build.sh) as a .deb in OUTDIR
# and makes OUTDIR a flat apt repository (packaging/linux/apt-repo.sh),
# signed with GPG_KEY if it's set. atlantis needs only the C library, so
# one package does for any Debian or Ubuntu with a glibc as new as the one
# it was built against (dpkg-shlibdeps says which).
#
#   packaging/deb/build.sh BINARY OUTDIR
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
bin=$(realpath "${1:?usage: build.sh BINARY OUTDIR}")
out=$(mkdir -p "${2:?usage: build.sh BINARY OUTDIR}" && cd -- "$2" && pwd)
version=$("$root/packaging/linux/version.sh")
arch=$(dpkg --print-architecture)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pkg=$work/debian/atlantis   # where dpkg-shlibdeps expects it

install -Dm755 "$bin" "$pkg/usr/bin/atlantis"
strip "$pkg/usr/bin/atlantis"
ln -s atlantis "$pkg/usr/bin/atlantis-open"   # $BROWSER in atlantis's terminals
install -Dm644 "$root/LICENSE" "$pkg/usr/share/doc/atlantis/copyright"

mkdir -p "$work/debian" "$pkg/DEBIAN"   # shlibdeps finds the root by DEBIAN
printf 'Source: atlantis\n\nPackage: atlantis\nArchitecture: any\n' > "$work/debian/control"
shlibs=$(cd "$work" && dpkg-shlibdeps -O -e "debian/atlantis/usr/bin/atlantis" | sed -n 's/^shlibs:Depends=//p')

cat > "$pkg/DEBIAN/control" <<CONTROL
Package: atlantis
Version: $version
Architecture: $arch
Maintainer: undefinedopcode <undefinedopcode@users.noreply.github.com>
Installed-Size: $(du -sk --exclude=DEBIAN "$pkg" | cut -f1)
Depends: $shlibs
Suggests: tmux, tailscale
Section: admin
Priority: optional
Homepage: https://github.com/undefinedopcode/atlantis
Description: Rex-compatible terminal session server
 atlantis keeps terminal sessions running on a machine, to be attached
 from Rex clients (Rex, PuddleJumper) and its own command line: sessions
 outlive the clients that show them.
CONTROL
dpkg-deb --root-owner-group -Zxz --build "$pkg" "$out/atlantis_${version}_${arch}.deb"
"$root/packaging/linux/apt-repo.sh" "$out" atlantis
