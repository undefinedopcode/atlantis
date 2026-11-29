#!/usr/bin/env bash
# Packages an atlantis binary (built by scripts/build.sh) as an .rpm in
# OUTDIR/rpm-ARCH and makes OUTDIR a dnf repository
# (packaging/linux/dnf-repo.sh): with GPG_KEY set the package and
# repomd.xml are signed with it.
#
#   packaging/rpm/build.sh BINARY OUTDIR
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
bin=$(realpath "${1:?usage: build.sh BINARY OUTDIR}")
out=$(mkdir -p "${2:?usage: build.sh BINARY OUTDIR}" && cd -- "$2" && pwd)
pkgs=rpm-$(uname -m)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

rpmbuild -bb "$here/atlantis.spec" \
  --define "_topdir $work" \
  --define "atl_binary $bin" \
  --define "atl_root $root" \
  --define "atl_version $("$root/packaging/linux/version.sh")"
mkdir -p "$out/$pkgs"
rm -f "$out/$pkgs"/*.rpm
cp "$work"/RPMS/*/*.rpm "$out/$pkgs/"
if [[ -n ${GPG_KEY:-} ]]; then
  rpmsign --addsign --define "_gpg_name $GPG_KEY" "$out/$pkgs"/*.rpm
fi
"$root/packaging/linux/dnf-repo.sh" "$out" "$pkgs"
