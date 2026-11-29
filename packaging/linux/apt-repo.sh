#!/usr/bin/env bash
# Makes DIR, which holds .deb files, a flat apt repository: Packages,
# Packages.gz and Release, and with GPG_KEY set (a key id in gpg's keyring)
# InRelease and Release.gpg signed with it. A flat repository needs no
# folders, so a GitHub release's assets can be one:
#
#   deb [signed-by=KEYRING] https://github.com/OWNER/REPO/releases/download/TAG ./
#
#   packaging/linux/apt-repo.sh DIR LABEL
set -euo pipefail
dir=${1:?usage: apt-repo.sh DIR LABEL}
label=${2:?usage: apt-repo.sh DIR LABEL}
cd "$dir"
compgen -G '*.deb' >/dev/null || { echo "no .deb in $dir" >&2; exit 1; }
rm -f Packages Packages.gz Release InRelease Release.gpg
apt-ftparchive packages . > Packages
gzip -9nkf Packages
apt-ftparchive \
  -o APT::FTPArchive::Release::Origin=undefinedopcode \
  -o APT::FTPArchive::Release::Label="$label" \
  -o APT::FTPArchive::Release::Architectures="$(dpkg --print-architecture)" \
  release . > ../Release.$$
mv ../Release.$$ Release
if [[ -n ${GPG_KEY:-} ]]; then
  gpg --batch --yes --local-user "$GPG_KEY" --clearsign --output InRelease Release
  gpg --batch --yes --local-user "$GPG_KEY" --detach-sign --armor --output Release.gpg Release
fi
ls -l
