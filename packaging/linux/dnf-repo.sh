#!/usr/bin/env bash
# Makes a dnf repository of DIR/PKGS/*.rpm: its metadata in DIR/repodata,
# with GPG_KEY set (a key id in gpg's keyring) repomd.xml signed
# (repomd.xml.asc) for repo_gpgcheck.
#
# dnf asks for BASEURL/repodata/repomd.xml, and a GitHub release's assets
# can't be in folders. So on GitHub the base is the releases' download
# address, …/releases/download/, the release "repodata" holds the metadata
# and the release PKGS (rpm-x86_64, say) the packages, which the metadata
# names as PKGS/NAME.rpm.
#
#   packaging/linux/dnf-repo.sh DIR PKGS
set -euo pipefail
dir=${1:?usage: dnf-repo.sh DIR PKGS}
pkgs=${2:?usage: dnf-repo.sh DIR PKGS}
cd "$dir"
compgen -G "$pkgs/*.rpm" >/dev/null || { echo "no .rpm in $dir/$pkgs" >&2; exit 1; }
rm -rf repodata
# gzip, which every dnf reads; no database files, which dnf doesn't.
createrepo_c --general-compress-type=gz --no-database .
if [[ -n ${GPG_KEY:-} ]]; then
  gpg --batch --yes --local-user "$GPG_KEY" --detach-sign --armor repodata/repomd.xml
fi
ls -l repodata "$pkgs"
