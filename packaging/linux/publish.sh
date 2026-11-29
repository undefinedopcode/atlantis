#!/usr/bin/env bash
# Replaces the assets of the GitHub release TAG with the files in DIR,
# making the release if there's none (GH_TOKEN, GH_REPO and GITHUB_SHA from
# the workflow). Packages go up first, then the indexes that name them; then
# what's no longer in DIR goes. Releases made here are never "latest".
#
#   packaging/linux/publish.sh TAG DIR TITLE
set -euo pipefail
tag=${1:?usage: publish.sh TAG DIR TITLE}
dir=${2:?usage: publish.sh TAG DIR TITLE}
title=${3:?usage: publish.sh TAG DIR TITLE}
gh release view "$tag" >/dev/null 2>&1 || gh release create "$tag" --target "$GITHUB_SHA" --latest=false \
  --title "$title" --notes "A package repository, rebuilt from main. See packaging/README.md."
shopt -s nullglob
pkgs=("$dir"/*.deb "$dir"/*.rpm)
(( ${#pkgs[@]} )) && gh release upload "$tag" "${pkgs[@]}" --clobber
gh release upload "$tag" "$dir"/* --clobber
new=$(cd "$dir" && ls)
gh release view "$tag" --json assets --jq '.assets[].name' | while read -r a; do
  grep -qxF "$a" <<<"$new" || gh release delete-asset "$tag" "$a" --yes
done
