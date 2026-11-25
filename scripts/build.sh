#!/usr/bin/env bash
# Builds atlantis with libghostty-vt linked statically.
#
# libghostty-vt comes from a pinned Ghostty revision, built with Zig 0.16.0
# into .build/ghostty-<target>. An existing build there (or GHOSTTY_PREFIX) is
# used as is, so Zig is needed only the first time. The system libghostty-vt is
# never used: its headers rarely match the Go binding.
#
#   scripts/build.sh            build bin/atlantis for this machine
#   scripts/build.sh env        print the environment for go build/test/vet
#   eval "$(scripts/build.sh env)"; go test ./...
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
revision=34f39002c6e3974b54e6a6d400bd83777c5ea558
archive_sha=932fede7be27fbd0bfdffbe7b42c25fea8c249ed1b52d92b50c1e599ffd41aec
build_dir=${ATLANTIS_BUILD_DIR:-"$root/.build"}
target=$(go env GOOS)-$(go env GOARCH)
case "$target" in
  linux-amd64) zig_target=x86_64-linux-gnu ;;
  linux-arm64) zig_target=aarch64-linux-gnu ;;
  darwin-arm64) zig_target=aarch64-macos ;;
  darwin-amd64) zig_target=x86_64-macos ;;
  *) echo "Unsupported target: $target" >&2; exit 1 ;;
esac
export GHOSTTY_PREFIX=${GHOSTTY_PREFIX:-"$build_dir/ghostty-$target"}
mkdir -p "$build_dir"

if [[ ! -f "$GHOSTTY_PREFIX/lib/libghostty-vt.a" ]]; then
  zig=${ZIG:-zig}
  if [[ "$zig" != /* ]]; then zig=$(command -v "$zig"); fi
  if [[ $("$zig" version) != 0.16.0 ]]; then
    echo "Ghostty $revision needs Zig 0.16.0 to build libghostty-vt. Set ZIG to it." >&2
    exit 1
  fi
  archive="$build_dir/ghostty-$revision.tar.gz"
  if [[ ! -f "$archive" ]]; then
    curl --fail --location --retry 3 "https://codeload.github.com/ghostty-org/ghostty/tar.gz/$revision" -o "$archive.part"
    mv "$archive.part" "$archive"
  fi
  if command -v sha256sum >/dev/null; then sum=$(sha256sum "$archive"); else sum=$(shasum -a 256 "$archive"); fi
  if [[ "${sum%% *}" != "$archive_sha" ]]; then
    echo "Ghostty archive checksum mismatch: $archive" >&2
    exit 1
  fi
  source_dir="$build_dir/ghostty-$revision"
  [[ -d "$source_dir" ]] || tar -xzf "$archive" -C "$build_dir"
  (cd "$source_dir" && "$zig" build -Demit-lib-vt=true -Demit-xcframework=false \
    -Doptimize=ReleaseFast -Dtarget="$zig_target" --prefix "$GHOSTTY_PREFIX" \
    --cache-dir "$build_dir/zig-cache-$target" -j"${JOBS:-4}")
fi

# The Go binding asks pkg-config for libghostty-vt; answer with the pinned
# static library.
export PKG_CONFIG="$build_dir/pkg-config-ghostty"
cat > "$PKG_CONFIG" <<'SH'
#!/bin/sh
for arg in "$@"; do
  case "$arg" in
    --cflags) printf '%s\n' "-I${GHOSTTY_PREFIX:?}/include"; exit 0 ;;
    --libs) printf '%s\n' "${GHOSTTY_PREFIX:?}/lib/libghostty-vt.a"; exit 0 ;;
    --modversion) echo 0.1.0-dev; exit 0 ;;
  esac
done
exit 0
SH
chmod +x "$PKG_CONFIG"
export CGO_ENABLED=1

if [[ ${1:-} == env ]]; then
  printf 'export GHOSTTY_PREFIX=%q PKG_CONFIG=%q CGO_ENABLED=1\n' "$GHOSTTY_PREFIX" "$PKG_CONFIG"
  exit 0
fi
mkdir -p "$root/bin"
go build -trimpath -o "$root/bin/atlantis" ./cmd/atlantis
echo "$root/bin/atlantis"
