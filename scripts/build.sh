#!/usr/bin/env bash
# Builds atlantis with libghostty-vt linked statically.
#
# libghostty-vt comes from a pinned Ghostty revision, the one the Go binding
# (go.mitchellh.com/libghostty in go.mod) pins, built with Zig 0.17.x (0.17.1
# or later) into .build/ghostty-<target>. A build there of the same revision
# (its REVISION file says which) is used as is, so Zig is needed only when the
# revision changes; one of another revision is replaced. A GHOSTTY_PREFIX you
# set is always used as is. The system libghostty-vt is never used: its
# headers rarely match the Go binding.
#
#   scripts/build.sh            build bin/atlantis for this machine
#   GOOS=windows scripts/build.sh   bin/atlantis.exe for Windows (x86-64),
#                               cross-compiled with Zig as the C compiler
#   scripts/build.sh env        print the environment for go build/test/vet
#   eval "$(scripts/build.sh env)"; go test ./...
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
revision=74d1983f27eb004ef442c8353bd703eba19c93b6
archive_sha=6e4c62593405c7fa53096c3ccba39b140cfe6d615ee59f01a7e09737da211fcd
# Ghostty's own check: the same major and minor, and at least this patch.
zig_minor=0.17
zig_patch=1
build_dir=${ATLANTIS_BUILD_DIR:-"$root/.build"}
target=$(go env GOOS)-$(go env GOARCH)
case "$target" in
  linux-amd64) zig_target=x86_64-linux-gnu ;;
  linux-arm64) zig_target=aarch64-linux-gnu ;;
  darwin-arm64) zig_target=aarch64-macos ;;
  darwin-amd64) zig_target=x86_64-macos ;;
  windows-amd64) zig_target=x86_64-windows-gnu ;;
  *) echo "Unsupported target: $target" >&2; exit 1 ;;
esac
# Zig names the static library for the target's toolchain.
lib_name=libghostty-vt.a
exe=atlantis
if [[ $target == windows-* ]]; then
  lib_name=ghostty-vt-static.lib
  exe=atlantis.exe
fi
mkdir -p "$build_dir"
if [[ -n ${GHOSTTY_PREFIX:-} ]]; then
  need_build=$([[ -f "$GHOSTTY_PREFIX/lib/$lib_name" ]] && echo no || echo yes)
else
  export GHOSTTY_PREFIX="$build_dir/ghostty-$target"
  # A build of another revision (or one from before REVISION was written)
  # doesn't match go.mod's binding: start again.
  if [[ -f "$GHOSTTY_PREFIX/lib/$lib_name" && $(cat "$GHOSTTY_PREFIX/REVISION" 2>/dev/null) == "$revision" ]]; then
    need_build=no
  else
    need_build=yes
    rm -rf "$GHOSTTY_PREFIX"
  fi
fi

if [[ $need_build == yes ]]; then
  zig=${ZIG:-zig}
  if [[ "$zig" != /* ]]; then zig=$(command -v "$zig"); fi
  zig_version=$("$zig" version)
  if [[ ${zig_version%.*} != "$zig_minor" || ! ${zig_version##*.} =~ ^[0-9]+$ || ${zig_version##*.} -lt $zig_patch ]]; then
    echo "Ghostty $revision needs Zig $zig_minor.$zig_patch or a later $zig_minor.x to build libghostty-vt (found $zig_version). Set ZIG to it." >&2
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
  echo "$revision" > "$GHOSTTY_PREFIX/REVISION"
fi

# The Go binding asks pkg-config for libghostty-vt; answer with the pinned
# static library.
export PKG_CONFIG="$build_dir/pkg-config-ghostty"
cat > "$PKG_CONFIG" <<'SH'
#!/bin/sh
for arg in "$@"; do
  case "$arg" in
    --cflags) printf '%s\n' "-I${GHOSTTY_PREFIX:?}/include"; exit 0 ;;
    --libs) printf '%s\n' "${GHOSTTY_PREFIX:?}/lib/${GHOSTTY_LIB:?}"; exit 0 ;;
    --modversion) echo 0.1.0-dev; exit 0 ;;
  esac
done
exit 0
SH
chmod +x "$PKG_CONFIG"
export CGO_ENABLED=1 GHOSTTY_LIB="$lib_name"
# Windows from elsewhere: Zig's C compiler for the target (cgo needs one).
if [[ $target == windows-* && $(uname -s) != MINGW* && $(uname -s) != MSYS* && -z ${CC:-} ]]; then
  zig=${ZIG:-zig}
  export CC="$zig cc -target $zig_target"
fi

if [[ ${1:-} == env ]]; then
  printf 'export GHOSTTY_PREFIX=%q GHOSTTY_LIB=%q PKG_CONFIG=%q CGO_ENABLED=1\n' "$GHOSTTY_PREFIX" "$lib_name" "$PKG_CONFIG"
  [[ -n ${CC:-} ]] && printf 'export CC=%q\n' "$CC"
  exit 0
fi
mkdir -p "$root/bin"
go build -trimpath -o "$root/bin/$exe" ./cmd/atlantis
echo "$root/bin/$exe"
