#!/bin/bash
# Builds the binary files of a release in a fresh Arch Linux container, as
# root: what .github/workflows/release.yml runs, and what tests it locally.
#
#     podman run --rm -v "$PWD":/work:ro -v OUT:/out docker.io/library/archlinux:base-devel \
#         /work/packaging/ci.sh URL /out [VERSION]
#
# It installs the build tools from the distribution and the pinned Rust
# toolchain with rustup, then runs packaging/binaries.sh as an unprivileged
# user (makepkg refuses to run as root).
set -euo pipefail
[[ $# -ge 2 ]] || { sed -n '2,6s/^# \{0,1\}//p' "$0" >&2; exit 2; }
repository=$(dirname "$(dirname "$(realpath "$0")")")
url=$1
out=$2
version=${3:-}

pacman -Syu --noconfirm --needed base-devel git rustup bpf-linker llvm python libarchive
id build >/dev/null 2>&1 || useradd --create-home build
# The checkout belongs to another user.
git config --system --add safe.directory '*'
work=/srv/xlat464-release
install -d -o build "$work"
runuser -u build -- bash -euc '
    cd "$1"
    rustup toolchain install        # the one of rust-toolchain.toml
    packaging/binaries.sh --plain "$2" "$3/binaries" $4
' ci "$repository" "$url" "$work" "$version"
cp "$work"/binaries/* "$out/"
