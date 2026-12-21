#!/bin/bash
# Builds the binary files of a published release: the Arch Linux package,
# an archive of the program for other distributions, and their checksums.
#
#     packaging/binaries.sh [--plain] URL [DIRECTORY] [VERSION]
#
#   URL        the public git repository, as for packaging/aur.sh
#   DIRECTORY  where to write; default: packaging/binaries (not tracked)
#   VERSION    the release; default: the version of the checked-out Cargo.toml
#   --plain    for a disposable build environment (packaging/ci.sh), which
#              has nothing to hide: build without the sandbox
#
# The release is the tag v<version>, built from the public repository with
# the toolchain of this machine and with the package definition of the tag
# itself, so that an earlier release is built as it was. What the package
# would say about this machine is kept out of it: makepkg records the build
# directory and every installed package in .BUILDINFO, so the build runs
# under a fixed path and without sight of the package database (bubblewrap).
# Published releases are built by .github/workflows/release.yml, which also
# signs them; this script alone gives the same files unsigned.
set -euo pipefail
plain=
[[ ${1:-} != --plain ]] || { plain=1; shift; }
[[ $# -ge 1 ]] || { sed -n '2,11s/^# \{0,1\}//p' "$0" >&2; exit 2; }
here=$(dirname "$(realpath "$0")")
url=$1
out=$(realpath -m "${2:-$here/binaries}")
version=${3:-$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$here/../Cargo.toml")}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a version: $version" >&2; exit 2; }
arch=$(uname -m)
[[ ! -e $out ]] || { echo "$out exists already" >&2; exit 1; }
mkdir -p "$out/build"

git clone --quiet --depth 1 --branch "v$version" "$url" "$out/tag"
"$out/tag/packaging/aur.sh" "$url" "tag=v$version" "$out/build"
export PACKAGER='xlat464 release build'
if [[ -n $plain ]]; then
    (cd "$out/build" && makepkg -d -f)
else
    (cd "$out/build" && bwrap --dev-bind / / --tmpfs /srv --bind "$out/build" /srv/xlat464 \
        --tmpfs /var/lib/pacman/local --chdir /srv/xlat464 makepkg -d -f)
fi
package=xlat464-$version-1-$arch.pkg.tar.zst
mv "$out/build/$package" "$out/"

# For other distributions: the program as the package has it, and the
# files of the repository a manual installation uses.
source=$out/build/src/xlat464
name=xlat464-$version-$arch-linux-gnu
mkdir "$out/$name"
bsdtar -xOf "$out/$package" usr/bin/xlat464 >"$out/$name/xlat464"
chmod 0755 "$out/$name/xlat464"
cp "$source"/dist/*.service "$source"/dist/*.example.toml "$source"/{README.md,LICENSE} "$out/$name/"
# The first release had no changelog.
[[ ! -e $source/CHANGELOG.md ]] || cp "$source/CHANGELOG.md" "$out/$name/"
# The same archive from the same files, whoever builds it and when.
# (The date is the tag's commit, read from makepkg's copy of the repository.)
date=$(git -C "$out/build/xlat464" log -1 --format=%cI "v$version")
tar --create --directory "$out" --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="$date" "$name" | gzip -9 -n >"$out/$name.tar.gz"

(cd "$out" && sha256sum "$package" "$name.tar.gz" >SHA256SUMS && cat SHA256SUMS)
if [[ -z $plain ]] && bsdtar -xOf "$out/$package" .BUILDINFO | grep -q -e '^installed' -e "$HOME"; then
    echo "the package describes this machine" >&2
    exit 1
fi
rm -rf "$out/build" "$out/tag" "$out/$name"
