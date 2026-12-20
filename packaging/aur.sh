#!/bin/bash
# Writes the package definition of a published release (PKGBUILD, .SRCINFO
# and the install script, as the AUR expects them) to a directory. It is
# packaging/arch/PKGBUILD with the source taken from a public repository.
#
#     packaging/aur.sh URL [REFERENCE] [DIRECTORY]
#
#   URL        the public git repository, e.g. https://example.org/xlat464.git
#   REFERENCE  what to build, in makepkg's notation; default: tag=v<version>
#   DIRECTORY  where to write; default: packaging/aur (not tracked)
set -euo pipefail
[[ $# -ge 1 ]] || { sed -n '2,10s/^# \{0,1\}//p' "$0" >&2; exit 2; }
here=$(dirname "$(realpath "$0")")
repository=$(git -C "$here" rev-parse --show-toplevel)
url=$1
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$repository/Cargo.toml")
reference=${2:-tag=v$version}
directory=${3:-$here/aur}
mkdir -p "$directory"

awk -v version="$version" -v url="$url" -v reference="$reference" '
    /^# Maintainer:/ { print; print ""; header = 1; next }
    header && /^pkgname=/ { header = 0 }
    header { next }
    /# >>> local: version and source/ {
        print "pkgver=" version
        print "url=\x27" url "\x27"
        print "source=(\"$pkgname::git+$url#" reference "\")"
        print "sha256sums=(\x27SKIP\x27)"
        skip = 1; next
    }
    /# >>> local/ { skip = 1; next }
    /# <<< local/ { skip = 0; next }
    !skip { print }
' "$here/arch/PKGBUILD" >"$directory/PKGBUILD"
if grep -q -e '_repository' -e 'local:' "$directory/PKGBUILD"; then
    echo "the derived PKGBUILD still refers to the local checkout" >&2
    exit 1
fi
cp "$here/arch/xlat464.install" "$directory/"
(cd "$directory" && makepkg --printsrcinfo >.SRCINFO)
echo "written to $directory: PKGBUILD, .SRCINFO, xlat464.install"
