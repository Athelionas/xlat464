#!/bin/bash
# Tests the Arch package in the VM: installs the package built in
# packaging/arch, checks its files and units, runs the end-to-end suite with
# the installed binary, and removes it.
#
#     (cd packaging/arch && makepkg -d -f) && harness/run.sh run /work/harness/guest/package.sh
set -uo pipefail
cd /work
failures=0
check() { if "$@"; then echo "  ok    $*"; else echo "  FAIL  $*"; failures=$((failures + 1)); fi; }

package=$(ls -t packaging/arch/xlat464-[0-9]*.pkg.tar.zst 2>/dev/null | head -1)
[[ -n $package ]] || { echo "no package in packaging/arch: build it first" >&2; exit 2; }
echo "== $package"
pacman -U --noconfirm "$package" >/tmp/package-install.log 2>&1 || { cat /tmp/package-install.log; exit 1; }

check test "$(command -v xlat464)" = /usr/bin/xlat464
check xlat464 --version
check test "$(stat -c '%a %U' /etc/xlat464)" = "700 root"
check test -z "$(ls -A /etc/xlat464)"
for unit in xlat464-nat64 xlat464-clat; do
    check systemd-analyze verify "/usr/lib/systemd/system/$unit.service"
    check grep -q "^ExecStart=/usr/bin/xlat464 run " "/usr/lib/systemd/system/$unit.service"
done
# The binary must not name a directory of the build host.
check sh -c '! grep -q -a -e /home/ -e packaging/arch /usr/bin/xlat464'

echo "== end-to-end suite with the installed binary"
# Not through a pipe: the suite's background processes would keep it open.
XLAT464=/usr/bin/xlat464 harness/guest/e2e.sh ours >/tmp/package-e2e.log 2>&1 </dev/null
check test $? -eq 0
tail -1 /tmp/package-e2e.log

pacman -R --noconfirm xlat464 >/dev/null 2>&1
check test ! -e /usr/bin/xlat464

echo "== $failures failure(s)"
[[ $failures -eq 0 ]]
