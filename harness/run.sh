#!/bin/bash
# Test and benchmark harness. Runs entirely rootless:
#   * podman builds an Arch Linux image holding the kernel and the test
#     tools;
#   * a KVM virtual machine boots that kernel with the image as root file
#     system (9p, read-only, tmpfs overlay) and this repository at /work.
# Loading eBPF programs needs real root, which the VM provides without
# touching the host.
#
# Usage: harness/run.sh [--rebuild] [--no-build] [--cpus N] e2e|bench|shell|run|units [ARGS...]
#   --no-build: use target/release/xlat464 as it is (built elsewhere, as in CI).
#   run: executes ARGS as a command in the VM (for debugging).
#   units: boots systemd and tests the package's units (guest/units.sh).
set -euo pipefail

HARNESS=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HARNESS")
OUT=$HARNESS/out
IMAGE=xlat464-harness
CPUS=8
REBUILD=
BUILD=1

while [[ $# -gt 0 ]]; do
    case $1 in
        --rebuild) REBUILD=1; shift ;;
        --no-build) BUILD=; shift ;;
        --cpus) CPUS=$2; shift 2 ;;
        *) break ;;
    esac
done
MODE=${1:-e2e}
shift || true
[[ $MODE =~ ^(e2e|bench|shell|run|units)$ ]] || { echo "unknown mode $MODE" >&2; exit 2; }
[[ -w /dev/kvm ]] || { echo "/dev/kvm is not accessible" >&2; exit 1; }

if [[ -n $BUILD ]]; then
    echo ">> building xlat464"
    (cd "$REPO" && cargo build --release --quiet)
else
    [[ -x $REPO/target/release/xlat464 ]] || { echo "target/release/xlat464 is missing" >&2; exit 1; }
fi

if [[ -n $REBUILD ]] || ! podman image exists "$IMAGE"; then
    echo ">> building the $IMAGE image"
    podman build -t "$IMAGE" -f "$HARNESS/Containerfile" "$HARNESS"
fi

IMAGE_ID=$(podman image inspect "$IMAGE" --format '{{.Id}}')
if [[ ! -f $OUT/image-id || $(cat "$OUT/image-id") != "$IMAGE_ID" ]]; then
    echo ">> exporting the root file system"
    rm -rf "$OUT/rootfs" "$OUT/boot"
    mkdir -p "$OUT/rootfs" "$OUT/boot"
    container=$(podman create "$IMAGE")
    podman export "$container" | tar -x --no-same-owner --no-same-permissions -C "$OUT/rootfs" 2>/dev/null || true
    podman run --rm -v "$OUT/boot:/out:Z" "$IMAGE" make-initramfs /out
    podman rm -f "$container" >/dev/null
    echo "$IMAGE_ID" >"$OUT/image-id"
fi

rm -f "$OUT/status"
: >"$OUT/args"
for arg in "$@"; do printf '%s\n' "$arg" >>"$OUT/args"; done
echo ">> booting $(cat "$OUT/boot/kernel-version") with $CPUS CPUs ($MODE)"
qemu-system-x86_64 \
    -machine q35,accel=kvm -cpu host -smp "$CPUS" -m 4096 \
    -nographic -no-reboot -nic none \
    -kernel "$OUT/boot/vmlinuz" -initrd "$OUT/boot/initramfs.img" \
    -append "console=ttyS0 panic=-1 quiet loglevel=4 harness.mode=$MODE" \
    -virtfs "local,path=$OUT/rootfs,mount_tag=rootfs,security_model=none,readonly=on" \
    -virtfs "local,path=$REPO,mount_tag=work,security_model=none"

status=$(cat "$OUT/status" 2>/dev/null || echo "no status (the VM crashed?)")
echo ">> $MODE finished: $status"
[[ $status == 0 ]]
