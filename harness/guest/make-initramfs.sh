#!/bin/bash
# Runs in the image: writes the kernel and a minimal initramfs, able to
# mount the 9p root file system, to the directory given as $1.
set -euo pipefail
OUT=$1
KVER=$(ls /usr/lib/modules | head -1)
STAGE=$(mktemp -d)

mkdir -p "$STAGE"/{bin,dev,proc,sys,newroot,lower,upper,lib/modules}
cp "$(command -v busybox)" "$STAGE/bin/busybox"
for lib in $(ldd /usr/bin/busybox 2>/dev/null | grep -o '/[^ ]*'); do
    mkdir -p "$STAGE$(dirname "$lib")" && cp -L "$lib" "$STAGE$lib"
done

# Modules needed before the root file system is mounted, decompressed
# because busybox insmod cannot load compressed modules.
touch "$STAGE/lib/modules/order"
for module in $(for name in virtio_pci 9pnet_virtio 9p overlay; do
    modprobe -S "$KVER" --show-depends "$name" | awk '$1 == "insmod" {print $2}'
done); do
    target="$STAGE/lib/modules/$(basename "${module%.zst}")"
    [[ -e $target ]] && continue
    case $module in
        *.zst) zstd -qdc "$module" >"$target" ;;
        *) cp "$module" "$target" ;;
    esac
    echo "$(basename "$target")" >>"$STAGE/lib/modules/order"
done

cat >"$STAGE/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
while read -r module; do insmod "/lib/modules/$module" 2>/dev/null; done </lib/modules/order
mount -t 9p -o trans=virtio,version=9p2000.L,ro,msize=1048576 rootfs /lower
mount -t tmpfs tmpfs /upper
mkdir -p /upper/data /upper/work
mount -t overlay overlay -o lowerdir=/lower,upperdir=/upper/data,workdir=/upper/work /newroot
mkdir -p /newroot/work
mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576 work /newroot/work
umount /proc /sys
exec switch_root /newroot /work/harness/guest/init.sh
INIT
chmod +x "$STAGE/init"

mkdir -p "$OUT"
cp "/usr/lib/modules/$KVER/vmlinuz" "$OUT/vmlinuz"
(cd "$STAGE" && find . | cpio -o -H newc --quiet | gzip -1) >"$OUT/initramfs.img"
echo "$KVER" >"$OUT/kernel-version"
