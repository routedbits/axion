#!/bin/sh
# Builds the system image, the ISO and the disk image. Runs in the container
# from the Dockerfile next to it, see "make image".
set -eu
VERSION=$1
VARIANT=${2:-} # vm: smaller, for virtual machines only
SRC=$PWD/build/image
NAME=axion-$VERSION
KERNEL=lts # what Alpine calls its kernel with all drivers
OUT=$PWD/out
LINKS=$OUT # short names for the newest build
TO=.
case $VARIANT in
"") ;;
vm) KERNEL=virt NAME=$NAME-vm LINKS=$OUT/vm TO=.. ;;
*) echo "unknown variant $VARIANT" >&2; exit 1 ;;
esac
KEYS=$PWD/keys
WORK=$(mktemp -d) # vanishes with the container
PKG=$WORK/packages
ROOT=$WORK/root
mkdir -p "$OUT" "$LINKS" "$PKG" "$ROOT"
say() { printf '==> %s\n' "$*"; }

say "Programs"
go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$WORK/axion" ./cmd/axion
go build -o "$WORK/axtool" ./cmd/axtool

say "Root file system"
# install_packages <root> <set of packages.txt>
install_packages() {
	root=$1; shift
	build/install-packages.sh "$1" --root "$root" --initdb --no-scripts --keys-dir /etc/apk/keys --repositories-file /dev/null
	apk --root "$root" info -v 2>/dev/null
}
install_packages "$PKG" image | sort >"$OUT/$NAME.packages.txt"
install_packages "$WORK/kernel" "kernel-$KERNEL" | grep ^linux- >>"$OUT/$NAME.packages.txt"

# Only programs and libraries are taken over. No package manager, no scripts.
for d in bin sbin lib usr/bin usr/sbin usr/lib; do
	mkdir -p "$ROOT/$d"
	[ ! -d "$PKG/$d" ] || (cd "$PKG/$d" && tar cf - -X "$SRC/unused" .) | tar xf - -C "$ROOT/$d"
done
# With our patches, see build/bird.
install -m 755 cache/bin/bird "$ROOT/usr/sbin/bird"
mkdir -p "$ROOT/etc/ssl/certs" "$ROOT/usr/share/axion/boot" "$ROOT/boot"
for d in proc sys dev run tmp var config; do mkdir -p "$ROOT/$d"; done
cp /etc/ssl/certs/ca-certificates.crt "$ROOT/etc/ssl/certs/"
cp -r "$SRC/rootfs/." "$ROOT/"
ln -s /run/resolv/resolv.conf "$ROOT/etc/resolv.conf"
install -m 755 "$WORK/axion" "$ROOT/usr/bin/axion"
"$WORK/axtool" sbom "$OUT/$NAME.cdx.json" "$VERSION" "$WORK/axion" image boot "kernel-$KERNEL"
install -D -m 644 "$OUT/$NAME.cdx.json" "$ROOT/usr/share/axion/sbom.json"
"$WORK/axtool" licenses "$OUT/$NAME.licenses.txt" "$VERSION" "$WORK/axion" /dev/null image boot "kernel-$KERNEL"
install -D -m 644 "$OUT/$NAME.licenses.txt" "$ROOT/usr/share/axion/licenses.txt"
chroot "$ROOT" /bin/busybox --install -s
"$WORK/axtool" keygen "$KEYS/release.key" "$KEYS/release.pub"
cat "$KEYS/release.pub" "$SRC/trusted-keys" >"$WORK/release.pub"
install -m 644 "$WORK/release.pub" "$ROOT/usr/share/axion/release.pub"

say "Kernel"
[ -d "$WORK/kernel/lib/modules" ] || ln -s usr/lib "$WORK/kernel/lib"
KVER=$(basename "$(echo "$WORK"/kernel/lib/modules/*)")
KMOD=$WORK/kernel/lib/modules/$KVER
cp "$WORK/kernel/boot/vmlinuz-$KERNEL" "$ROOT/boot/vmlinuz"
depmod -b "$WORK/kernel" "$KVER" 2>/dev/null
# modules <list> <destination root>: copies modules with their dependencies
modules() {
	mkdir -p "$2/lib/modules/$KVER"
	lists=$1
	[ "$VARIANT" = vm ] || lists="$1 $1-hardware"
	# shellcheck disable=SC2086
	grep -hv '^#' $lists | while read -r m; do
		modprobe -d "$WORK/kernel" -S "$KVER" --show-depends "$m" >"$WORK/deps" || { echo "no module $m" >"$WORK/failed"; continue; }
		sed -n "s|^insmod .*/lib/modules/$KVER/\([^ ]*\).*|\1|p" "$WORK/deps"
	done | sort -u | while read -r f; do
		mkdir -p "$2/lib/modules/$KVER/$(dirname "$f")"
		cp "$KMOD/$f" "$2/lib/modules/$KVER/$f"
	done
	cp "$KMOD/modules.builtin" "$KMOD/modules.order" "$2/lib/modules/$KVER/"
	depmod -b "$2" "$KVER" 2>/dev/null # it misses files that are of no use here
	[ ! -e "$WORK/failed" ] || { cat "$WORK/failed" >&2; exit 1; }
}
modules "$SRC/modules-system" "$ROOT"
for d in lib/firmware usr/lib/firmware; do
	[ "$VARIANT" = vm ] || [ ! -d "$WORK/kernel/$d" ] || { mkdir -p "$ROOT/lib/firmware"; cp -r "$WORK/kernel/$d/." "$ROOT/lib/firmware/"; }
done

say "Initramfs"
INITRD=$WORK/initrd
for d in bin proc sys dev media newroot; do mkdir -p "$INITRD/$d"; done
modules "$SRC/modules-boot" "$INITRD"
cp /bin/busybox.static "$INITRD/bin/busybox"
for a in $("$INITRD/bin/busybox" --list); do [ "$a" = busybox ] || ln -s busybox "$INITRD/bin/$a"; done
install -m 755 "$SRC/init" "$INITRD/init"
# The kernel needs memory for the whole dictionary while unpacking.
(cd "$INITRD" && find . | sort | cpio -o -H newc --quiet) | xz --check=crc32 --lzma2=preset=9e,dict=2MiB >"$ROOT/boot/initramfs"

say "Boot loader"
BOOT=$ROOT/usr/share/axion/boot
MODULES="part_gpt fat normal linux squash4 loadenv test regexp probe echo reboot halt serial terminal configfile minicmd"
cp /usr/lib/grub/i386-pc/boot.img "$BOOT/boot.img"
# shellcheck disable=SC2086
grub-mkimage -O i386-pc -p '(,gpt2)/grub' -o "$BOOT/core.img" biosdisk $MODULES
# shellcheck disable=SC2086
grub-mkimage -O x86_64-efi -p /grub -o "$WORK/bootx64.efi" $MODULES
printf '# GRUB Environment Block\naxion_default=a\naxion_version_a=%s\n' "$VERSION" >"$WORK/grubenv"
head -c $((1024 - $(wc -c <"$WORK/grubenv"))) /dev/zero | tr '\0' '#' >>"$WORK/grubenv"
mkfs.vfat -F 32 -s 1 -n AXION-ESP -C "$BOOT/esp.img" 36864 >/dev/null
mmd -i "$BOOT/esp.img" ::/EFI ::/EFI/BOOT ::/grub
mcopy -i "$BOOT/esp.img" "$WORK/bootx64.efi" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$BOOT/esp.img" "$SRC/grub-disk.cfg" ::/grub/grub.cfg
mcopy -i "$BOOT/esp.img" "$WORK/grubenv" ::/grub/grubenv
mkdir -m 700 "$WORK/config"
mke2fs -q -t ext4 -m 0 -L axion-config -d "$WORK/config" "$BOOT/config.img" 64M

say "System image"
mksquashfs "$ROOT" "$WORK/axion.squashfs" -comp xz -all-root -no-xattrs -noappend -quiet -no-progress
"$WORK/axtool" sign "$KEYS/release.key" "$VERSION" "$WORK/axion.squashfs" "$OUT/$NAME.img"

say "ISO"
mkdir -p "$WORK/iso/boot/grub"
cp "$OUT/$NAME.img" "$WORK/iso/axion.img"
sed "s/@VERSION@/$VERSION/g" "$SRC/grub-iso.cfg" >"$WORK/iso/boot/grub/grub.cfg"
grub-mkrescue -o "$OUT/$NAME.iso" --locales= --fonts= --themes= --compress=xz \
	"$WORK/iso" -- -volid AXION >"$WORK/iso.log" 2>&1 || { cat "$WORK/iso.log"; exit 1; }

say "Disk image"
"$WORK/axtool" disk "$WORK/release.pub" "$BOOT" "$OUT/$NAME.img" "$WORK/disk.raw"
qemu-img convert -c -O qcow2 "$WORK/disk.raw" "$OUT/$NAME.qcow2"

"$SRC/../checksums.sh" "$VERSION"
for x in img iso qcow2; do ln -sfn "$TO/$NAME.$x" "$LINKS/axion.$x"; done

chown -hR "$(stat -c %u:%g "$SRC")" "$OUT" "$KEYS"
du -sh "$ROOT"/* 2>/dev/null | sort -h | tail -6
ls -l "$ROOT/boot" "$OUT/$NAME".*
