//go:build e2e

package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestUSBStick starts the live system from a stick with the ISO, and from one
// with FAT to which the files of the ISO were copied. Tools offer both.
func TestUSBStick(t *testing.T) {
	stick := func(drive string) []string {
		return []string{"-device", "qemu-xhci", "-drive", "if=none,id=stick,format=raw," + drive, "-device", "usb-storage,drive=stick,bootindex=1"}
	}
	t.Run("image", func(t *testing.T) {
		boot(t, append(stick("snapshot=on,file="+out+"axion.iso"), "-bios", "/usr/share/OVMF/OVMF.fd")...).expect("press Enter")
	})
	// QEMU makes the file system of a directory. The kernel is started without
	// the boot loader. An ISO with another version is there as well.
	t.Run("files", func(t *testing.T) {
		dir := t.TempDir()
		files, system := filepath.Join(dir, "files"), filepath.Join(dir, "system")
		check(t, os.MkdirAll(filepath.Join(files, "boot/grub"), 0o755))
		b, err := os.ReadFile(out + "axion.img")
		check(t, err)
		check(t, os.WriteFile(filepath.Join(files, "axion.img"), b, 0o644))
		check(t, os.WriteFile(filepath.Join(files, "boot/grub/grub.cfg"), []byte("linux axion.live=test quiet\n"), 0o644))
		if b, err := exec.Command("unsquashfs", "-d", system, out+"axion.img", "boot").CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		boot(t, append(stick("readonly=on,file=fat:"+files), "-cdrom", out+"axion.iso", "-kernel", filepath.Join(system, "boot/vmlinuz"),
			"-initrd", filepath.Join(system, "boot/initramfs"), "-append", "axion.live=test console=ttyS0,115200 panic=10 psi=1")...).expect("press Enter")
	})
}
