//go:build e2e

package e2e

import (
	"slices"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
)

// TestDisks installs on every kind of disk that hypervisors and small machines offer. The live
// system is already running from its medium when some of them are found. With
// -short, only on the two most common ones.
func TestDisks(t *testing.T) {
	const port = "18498"
	for controller, device := range map[string][]string{
		"virtio-scsi": {"-device", "virtio-scsi-pci", "-device", "scsi-hd,drive=d"}, // what Proxmox VE uses unless told otherwise
		"vmware":      {"-device", "pvscsi", "-device", "scsi-hd,drive=d"},
		"sata":        {"-device", "ahci,id=c", "-device", "ide-hd,bus=c.0,drive=d"},
		"ide":         {"-device", "ide-hd,bus=ide.0,drive=d"},
		"nvme":        {"-device", "nvme,serial=1,drive=d"},
		"emmc":        {"-device", "sdhci-pci", "-device", "emmc,drive=d"}, // in small machines
	} {
		name := "sda"
		switch controller {
		case "nvme":
			name = "nvme0n1"
		case "emmc":
			name = "mmcblk0"
		}
		t.Run(controller, func(t *testing.T) {
			if testing.Short() && controller != "virtio-scsi" && controller != "nvme" {
				t.Skip("not with -short")
			}
			disk := append([]string{"-drive", "if=none,id=d,format=qcow2,file=" + blankDisk(t)}, device...)
			v := boot(t, args(disk, nic(port), []string{"-cdrom", out + "axion.iso", "-boot", "d"})...)
			v.configure(management("disks1"))
			c := remote(t, port)
			found := func(d api.Disk) bool { return d.Name == name }
			for end := time.Now().Add(time.Minute); ; time.Sleep(time.Second) { // some controllers are slow to start
				l, err := client.Get[[]api.Disk](ctx, c, "/v1/system/disks", nil)
				if check(t, err); slices.ContainsFunc(l, found) {
					break
				} else if time.Now().After(end) {
					t.Fatalf("disks: %+v", l)
				}
			}
			_, err := client.Post[any](ctx, c, "/v1/system/install", api.InstallRequest{Disk: name})
			check(t, err)
			reboot(t, v, c)

			v = boot(t, args(disk, nic(port))...)
			// The firmware of QEMU reads from eMMC so slowly that Linux starts after one or two
			// minutes. Axion is ready a few seconds later.
			v.expectWithin(3*patience, "press Enter")
			i, err := client.Get[api.Info](ctx, remote(t, port), "/v1/system", nil)
			if check(t, err); i.Slot != "a" || i.Hostname != "disks1" {
				t.Errorf("installed system: %+v", i)
			}
		})
	}
}
