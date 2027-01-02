# Getting started

Choose how to start:

| | |
|---|---|
| [Try axion in a lab](containerlab.md) | Three routers with BGP on one Linux machine, with Docker and containerlab. Nothing is installed to a disk. Takes a few minutes |
| Install on a virtual machine | Boot the ISO, or start the ready-made disk image. See [Install](#install) and [Virtual machines](virtual-machines.md) |
| Install on a physical server | Boot from a USB drive, and install to disk. See [Install](#install) |

This page describes the installation, and how to configure the first interface, a user, and SSH.

* [Get the image](#get-the-image): download a release, or build it
* [Install](#install): boot from the ISO, install to disk
* [Initial configuration](#initial-configuration): address, user, SSH
* [Example with a static address](#example-with-a-static-address): a complete configuration to paste
* [Next steps](#next-steps): where to continue

## Get the image

Requirements: a 64-bit x86 processor, 256 MB of memory without a full routing table, and BIOS or
UEFI firmware. See [Memory](memory.md) and [Performance](performance.md) for sizing. The same images
run in virtual machines and on physical servers with common network cards, and boot from SATA, NVMe,
and eMMC.

Download a [release](https://github.com/routedbits/axion/releases), or build the images from source
with Docker and make:

```sh
make image
```

File names include the version, such as `axion-1.2.3.iso`. After a build, these links in `out/`
point to the newest files:

| File | Use |
|---|---|
| `axion.iso` | Boot from a (virtual) CD or USB drive, try axion, install it to disk |
| `axion.qcow2` | Virtual disk with axion already installed |
| `axion.img` | Signed image for [upgrades](upgrade.md) |

To run a single router as a container, see [Containers](containers.md).

**If you build your own images:** the first build creates a signing key in `keys/`. Store a copy in
a safe place. Routers with your images only accept upgrades that are signed with this key, or with
the [standby key](maintenance.md#replace-the-signing-key) in the image.

## Install

1. For a physical server, write the ISO to a USB drive. This erases the drive. Use balenaEtcher,
   `dd if=axion.iso of=/dev/sdX bs=4M conv=fsync`, or Rufus in *DD Image mode*. The *ISO Image
   mode* of Rufus only works on servers with UEFI.
2. Disable Secure Boot in the firmware setup.
3. Boot from the ISO. The console is available on the screen and on the first [serial
   port](management.md#serial-console) at 115200 baud. No login is required until a user is
   configured.
4. Find the disk, and install. This erases the disk. The active configuration is copied to it.

```
axion> show system disks
axion> request system install vda
axion> request system reboot
```

5. Remove the ISO while the machine restarts.

The disk image `axion.qcow2` needs none of these steps: attach it to a virtual machine and start
it.

## Initial configuration

Type `?` for help at any point, and press Tab to complete a word. Commands can be shortened:
`sh int` is `show interfaces`. See [Command line interface](command-line.md).

Set a host name, create a user, enable SSH, and request an address by DHCP:

```
axion> configure
[edit]
axion# set system host-name edge1
[edit]
axion# set system login user admin class super-user
[edit]
axion# set system login user admin authentication plain-text-password "correct horse battery"
[edit]
axion# set system login user admin authentication ssh-key "ssh-ed25519 AAAA... me@laptop"
[edit]
axion# set system services ssh enable
[edit]
axion# set interfaces eth0 family inet dhcp
[edit]
axion# show | compare
[edit]
axion# commit
```

Changes take effect with `commit`. After this commit, the console requires a login, and the router
accepts `ssh admin@<address>` with the configured key. If your OpenSSH client is older than 9.9,
see [SSH](management.md#ssh).

Verify the result:

```
show interfaces addresses        addresses, and where they come from
show dhcp                        DHCP leases
show route                       routing table
```

## Example with a static address

This is a complete configuration for a router with a static address. Paste it after `load replace`
and press Ctrl-D, or [load it from a
URL](configuration-management.md#load-a-configuration-from-a-url). Then `commit`.

```axion
system {
    host-name edge1;
    domain-name example.net;
    name-server [ 192.0.2.53 2001:db8::53 ];
    ntp {
        server [ 0.pool.ntp.org 1.pool.ntp.org 2.pool.ntp.org ];
    }
    login {
        user admin {
            class super-user;
            authentication {
                plain-text-password "correct horse battery";
            }
        }
    }
    services {
        ssh {
            enable;
            allow-passwords;
        }
    }
}
interfaces {
    eth0 {
        description "Provider";
        family inet {
            address 192.0.2.10/24;
        }
        family inet6 {
            address 2001:db8:1::10/64;
        }
    }
}
routing-options {
    static {
        0.0.0.0/0 {
            next-hop 192.0.2.1;
        }
        ::/0 {
            next-hop fe80::1;
            interface eth0;
        }
    }
}
```

* Passwords are stored as hashes. The plain text is never written to disk.
* `domain-name` completes names without a dot wherever a name is allowed: `ping cache1` resolves
  `cache1.example.net`.

## Next steps

* [Commit, confirm, and roll back](configuration-management.md) changes without losing access.
* Connect to providers with [BGP](bgp.md) or [static routes](static.md).
* Restrict access with the [firewall](firewall.md).
* Start from a complete [configuration example](examples.md), or find a page in the [task
  index](tasks.md).
