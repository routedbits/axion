# Getting started

From the source to a router that can be reached.

* [Build](#build): the images
* [Boot and install](#boot-and-install): from the ISO, or a finished disk
* [First configuration](#first-configuration): an address, a user, SSH
* [Commit and rollback](#commit-and-rollback): and how not to lock yourself out

## Build

You need Docker and make.

```sh
make image
```

The files have the version in their names, such as `out/axion-1.2.3.iso`. These links lead
to the newest build:

| Link in `out/` | Use |
|---|---|
| `axion.iso` | Boot from a (virtual) CD, try it, install to disk |
| `axion.qcow2` | Disk image with the system already installed |
| `axion.img` | Signed image for [upgrades](operations.md#upgrade) |

The first build creates a signing key in `keys/`. Keep a copy in a safe place:
routers only accept upgrades signed with it.

A VM needs a 64-bit x86 CPU and 256 MB of memory, plus what the routes take:
see [Memory](memory.md). BIOS and UEFI both work. The same images are made for real
servers with common network cards, and start from SATA, NVMe and eMMC.

## Boot and install

Boot the ISO. For a real machine, write it to a USB stick, which erases the stick: with
balenaEtcher, `dd if=axion.iso of=/dev/sdX bs=4M conv=fsync`, or Rufus in *DD Image mode*. Its
*ISO Image mode* is for machines with UEFI only. In the setup of the machine, switch Secure
Boot off. The console, on screen and the first
[serial port](management.md#serial-console) with 115200 baud, starts without a login as
long as no user exists.

```
axion> show system disks
axion> request system install vda
axion> request system reboot
```

This erases the disk. The active configuration comes along. Remove the ISO.

## First configuration

Type `?` for help at any place and Tab to complete. Commands can be shortened:
`sh int` is `show interfaces`.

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

From now on the console asks for a login, and you can use
`ssh admin@<address>`. If your OpenSSH is older than 9.9, see
[SSH](management.md#ssh).

You can also paste a whole configuration: `load merge` or `load replace`, then
the text, then Ctrl-D. Or [from a URL](operations.md#load-a-configuration-from-a-url). A complete one for a provider with a static address:

```axion
system {
    host-name edge1;
    domain-name example.net;
    name-server [ 9.9.9.9 2620:fe::fe ];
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

Passwords are stored as hashes; the plain text never reaches the disk.

`domain-name` completes names without a dot, wherever a name is allowed: `ping cache1`
asks for `cache1.example.net`.

## Commit and rollback

Changes collect in the *candidate* and do nothing until `commit`. A commit is
checked completely first, by BIRD and nftables too, and applied as a whole. If
a part fails, the configuration before is restored.

| Command | |
|---|---|
| `show \| compare` | What would change |
| `commit check` | Only check |
| `commit confirmed 5` | Go back in 5 minutes unless you `commit` again. **Use it for everything that may lock you out** |
| `commit comment "new peer"` | Leave a note |
| `run show system commit` | History: the last 50 commits, with date, user and comment |
| `run show system commit 3` | What commit 3 changed |
| `run show system rollback 3` | What would change if you went back to commit 3 |
| `run show system rollback compare 5 2` | The difference between two of them |
| `rollback 1`, then `commit` | The configuration before the last commit |
| `rollback 0` | Forget the changes in the candidate |
| `exit` | Leave. Asks before it discards changes that you have not committed |
| `exit discard` | Leave and discard them, without the question |

`run` works with every command of operational mode, such as `run show interfaces` or
`run ping 192.0.2.1`. Without it, `show` is about the candidate.

The numbers count back from the newest commit, which is 0. Press `?` or Tab
behind `rollback` for a list with the dates. `rollback 3` only fills the
candidate: look at it with `show | compare`, change it further if you want, and
`commit`. That is a new commit, so nothing is ever lost by going back.

Commits are kept on the router. To keep them [in a git
repository](backup.md) as well takes a few lines.

Until then, the prompt of configuration mode shows how much time is left.

A confirmed commit that nobody confirms is undone by a reboot as well.

Continue with [BGP](bgp.md).
