# Axion architecture

Axion is a small, immutable software router for x86-64. The goals,
in priority order: correct and recoverable, small (disk and RAM), easy to extend.

* [Decisions](#decisions): what was chosen, and why
* [Image and disk](#image-and-disk): slots, upgrades
* [Management plane](#management-plane): from a statement to the kernel
* [Running system](#running-system): what fails alone, and who is root
* [Variants](#variants): other ways to run it
* [Deliberately not included](#deliberately-not-included): and why

## Decisions

| Topic | Choice | Alternatives and why not |
|---|---|---|
| Base | Alpine userland and kernel, modules trimmed to a list | Debian minimal: glibc, dpkg and systemd cost 100+ MB. Buildroot: smaller still, but we would own every CVE rebuild. |
| Routing | BIRD 3 from Alpine (tracks upstream), the daemon compiled with [our patches](maintenance.md#bird) | FRR: several daemons, far more RAM. |
| Management language | Go, one static binary for daemon and command line | Rust: a few MB less RAM, slower to extend. Shell/Python: untestable or large. |
| Process supervision | BusyBox init (`respawn`) | systemd/OpenRC: size. BIRD is a sibling of the daemon, so restarting management never drops BGP. |
| Firewall | nftables, whole ruleset replaced in one atomic transaction | |
| Interfaces | netlink directly | No `ip` / `wg` binaries needed in the image. |
| DNS for own zones | Knot DNS from Alpine, a process for each server, only if there is one | NSD: cannot sign. BIND: several times the memory. CoreDNS and our own: every packet of strangers in Go, and signing to maintain. |
| Boot | GRUB for BIOS and UEFI | syslinux: no usable GPT/A-B story on UEFI. |

## Image and disk

A slot is one squashfs that holds the root filesystem *and* `/boot/vmlinuz` and
`/boot/initramfs`; GRUB reads them from inside it. The kernel can therefore
never mismatch its modules, and an upgrade is one raw partition write.

| # | Partition | Content |
|---|---|---|
| 1 | `axion-bios` | GRUB core image for BIOS boot |
| 2 | `axion-esp` | FAT32: GRUB for UEFI, `grub.cfg`, `grubenv` |
| 3 | `axion-a` | slot A, raw squashfs |
| 4 | `axion-b` | slot B, raw squashfs |
| 5 | `axion-config` | ext4: configuration, history, keys, certificates. The only writable partition in normal use. |

`/` is read-only; `/run`, `/tmp` and `/var` are tmpfs; `/config` is mounted
`nosuid,nodev,noexec`. The ISO boots the same squashfs with `/config` on tmpfs.

### Upgrade

1. The signed bundle is streamed into the inactive slot; its Ed25519 signature
   covers the manifest (version, size, SHA-256). The slot is read back and re-hashed.
   Its first 4 KiB are zero until then: GRUB does not check signatures, so it must
   not find a file system that is not verified.
2. `axion_try=<slot>` is written to `grubenv`. GRUB clears it *before* booting,
   so a hang, panic or power loss falls back to the old slot.
3. Once the daemon has applied the saved configuration and BIRD answers, the slot
   becomes the default. If that does not happen in time, the system reboots into
   the old slot.

## Management plane

    console / remote CLI ──┐
    automation ────────────┴─ HTTP API ─ engine ─ features ─ netlink | nft | BIRD

The CLI is only an API client: anything it can do, automation can do.

* `internal/schema`: describes the configuration language as data.
* `internal/config`: the configuration tree; hierarchical, `set` and JSON formats; diff.
* `internal/engine`: candidate, commit, commit-confirmed, rollback, persistence.
* `internal/features/*`: one package per feature, each contributing schema,
  validation and an apply step.
* `internal/image`: GPT, grubenv, signed bundles, install, slots.

### Commit

validate schema → validate features → dry-run (`bird -p`, `nft -c`) → apply →
persist. If any apply step fails, the previous configuration is re-applied and
the commit fails. An unconfirmed `commit confirmed` is never persisted, so a
reboot also reverts it.

### Adding a feature

Implement `engine.Feature` in a new package and register it in
`internal/features/features.go`. Parsing, formatting, completion, diff, JSON and
the API follow from the schema.

## Running system

BusyBox init starts BIRD, the daemon and the console, and restarts them if they
exit. Without a serial port, no login runs there. The daemon's watchdog restarts services that run but do not answer.

### What fails alone

| What fails | What happens |
|---|---|
| Daemon | init starts it again. BIRD, forwarding and the firewall go on; logins and changes that are not committed are lost |
| The daemon needs too much memory | It starts again before it reaches its limit, with growing pauses, but not during a commit. If that is too late, the kernel ends it at its limit, on machines with about 512 MB or more |
| BIRD | init starts it again, and all sessions with it. Management goes on |
| A part of the daemon, such as NTP or backups | `internal/supervise` starts only that part again, with growing pauses. The same if it returns, or does not finish its work in 10 minutes |
| A part that does not stop when told to | The daemon ends, because Go cannot end it from outside |
| A login or a request, also a commit | Only that one ends |
| The ports of API and SSH | The daemon ends, so that it starts clean |

A part may fail while it changes something. So the configuration is applied again whenever
a part starts again, until that works.

A supervisor in the process cannot catch everything. Without memory, or if two goroutines
write to the same map, the whole daemon ends. So these are **processes of their own**, with
a user and a memory limit: what is large, or handles much data from strangers, such as
BIRD. Everything else is a part of the daemon, because another process of our binary costs
memory on each router, however small it is.

Nothing starts a goroutine but `internal/supervise`; a test ensures that. Work that belongs
to the parts whose failure must end the daemon says so in a comment that begins with
`essential:`.

### Who runs as root

| Process | User | Rights |
|---|---|---|
| `axion daemon` | root | Starts the next one, and offers it a short list of operations |
| `axion unprivileged` | `axion` | API, SSH, command line, everything else. Network administration, raw sockets, low ports, signals, clock, kernel messages |
| `bird` | `bird` | Its own few network rights |
| `knotd`, one for each DNS server | `knot1` to `knot8` | Low ports |
| `iperf3`, during a speed test, or as a server for them | `speedtest` | None |
| console | `axion` | None; it is a client of the API |

The operations of root are in `internal/privileged`: write a system image, select a
slot, install to a disk, restart, set the host name, stop writing to the disk for up to
ten seconds, start and stop a DNS server, run a speed test. Root checks the signature of an
image itself. So a weakness in what strangers can reach does not lead to root, to
another kernel, or to a system that is still infected after a restart. No process can
gain rights with another program (`no_new_privs`).

What this does not prevent: the daemon owns the configuration. Whoever controls it can
change routes, the firewall and users. A separate process for SSH and TLS would not
help much, as it would have to vouch for who has logged in.

A feature that needs root adds an operation there. It must be safe even if the daemon
asks for it with bad intentions.

| Package | Task |
|---|---|
| `internal/privileged` | Connects the daemon to the process that has root |
| `internal/sshd` | SSH server in the daemon; its sessions are the same command line |
| `internal/dhcp` | Supervises the BusyBox DHCP clients and applies their leases |
| `internal/outbound` | Connections of the router itself: their routing instance, and whom they trust with TLS. A test finds connections that do without it |
| `internal/certs` | Certificates from ACME servers; checks over HTTP, with port 80 open only meanwhile, or DNS |
| `internal/backup` | Pushes saved configurations and the contents of zones to git repositories. Each router has a directory of its own in a shared repository. It speaks only the part of git that this needs, which avoids a dependency |
| `internal/logs`, `telemetry` | One buffer for kernel, BIRD and daemon; shipping to Loki, syslog and remote write |
| `internal/collector` | Metrics, for scraping and for remote write |
| `internal/health` | Watchdog |
| `internal/cpu` | Load of the processors and processes |
| `internal/supervise` | Runs the parts of the daemon, and starts those again that fail |
| `internal/dyndns` | Lets names in DNS follow the addresses of interfaces |
| `internal/dnsprovider` | Changes DNS records of domains that somebody else serves |
| `internal/gateway` | Pings the gateways of static routes |
| `internal/dhcprelay` | Passes messages between hosts and DHCP servers |
| `internal/sflow` | Sends samples of the traffic to collectors |
| `internal/lldp` | Tells the other ends of cables who we are, and hears them |
| `internal/dns` | Runs Knot for each DNS server: checks and keeps the contents of zones, asks the servers, and puts service addresses in place while they answer |
| `internal/speedtest` | Options and results of iperf3 |
| `internal/vrrp` | Shares addresses with other routers |
| `internal/guest` | Power button, and the protocol of the QEMU guest agent without what is dangerous in it |
| `internal/relay` | Connects BIRD to BMP stations, also in routing instances, which BIRD 3.4 cannot do itself, and knows the state of these connections |
| `internal/vrf` | Instances as Linux VRF devices; the sockets of the router itself are bound to one |

Swap is on compressed memory (zram), never on disk. See [Memory](memory.md).

### DNS servers

Root starts `knotd` with a fixed path and rights; the daemon only says which server. Each
has a user of its own, that no other process has. Root also makes and removes the directory
of a server: what somebody leaves there who has taken over a server would be in the way of
the daemon, which has no rights to it. A server can write to its databases, but not to the
files that the daemon works with.

In a container, there are no cgroups to end a server with everything that it has started. Root
ends all processes of its user instead. So a server refuses to start if the container sees
the processes of others, which may have the same user.

The process has a cgroup of its own, for its memory and for its routing instance: a small
BPF program binds all its sockets to the VRF device, because Knot has no option for that.
The cgroup also tells which servers run, so they go on while the daemon starts again.

The keys from the configuration are imported into the key database of Knot with times long
ago. Knot is told to manage nothing by itself, so all routers sign with the same keys. This
database is made anew for each start, in `/run`, which is in memory on machines. What must
survive, the contents of zones, is in `/config/dns`, compressed, with a file per version.

Whether a server works must not depend on what strangers can use up, or they could make one
router after the other withdraw the address. They can take all connections and all answers,
so the daemon does not ask a question: it reads the signatures of each zone over the control
socket of Knot, which has threads of its own. What this does not notice is a thread for
questions that hangs while the rest goes on. If the server works, its addresses appear on an
interface of their own, and BIRD learns them from the kernel like any other.

## Variants

The same userland is built in two ways, and a third if you need it:

* `make image`: for virtual machines and real ones. The kernel is Alpine's
  `linux-lts`, with drivers and firmware for common server network cards. Drivers
  without their hardware take space in the image, but are not loaded.
* `make container`: no kernel, no boot loader, no slots. The runtime owns the
  interfaces that the configuration does not mention.
* `make image-vm`: only for virtual machines, with the kernel `linux-virt`. It saves
  about 6 MB of memory and 13 MB of download. It is not part of releases;
  `AXION_OUT=/src/out/vm/ make e2e` tests it.

## Deliberately not included

dm-verity, and routing protocols other than BGP. Units are for
VLANs only: addresses without a tag are on the interface itself, not in a
`unit 0`. TCP-AO needs a kernel option that Alpine does not set.
