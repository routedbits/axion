# Architecture

This page is for developers. It describes how axion is built, and the reasons for its design. axion
is a small, immutable software router for x86-64. The goals, in order of priority: correct and
recoverable, small (disk and memory), and easy to extend.

* [Design decisions](#design-decisions): choices and alternatives
* [Image and disk](#image-and-disk): partitions, upgrade process
* [Management plane](#management-plane): from a statement to the kernel
* [Fault isolation](#fault-isolation): which failures affect what
* [Privilege separation](#privilege-separation): processes, users, and rights
* [Packages](#packages): responsibilities of the code
* [DNS servers](#dns-servers): how Knot DNS is run
* [Build variants](#build-variants): machines and containers
* [Not included](#not-included): deliberate omissions

## Design decisions

| Topic | Choice | Alternatives, and why they were not chosen |
|---|---|---|
| Base | Alpine userland and kernel, with a fixed list of kernel modules | Debian minimal: glibc, dpkg, and systemd require more than 100 MB. Buildroot: even smaller, but the project would have to rebuild every security fix |
| Routing | BIRD 3. The daemon is compiled with [patches](maintenance.md#bird), the rest is the package of Alpine, which follows upstream | FRR: several daemons, and much more memory |
| Management language | Go, with one static binary for the daemon and the command line | Rust: a few MB less memory, but slower to extend. Shell or Python: difficult to test, or large |
| Process supervision | BusyBox init (`respawn`) | systemd or OpenRC: size. BIRD does not depend on the management daemon, so a restart of the daemon never interrupts BGP |
| Firewall | nftables. The whole ruleset is replaced in one atomic transaction | |
| NAT64 | Two small eBPF programs translate the headers on a pair of virtual interfaces, and the NAT of the kernel keeps the sessions | Jool: a module from outside the kernel, which containers cannot bring along, and without routing instances. tayga, or a custom translator: every packet passes through a process, with a fiftieth of the TCP throughput |
| Interfaces | netlink | The `ip` and `wg` programs would have to be in the image |
| Authoritative DNS | Knot DNS from Alpine. One process for each server, only if one is configured | NSD: does not sign zones. BIND: several times the memory. CoreDNS, or a custom implementation: all untrusted packets would be processed in Go, and the signing code would have to be maintained |
| Boot loader | GRUB for BIOS and UEFI | syslinux: no suitable support for GPT and two slots with UEFI |

## Image and disk

A slot is one squashfs that contains the root file system, `/boot/vmlinuz`, and `/boot/initramfs`.
GRUB reads the kernel from inside it. The kernel and its modules therefore always match, and an
upgrade writes a single partition.

| # | Partition | Content |
|---|---|---|
| 1 | `axion-bios` | GRUB core image for BIOS boot |
| 2 | `axion-esp` | FAT32: GRUB for UEFI, `grub.cfg`, `grubenv` |
| 3 | `axion-a` | Slot A, raw squashfs |
| 4 | `axion-b` | Slot B, raw squashfs |
| 5 | `axion-config` | ext4: configuration, history, keys, certificates. The only partition that is writable in normal operation |

`/` is read-only. `/run`, `/tmp`, and `/var` are tmpfs. `/config` is mounted with
`nosuid,nodev,noexec`. The ISO boots the same squashfs, with `/config` on tmpfs.

### Upgrade process

1. The signed image is written to the inactive slot. Its Ed25519 signature covers the manifest
   (version, size, SHA-256). The slot is read back and verified. Its first 4 KiB remain zero until
   then: GRUB does not check signatures, so it must not find a file system that has not been
   verified.
2. `axion_try=<slot>` is written to `grubenv`. GRUB clears it before it boots the slot, so a hang,
   a panic, or a power failure leads back to the old slot.
3. When the daemon has applied the saved configuration and BIRD responds, the slot becomes the
   default. If this does not happen in time, the system restarts into the old slot. If the version
   cannot parse or validate the newest commit, it restarts before it applies or writes anything.

## Management plane

```
console / remote CLI ──┐
automation ────────────┴─ HTTP API ─ engine ─ features ─ netlink | nft | BIRD
```

The command line is a client of the API. Everything that it can do is also available to automation.

| Package | Responsibility |
|---|---|
| `internal/schema` | Describes the configuration language as data |
| `internal/config` | Configuration tree; hierarchical, `set`, and JSON formats; diff |
| `internal/engine` | Candidate, commit, `commit confirmed`, rollback, storage |
| `internal/features/*` | One package per feature, with its schema, validation, and apply step |
| `internal/image` | GPT, grubenv, signed images, installation, slots |

### Commit process

1. Validate the schema.
2. Validate the features.
3. Perform a dry run with `bird -p` and `nft -c`.
4. Apply the configuration.
5. Store it.

If an apply step fails, the previous configuration is applied again, and the commit fails. An
unconfirmed `commit confirmed` is never stored, so a restart also reverts it.

### Add a feature

Implement `engine.Feature` in a new package, and register it in `internal/features/features.go`.
Parsing, formatting, completion, diff, JSON, and the API follow from its schema.

A feature that requires root adds an operation to `internal/privileged`. The operation must be safe
even if the daemon requests it with malicious intent.

## Fault isolation

BusyBox init starts BIRD, the management daemon, and the console, and restarts them if they exit.
Without a serial port, no console runs there. The watchdog of the daemon restarts services that run
but do not respond.

| Failure | Effect |
|---|---|
| The management daemon exits | init restarts it. BIRD, forwarding, and the firewall continue. Logins and uncommitted changes are lost |
| The daemon uses too much memory | It restarts before it reaches its limit, at increasing intervals, but not during a commit. If this is too late, the kernel terminates it at its limit, on machines with about 512 MB or more |
| BIRD exits | init restarts it, and all sessions are established again. Management continues |
| BIRD does not respond | The watchdog terminates it after one minute, or after 15 minutes if it uses a processor or waits for one |
| A part of the daemon fails, such as NTP or backups | `internal/supervise` restarts only this part, at increasing intervals. The same applies if the part returns, or does not finish its work within 10 minutes |
| A part does not stop when requested | The daemon exits, because Go cannot terminate a goroutine from outside |
| A login or a request fails, including a commit | Only this login or request ends |
| The listeners of the API or SSH fail | The daemon exits, and starts in a clean state |

A part may fail while it changes something. Therefore, the configuration is applied again whenever
a part restarts, until this succeeds.

Supervision inside a process has limits: if memory runs out, or if two goroutines write to the same
map, the whole daemon exits. Components that are large, or that process a large amount of untrusted
data, such as BIRD, therefore run as **separate processes** with their own user and memory limit.
Everything else is a part of the daemon, because each additional process of the binary uses memory
on every router.

Only `internal/supervise` starts goroutines. A test enforces this. Work whose failure must end the
daemon is marked with a comment that begins with `essential:`.

## Privilege separation

| Process | User | Rights |
|---|---|---|
| `axion daemon` | root | Starts the next process, and offers it a short list of operations |
| `axion unprivileged` | `axion` | API, SSH, command line, and everything else. Network administration, raw sockets, low ports, signals, clock, kernel messages |
| `bird` | `bird` | The few network rights that it needs |
| `knotd`, one for each DNS server | `knot1` to `knot8` | Low ports |
| `iperf3`, during a throughput test or as a test server | `speedtest` | None |
| Console | `axion` | None. It is a client of the API |

The operations that run as root are in `internal/privileged`: write a system image, select a slot,
install to a disk, restart, set the host name, suspend writes to the disk for up to ten seconds,
start and stop a DNS server, load the programs of NAT64, and run a throughput test. The root process verifies the signature of
an image itself.

A vulnerability in a reachable service therefore does not give access to root, to a different
kernel, or to changes that persist across a restart in the system image. No process can gain rights
by running another program (`no_new_privs`).

**Limits of this design:** the daemon owns the configuration. Whoever controls the daemon can
change routes, the firewall, and users. A separate process for SSH and TLS would not improve this
much, because the daemon would have to trust its statement about who has logged in.

## Packages

| Package | Responsibility |
|---|---|
| `internal/privileged` | Connects the daemon to the process that runs as root |
| `internal/supervise` | Runs the parts of the daemon, and restarts them if they fail |
| `internal/health` | Watchdog |
| `internal/sshd` | SSH server in the daemon. Its sessions run the same command line |
| `internal/outbound` | Connections of the router itself: their routing instance, and the CAs that they trust. A test finds connections that do not use it |
| `internal/certs` | Certificates from ACME servers, with HTTP challenges (port 80 is only open during the challenge) or DNS challenges |
| `internal/backup` | Pushes saved configurations and the contents of zones to git repositories. In a shared repository, each router has its own directory. It implements only the required part of the git protocol, which avoids a dependency |
| `internal/logs`, `telemetry` | One buffer for messages of the kernel, BIRD, and the daemon; export to Loki, syslog, and remote write |
| `internal/collector` | Metrics, for scraping and remote write |
| `internal/cpu` | CPU usage of processors and processes |
| `internal/dhcp` | Supervises the BusyBox DHCP clients, and applies their leases |
| `internal/dhcprelay` | DHCP relay |
| `internal/dns` | Runs Knot DNS for each DNS server: validates and stores zone contents, checks the servers, and configures service addresses while they answer |
| `internal/dyndns` | Dynamic DNS for the addresses of interfaces |
| `internal/dnsprovider` | Changes DNS records at external providers |
| `internal/gateway` | Gateway checks of static routes |
| `internal/guest` | Power button, and the QEMU guest agent protocol without its dangerous commands |
| `internal/lldp` | LLDP |
| `internal/relay` | Connects BIRD to BMP collectors, including in routing instances, which BIRD 3.4 does not support, and records the state of these connections |
| `internal/nat64` | NAT64: eBPF programs and their clients |
| `internal/sflow` | sFlow |
| `internal/speedtest` | Options and results of iperf3 |
| `internal/vrf` | Routing instances as Linux VRF devices. The sockets of the router itself are bound to one |
| `internal/vrrp` | VRRP |

Swap space is in compressed memory (zram), and never on a disk. See [Memory](memory.md).

## DNS servers

**Processes.** The root process starts `knotd` with a fixed path and fixed rights. The daemon only
specifies the server. Each server has its own user, which no other process uses. The root process
also creates and removes the directory of a server, because the daemon has no rights to files that
a compromised server could leave there. A server can write to its databases, but not to the files
of the daemon.

**Containers.** Without cgroups, there is no direct way to terminate a server with all of its child
processes. Instead, the root process terminates all processes of its user. A server therefore
refuses to start if the container can see processes outside of it, which may have the same user ID.

**cgroup.** Each server has a cgroup for its memory limit and its routing instance. A small BPF
program binds all of its sockets to the VRF device, because Knot DNS has no option for this. The
cgroup also shows which servers are running, so they continue while the daemon restarts.

**Keys.** The keys from the configuration are imported into the key database of Knot DNS with
timestamps in the distant past. Automatic key management is disabled, so all routers sign with the
same keys. This database is created again at each start in `/run`, which is in memory on machines.
The zone contents must persist, and are stored in `/config/dns`, compressed, with one file per
version.

**Health check.** The health check must not depend on resources that an attacker can exhaust.
Otherwise, an attack could cause one router after another to withdraw the service address. An
attacker can occupy all connections and the whole response rate, so the daemon does not send a DNS
query. Instead, it reads the signatures of each zone over the control socket of Knot DNS, which has
its own threads. This does not detect a hanging query thread while the rest of the server works.

**Service addresses.** While the server works, its addresses are configured on a separate
interface. BIRD learns them from the kernel like any other address.

## Build variants

| Command | Result |
|---|---|
| `make image` | Images for virtual and physical machines. The kernel is `linux-lts` of Alpine, with drivers and firmware for common server network cards. Drivers without matching hardware use space in the image, but are not loaded |
| `make container` | Container image without a kernel, boot loader, or slots. The container runtime controls the interfaces that are not configured |
| `make image-vm` | Image for virtual machines only, with the kernel `linux-virt`. It saves about 6 MB of memory and 13 MB of download size. It is not part of releases. `AXION_OUT=/src/out/vm/ make e2e` tests it |

## Not included

* dm-verity
* Routing protocols other than BGP
* A `unit 0`: units are only for VLANs, and untagged addresses are configured on the interface
  itself
* TCP-AO, which requires a kernel option that Alpine does not enable
