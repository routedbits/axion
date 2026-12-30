# Axion architecture

Axion is an immutable x86-64 software router for small provider VMs. The goals,
in priority order: correct and recoverable, small (disk and RAM), easy to extend.

## Decisions

| Topic | Choice | Alternatives and why not |
|---|---|---|
| Base | Alpine userland and kernel, modules trimmed to a list | Debian minimal: glibc, dpkg and systemd cost 100+ MB. Buildroot: smaller still, but we would own every CVE rebuild. |
| Routing | BIRD 3 from Alpine (tracks upstream) | FRR: several daemons, far more RAM. |
| Management language | Go, one static binary for daemon and command line | Rust: a few MB less RAM, slower to extend. Shell/Python: untestable or large. |
| Process supervision | BusyBox init (`respawn`) | systemd/OpenRC: size. BIRD is a sibling of the daemon, so restarting management never drops BGP. |
| Firewall | nftables, whole ruleset replaced in one atomic transaction | |
| Interfaces | netlink directly | No `ip` / `wg` binaries needed in the image. |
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
exit. The daemon's watchdog restarts services that run but do not answer.

| Package | Task |
|---|---|
| `internal/sshd` | SSH server in the daemon; its sessions are the same command line |
| `internal/dhcp` | Supervises the BusyBox DHCP clients and applies their leases |
| `internal/certs` | Certificates from ACME servers; checks over HTTP, with port 80 open only meanwhile, or DNS |
| `internal/backup` | Pushes saved configurations to git repositories. It speaks only the part of git that pushing needs, which avoids a dependency |
| `internal/logs`, `telemetry` | One buffer for kernel, BIRD and daemon; shipping to Loki, syslog and remote write |
| `internal/collector` | Metrics, for scraping and for remote write |
| `internal/health` | Watchdog |
| `internal/relay` | Connects BIRD to BMP stations in routing instances, which BIRD 3.4 cannot do itself |
| `internal/vrf` | Instances as Linux VRF devices; the sockets of the router itself are bound to one |

Swap is on compressed memory (zram), never on disk. See [Memory](memory.md).

## Variants

The same userland is built in three ways:

* `make image`: kernel `linux-virt`, for virtual machines.
* `make image KERNEL=lts`: kernel `linux-lts` with drivers and firmware for
  common server network cards.
* `make container`: no kernel, no boot loader, no slots. The runtime owns the
  interfaces that the configuration does not mention.

## Deliberately not included

VLANs, NAT, an NTP client, dm-verity, and routing protocols other than BGP.
Units (`unit 0`) are omitted from the interface hierarchy; Linux interface names
are used directly. TCP-AO needs a kernel option that Alpine does not set.
