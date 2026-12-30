# Axion architecture

Axion is an immutable x86-64 software router for small provider VMs. The goals,
in priority order: correct and recoverable, small (disk and RAM), easy to extend.

## Decisions

| Topic | Choice | Alternatives and why not |
|---|---|---|
| Base | Alpine userland + `linux-virt` kernel, modules trimmed to a whitelist | Debian minimal: glibc, dpkg and systemd cost 100+ MB. Buildroot: smaller still, but we would own every CVE rebuild. |
| Routing | BIRD 3 from Alpine (tracks upstream) | FRR: several daemons, far more RAM. |
| Management language | Go, one static multi-call binary | Rust: a few MB less RAM, slower to extend. Shell/Python: untestable or large. |
| Process supervision | BusyBox init (`respawn`) | systemd/OpenRC: size. BIRD is a sibling of `axiond`, so restarting management never drops BGP. |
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
| 5 | `axion-config` | ext4: configuration, history, TLS key. The only writable partition in normal use. |

`/` is read-only; `/run`, `/tmp` and `/var` are tmpfs; `/config` is mounted
`nosuid,nodev,noexec`. The ISO boots the same squashfs with `/config` on tmpfs.

### Upgrade

1. The signed bundle is streamed into the inactive slot; its Ed25519 signature
   covers the manifest (version, size, SHA-256). The slot is read back and re-hashed.
2. `axion_try=<slot>` is written to `grubenv`. GRUB clears it *before* booting,
   so a hang, panic or power loss falls back to the old slot.
3. Once `axiond` has applied the saved configuration and BIRD answers, the slot
   becomes the default. If that does not happen in time, the system reboots into
   the old slot.

## Management plane

    console / remote CLI ──┐
    automation ────────────┴─ HTTP API ─ engine ─ features ─ netlink | nft | BIRD

The CLI is only an API client: anything it can do, automation can do.

* `internal/schema`: describes the configuration language as data.
* `internal/config`: the configuration tree; Junos-style, `set` and JSON formats; diff.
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

## Deliberately not included yet

DHCP client, VLANs, NAT, SSH, NTP, dm-verity. Units (`unit 0`) are omitted from
the interface hierarchy; Linux interface names are used directly.
