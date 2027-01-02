# Release notes

`show system version` displays the version of a router, and `help releases` the notes of this
version. The notes of all versions are on the [releases
page](https://github.com/routedbits/axion/releases) of the project.

Versions are numbered `MAJOR.MINOR.PATCH`. Before version 1.0, a new minor version can change the
configuration, commands, API, or metrics. Its release notes then describe the required steps. A
patch version only contains fixes. From version 1.0, only a new major version can contain
incompatible changes.

## Changed names

These names changed after version 0.1.0-rc.3. The old names are refused.

| Old name | New name |
|---|---|
| `protocols bgp ... keep-filtered` | `keep-received` |
| `protocols bgp ... graceful-restart aware` | `graceful-restart helper` |
| `routing-options forwarding-table check-interval` | `sync-interval` |
| `nat ... then off` | `then no-translation` |
| `request system software boot` | `request system software select` |
| `POST /v1/system/software/boot` | `POST /v1/system/software/select` |
| `show route` and `GET /v1/routes`: type `blackhole` | `discard`. The community `blackhole` keeps its name |

Metrics that contain a point in time now end with `_timestamp_seconds` instead of `_seconds`:

* `axion_bgp_session_state_change_timestamp_seconds`
* `axion_certificate_expiry_timestamp_seconds`
* `axion_wireguard_last_handshake_timestamp_seconds`

`axion_bgp_routes_rejected` is now missing instead of 0 without `keep-received`, because the number is
unknown. A query that adds it needs a fallback:

```
axion_bgp_routes_accepted + axion_bgp_routes_rejected or axion_bgp_routes_accepted
```

### Before you upgrade

If the configuration contains one of the old statements, the new version cannot use it, and the
router [returns to the previous version](upgrade.md#how-slots-work). To avoid this:

1. [Save the configuration](backup.md#save-and-restore-over-ssh) as a super-user, because other
   users do not receive the secrets. Replace the old names in this copy.
2. Delete the old statements on the router. For `then off`, delete the whole NAT rule. Use `commit
   confirmed`, and then `commit`.
3. Upgrade, and verify the version with `show system version` after the restart. Version 0.1.0-rc.3
   does not show why a new version was not kept.
4. Load the copy with `load replace`. Use `commit confirmed`, and then `commit`.

Until the copy is loaded:

* Traffic that `then off` excluded is translated if a later NAT rule matches it.
* Deleting `check-interval` and adding `sync-interval` each reinstall all routes of the instance,
  which interrupts traffic briefly.

**Containers have no previous version.** Complete steps 1 and 2 before you replace the image.
Otherwise, the router starts with an older configuration or none, and you may lose access. Also
replace the old names in the startup file.

After the upgrade, `rollback` cannot load commits that contain old names.

### Builds from the main branch

If you use a build from the main branch, these names changed as well:

| Old name | New name |
|---|---|
| `interfaces bondN bundle` | `interfaces bondN bond` |
| `firewall source-check interface <name> inet`, `inet6` | `family inet`, `family inet6` |
| `request maintenance shutdown` | `request maintenance close-sessions` |
| `POST /v1/maintenance/shutdown` | `POST /v1/maintenance/close-sessions` |
| `GET /v1/maintenance`: `shutdown` | `close_sessions` |
| `GET /v1/interfaces`: `bundled`, and `bundle` in `member` | `bond` in both places |
| Metric `axion_bundle_member_active`, label `bundle` | `axion_bond_member_active`, label `bond` |
| Alert `AxionBundleMemberDown` | `AxionBondMemberDown` |

These metrics now end with `_timestamp_seconds` as well:

* `axion_certificate_authority_expiry_timestamp_seconds`
* `axion_dns_signatures_expiry_timestamp_seconds`
* `axion_dns_zone_changed_timestamp_seconds`

In step 2, also:

* **Source address validation:** delete each `source-check interface <name>` completely. Source
  addresses are not validated until the copy is loaded.
* **Bonds:** delete the whole interface `bondN`, and configure its addresses and units on one former
  member. Change all statements that refer to the bond: some are refused without it, others have no
  effect. A switch that requires LACP may not use the port. Use the console if your access depends
  on the bond.
* **Maintenance mode:** end it with `request maintenance stop`, and do not use `request system reboot
  drain` for this upgrade. The new version cannot read this state, and returns to service
  immediately. To move traffic away first, set `disable` for the BGP neighbors. Loading the copy
  enables them again.

After the upgrade, import the [dashboards and alert rules](grafana.md) again.

## This version

A build between two releases, without notes.
