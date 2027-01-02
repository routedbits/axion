# API

The router is managed through an HTTP API, which the command line uses as well. Everything that the
command line does can therefore be automated. Requests and responses are JSON unless noted
otherwise. Errors have a corresponding HTTP status and a body in the form `{"error": "..."}`.

* [Get started](#get-started): certificate, token, first request
* [Find the request for a command](#find-the-request-for-a-command): display the request of a command
* [Change the configuration](#change-the-configuration): candidate, check, commit, lock
* [Requests](#requests): all requests by topic
* [Query routes](#query-routes): parameters and paging
* [Probes](#probes): path MTU, multipath tests

## Get started

Enable the API with `system services api enable`, see [System management](management.md#api). It
uses HTTPS on port 8443.

1. Obtain the certificate once, and compare its SHA-256 fingerprint with the output of
   `show system`. It is self-signed unless you [configure a certificate](certificates.md). Then
   trust only this certificate with `--cacert`:

```sh
openssl s_client -connect 192.0.2.10:8443 </dev/null | openssl x509 > edge1.pem
openssl x509 -in edge1.pem -noout -fingerprint -sha256
```

2. Create a token with `request api-token`. It remains valid until it is removed from the
   configuration. Alternatively, `POST /v1/login` with `{"user", "password"}` returns a token for a
   session.
3. Send a request:

```sh
export AXION=https://192.0.2.10:8443 TOKEN=axt_...
curl --cacert edge1.pem -H "Authorization: Bearer $TOKEN" $AXION/v1/bgp/sessions
```

## Find the request for a command

Add `| display request` to any command to display its request:

```
admin@edge1> show bgp | display request
GET /v1/bgp/sessions
admin@edge1> request system clock set "2026-12-30 14:05" | display request
POST /v1/system/clock
{
  "time": "2026-12-30 14:05"
}
```

* The address and the login are omitted.
* A command that changes something, or starts something such as a ping, **is not executed**. You
  only see its requests up to that point.
* The content of a file or an image is displayed as `<the input as it is>`.
* Secrets that you enter are displayed.

## Change the configuration

```sh
api() { curl -sf --cacert edge1.pem -H "Authorization: Bearer $TOKEN" "$@"; }

# change statements; all operations succeed, or none
api -X PATCH $AXION/v1/config/candidate -d '{"operations": [
  {"op": "set", "path": ["interfaces", "eth1", "mtu", "9000"]},
  {"op": "delete", "path": ["interfaces", "eth1", "disable"]}]}'

# or load a file: mode merge or replace, format text, set or json
api -X PUT "$AXION/v1/config/candidate?mode=replace&format=text" --data-binary @edge1.conf

api "$AXION/v1/config/diff"
api -X POST $AXION/v1/config/check
api -X POST $AXION/v1/config/commit -d '{"comment": "from git", "confirm_minutes": 5}'
# confirm the commit if the router is still reachable
api -X POST $AXION/v1/config/commit -d '{}'
```

All users share the candidate configuration. To detect changes by others, send the `Axion-Revision`
header of `GET /v1/config?source=candidate` as `revision` in the commit. The commit fails with
status 409 if someone else has changed the candidate in the meantime.

### Lock the configuration

To prevent changes by others, lock the configuration. The lock lasts as long as the request that
created it, so a program cannot leave it behind. The first line of the response contains the `id`
that your changes require:

```sh
curl -sN -X POST $AXION/v1/config/lock ... &       # {"id": "...", "user": "ci", ...}
api -X PATCH -H "Axion-Lock: $ID" $AXION/v1/config/candidate -d '...'
api -X POST -H "Axion-Lock: $ID" $AXION/v1/config/commit -d '{}'
kill %1                                            # releases the lock
```

* Uncommitted changes are discarded when the lock ends.
* Changes by others fail with status 423.
* The lock request fails with status 409 if the candidate already contains uncommitted changes.
* Your changes fail with status 409 if someone has cleared your lock.

## Requests

The class is the minimum [class of the user](management.md#users).

### Sessions and users

| Request | Class | Description |
|---|---|---|
| `POST /v1/login` | none | Create a session |
| `GET /v1/banner` | none | Text that is displayed before the login |
| `POST /v1/logout` | read-only | End the session. `?reason=idle` logs that it was idle |
| `GET /v1/session` | read-only | User and class. Does not count as activity in `show users`. `?wait=true` responds when the session ends, or after a minute |
| `GET /v1/users` | read-only | Logged-in users, with source address, login time, last activity, and an ID for each login |
| `POST /v1/users/logout` | super-user | End a login of another user, `{"id": 3}`, or all logins of a user except your own, `{"user": "kim"}`. Returns the number of ended logins |
| `GET /v1/system/lockouts` | read-only | Failed logins by address |
| `POST /v1/system/lockouts/clear` | operator | `{"source": "192.0.2.1"}`, or `{}` for all |

### Configuration

| Request | Class | Description |
|---|---|---|
| `GET /v1/config` | read-only | `source=running\|candidate\|<number>`, `format=text\|set\|json`, `path=...` (can be repeated) |
| `GET /v1/config/diff` | read-only | `from` and `to`, with the same values as `source` above |
| `GET /v1/config/history` | read-only | List of commits |
| `GET /v1/config/complete` | read-only | Possible continuations of `path` |
| `GET /v1/config/schema` | read-only | Description of the statement `path=...`, by its full path or its name |
| `PATCH /v1/config/candidate` | super-user | Operations `set`, `delete`, `before`, `after`, and `rename` and `copy` with the new path in `to`. After `rename`, `references` contains the other statements that were changed |
| `PUT /v1/config/candidate` | super-user | Load a configuration, with `mode` and `format` |
| `POST /v1/config/candidate/fetch` | super-user | Load a configuration from a `url`, with `sha256`, `mode`, and `format`. The router downloads it |
| `POST /v1/config/check` | super-user | Check the candidate |
| `GET /v1/config/lock` | read-only | Owner of the lock, or `null` |
| `POST /v1/config/lock` | super-user | Lock the configuration for the duration of this request, see [Lock the configuration](#lock-the-configuration) |
| `DELETE /v1/config/lock` | super-user | Release your own lock with the header `Axion-Lock`. Without the header, release the lock of any user |
| `POST /v1/config/commit` | super-user | `comment`, `confirm_minutes`, `revision` |
| `POST /v1/config/rollback` | super-user | Load an earlier configuration into the candidate: `{"id": 1}` |

### Interfaces and neighbors

| Request | Class | Description |
|---|---|---|
| `GET /v1/interfaces` | read-only | State, counters, rates |
| `GET /v1/offloads` | read-only | Hardware offloads, queues, and interrupts of network cards. `?interface=eth0` for one interface |
| `GET /v1/pluggables` | read-only | Pluggable modules, such as SFP. `?interface=eth0` for one interface |
| `GET /v1/neighbors` | read-only | ARP and neighbor discovery entries |
| `POST /v1/neighbors/clear` | operator | Delete an entry by `address`, with an optional `instance`, or all entries of an `interface`. Permanent entries are kept. Returns the number of `cleared` entries |
| `GET /v1/mac-addresses` | read-only | Hosts behind the members of [bridges](bridges.md#bridging) and the remote ends of [VXLAN](tunnels.md#vxlan). `interface` is a member or bridge, `mac` an address |
| `GET /v1/lldp/neighbors` | read-only | LLDP neighbors |
| `GET /v1/vrrp` | read-only | VRRP groups and their state |
| `GET /v1/dhcp` | read-only | DHCP leases |
| `GET /v1/dhcp/relay` | read-only | DHCP relay: interfaces, servers, counters |
| `GET /v1/wireguard` | read-only | WireGuard tunnels |
| `POST /v1/wireguard/keypair` | read-only | Generate a key pair. It is not stored |
| `GET /v1/router-advertisements` | read-only | Interfaces with router advertisements |

### Routing

| Request | Class | Description |
|---|---|---|
| `GET /v1/bgp/sessions` | read-only | BGP sessions |
| `POST /v1/bgp/clear` | operator | `neighbor`, `instance`, `soft` |
| `GET /v1/routes` | read-only | Routes, see [Query routes](#query-routes) |
| `GET /v1/routes/checks` | read-only | State of the gateway checks of static routes |
| `GET /v1/routes/summary` | read-only | Size of the routing tables |
| `GET /v1/routes/connections` | read-only | RPKI servers and BMP collectors |
| `POST /v1/rpki/clear` | operator | Reconnect to a `server` |
| `GET /v1/bmp/stations` | read-only | Connections to BMP collectors: addresses, state, sent and queued bytes, attempts, and the last error |
| `POST /v1/bmp/clear` | operator | Reconnect to a `station` |
| `GET /v1/rpki/prefixes` | read-only | RPKI entries: `for` (address or prefix), `as`, `server`, `limit` (up to 10000) |

### Firewall and NAT

| Request | Class | Description |
|---|---|---|
| `GET /v1/firewall/filters` | read-only | All filters with their directions, terms, packets, and bytes, and the packets above a `maximum-rate` |
| `GET /v1/nat/rules` | read-only | Connections per NAT rule |
| `GET /v1/nat64` | read-only | NAT64: settings, number of clients, dropped packets |
| `GET /v1/nat64/clients` | read-only | IPv6 clients of NAT64 |
| `GET /v1/nat/translations` | read-only | Active translations: `address` (or prefix), `limit` (up to 10000) |
| `GET /v1/firewall/rules` | super-user | nftables ruleset, as text |

### DNS servers

| Request | Class | Description |
|---|---|---|
| `GET /v1/dns` | read-only | DNS servers and their zones: state, checksums, keys |
| `GET /v1/dns/zones/{server}/{zone}` | read-only | Contents of a zone. `version=1` for the previous version |
| `PUT /v1/dns/zones/{server}/{zone}` | super-user | Replace the contents with the text in the body. `changed` is false if they were identical. Status 422 if they are invalid |
| `DELETE /v1/dns/zones/{server}/{zone}` | super-user | Delete the contents. Status 409 while the zone is configured |
| `GET /v1/dns/zones/{server}/{zone}/history` | read-only | Versions, latest first |
| `POST /v1/dns/zones/{server}/{zone}/records` | super-user | Change single records, see [DNS](dns.md#change-single-records) |
| `POST /v1/dns/zones/{server}/{zone}/rollback` | super-user | Restore a previous version: `{"version": 1}` |

### Maintenance mode

| Request | Class | Description |
|---|---|---|
| `GET /v1/maintenance` | read-only | Active maintenance, with state, active routes, and traffic for each session. `vrrp` contains the groups, for the whole router or an interface. `interface_rates` is present for an interface |
| `POST /v1/maintenance/start` | operator | Move traffic away: `{"neighbor": "192.0.2.1", "instance": "blue", "text": "new cable", "minutes": 60}`, `{"interface": "eth0"}`, or `{}` for the router. Repeat the request to change the text or the time limit |
| `POST /v1/maintenance/close-sessions` | operator | Close the sessions, with the same `neighbor` and `instance`, or `interface` |
| `POST /v1/maintenance/restart` | operator | Move traffic away, restart, and return to service when the routes are back: `{"text": "new kernel", "minutes": 10}`, or `{}`. `minutes` limits each of the two waiting periods. After it is complete, `GET /v1/maintenance` no longer contains it |
| `POST /v1/maintenance/stop` | operator | Return to service, with the same `neighbor` and `instance`, or `interface`. The response is sent when this is complete, which can take slightly more than a minute. Meanwhile, `GET /v1/maintenance` contains it with `ending` |

### Monitoring and diagnostics

| Request | Class | Description |
|---|---|---|
| `GET /v1/sflow` | read-only | sFlow samples: taken, sent, lost |
| `GET /v1/logs` | read-only | `source`, `level`, `since`, `match`, `last`, `follow` |
| `GET /v1/metrics` | read-only | Prometheus text format |
| `POST /v1/probe` | operator | ping, traceroute, and mtr. Returns one line of JSON per event, see [Probes](#probes) |
| `GET /v1/speed-test` | read-only | State of the test server, and the last tests |
| `POST /v1/speed-test` | operator | Measure the throughput to an iperf3 server, `target`. Returns a line of JSON for each second, and a summary. The options are the same as on the command line. `bitrate` is a number in bits per second |
| `GET /v1/capture` | operator | `interface`, `filter`, `count`, `format=pcap` |
| `GET /v1/services` | read-only | Processes and parts of the management daemon, and their health |
| `POST /v1/services/{name}/restart` | operator | Restart a service |

### System

| Request | Class | Description |
|---|---|---|
| `GET /v1/system` | read-only | Version, memory, CPU, fingerprints |
| `GET /v1/system/hardware` | read-only | Manufacturer, model, firmware, processor, and network cards. Serial numbers require the class operator |
| `POST /v1/system/reboot` | operator | Restart the router |
| `POST /v1/system/poweroff` | operator | Shut down the router |
| `POST /v1/system/api-token` | super-user | Generate a token |
| `GET /v1/system/packages` | read-only | Software in the image, with versions |
| `GET /v1/system/clock` | read-only | Time, and state of the NTP servers |
| `GET /v1/system/guest-agent` | read-only | Permissions and requests of the hypervisor |
| `POST /v1/system/clock` | super-user | Set the clock: `time`, such as `2026-12-30T14:05:00Z` |
| `GET /v1/system/cpu` | read-only | Usage of each processor: now, over 1, 5, and 15 minutes, and in total |
| `GET /v1/system/processes` | read-only | All processes. The response takes a second, during which the usage is measured |
| `GET /v1/system/memory` | read-only | Memory usage, and state of the memory protection |
| `POST /v1/system/memory/resume` | operator | Start BGP and RPKI now, after they were stopped by the memory protection |
| `GET /v1/system/dynamic-dns` | read-only | Dynamic DNS names and their state |
| `POST /v1/system/dynamic-dns/{name}/update` | super-user | Update now. `?adopt=true` also replaces records of others |
| `GET /v1/system/backup` | read-only | State of the backups to git. `waiting` counts configurations, and `waiting_files` the contents of zones |
| `POST /v1/system/backup/{name}/push` | super-user | Push now. `?adopt=true` replaces the files of others in the directory of this router |
| `GET /v1/system/certificates` | read-only | Names, issuer, validity |
| `GET /v1/system/certificate-authorities` | read-only | Certificates of private CAs, and their validity |
| `POST /v1/system/certificates/{name}/renew` | operator | Renew an ACME certificate now |

### Installation and upgrade

| Request | Class | Description |
|---|---|---|
| `GET /v1/system/disks` | operator | Disks for the installation |
| `POST /v1/system/install` | super-user | Install to a disk: `{"disk": "vda"}` |
| `GET /v1/system/software` | read-only | Image slots. `file_sha256` is the checksum of the image |
| `PUT /v1/system/software` | super-user | Install the image in the body. `?sha256=` refuses any other image, and `?stage=true` does not select it for the next start |
| `POST /v1/system/software/fetch` | super-user | Install an image from a URL: `url`, `sha256`, `stage` |
| `POST /v1/system/software/select` | super-user | Select the slot for the next start: `slot` is `a` or `b` |
| `POST /v1/system/software/rollback` | super-user | Select the other slot for the next start |

## Query routes

`GET /v1/routes` has these parameters:

| Parameter | Meaning |
|---|---|
| `for` | An address, a prefix, or a name that contains a dot |
| `family=inet\|inet6`, `instance` | Address family and routing instance |
| `neighbor` | Routes of a BGP neighbor |
| `view=received\|filtered\|advertised` | Routes of the neighbor before the import policy, rejected routes, or advertised routes |
| `active=true` | Only active routes |
| `orlonger=true`, `protocol=bgp`, `origin-as`, `through-as`, `neighbor-as`, `as-path`, `as-path-length`, `community`, `rpki` | Filters, see [Filter routes](routes.md#filter-routes) |
| `limit` | Maximum number of routes, up to 10000 |
| `after=<prefix>` | Continue after this prefix |
| `count=true` | Return only the `total` |

* Routes are sorted by prefix, and the response contains their `total` number. All paths to a
  prefix are returned together, even if this exceeds `limit`.
* If the response is `truncated`, repeat the request with the last prefix as `after`.
* If `for` is a name, `lookup` contains the addresses that DNS returned to this router (up to 8),
  the addresses `without_route`, and the `failed` address families. `limit` then applies to each
  address, and there are no further pages.
* `inactive_reason` explains why a path is [not active](routes.md#best-path-selection), and `rpki`
  contains its validation state.

## Probes

`POST /v1/probe` supports these options in addition to those of the command line:

* With `hops`, the minimum `size` is 2.
* `path_mtu=true` searches the [path MTU](troubleshooting.md#path-mtu). The response contains a
  `result` for each `size`, a second one if a reply arrives late, and `path_mtu` at the end.
* `paths` tests [several paths](troubleshooting.md#multipath-testing) with TCP to a `port`, 443 by
  default. Each `result` contains its `flow`. A `hop` of 0 indicates packets to the destination.
