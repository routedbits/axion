# API

HTTPS on port 8443, once `system services api enable` is set
([how](management.md#api)). Requests and answers are JSON unless noted. Errors
have a fitting status and `{"error": "..."}`.

```sh
export AXION=https://192.0.2.10:8443 TOKEN=axt_...
curl --cacert edge1.pem -H "Authorization: Bearer $TOKEN" $AXION/v1/bgp/sessions
```

The certificate is self-signed unless you
[configure one](certificates.md). Fetch it once, compare its SHA-256
fingerprint with `show system`, then trust exactly this one with `--cacert`.

A token comes from `request api-token` and stays valid until it is removed from
the configuration. `POST /v1/login` with `{"user", "password"}` gives one for a
session.

## Find the right request

The command line uses nothing but this API. Put `| display request` behind any
command to see how it does it:

```
admin@edge1> show bgp | display request
GET /v1/bgp/sessions
admin@edge1> request system clock set "2026-12-30 14:05" | display request
POST /v1/system/clock
{
  "time": "2026-12-30 14:05"
}
```

Address and login are left out. A command that would change something, or start
something like a ping, **is not carried out**: you see its request up to there. In
place of a file or an image it says `<the input as it is>`. Secrets that you type
are shown.

## Change the configuration

```sh
api() { curl -sf --cacert edge1.pem -H "Authorization: Bearer $TOKEN" "$@"; }

# single statements; all of them or none
api -X PATCH $AXION/v1/config/candidate -d '{"operations": [
  {"op": "set", "path": ["interfaces", "eth1", "mtu", "9000"]},
  {"op": "delete", "path": ["interfaces", "eth1", "disable"]}]}'

# or a file: mode merge or replace, format text, set or json
api -X PUT "$AXION/v1/config/candidate?mode=replace&format=text" --data-binary @edge1.conf

api "$AXION/v1/config/diff"
api -X POST $AXION/v1/config/check
api -X POST $AXION/v1/config/commit -d '{"comment": "from git", "confirm_minutes": 5}'
# still reachable? then keep it
api -X POST $AXION/v1/config/commit -d '{}'
```

The candidate is shared. To notice changes by others, send the `Axion-Revision`
header of `GET /v1/config?source=candidate` as `revision` in the commit; it
fails with status 409 if someone else was faster.

To keep everybody else out meanwhile, lock it. The lock lasts as long as the request
that takes it, so that no program can leave it behind. Its first line has the `id` that
your changes need:

```sh
curl -sN -X POST $AXION/v1/config/lock ... &       # {"id": "...", "user": "ci", ...}
api -X PATCH -H "Axion-Lock: $ID" $AXION/v1/config/candidate -d '...'
api -X POST -H "Axion-Lock: $ID" $AXION/v1/config/commit -d '{}'
kill %1                                            # unlocks it
```

When the lock ends, changes that are not committed are discarded. Others get status 423 for
changes. Locking fails with 409 if the candidate has open changes already. You get 409 if somebody has cleared your lock.

## Requests

| Request | Class | |
|---|---|---|
| `POST /v1/login` | none | Open a session |
| `GET /v1/banner` | none | Text before the login |
| `POST /v1/logout` | read-only | End the session. `?reason=idle` logs that nobody used it |
| `GET /v1/session` | read-only | User and class. Does not count as use in `show users`. `?wait=true` answers when the login ends, or after a minute |
| `GET /v1/config` | read-only | `source=running\|candidate\|<number>`, `format=text\|set\|json`, `path=...` (repeated) |
| `GET /v1/config/diff` | read-only | `from`, `to`, as `source` above |
| `GET /v1/config/history` | read-only | Commits |
| `GET /v1/config/complete` | read-only | What may follow `path` |
| `GET /v1/config/schema` | read-only | Explains the statement `path=...`, from the top or by its name |
| `PATCH /v1/config/candidate` | super-user | Operations `set`, `delete`, `before`, `after`, and `rename` and `copy` with the new path in `to`. After `rename`, `references` has the statements that changed as well |
| `PUT /v1/config/candidate` | super-user | A whole configuration, `mode`, `format` |
| `POST /v1/config/candidate/fetch` | super-user | The same from a `url`, with `sha256`, `mode` and `format`. The router downloads it |
| `POST /v1/config/check` | super-user | Check the candidate |
| `GET /v1/config/lock` | read-only | Who has locked the configuration, or `null` |
| `POST /v1/config/lock` | super-user | Lock it for as long as this request lasts, see above |
| `DELETE /v1/config/lock` | super-user | End your own lock with the header `Axion-Lock`, without it that of anybody |
| `POST /v1/config/commit` | super-user | `comment`, `confirm_minutes`, `revision` |
| `POST /v1/config/rollback` | super-user | `{"id": 1}` into the candidate |
| `GET /v1/interfaces` | read-only | State, counters, rates |
| `GET /v1/offloads` | read-only | What network cards do by themselves, their queues and interrupts. `?interface=eth0` for one |
| `GET /v1/pluggables` | read-only | Pluggable modules, such as SFP. `?interface=eth0` for only that one |
| `GET /v1/neighbors` | read-only | ARP and ND |
| `POST /v1/neighbors/clear` | operator | Forgets neighbors: `address`, which is in `instance` or in none, or all on an `interface`. Permanent ones stay. Returns how many were `cleared` |
| `GET /v1/mac-addresses` | read-only | Hosts behind the members of [bridges](bridges.md#bridges) and the ends of [VXLAN](tunnels.md#vxlan). `interface` is a member or bridge, `mac` an address |
| `GET /v1/sflow` | read-only | Samples of the traffic that were taken, sent and lost |
| `GET /v1/lldp/neighbors` | read-only | The other ends of cables, as they describe themselves |
| `GET /v1/dns` | read-only | DNS servers and their zones: state, checksums, keys |
| `GET /v1/dns/zones/{server}/{zone}` | read-only | Contents of a zone, `version=1` for those before |
| `PUT /v1/dns/zones/{server}/{zone}` | super-user | Replace the contents with the text in the body. `changed` is false if they were the same. 422 if they are wrong |
| `DELETE /v1/dns/zones/{server}/{zone}` | super-user | Forget the contents. 409 while the zone is configured |
| `GET /v1/dns/zones/{server}/{zone}/history` | read-only | Versions, the newest first |
| `POST /v1/dns/zones/{server}/{zone}/records` | super-user | Change single records, see [DNS](dns.md#change-a-record-in-an-emergency) |
| `POST /v1/dns/zones/{server}/{zone}/rollback` | super-user | `{"version": 1}` returns to the contents before |
| `GET /v1/vrrp` | read-only | Addresses that this router shares with others (VRRP) |
| `GET /v1/dhcp` | read-only | Leases |
| `GET /v1/dhcp/relay` | read-only | What the DHCP relay has passed on |
| `GET /v1/wireguard` | read-only | Tunnels |
| `POST /v1/wireguard/keypair` | read-only | New keys; nothing is stored |
| `GET /v1/bgp/sessions` | read-only | Sessions |
| `POST /v1/bgp/clear` | operator | `neighbor`, `instance`, `soft` |
| `GET /v1/routes` | read-only | `for`, `neighbor`, `instance`, `family=inet\|inet6`, `view=received\|filtered\|advertised`, `active=true`, `limit` (up to 10000), `after=<prefix>`. Ordered by prefix, with the `total`. `for` is an address, a prefix or a name with a dot: then `lookup` has the addresses that DNS told this router, up to 8, those `without_route`, and `failed` families. `limit` counts for each address then, and there are no further pages. All paths to a prefix are together, also if they are more than `limit`. If the answer is `truncated`, continue with the last prefix as `after`. Filters are those of [`show route`](routes.md#find-routes): `orlonger=true`, `protocol=bgp`, `origin-as`, `through-as`, `neighbor-as`, `as-path`, `as-path-length`, `community`, `rpki`; `count=true` returns only the `total`. `inactive_reason` and `rpki` are [what decided against a path](routes.md#why-a-route-is-not-the-active-one) and its RPKI state |
| `GET /v1/routes/checks` | read-only | Whether the gateways of static routes answer |
| `GET /v1/routes/summary` | read-only | Size of the tables |
| `GET /v1/routes/connections` | read-only | RPKI caches, BMP collectors |
| `GET /v1/router-advertisements` | read-only | Interfaces with router advertisements |
| `POST /v1/rpki/clear` | operator | `server`: connect anew |
| `GET /v1/bmp/stations` | read-only | Connections to BMP stations: addresses, state, bytes sent and waiting, attempts and the last error |
| `POST /v1/bmp/clear` | operator | `station`: connect anew |
| `GET /v1/rpki/prefixes` | read-only | Which AS may announce what: `for` (address or prefix), `as`, `server`, `limit` (up to 10000) |
| `GET /v1/firewall/filters` | read-only | All filters, where they are used, their terms with packets and bytes, and what exceeded a `maximum-rate` |
| `GET /v1/nat/rules` | read-only | Connections per NAT rule |
| `GET /v1/nat/translations` | read-only | Active translations: `address` (or prefix), `limit` (up to 10000) |
| `GET /v1/firewall/rules` | super-user | nftables ruleset, text |
| `GET /v1/logs` | read-only | `source`, `level`, `since`, `match`, `last`, `follow` |
| `GET /v1/metrics` | read-only | Prometheus text format |
| `POST /v1/probe` | operator | ping, traceroute, mtr; a line of JSON per event. With `hops`, the `size` is at least 2. `path_mtu=true` searches the [path MTU](troubleshooting.md#find-the-path-mtu): a `result` for each `size`, another one if its answer comes late, and `path_mtu` at the end. `paths` tests [several paths](troubleshooting.md#test-several-paths) with TCP to a `port`, 443 by default: each `result` has its `flow`, and a `hop` of 0 for packets to the destination |
| `GET /v1/speed-test` | read-only | The server against which others measure, and the last tests |
| `POST /v1/speed-test` | operator | Measures the throughput to an iperf3 server, `target`; a line of JSON for each second and a summary at the end. Options as on the command line; `bitrate` is a number of bits per second |
| `GET /v1/capture` | operator | `interface`, `filter`, `count`, `format=pcap` |
| `GET /v1/services` | read-only | Processes and parts of the management daemon, and their health |
| `POST /v1/services/{name}/restart` | operator | |
| `GET /v1/system` | read-only | Version, memory, CPU, fingerprints |
| `GET /v1/system/hardware` | read-only | Manufacturer, model, firmware, processor and network cards; serial numbers for operators only |
| `POST /v1/system/reboot` | operator | |
| `POST /v1/system/poweroff` | operator | |
| `POST /v1/system/api-token` | super-user | Generate a token |
| `GET /v1/system/packages` | read-only | Software in the image, with versions |
| `GET /v1/system/clock` | read-only | Time, and state of the NTP servers |
| `GET /v1/system/guest-agent` | read-only | What the host of the virtual machine may do, and has asked for |
| `POST /v1/system/clock` | super-user | `time`, such as `2026-12-30T14:05:00Z` |
| `GET /v1/system/cpu` | read-only | What each processor does: now, over 1, 5 and 15 minutes, and in total |
| `GET /v1/system/processes` | read-only | All processes; the answer takes a second, in which they are measured |
| `GET /v1/system/memory` | read-only | State of the memory protection |
| `POST /v1/system/memory/resume` | operator | Let BGP and RPKI start again now |
| `GET /v1/maintenance` | read-only | What is out of service, and for each session its state, active routes and traffic. `vrrp` has the groups, if it is the whole router or an interface. An interface has `interface_rates` |
| `POST /v1/maintenance/start` | operator | `{"neighbor": "192.0.2.1", "instance": "blue", "text": "new cable", "minutes": 60}`, `{"interface": "eth0"}`, or `{}` for the router: move traffic away. Again for another text and end |
| `POST /v1/maintenance/shutdown` | operator | The same `neighbor` and `instance`, or `interface`: close the sessions |
| `POST /v1/maintenance/restart` | operator | `{"text": "new kernel", "minutes": 10}`, or `{}`: move traffic away, restart, and return to service with the routes. `minutes` is the longest time for each wait. `GET /v1/maintenance` has nothing of it once it is over |
| `POST /v1/maintenance/stop` | operator | The same `neighbor` and `instance`, or `interface`: return to service |
| `GET /v1/users` | read-only | Who is logged in, from where, since when and last active when, with an ID for each login |
| `POST /v1/users/logout` | super-user | End a login of somebody else: `{"id": 3}`, or all of a user but the own one: `{"user": "kim"}`. Returns how many |
| `GET /v1/system/lockouts` | read-only | Failed logins by address |
| `POST /v1/system/lockouts/clear` | operator | `{"source": "192.0.2.1"}`, or `{}` for all |
| `GET /v1/system/dynamic-dns` | read-only | Names in DNS that follow the addresses of this router |
| `POST /v1/system/dynamic-dns/{name}/update` | super-user | Compare now; `?adopt=true` replaces what others have made |
| `GET /v1/system/backup` | read-only | Copies of the configuration in git repositories. `waiting` counts configurations, `waiting_files` contents of zones |
| `POST /v1/system/backup/{name}/push` | super-user | Push now; `?adopt=true` replaces what somebody else has put into the directory of this router |
| `GET /v1/system/certificates` | read-only | Names, issuer, validity |
| `GET /v1/system/certificate-authorities` | read-only | Certificates of private authorities, and how long they are valid |
| `POST /v1/system/certificates/{name}/renew` | operator | Obtain it again now, only with ACME |
| `GET /v1/system/disks` | operator | Installation targets |
| `POST /v1/system/install` | super-user | `{"disk": "vda"}` |
| `GET /v1/system/software` | read-only | Slots; `file_sha256` is the checksum of the image |
| `PUT /v1/system/software` | super-user | Image as body; `?sha256=` refuses any other, `?stage=true` does not boot it |
| `POST /v1/system/software/fetch` | super-user | `url`, `sha256`, `stage` |
| `POST /v1/system/software/boot` | super-user | `slot`: `a` or `b`, for the next start |
| `POST /v1/system/software/rollback` | super-user | Boot the other slot next time |
