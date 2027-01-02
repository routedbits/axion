# Authoritative DNS server

The router can be the authoritative DNS server for a small number of zones, such as the reverse
zones of your networks. It is not a resolver: it refuses queries for all other names. If no DNS
server is configured, the function uses no memory. All statements are in the
[reference](reference/configuration.md#dns).

* [Configuration](#configuration): two zones on an address of the router
* [Zone contents](#zone-contents): load, history, rollback
* [Change single records](#change-single-records): if the source of a zone is unavailable
* [Anycast service addresses](#anycast-service-addresses): the same address on several routers
* [DNSSEC](#dnssec): signed zones, DS records, key replacement
* [Multiple servers](#multiple-servers): also in routing instances
* [Security and limits](#security-and-limits): isolation, rate limits
* [Large zones](#large-zones): memory and signing time
* [Monitoring](#monitoring): metrics and logs

## Configuration

```axion
interfaces {
    eth0 {
        family inet {
            address 198.51.100.1/24;
        }
        family inet6 {
            address 2001:db8:1::1/64;
        }
    }
}
dns {
    server ns1 {
        address [ 198.51.100.1 2001:db8:1::1 ];
        zone 100.51.198.in-addr.arpa;
        zone example.net;
    }
}
```

The configuration only contains the names of the zones. Load their contents separately, as
described in the next section.

If an `input` filter discards by default, it must accept port 53 over UDP and TCP, for IPv4 and
IPv6.

## Zone contents

Load a zone as a whole, in the standard zone file format (RFC 1035):

```
axion> request dns load ns1 example.net
[Paste the zone. Type ^D at a new line to end input]
$TTL 3600
@     SOA   ns1 hostmaster 1 7200 1800 1209600 300
@     NS    ns1
@     NS    ns2.example.org.
ns1   A     198.51.100.1
ns1   AAAA  2001:db8:1::1
www   AAAA  2001:db8:1::80
load complete
SHA-256: 4f9d...
```

For automation, use the API. If the name of a zone contains a `/`, write `%2F` in the URL:

```sh
curl -sk -H "Authorization: Bearer $TOKEN" --data-binary @example.net.zone \
    -X PUT https://192.0.2.1:8443/v1/dns/zones/ns1/example.net
```

* The router validates the contents first. If there is an error, it reports the line and keeps the
  previous contents.
* Loading identical contents changes nothing, so automation can repeat it at any time.
* Each router is independent and receives the contents from you. Zone transfers are not supported.
* `$INCLUDE`, `$GENERATE`, and names outside the zone are not supported.
* A zone can have up to 1 MB of text, 100,000 names, and 1000 records with the same name and type.
  Contents that would exceed the `memory-limit` of the server are refused, see [Large
  zones](#large-zones).
* Contents persist across restarts and upgrades. They are not part of the configuration or its
  history. A [backup to git](backup.md#dns-zones) includes them with `include-zones`.

### Verification

```
axion> show dns
ns1
  State:      answering for 3d4h
  Instance:   default
  Addresses:  198.51.100.1 2001:db8:1::1

  Zone                     State   Changed    Signed until  SHA-256
  100.51.198.in-addr.arpa  loaded  3d4h ago   not signed    0d1f83bc2f0a…
  example.net              loaded  12m5s ago  2027-01-15    4f9d6a0e77c1…
```

`show dns zone ns1 example.net` shows the details of one zone, such as the complete checksum and
the last error.

The checksum is calculated from the text as you sent it, so it is identical on all routers with the
same contents. The router does not evaluate the serial number in the SOA record.

### History and rollback

The router keeps the last five versions of each zone:

```
axion> show dns history ns1 example.net
axion> show dns contents ns1 example.net version 1
axion> request dns rollback ns1 example.net
```

* All zones and their history can use up to 16 MB, compressed. When this is full, the oldest
  versions are deleted first.
* If a file is damaged on the disk, the router uses the previous version. `show dns` then shows the
  state `loaded, old contents`, and `show dns zone` the reason. Load the contents again to correct
  this.
* Contents belong to the name of the server. After you rename a server, load its contents again.
  Until then, its service address is not advertised.
* A zone that you remove from the configuration is no longer served, but its contents remain until
  `request dns delete`.

## Change single records

If the system that normally loads your zones is unavailable, change records directly on the router:

```
axion> request dns record set ns1 example.net www AAAA 2001:db8:1::81
load complete
SHA-256: 91c07be2...
axion> request dns record add ns1 example.net @ MX ttl 300 20 mail2
axion> request dns record delete ns1 example.net old A
```

| Operation | Effect |
|---|---|
| `set` | Replaces all records with this name and type |
| `add` | Adds a record, and keeps the others |
| `delete` | Deletes all records with this name and type |

* Names have the same format as in a zone file: `www`, `www.example.net.`, or `@`. The type is
  followed by the data of the record. Quote text that contains spaces.
* Records with the same name and type share one TTL. `add` with a different `ttl` changes it for
  all of them. Without `ttl`, the record uses the TTL of the existing records, or the default of
  the zone.
* The same checks and limits apply as for a whole zone. The rest of its text is not changed.
* `request dns rollback` reverts the change. The history always keeps the last contents that were
  loaded as a whole, unless the 16 MB are full.
* The change only applies to this router. Repeat it on the other servers of the zone.

Until the whole zone is loaded again, `show dns` shows the state `edited` and a different checksum.
`show dns zone ns1 example.net` lists the changes under `Changed here`:

```
  Zone         State   Changed  Signed until  SHA-256
  example.net  edited  20s ago  2027-01-15    91c07be21d3f…
```

**Loading the whole zone replaces these changes**, even if its contents are the same as before.
Also make the change in the source of the zone, or your automation will revert it. Up to 100
different names and types can be changed before the zone must be loaded again.

With the API, `change` is `set`, `add`, or `delete` (without `values`), and `ttl` is optional. The
status is 404 if there is nothing to delete, and 422 if the change is invalid:

```sh
curl -sk -H "Authorization: Bearer $TOKEN" -X POST \
    -d '{"change": "set", "name": "www", "type": "AAAA", "values": ["2001:db8:1::81"]}' \
    https://192.0.2.1:8443/v1/dns/zones/ns1/example.net/records
```

## Anycast service addresses

With `service-address`, several routers can answer on the same address (anycast). The address
exists on a router only while its server answers for all of its zones. BGP treats it as a directly
connected network, and advertises it if a policy accepts it:

```axion
interfaces {
    eth0 {
        family inet {
            address 198.51.100.1/24;
        }
        family inet6 {
            address 2001:db8:1::1/64;
        }
    }
}
routing-options {
    autonomous-system 64496;
    router-id 198.51.100.1;
}
policy-options {
    prefix-list DNS {
        prefix [ 192.0.2.53/32 2001:db8:53::53/128 ];
    }
    policy-statement TO-CORE {
        term dns {
            from {
                protocol direct;
                prefix-list DNS;
            }
            then accept;
        }
    }
}
protocols {
    bgp {
        group CORE {
            type internal;
            export TO-CORE;
            neighbor 198.51.100.2;
            neighbor 2001:db8:1::2;
        }
    }
}
dns {
    server anycast {
        service-address [ 192.0.2.53 2001:db8:53::53 ];
        zone 100.51.198.in-addr.arpa;
    }
}
```

Other networks usually accept no prefixes longer than `/24` or `/48`. To make the address reachable
from the internet, announce such a prefix with a [static route](static.md). The router then
attracts the queries even if its own server is not working, and forwards them to another router
that advertises the address inside your network.

* All zones of a server must have contents before its address is advertised for the first time. If
  you add a zone later, the address remains advertised, and queries for the new zone are refused
  until its contents are loaded.
* The router checks every second whether the server has all zones with valid signatures. If the
  server has exited, or a zone fails three checks in a row, the router removes the address and
  restarts the server. The address returns after the server has worked for 10 seconds.
* The check uses the control interface of the server, and not a DNS query. An attack that exhausts
  the query capacity of the server therefore does not remove the address. Otherwise, the attack
  would move to the next router.
* A change to the configuration of a server restarts it. This takes less than a second with small
  zones. If it takes more than three seconds, the address is removed during this time. New zone
  contents do not cause a restart.
* The address is configured on an interface named `dns-` and the name of the server. Do not
  configure it under `interfaces`.

## DNSSEC

The router signs the zone with a key that you provide:

```axion
dns {
    server ns1 {
        service-address [ 192.0.2.53 2001:db8:53::53 ];
        zone example.net {
            dnssec {
                key k2027 {
                    private-key GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ=;
                }
            }
        }
    }
}
```

Signatures are valid for 14 days and are renewed after 7 days. The router never generates or
replaces keys. Use the same keys on all routers, so that a resolver can obtain the keys from one
router and an answer from another.

| Statement | Default | Meaning |
|---|---|---|
| `private-key` | | The value after `PrivateKey:` in the key file of another server, or a key in PKCS #8 format, which starts with `-----BEGIN PRIVATE KEY-----`. RSA keys require PKCS #8. Only super-users can display it, and backups do not include it |
| `algorithm` | `ecdsap256sha256` | `ecdsap256sha256`, `ecdsap384sha384`, `ed25519`, or `rsasha256` |
| `role` | `csk` | `csk` signs all records. With two keys, `ksk` signs the keys, and `zsk` all other records |
| `publish-only` | | Publish the key, but do not sign with it |

With `nsec3`, it is more difficult to list the names of the zone. This has no benefit for reverse
zones, because their names are known.

Generate a key on another machine:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256
```

`show dns keys` prints the DS records for the registry or the parent zone:

```
axion> show dns keys
example.net on ns1
  Key k2027
    State:      signs
    Tag:        55648
    Role:       csk
    Algorithm:  ecdsap256sha256
    DS:         example.net. IN DS 55648 13 2 B4C8C1FE2E7477127B27115656AD6256F424625BF5C1E2770CE6D6E37DF61D17
```

### Replace a key

To replace a key with one of the same algorithm, commit each step on all routers. Between the
steps, wait for the TTL of the records, at least that of the DNSKEY and DS records:

1. Add the new key with `publish-only`.
2. Remove `publish-only` from the new key, and change the DS record in the parent zone.
3. Add `publish-only` to the old key.
4. Delete the old key.

A gradual change to a different algorithm is not supported. Instead, leave the zone unsigned in
between: remove the DS record, wait, change the key, wait, and add the new DS record.

### Clock requirements

Signatures are only valid for a period of time. If [NTP servers](management.md) are configured, a
server with signed zones starts only after NTP has set the clock, or after
`request system clock set`. Therefore, the NTP servers must not depend on these zones. Without NTP
servers, the router relies on the clock of the machine.

After a restart of the management daemon, the clock counts as not set. Running DNS servers are not
affected. However, if no NTP server responds at this time, a server with signed zones does not
start again after a failure or a change of its configuration.

## Multiple servers

Each server has its own zones, addresses, and [routing instance](vrf.md). The same zone can have
different contents on each server, for example for internal and external clients:

```axion
interfaces {
    eth0 {
        family inet {
            address 198.51.100.1/24;
        }
    }
    eth1 {
        family inet {
            address 10.0.0.1/24;
        }
    }
}
routing-instances {
    OFFICE {
        interface eth1;
    }
}
dns {
    server public {
        address 198.51.100.1;
        zone example.net;
    }
    server office {
        routing-instance OFFICE;
        address 10.0.0.1;
        zone example.net;
        zone 0.0.10.in-addr.arpa;
    }
}
```

A server does not answer queries from other instances. In [containers](containers.md), servers only
work in the default instance.

## Security and limits

| Resource | Limit |
|---|---|
| Queries | 5000 packets per second for all DNS servers together, in the [control plane protection](firewall.md#control-plane-protection). Change this with `firewall control-plane dns-rate` |
| UDP responses | `response-rate` per second and client address, 50 by default. Above this rate, the server tells clients to use TCP, which resolvers support. This prevents the use of the server for amplification attacks |
| TCP connections | 100 per server. Idle connections are closed after 5 seconds |
| Memory | `memory-limit` per server, 64 MB by default. A server with small zones uses about 7 MB. If it exceeds the limit, only this server is restarted |
| Processes and threads | 128 per server. Fewer than 10 are used |

* A server does not run as root, and cannot read the configuration. Each server has its own user,
  so it cannot read the keys and zones of another server.
* The server does not disclose its software or the router that it runs on.
* If an attacker occupies all TCP connections, other clients can only use UDP. If the attacker also
  sends queries with the forged address of a resolver, this resolver is told to use TCP, and
  receives no complete answers until the attack ends.

In containers:

* `memory-limit` has no effect. Only the limit of the whole container applies.
* A server does not start if the container shares the process IDs of the host (`--pid=host`).
* Linux counts the processes of all containers of a host together. For more than about 12 routers
  with DNS servers, use several hosts, or containers with user namespaces.

## Large zones

Signatures use most of the memory and time. While new contents are loaded, the server also keeps
the old ones. With the default limit of 64 MB, a zone can have approximately:

| Zone | Names |
|---|---|
| Unsigned | 50,000 |
| Signed with ECDSA or Ed25519 | 20,000 |
| Signed, with `nsec3` | 11,000 |

Increase `memory-limit` for larger zones. Signing 10,000 names with ECDSA P-256 takes about a
second on a fast processor, and 25 times as long with RSA. The zone is signed after each start and
each change. After a start, the server does not answer for the zone until it is signed.

## Monitoring

| Metric | Meaning |
|---|---|
| `axion_dns_up` | 1 while the server answers |
| `axion_dns_announced` | 1 while its service addresses are active |
| `axion_dns_failures_total` | Number of failures |
| `axion_dns_zone_loaded` | 1 if the latest contents are in use |
| `axion_dns_zone_contents_info` | Checksum of the contents, in the label `sha256` |
| `axion_dns_zone_changed_timestamp_seconds` | Time when the contents were loaded |
| `axion_dns_zone_edited_records` | Names and types that were changed on the router since the whole zone was loaded |
| `axion_dns_signatures_expiry_timestamp_seconds` | Expiry of the first signature |

This query finds zones whose contents differ between routers:

```
count by (server, zone) (count by (server, zone, sha256) (axion_dns_zone_contents_info)) > 1
```

Log messages are in `show log match dns`, and those of the server process in `show log match knot`.
