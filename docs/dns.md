# DNS

The router can answer for a few zones of your own, such as the reverse zones of your
networks. It is not a resolver: questions about anything else are refused. Without a
DNS server in the configuration, nothing of this runs or needs memory.
All statements are in the [reference](reference/configuration.md#dns).

* [A zone on an address of the router](#a-zone-on-an-address-of-the-router): the smallest example
* [Which contents are in use](#which-contents-are-in-use): a file, or what was sent to the API
* [Change a record in an emergency](#change-a-record-in-an-emergency): without the source of the zone
* [The same address on several routers](#the-same-address-on-several-routers): anycast
* [DNSSEC](#dnssec): signed zones, and the key at the parent
* [Several servers](#several-servers): also in routing instances
* [Protection](#protection): what strangers can do, and limits
* [Large zones](#large-zones): what they need
* [Watch it](#watch-it): state, log and alerts

## A zone on an address of the router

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

The configuration has the names of the zones. Their contents are data: you send them as
a whole, in the usual text format (RFC 1035).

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

Programs use the API:

```sh
curl -sk -H "Authorization: Bearer $TOKEN" --data-binary @example.net.zone \
    -X PUT https://192.0.2.1:8443/v1/dns/zones/ns1/example.net
```

* If the name of a zone has a `/`, write `%2F` in the address.
* The contents are checked first. If something is wrong, the answer says in which line,
  and the old contents stay.
* The same contents again change nothing, so a program can send them as often as it wants.
* `$INCLUDE` and `$GENERATE` are not possible, and neither are names outside of the zone.
* A zone has up to 1 MB of text, 100,000 names, and 1000 records with the same name and
  type. What its server would need more memory for than its `memory-limit` is refused, see
  [Large zones](#large-zones).
* All zones with their history have up to 16 MB, compressed. If that is full, the oldest
  history goes first.
* Contents survive restarts and upgrades of the router. They are not part of the
  configuration and its history. A [backup to git](backup.md#contents-of-zones) has them
  with `include-zones`.

Every router is independent and gets the contents from you. There are no zone transfers.

## Which contents are in use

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

`show dns zone ns1 example.net` tells more about one of them, such as its whole checksum and its
last problem.

The checksum is that of the text as you have sent it, so it is the same on all routers
with the same contents. The serial number in the SOA record does not matter to the router.

The last five versions are kept:

```
axion> show dns history ns1 example.net
axion> show dns contents ns1 example.net version 1
axion> request dns rollback ns1 example.net
```

A file that is damaged on the disk does not count: the router uses the version before, `show dns`
has the state `loaded, old contents`, and `show dns zone` the reason. Sending the contents again repairs that.

Contents belong to the name of the server. If you rename it, it has none until you send
them again, and its address is not announced meanwhile.

A zone that you remove from the configuration does not answer any more, but its contents
stay until `request dns delete`.

## Change a record in an emergency

If whatever sends your zones does not work, change single records on the router:

```
axion> request dns record set ns1 example.net www AAAA 2001:db8:1::81
load complete
SHA-256: 91c07be2...
axion> request dns record add ns1 example.net @ MX ttl 300 20 mail2
axion> request dns record delete ns1 example.net old A
```

* `set` replaces all records with this name and type by the new one, `add` keeps the others,
  and `delete` removes all of them. All records with the same name and type have one TTL, so
  `add` with another `ttl` changes that of the others, too.
* Names are like in a zone: `www`, `www.example.net.` or `@`. Behind the type comes the data
  of the record. Put text with spaces in quotes.
* Without `ttl`, the new record has that of the ones with this name and type, or else the
  one that the zone has for all.
* The checks and the limits are those for a whole zone, and everything else in its text
  stays as it is. `request dns rollback` goes back. However many records you change, the
  history keeps the last contents that were sent as a whole, unless the 16 MB are full.
* Only this router changes. Do the same on the others that answer for the zone.

Until somebody sends the whole zone again, `show dns` has the state `edited`, and the checksum
is another one than that of the text that was sent. `show dns zone ns1 example.net` has what was
changed, next to `Changed here`:

```
  Zone         State   Changed  Signed until  SHA-256
  example.net  edited  20s ago  2027-01-15    91c07be21d3f…
```

**The next whole zone replaces all of these changes**, also if it is the same as the last
one. So automation that works again and sends its zones undoes them: make the change there,
too. Up to 100 different names and types can be changed before.

Programs use the API. `change` is `set`, `add` or `delete`, which has no `values`, and `ttl`
is optional. The answer is 404 if there is nothing to delete, and 422 if something is wrong:

```sh
curl -sk -H "Authorization: Bearer $TOKEN" -X POST \
    -d '{"change": "set", "name": "www", "type": "AAAA", "values": ["2001:db8:1::81"]}' \
    https://192.0.2.1:8443/v1/dns/zones/ns1/example.net/records
```

## The same address on several routers

With `service-address`, several routers answer on the same address (anycast). The address
exists on a router only while its server answers for its zones. BGP sees it as a connected
network, and announces it if a policy says so:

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
    autonomous-system 64500;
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

Other networks accept nothing smaller than a `/24` or a `/48`. To be reached from there,
announce such a network around the address with a [static route](static.md). Then this
router attracts the questions even while its server does not answer, and passes them on to
another router that announces the address inside of your network.

* A router that starts without contents announces nothing. All zones of the server need
  contents first. If you add a zone to a server that is announced already, it stays
  announced: until its contents arrive, questions about the new zone are refused.
* Every second, the router looks whether the server has all zones, with signatures that are
  valid now. If it has ended, or a zone is wrong three times in a row, the address is removed
  and the server started again. The address comes back after it has worked for 10 seconds.
* The router asks Knot itself for that, and not with a question over the network. So the
  address stays while strangers take all TCP connections or send more questions than the
  server can answer: on the next router, they would do the same.
* A change of the configuration of a server starts it again. That takes less than a second
  with small zones. If it takes longer than three, the address is removed meanwhile. New
  contents do not start it again.
* The address is on an interface `dns-` with the name of the server. Do not configure it
  under `interfaces` as well.

## DNSSEC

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

The router signs the zone itself. Signatures are valid for 14 days and renewed after 7. It
never makes keys and never replaces them: they come from you. With the same keys on all
routers, a resolver can get the keys from one and the answer from another.

| Statement | |
|---|---|
| `private-key` | From a file of another server, what is behind `PrivateKey:`. Or PKCS #8, which starts with `-----BEGIN PRIVATE KEY-----`; RSA keys need this format. Only super-users see it, and backups leave it out |
| `algorithm` | `ecdsap256sha256` (default), `ecdsap384sha384`, `ed25519` or `rsasha256` |
| `role` | `csk` signs everything (default). With two keys, `ksk` signs the keys and `zsk` everything else |
| `publish-only` | Resolvers see the key, but it does not sign |

`show dns keys` has the DS records for the registry or the zone above:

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

To make a key on another machine:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256
```

**To replace a key** with one of the same algorithm, commit each step on all routers, and wait
as long as the TTL of the records in between, at least that of the DNSKEY and DS records:

1. Add the new key with `publish-only`.
2. Remove `publish-only` from the new key, and change the DS record in the zone above.
3. Add `publish-only` to the old key.
4. Delete the old key.

The router does not support a gradual change to another algorithm. Without signatures in
between it works: remove the DS record, wait, change the key, wait, and add the new DS record.

With `nsec3`, nobody can list the names of the zone as easily. For reverse zones this makes
no difference, as their names are known.

### The clock

Signatures have a beginning and an end. If [NTP servers](management.md) are configured, a
server with signed zones does not start before one of them has set the clock, or you have
with `request system clock set`. Servers that do not answer do not count. So the NTP servers
must not depend on these zones. Without NTP servers, the clock of the machine counts.

A restart of the daemon forgets that the clock was set. DNS servers that run go on. But if no
NTP server answers then, one with signed zones stays down after a failure, or a change of its
configuration.

## Several servers

Each server is a process of its own with its own zones, addresses and [routing
instance](vrf.md). The same zone may have other contents on each:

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

A server cannot be asked from another instance. In [containers](containers.md), servers
only work in the default instance.

## Protection

* A server does not run as root and cannot read the configuration. Each has a user of its
  own, so it cannot read the keys and zones of another one.
* It has a limit for its memory: `memory-limit`, 64 MB by default. It needs about 7 MB with
  small zones. If it needs more than its limit, it is restarted, and nothing else suffers.
  Containers have no such limit, but that of the whole container. They need process IDs of
  their own (not `--pid=host`), or the server does not start.
* A server has up to 128 processes and threads, and needs fewer than 10. Linux counts them
  together for all containers of a host, so more than about 12 routers with DNS servers
  need more than one host, or containers with user namespaces.
* One address gets up to `response-rate` answers per second over UDP, 50 by default. Beyond
  that, the answers only say that it should use TCP, which resolvers do. So the server is of
  no use for attacks on others.
* A server has up to 100 TCP connections, and ends those that do nothing for 5 seconds.
  Somebody who takes them all keeps others from asking over TCP. Questions over UDP are still
  answered. But if that somebody also sends questions with the forged address of a resolver,
  this resolver is told to use TCP, and gets no full answers until the attack ends.
* The [control plane protection](firewall.md) lets 5000 packets per second pass to all
  DNS servers together. Change it with `firewall control-plane dns-rate`.
* If you have an `input` filter that discards what it does not know, allow port 53 with UDP
  and TCP, in both address families.
* The server does not tell what software it is, and on which router it runs.

## Large zones

Signatures need most of the memory and time. While a zone gets new contents, its server has
the old ones, too. With the default limit of 64 MB, one zone may have about

| Zone | Names |
|---|---|
| Not signed | 50,000 |
| ECDSA or Ed25519 | 20,000 |
| The same with `nsec3` | 11,000 |

More needs a higher `memory-limit`. Signing takes about a second for 10,000 names with
ECDSA P-256 on a fast processor, and 25 times as long with RSA. It happens after each start
and each change. Until then, a server that has started does not answer for this zone.

## Watch it

| Metric | |
|---|---|
| `axion_dns_up` | 1 while the server answers |
| `axion_dns_announced` | 1 while its service addresses are in place |
| `axion_dns_failures_total` | How often it did not work |
| `axion_dns_zone_loaded` | 1 if the newest contents are in use |
| `axion_dns_zone_contents_info` | The label `sha256` has the checksum of the contents |
| `axion_dns_zone_changed_seconds` | When the contents were sent |
| `axion_dns_zone_edited_records` | How many names and types were changed on the router since the whole zone was sent |
| `axion_dns_signatures_expiry_seconds` | When the first signature expires |

To find routers with other contents than the rest:
`count by (server, zone) (count by (server, zone, sha256) (axion_dns_zone_contents_info)) > 1`.

Messages are in `show log match dns`, and those of the server itself in `show log match knot`.
