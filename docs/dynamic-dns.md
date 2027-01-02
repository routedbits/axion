# Dynamic DNS

A name in DNS that follows the addresses of an interface. This helps if the provider of your
line changes them, for example for the other ends of WireGuard tunnels:

```axion
interfaces {
    eth0 {
        family {
            inet {
                dhcp;
            }
            inet6 {
                autoconf;
            }
        }
    }
}
system {
    host-name edge1;
    dns-provider home {
        cloudflare {
            api-token 0123456789abcdefghijABCDEFGHIJ0123456789;
        }
    }
    dynamic-dns edge1.example.net {
        provider home;
        interface eth0;
    }
}
```

For domains at Cloudflare, create the token there under *My Profile, API Tokens* with the
permissions *Zone / Zone / Read* and *Zone / DNS / Edit*, for this zone only. Domains on a
DNS server of your own work [with a key](#a-dns-server-of-your-own).
[Certificates](certificates.md#without-port-80) can use the same `dns-provider`.
All statements are in the [reference](reference/configuration.md#system).

* The name gets one IPv4 and one IPv6 address, or only one of them with `family`. If there are
  several, static ones come first. The name keeps its address while that is there.
* If the provider of the line changes the prefix without a word, the old address stays for a
  while, but is no longer renewed. After two hours or a little more, the name moves to the new one.
  `request system dynamic-dns update <name>` does it at once.
* Addresses that only work in a local network are left out, unless there is `allow-private`.
  So are link-local and temporary ones.
* The interface can be in any [routing instance](vrf.md). The requests to the provider use the
  management instance, or the default one.
* A change arrives at the provider within seconds. Others remember the old address for `ttl`
  seconds, 60 by default.
* Every six hours the router compares the records with the provider. After an error it tries
  again after a minute, then less and less often.

```
show system dynamic-dns                             all names: state, addresses, last change
show system dynamic-dns <name>                      one of them, with its last error
request system dynamic-dns update <name>            choose the best address and compare now
request system dynamic-dns update <name> adopt      and replace records of others
```

## What the router leaves alone

The router writes `axion` and its `host-name` into the comment of its records, or next to them on
a DNS server of your own, so each router
needs a `host-name` of its own. An address record of this name without this comment is from
somebody else: the router reports it and leaves the records of this kind, A or AAAA, as they
are until you allow it with `adopt`. This is also so after the `host-name` has changed.

The router makes records without Cloudflare's proxy, and `adopt` turns it off: with it, the name
leads to Cloudflare and not to the router, which does not work for tunnels. If you turn it on
later, it stays on. A CNAME of this name must go before, `adopt` does not touch it.

**Records stay** if the interface has no address for a while, and also if you remove the
statement, or a family from it. Delete them at the provider then: the address may belong to
somebody else one day, who would get what is meant for you.

## A DNS server of your own

BIND, Knot and others accept updates that are signed with a key (RFC 2136, TSIG).
This works for [certificates](certificates.md#without-port-80) too:

```axion
interfaces {
    eth0 {
        family inet {
            dhcp;
        }
    }
}
system {
    host-name edge1;
    dns-provider own {
        dns-update {
            server ns1.example.net;
            key-name edge1;
            secret "R1U2U25RL091K3hDNVJ1bXVJVUl1SlplWFQyejA=";
        }
    }
    dynamic-dns edge1.example.net {
        provider own;
        interface eth0;
    }
}
```

* `server` is the primary server of the zone, reached over TCP. The router finds the zone by
  itself.
* `tsig-keygen edge1` of BIND and `keymgr -t edge1` of Knot make a key. The algorithm is
  `hmac-sha256` unless `algorithm` says otherwise; `hmac-sha384` and `hmac-sha512` work too.
* **Allow the key only what it needs:** the types A, AAAA and TXT of this name, and TXT of
  `_acme-challenge` below it for certificates. In BIND this is an `update-policy`, in Knot an
  `acl` with `update-owner` and `update-type`.
* The key proves who changes something and that answers are from the server. It does not
  encrypt: whoever can listen sees the names and addresses.
* The clocks of the router and the server must not differ by more than five minutes.

Records in DNS have no comments. Instead, a TXT record of the same name says whose address it
is, such as `axion edge1 A 192.0.2.1`. Delete it together with the address.

## Behind NAT

The router publishes addresses that it has itself. Behind the NAT of somebody else it does not
know the public one, and it asks nobody on the internet for it. IPv6 works there, with
`family inet6`.
