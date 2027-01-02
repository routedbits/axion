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

The domain must be managed by Cloudflare. Create the token there under *My Profile, API
Tokens* with the permissions *Zone / Zone / Read* and *Zone / DNS / Edit*, for this zone only.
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
show system dynamic-dns                             addresses, last change, last error
request system dynamic-dns update <name>            choose the best address and compare now
request system dynamic-dns update <name> adopt      and replace records of others
```

## What the router leaves alone

The router writes `axion` and its `host-name` into the comment of its records, so each router
needs a `host-name` of its own. An address record of this name without this comment is from
somebody else: the router reports it and leaves the records of this kind, A or AAAA, as they
are until you allow it with `adopt`. This is also so after the `host-name` has changed.

The router makes records without Cloudflare's proxy, and `adopt` turns it off: with it, the name
leads to Cloudflare and not to the router, which does not work for tunnels. If you turn it on
later, it stays on. A CNAME of this name must go before, `adopt` does not touch it.

**Records stay** if the interface has no address for a while, and also if you remove the
statement, or a family from it. Delete them at the provider then: the address may belong to
somebody else one day, who would get what is meant for you.

## Behind NAT

The router publishes addresses that it has itself. Behind the NAT of somebody else it does not
know the public one, and it asks nobody on the internet for it. IPv6 works there, with
`family inet6`.
