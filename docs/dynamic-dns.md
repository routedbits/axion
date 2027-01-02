# Dynamic DNS

The router can update a DNS name with the current addresses of an interface. Use this if your
provider assigns changing addresses, for example for the remote ends of WireGuard tunnels. All
statements are in the [reference](reference/configuration.md#system).

* [Updates at Cloudflare](#updates-at-cloudflare): with an API token
* [Updates to your own DNS server](#updates-to-your-own-dns-server): RFC 2136 with a TSIG key
* [Verification](#verification): state, immediate update
* [Address selection](#address-selection): which address is published
* [Record ownership](#record-ownership): records that the router does not change
* [Limitations](#limitations): NAT

## Updates at Cloudflare

Create a token in the Cloudflare dashboard under *My Profile, API Tokens*. It needs the permissions
*Zone / Zone / Read* and *Zone / DNS / Edit*, restricted to this zone:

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

The router creates records without the Cloudflare proxy. With the proxy, the name would resolve to
Cloudflare instead of the router, which does not work for tunnels.

## Updates to your own DNS server

BIND, Knot DNS, and other servers accept updates that are signed with a key (RFC 2136, TSIG):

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

* `server` is the primary server of the zone. The router connects to it over TCP and determines the
  zone automatically.
* Generate a key with `tsig-keygen edge1` (BIND) or `keymgr -t edge1` (Knot DNS). The default
  `algorithm` is `hmac-sha256`. `hmac-sha384` and `hmac-sha512` are also supported.
* **Restrict the permissions of the key** to the types A, AAAA, and TXT of this name, and for
  certificates to TXT of `_acme-challenge` below it. Use an `update-policy` in BIND, or an `acl`
  with `update-owner` and `update-type` in Knot DNS.
* The key authenticates updates and responses, but does not encrypt them.
* The clocks of the router and the server must not differ by more than five minutes.

[Certificates](certificates.md#acme-with-a-dns-challenge) can use the same `dns-provider`, with
both methods.

## Verification

```
show system dynamic-dns                          all names: state, addresses, last change
show system dynamic-dns <name>                   one name, with its last error
request system dynamic-dns update <name>         select the address and update now
request system dynamic-dns update <name> adopt   also replace records of others
```

* A change reaches the provider within seconds. Resolvers keep the old address for up to `ttl`
  seconds, 60 by default.
* The router compares the records with the provider every six hours. After an error, it tries again
  after a minute, and then at increasing intervals.

## Address selection

* The name receives one IPv4 and one IPv6 address, or only one of them with `family`.
* If the interface has several addresses, static addresses are preferred. The name keeps its
  address as long as it exists.
* Private addresses are ignored unless `allow-private` is set. Link-local and temporary addresses
  are always ignored.
* If the provider changes the IPv6 prefix without withdrawing the old one, the old address remains
  on the interface but is no longer renewed. The name changes to the new address after about two
  hours. To change it immediately, use `request system dynamic-dns update <name>`.
* The interface can be in any [routing instance](vrf.md). Connections to the provider use the
  management instance, or the default instance if there is none.

## Record ownership

The router marks its records with `axion` and its `host-name`, in the comment of the record, or in
a TXT record of the same name on your own DNS server, such as `axion edge1 A 192.0.2.1`. Each
router therefore needs a unique `host-name`.

* If an address record of this name has no such mark, the router reports it, and does not change
  records of this type (A or AAAA) until you allow it with `adopt`. This also applies after you
  change the `host-name`.
* `adopt` disables the Cloudflare proxy for the record. If you enable the proxy later, it stays
  enabled.
* A CNAME record of this name must be deleted manually. `adopt` does not replace it.

**Records are not deleted** if the interface temporarily has no address, or if you remove the
statement or one of its address families. In this case, delete the records at the provider,
together with the TXT record on your own DNS server. Otherwise, traffic for the name can reach
someone else when the provider assigns the address again.

## Limitations

The router publishes the addresses of its own interface. Behind the NAT of another device, it does
not know the public IPv4 address, and does not query external services for it. In this case, use
`family inet6`, which works without NAT.
