# Certificates

The API and the metrics have a self-signed certificate at first. `system
certificate` defines better ones, from an ACME server or from a certificate
authority of your choice, and each service selects one by name.
All statements are in the [reference](reference/configuration.md#system).

* [Let's Encrypt and other ACME servers](#lets-encrypt-and-other-acme-servers): obtained and
  renewed by the router
* [A certificate of your own](#a-certificate-of-your-own): loaded from files
* [Private certificate authorities](#private-certificate-authorities): which servers the
  router trusts
* [Client certificates](#client-certificates): by which servers know the router
* [Which one clients get](#which-one-clients-get), and when it is the self-signed one

## Let's Encrypt and other ACME servers

A certificate from [Let's Encrypt](https://letsencrypt.org) that browsers and
scripts trust, obtained and renewed by the router itself:

```axion
system {
    login {
        user admin {
            class super-user;
            authentication {
                plain-text-password "correct horse battery";
            }
        }
    }
    certificate web {
        acme {
            domain edge1.example.net;
            email noc@example.net;
        }
    }
    services {
        api {
            enable;
            certificate web;
        }
    }
}
telemetry {
    metrics {
        scrape {
            enable;
            certificate web;
        }
    }
}
```

* Configuring a certificate means that you accept the terms of the authority.
* The authority checks that the domains lead to this router with a request to
  **port 80**, over IPv6 if there is an AAAA record. The port is only open for
  the seconds this takes. If you have an [input filter](firewall.md), accept TCP
  port 80 there; requests come from changing addresses.
* `show system certificates` shows what is there, and `show system certificates web` why an
  attempt failed.
  Failed attempts are repeated after 15 minutes, then less and less often;
  `request system certificate renew web` tries at once.
* Certificates are renewed when a third of their lifetime is left.
* Try with `directory https://acme-staging-v02.api.letsencrypt.org/directory`
  first: the real server allows few attempts. Other ACME servers work too, if
  they need no account set up in advance.
* The clock of the VM must be right.

### Without port 80

If the router cannot be reached from the internet, or no port should open, the
authority can check a DNS record instead. The router creates it at Cloudflare, or
on [a DNS server of your own](dynamic-dns.md#a-dns-server-of-your-own), and
removes it afterwards:

```axion
system {
    dns-provider home {
        cloudflare {
            api-token 0123456789abcdefghijABCDEFGHIJ0123456789;
        }
    }
    certificate web {
        acme {
            domain [ edge1.example.net *.edge1.example.net ];
            dns {
                provider home;
            }
        }
    }
}
```

* Create the token at Cloudflare under *My Profile, API Tokens* with the
  permissions *Zone / Zone / Read* and *Zone / DNS / Edit*, for this zone only.
* Several certificates can use the same provider. With another `dns-provider` a zone can
  have a token of its own.
* Only this check allows names with `*`.
* The router must reach the API of Cloudflare, and its name servers on port 53.

**The token can change every record of the zone**, so whoever gets it can
redirect your mail and web sites. That is a higher risk than port 80 for a few
seconds. If the zone matters, use another one just for this:

1. Take a zone at Cloudflare that is used for nothing else, such as
   `example.org`, and create the token for it.
2. Where `example.net` is managed, once: `_acme-challenge.edge1.example.net` is a
   CNAME to `edge1.example.org`.
3. Add `alias edge1.example.org` to `dns`. The domain itself does not have to be
   at Cloudflare then.

## A certificate of your own

From a commercial or an internal authority. `load certificate` takes the
certificate, the intermediate ones and the private key, in any order:

```
admin@edge1# load certificate corporate
[Paste the certificate, its intermediate ones and the private key. Type ^D at a new line to end input]
...
Certificate for edge1.example.net 192.0.2.10
Issued by CN=Example Issuing CA, valid until 2027-11-30
load complete
admin@edge1# set system services api certificate corporate
admin@edge1# commit
```

Or from files:

```sh
(echo configure; echo load certificate corporate; cat edge1.pem intermediate.pem edge1.key
 echo .; echo commit) | ssh admin@edge1
```

* It is checked that they belong together. The key must not have a passphrase.
* They become `chain` and `private-key` in the configuration, so commits,
  `rollback` and the API treat them like anything else. The key is a secret: only
  super-users see it, and [backups to git](backup.md) leave it out.
* The router cannot renew it. Watch `show system certificates` or the metric
  `axion_certificate_expiry_seconds`, and load the new one with the same name.

## Private certificate authorities

The router connects to other systems, such as a server for logs or a git server. It accepts
their certificates if they are from a public authority. If yours are from an authority of
your own, install that one:

```
admin@edge1# load certificate-authority internal
[Paste one or more certificates of the authority. Type ^D at a new line to end input]
...
Authority CN=Example Root CA, valid until 2036-11-30
SHA-256 5f0c1e6bb2c84f5d6c8ef0a49d4e1f7a3a90c2d17b6fe85243c19ab07de46812
load complete
admin@edge1# commit
```

Or from a file:

```sh
(echo configure; echo load certificate-authority internal; cat root.pem
 echo .; echo commit) | ssh admin@edge1
```

Compare the SHA-256 with that of the authority. From now on, **everything on the router**
that connects with TLS trusts it, besides the public ones: Loki, remote write, syslog,
backups to git, ACME servers, DNS providers, and downloads of images and configurations.
No other statement is needed, and nothing has to be restarted.

* `chain` can have several certificates, for example the old and the new root while an
  authority is replaced. Loading replaces all of them.
* Leave out intermediate certificates: servers send theirs. One that another certificate in
  `chain` has issued is refused, as it would be trusted without the limits of its root. To
  trust only an intermediate authority, install that one alone.
* Only certificates of authorities are accepted, no private keys.
* The name in the certificate of a server must be right, and the certificate must not have
  expired. This cannot be switched off.
* `show system certificate-authorities` shows how long they are valid, as does the metric
  `axion_certificate_authority_expiry_seconds`. Nothing trusts an expired one.

**Whoever has the private key of an installed authority can pretend to be any server to this
router**, also those of others on the internet:

* As the server for backups or logs, they get what the router sends there, with the password.
* As the API of a DNS provider, they get the token, and with it your domains.
* As the source of a configuration, they can change what you load.
* Images are signed, so they cannot send a forged one, but they can send an old one with
  known weaknesses. `sha256` with the download prevents it.

So install only an authority that is as well protected as the router. There are two ways to
limit it:

```
admin@edge1# set system certificate-authority lab only-where-named
admin@edge1# set telemetry logging loki main certificate-authority lab
```

* **`only-where-named`**: only connections that name the authority trust it.
* **`certificate-authority`** under `logging loki`, `logging syslog` with `transport tls`, or
  `metrics remote-write`: this connection trusts only this authority, and no public one.
  This also works with an authority that the whole system trusts.

An authority can also be limited by itself: if its certificate has name constraints, such as
`example.net`, the router accepts it only for these names. Constraints for names do not limit
addresses: an authority that must not sign for any address, such as `192.0.2.1`, needs
constraints for addresses too.

If a connection fails, the message has the reason:

| Message | Meaning |
|---|---|
| `certificate signed by unknown authority` | The authority is not installed, or not named, or the server does not send its intermediate certificates |
| `certificate is valid for a.example.net, not b.example.net` | The server has no certificate for the name or address that is configured |
| `doesn't contain any IP SANs` | The configuration has the address of the server, and its certificate has only names. Configure the name |
| `certificate has expired or is not yet valid` | Renew it, or set the clock of the router |

## Client certificates

Some servers want a certificate from their clients too (mTLS). The router can show one to
Loki, to a server for remote write, and to a syslog server with `transport tls`:

```
admin@edge1# load certificate router1
admin@edge1# set telemetry logging loki main client-certificate router1
```

* `router1` is a `system certificate`, [loaded](#a-certificate-of-your-own) or from an ACME
  server. For a client, it needs no names of domains or addresses.
* It can be combined with a password or a token, which needs https as well.
* **Only this connection shows it.** It tells who the router is, so no other server gets it,
  even if it asks.
* After it was renewed or loaded again, new connections use the new one. Nothing has to be
  restarted. Let the server check the name or the authority, not the key, which changes with
  each renewal.
* If it has expired, or an ACME server has not issued it yet, the router does not connect.
* **Certificates from public authorities are often for servers only.** Let's Encrypt and
  others do not add the purpose *client authentication* any more, and many servers refuse
  clients without it. An authority of your own can issue what you need. To see the purposes:
  `openssl x509 -in router1.pem -noout -ext extendedKeyUsage`.

If the server refuses it, `show log` has an error such as `remote error: tls: unknown
certificate authority; the server was shown system certificate router1`. The reason is in the
log of the server.

## Which one clients get

Clients get the selected certificate if it is valid and has the name, or the
address, that they connected to. Otherwise, and for the command line with
`-fingerprint`, it is the self-signed one, so that a problem with a certificate
never locks you out. If the certificate is good,
`axion -router edge1.example.net show bgp` needs no fingerprint.

SSH does not use certificates of this kind; compare its fingerprint.
