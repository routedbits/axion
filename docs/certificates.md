# Certificates

The API and the metrics have a self-signed certificate at first. `system
certificate` defines better ones, from an ACME server or from a certificate
authority of your choice, and each service selects one by name.
All statements are in the [reference](reference/configuration.md#system).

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
* `show system certificates` shows what is there, and why an attempt failed.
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

## Which one clients get

Clients get the selected certificate if it is valid and has the name, or the
address, that they connected to. Otherwise, and for the command line with
`-fingerprint`, it is the self-signed one, so that a problem with a certificate
never locks you out. If the certificate is good,
`axion -router edge1.example.net show bgp` needs no fingerprint.

SSH does not use certificates of this kind; compare its fingerprint.
