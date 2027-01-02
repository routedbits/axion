# TLS certificates

By default, the API and the metrics endpoint use a self-signed certificate. `system certificate`
defines certificates from an ACME server or from a certificate authority (CA) of your choice, and
each service selects one by name. All statements are in the
[reference](reference/configuration.md#system).

* [ACME certificates](#acme-certificates): from Let's Encrypt and others, renewed automatically
* [ACME with a DNS challenge](#acme-with-a-dns-challenge): without port 80, and wildcard names
* [Imported certificates](#imported-certificates): from a commercial or internal CA
* [Private certificate authorities](#private-certificate-authorities): which servers the router trusts
* [Client certificates](#client-certificates): authenticate the router to a server
* [Certificate selection](#certificate-selection): when clients get the self-signed certificate

## ACME certificates

The router obtains a certificate from [Let's Encrypt](https://letsencrypt.org) and renews it:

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

* By configuring a certificate, you accept the terms of service of the CA.
* The CA verifies the domain with a request to **TCP port 80** of the router, over IPv6 if the name
  has an AAAA record. The router only opens the port during the verification, which takes a few
  seconds. An [input filter](firewall.md) must accept TCP port 80 from any source, because the
  addresses of the CA change.
* The router renews a certificate when a third of its lifetime remains.
* Use `directory https://acme-staging-v02.api.letsencrypt.org/directory` for tests, because the
  production server limits the number of attempts. Other ACME servers work if they do not require a
  preregistered account.
* The clock of the router must be correct, see [Time](management.md#time).

```
show system certificates                    names and expiration
show system certificates web                one certificate, with its last error
request system certificate renew web        try now
```

Failed attempts are repeated after 15 minutes, then at increasing intervals.

## ACME with a DNS challenge

If the router is not reachable from the internet, or port 80 must stay closed, the CA can verify a
DNS record instead. The router creates the record at Cloudflare or on [your own DNS
server](dynamic-dns.md#updates-to-your-own-dns-server), and removes it afterward. Wildcard names
require this method:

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

* Create the API token at Cloudflare under *My Profile, API Tokens* with the permissions *Zone /
  Zone / Read* and *Zone / DNS / Edit*, limited to this zone.
* Several certificates can use the same provider. To use a separate token for a zone, define
  another `dns-provider`.
* The router must be able to reach the Cloudflare API, and the name servers of Cloudflare on port
  53.

**The token can change every record in the zone.** Whoever obtains it can redirect your mail and
web sites, which is a higher risk than port 80 being open for a few seconds. For an important zone,
delegate the verification to a separate zone:

1. Use a zone at Cloudflare that has no other purpose, such as `example.org`, and create the token
   for it.
2. In the DNS of `example.net`, create a CNAME record once: `_acme-challenge.edge1.example.net`
   points to `edge1.example.org`.
3. Add `alias edge1.example.org` to `dns`. The zone of the certificate does not have to be at
   Cloudflare.

## Imported certificates

`load certificate` imports a certificate from a commercial or internal CA. Paste the certificate,
the intermediate certificates, and the private key in any order:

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

From files:

```sh
(echo configure; echo load certificate corporate; cat edge1.pem intermediate.pem edge1.key
 echo .; echo commit) | ssh admin@edge1
```

* The router checks that the parts belong together. The key must not have a passphrase.
* The certificate is stored in the configuration as `chain` and `private-key`, so commits,
  `rollback`, and the API apply to it. The key is a secret: only super-users can see it, and
  [backups to git](backup.md) omit it.
* The router cannot renew an imported certificate. Monitor `show system certificates` or the metric
  `axion_certificate_expiry_timestamp_seconds`, and load the new certificate under the same name.

## Private certificate authorities

The router connects to other systems, such as a log server or a git server, and accepts their
certificates if a public CA issued them. If your servers use certificates from a private CA,
install its root certificate:

```
admin@edge1# load certificate-authority internal
[Paste one or more certificates of the authority. Type ^D at a new line to end input]
...
Authority CN=Example Root CA, valid until 2036-11-30
SHA-256 5f0c1e6bb2c84f5d6c8ef0a49d4e1f7a3a90c2d17b6fe85243c19ab07de46812
load complete
admin@edge1# commit
```

From a file:

```sh
(echo configure; echo load certificate-authority internal; cat root.pem
 echo .; echo commit) | ssh admin@edge1
```

Compare the SHA-256 fingerprint with the one that your CA publishes. After the commit, **all TLS
connections of the router** trust this CA in addition to the public ones: Loki, remote write,
syslog, backups to git, ACME servers, DNS providers, and downloads of images and configurations. No
other statement and no restart is required.

* `chain` can contain several certificates, such as the old and the new root during a replacement.
  Loading replaces all of them.
* Do not include intermediate certificates, because servers send theirs. The router refuses a
  certificate that was issued by another one in `chain`, as it would be trusted without the
  constraints of its root. To trust only an intermediate CA, install that certificate alone.
* Only CA certificates are accepted, and no private keys.
* The name in the certificate of a server must match, and the certificate must not be expired. This
  check cannot be disabled.
* `show system certificate-authorities` and the metric
  `axion_certificate_authority_expiry_timestamp_seconds` show the expiration. An expired CA is not trusted.

### Limit the trust in a private CA

**Whoever has the private key of an installed CA can impersonate any server to this router**,
including public servers:

* As a backup or log server, they receive the data that the router sends, and the password.
* As the API of a DNS provider, they receive the token, and with it control of your domains.
* As the source of a configuration, they can modify what you load.
* Images are signed and cannot be forged, but an older image with known vulnerabilities can be
  delivered. Specify `sha256` for the download to prevent this.

Only install a CA that is at least as well protected as the router itself. To limit its use:

```
admin@edge1# set system certificate-authority lab only-where-named
admin@edge1# set telemetry logging loki main certificate-authority lab
```

| Statement | Effect |
|---|---|
| `only-where-named` | Only connections that name the CA trust it |
| `certificate-authority`, in `logging loki`, in `logging syslog` with `transport tls`, or in `metrics remote-write` | This connection trusts only this CA, and no public one. Also possible with a CA that the whole system trusts |

If the CA certificate has name constraints, such as `example.net`, the router accepts the CA for
these names only. Name constraints do not cover IP addresses. To exclude addresses such as
`192.0.2.1`, the CA certificate needs constraints for addresses as well.

### Certificate errors

| Message | Cause |
|---|---|
| `certificate signed by unknown authority` | The CA is not installed or not named, or the server does not send its intermediate certificates |
| `certificate is valid for a.example.net, not b.example.net` | The certificate of the server does not include the configured name or address |
| `doesn't contain any IP SANs` | The configuration contains the address of the server, but the certificate only contains names. Configure the name |
| `certificate has expired or is not yet valid` | Renew the certificate, or set the clock of the router |

## Client certificates

Some servers require a certificate from their clients (mutual TLS). The router can present one to
Loki, to a remote write server, and to a syslog server with `transport tls`:

```
admin@edge1# load certificate router1
admin@edge1# set telemetry logging loki main client-certificate router1
```

* `router1` is a `system certificate`, either [imported](#imported-certificates) or obtained by
  ACME. A client certificate does not need domain names or addresses.
* It can be combined with a password or a token. All of these require https.
* **Only the configured connection presents the certificate.** Other servers do not receive it,
  even if they request it.
* New connections use a renewed or reloaded certificate without a restart. Configure the server to
  check the name or the CA instead of the key, because the key changes with each renewal.
* The router does not connect if the certificate is expired, or if the ACME server has not issued
  it yet.
* **Certificates from public CAs are often for servers only.** Let's Encrypt and others no longer
  include the purpose *client authentication*, and many servers refuse clients without it. Use a
  private CA instead. To show the purposes:
  `openssl x509 -in router1.pem -noout -ext extendedKeyUsage`.

If the server refuses the certificate, `show log` contains an error such as `remote error: tls:
unknown certificate authority; the server was shown system certificate router1`. See the log of the
server for the reason.

## Certificate selection

A client of the API or the metrics endpoint receives the selected certificate if it is valid and
contains the name or address that the client connected to. Otherwise, and for the command line with
`-fingerprint`, the router presents the self-signed certificate, so a certificate problem does not
prevent access. With a valid certificate, `axion -router edge1.example.net show bgp` needs no
fingerprint.

SSH does not use TLS certificates. Compare the fingerprint of the host key instead.
