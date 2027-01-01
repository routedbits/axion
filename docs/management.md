# Management

## Users

| Class | May |
|---|---|
| `read-only` | See everything but secrets |
| `operator` | Also ping, capture packets, restart services and sessions, reboot. Neither the configuration nor the system images |
| `super-user` | Everything |

As soon as a user exists, the console asks for a login. At least one user must
be a `super-user` with a password. If you lose it, see
[Recovery](operations.md#recovery).

## SSH

```axion
system {
    login {
        user admin {
            class super-user;
            authentication {
                plain-text-password "correct horse battery";
                ssh-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl admin@laptop";
            }
        }
    }
    services {
        ssh {
            enable;
        }
    }
}
```

The defaults follow current practice: only keys (Ed25519, ECDSA, or RSA with at
least 3072 bits), modern ciphers, and **only key exchange that also resists
quantum computers** (ML-KEM-768 with X25519).

| If | Then |
|---|---|
| Your OpenSSH is older than 9.9 and says "no matching key exchange method" | Upgrade it, or set `allow-classical-key-exchange` |
| You want passwords as well | `allow-passwords` |

If you change a password or remove a key, whoever has logged in with it is logged out
at once from the API, and from SSH within half a minute. If that is you, log in again: with
`commit confirmed`, confirm it from the new login.

Commands work directly: `ssh admin@edge1 show bgp`, or
`ssh admin@edge1 'show interfaces | display json' | jq`. There is no shell, no
SFTP and no port forwarding. `show system` prints the fingerprint of the host
key; compare it at the first connection.

## Time

Certificates, logs and time stamps need a clock that is right. Many VMs get it
from their host; do not rely on that:

```axion
system {
    ntp {
        server [ 0.pool.ntp.org 1.pool.ntp.org 2.pool.ntp.org ];
    }
}
```

* A clock that is far off is set at once. After that it is only made a little
  faster or slower, so that time never jumps.
* The router compares the servers and ignores those that contradict the majority.
  With a single one, or two, it cannot tell who is right.
* A name can stand for several servers, up to four of them are asked.
* `routing-instance` selects where the servers are reached from.
* `show system clock` shows the difference, and what is wrong with a server. The
  metric `axion_clock_synchronized` is made for an alert.
* `request system clock set 2026-12-30 14:05:00` sets the clock by hand, in UTC. That
  helps if there is no NTP, or if a clock that is far off keeps a certificate from being
  accepted before NTP answers. With NTP servers, their time counts as soon as they answer.
* NTP is not encrypted. If somebody on the path must not be able to change your
  clock, use servers in your own network.
* The router does not offer time to others. A container has the clock of its host.

## Serial console

The first serial port (`ttyS0`, or COM1) has the boot menu, the messages of the kernel and
the same login as the screen. It works without any configuration: connect a terminal
program to the other end of the cable and press Enter.

| | |
|---|---|
| Speed | 115200 baud, or what is configured |
| Data | 8 bits, no parity, 1 stop bit (8N1) |
| Flow control | None |
| Size | 80 columns and 24 lines |

```
screen /dev/ttyUSB0 115200                from a computer with a USB adapter
virsh console router1                     virtual machine with libvirt
qm terminal 100                           with Proxmox VE, after: qm set 100 --serial0 socket
ipmitool -I lanplus -H ... sol activate   management controller of a server
```

A management controller has to use the first port. Many servers have a setting for this in
the BIOS.

Another speed, for devices that are set to it:

```axion
system {
    console {
        serial {
            speed 9600;
        }
    }
}
```

The possible speeds are 9600, 19200, 38400, 57600 and 115200. The login changes at once,
the boot menu and the kernel from the next start, in both slots, even if the commit is not
confirmed yet. The ISO always has the default, and so has the first start after an
installation from it.

The boot menu is not part of an upgrade. Routers that were installed with 0.1.0-rc.3 or
earlier have one without this setting: there, only the login changes.

* If you are connected through the port itself, use `commit confirmed`, change the speed of
  your terminal, and confirm. Otherwise the old speed returns. The screen and SSH do not
  depend on it.
* Recovery keeps the speed of the boot menu.
* At 9600 baud, a full screen takes two seconds. `monitor` is slow then.
* If the speed cannot be set at the start, the log says so, and the rest of the
  configuration works.
* Messages and logins on other ports are not possible. In a container, there is none.

## Who is logged in

```
admin@edge1> show users
  ID  User   Class       Service  From           Since                Idle
  4   jo     read-only   api      2001:db8:7::9  2026-12-30 09:58:10  12m4s
  5   admin  super-user  console  -              2026-12-30 10:02:31  3h5m
* 9   admin  super-user  ssh      198.51.100.20  2026-12-30 13:07:45  0s
```

`*` is you. A program that uses the API with a password stays in the list until it logs
out, or for 12 hours. API tokens are not logins; `show log` has the changes made with them.

### Log out others

A super-user can end the logins of others, such as one that was left open on the console:

```
request system logout session 5     one login, by its ID
request system logout user jo       all logins of a user
```

* Displays end at once, and the user sees who has logged them out. SSH connections are closed
  with all sessions on them, within 10 seconds. What a request has already begun, such as a
  commit, is still completed, but the user can do nothing further.
* `configure exclusive` ends as with a normal logout, and its changes are discarded. Other
  changes that are not committed stay in the candidate.
* `user` leaves your own login alone, if it is the same user.
* **They can log in again at once.** To keep somebody out, first remove the user, or the key
  or password, from the configuration and commit. That ends logins which depend on it, too.
* Programs with an API token are not logins. Remove the token from the configuration.
* `show log` says who has logged out whom.

## Log out who is not there

Off unless configured. This ends sessions of the command line after 15 minutes without
a key, over SSH and on the console:

```
set system login idle-timeout 15
```

* A minute before, a warning appears. Any key keeps the session.
* It applies to sessions that are open already, too, also with the warning.
* A command that ends by itself, such as an upgrade, is waited for. Displays that go on
  until you end them, such as `monitor`, do not keep the session open.
* Changes that are not committed stay in the candidate, but with `configure exclusive`
  they are discarded. A `commit confirmed` that nobody confirms undoes itself.
* `show log` says who was logged out.
* The command line on another machine, `axion -router`, does the same.
* API tokens, programs and commands without a terminal are not affected, and neither is
  a console without a login.

## Failed logins

After 6 failed logins over SSH or the API, an address is refused for 10 minutes,
without a look at its keys or passwords. This is always on:

```axion
system {
    login {
        lockout {
            attempts 4;
            minutes 60;
            exempt [ 192.0.2.0/24 2001:db8:1::/48 ];
        }
    }
}
```

* With IPv6, the whole /64 counts as one address.
* The time runs from the last failed login. A good login resets the
  count, unless there were attempts at other users.
* Each wrong password counts, also if a client tries several on one connection.
* Sessions that are open, API tokens and the console are never affected, and
  neither is anything but the login: BGP with the same address goes on.
* A connection to SSH without a login counts too. If something monitors the port,
  put it into `exempt`.
* To see what is going on, and to let somebody in again:

```
admin@edge1> show system lockout
Source             Failures  Service  Last user  Last                 Locked out until
198.51.100.7       6         ssh      root       2026-12-30 10:12:44  2026-12-30 10:22:44
2001:db8:7:1::/64  2         api      jo         2026-12-30 10:09:03  -
admin@edge1> show log | match login
admin@edge1> clear system lockout 198.51.100.7
```

Better than any of this is a service that strangers cannot reach: with an
[input filter](firewall.md) or a [separate instance](vrf.md#management).

## API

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
    services {
        api {
            enable;
            listen-address [ 192.0.2.10 2001:db8:1::10 ];
            port 8443;
            token ansible {
                class super-user;
                hash 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8;
            }
        }
    }
}
```

`request api-token` generates a token and prints the statements to enable it.
The router only stores its hash. See [API](api.md).

The command line works from another machine as well, with the same binary:

```sh
axion -router edge1.example.net -fingerprint <sha256> show bgp
```

`show system` prints the fingerprint of its self-signed certificate.

## Certificates

The API and the metrics have a self-signed certificate at first. `system
certificate` defines better ones, from an ACME server or from a certificate
authority of your choice, and each service selects one by name.

### Let's Encrypt and other ACME servers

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

#### Without port 80

If the router cannot be reached from the internet, or no port should open, the
authority can check a DNS record instead. The router creates it at Cloudflare
and removes it afterwards:

```axion
system {
    certificate web {
        acme {
            domain [ edge1.example.net *.edge1.example.net ];
            dns {
                cloudflare {
                    api-token 0123456789abcdefghijABCDEFGHIJ0123456789;
                }
            }
        }
    }
}
```

* Create the token at Cloudflare under *My Profile, API Tokens* with the
  permissions *Zone / Zone / Read* and *Zone / DNS / Edit*, for this zone only.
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

### A certificate of your own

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
  super-users see it, and [backups to git](#backup-to-git) leave it out.
* The router cannot renew it. Watch `show system certificates` or the metric
  `axion_certificate_expiry_seconds`, and load the new one with the same name.

### Which one clients get

Clients get the selected certificate if it is valid and has the name, or the
address, that they connected to. Otherwise, and for the command line with
`-fingerprint`, it is the self-signed one, so that a problem with a certificate
never locks you out. If the certificate is good,
`axion -router edge1.example.net show bgp` needs no fingerprint.

SSH does not use certificates of this kind; compare its fingerprint.

## Backup to git

Each configuration that is saved can be pushed to a git repository, on GitHub,
GitLab, Gitea or any server with git over https or ssh:

```axion
system {
    host-name edge1;
    backup {
        github {
            url git@github.com:example/routers.git;
            host-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        }
        internal {
            url https://git.example.net/network/routers.git;
            password "access token";
            branch routers;
        }
    }
}
```

* A push follows each `commit`, and with `commit confirmed` the second `commit`
  that makes it permanent. What goes back by itself is never pushed.
* The git commit has the user, the time and the comment of the commit on the
  router. If the server cannot be reached, commits wait and are pushed later,
  all of them and in order.
* Each router has **a directory of its own**, named like the host in lower case, with the
  file `axion.conf`. All routers can share a repository and its branch `main`:

  ```
  README.md
  edge1/axion.conf
  edge2/axion.conf
  ```

  A router changes nothing outside of its directory, and never forces a push. If two push
  at the same time, the second one tries again.
* If somebody else has changed the directory, nothing happens until you allow it with
  `request system backup push github adopt`. That replaces the whole directory; what was
  there stays in the history. So two routers with the same host name notice it, and a
  router that was installed anew asks before it goes on. Give each router a `host-name`.
* With a new host name, a new directory begins with the current configuration. The router
  does not touch the old one any more, and never deletes it: do that yourself in the
  repository, or keep it. If the router gets its old name back, it goes on there if the
  directory has one of its last 50 configurations. Otherwise it stops until you allow it
  with `adopt`.
* **Passwords and keys are left out**, and appear as `SECRET-DATA`. After loading
  such a backup, set them again. `include-secrets` stores them too: only use it
  with a private repository, as git never forgets.

### Contents of zones

With `include-zones`, the directory of a [DNS server](dns.md) also has the contents of its
zones, exactly as they were sent:

```axion
system {
    host-name edge1;
    backup {
        internal {
            url https://git.example.net/network/routers.git;
            password "access token";
            include-zones;
        }
    }
}
dns {
    server ns1 {
        address 198.51.100.1;
        zone example.net;
        zone 0/25.2.0.192.in-addr.arpa;
    }
}
interfaces {
    eth0 {
        family inet {
            address 198.51.100.1/24;
        }
    }
}
```

```
edge1/axion.conf
edge1/dns/ns1/example.net
edge1/dns/ns1/0+25.2.0.192.in-addr.arpa
```

* **The repository must be private if the names in the zones are.** Git never forgets them.
  Private keys are in the configuration only, where they are left out like all secrets.
* A push follows each change, with the user who has made it. If a zone changes several times
  while the server cannot be reached, only the last contents arrive.
* Zones that are not configured any more stay until `request dns delete`. Contents that are
  damaged on the disk never replace those in the repository.
* If somebody else has changed a zone in the repository, or the router has forgotten what it
  pushed and does not have these contents any more, **configurations wait too**, until you
  allow it with `adopt`.
* Without `include-zones`, the router does not touch the directory `dns` in its own. So if you
  remove the statement, the last copies stay there; delete them yourself. `adopt`
  only replaces them if the router does not recognize the rest of the directory.

To restore a router, load its `axion.conf`, set the passwords and keys again and commit. Then
send each zone with [`request dns load` or the API](dns.md): the files are what these expect.
Until all zones are there, the backup reports that somebody else has changed the directory. Do
not use `adopt` before, as it removes the other zones from the branch.

### Access

With **ssh** the router uses a key of its own. `show system backup` prints it;
allow it to read and write, on GitHub under *Settings, Deploy keys*. Without `host-key`,
the error message tells the key of the server: compare it with the one that the
operator of the server publishes, then configure it. The one above is that of
GitHub.

With **https**, `password` is an access token that may write to this repository
only (GitHub: a fine-grained token with *Contents: read and write*).

The connection uses the default instance unless there is a
[`routing-instance`](vrf.md#management).

## Virtual machines

QEMU and what builds on it, such as Proxmox VE, can press a virtual **power button**. The
router then shuts down in an orderly way. That needs no configuration.

It also answers requests of the **QEMU guest agent**, as Proxmox VE, libvirt and others
use it. With it, the host

* shows the host name, the version and the addresses of the router,
* turns it off or restarts it,
* has it stop writing to the disk for a moment, so that backups and snapshots are
  consistent.

The agent only works if the host offers it: in Proxmox VE under *Options, QEMU Guest
Agent*, which takes effect when the machine is turned off and on again. Physical machines
have no such channel, so there is no agent on them. The host cannot run commands, read files or set
passwords: other agents can do that, this one has no code for it.

Nothing of this can be reached from the network, but only by who controls the host, and
could turn off the machine or read its disk anyway. If you still want to allow less:

```axion
system {
    guest-agent {
        no-shutdown;
        no-addresses;
    }
}
```

`no-freeze` refuses to stop writing to the disk, and `disable` turns everything off. With
`no-shutdown`, turning off the machine in Proxmox VE fails as long as the agent is enabled
there.

`show system guest-agent` tells what the host may do, and what it has asked for. The log
has each shutdown, each freeze, and what was refused.

While the disk is frozen, routing goes on, but a commit waits. If the host does not
end it, it ends after 10 seconds.

VMware and Hyper-V have agents of their own, which the router does not support, and need
them to shut down a guest. There, use `request system poweroff`.

## Messages

```axion
system {
    login {
        banner "Authorized access only.\nAll actions are logged.";
        message "Provider contact: noc@example.net";
    }
}
```

`banner` is shown before the login, `message` after it. Without a `message`, the logo
is shown instead, if the terminal has at least 65 columns and 20 rows. After an interactive
login follows a summary of a few lines: version, uptime, memory, BGP sessions,
and only if there is a problem, what is wrong. `hide-status` turns this and the logo off.

## Logs

The log is kept in memory (1 MiB by default) and contains the kernel, BIRD, the
firewall and the router itself.

```
show log                                    the last 200 messages
show log source bird level warning
show log since 1h match "192.0.2.1"
monitor log source firewall
```

It is lost with a reboot. Send it somewhere to keep it:

```axion
telemetry {
    logging {
        buffer-size 2048;
        syslog central {
            address logs.example.net;
            transport tls;
            level notice;
        }
        loki grafana {
            url https://loki.example.net/loki/api/v1/push;
            username 12345;
            password "secret";
            level info;
            source [ bird axion kernel ];
            label site {
                value fra1;
            }
        }
    }
}
```

## Metrics

Prometheus **remote write** sends metrics, so that nothing has to reach the
router. It works with Prometheus, Mimir, VictoriaMetrics and Grafana Cloud:

```axion
telemetry {
    metrics {
        remote-write mimir {
            url https://mimir.example.net/api/v1/push;
            tenant hobby;
            bearer-token "glc_secret";
            interval 15;
            label site {
                value fra1;
            }
        }
    }
}
```

If the other side does not answer, data is kept for a while and sent later.

This takes the place of an agent such as Grafana Alloy, which needs more memory
than the rest of the router together.

Prometheus can also collect, at `http://<address>:9100/metrics`. There is no
login, so select an address or filter it. With a [certificate](#certificates) it
is encrypted:

```axion
telemetry {
    metrics {
        scrape {
            enable;
            listen-address 192.0.2.10;
        }
    }
}
```

`show metrics` prints all metrics. Useful alerts:

| Expression | Meaning |
|---|---|
| `axion_bgp_session_up == 0` | A session is down |
| `rate(axion_interface_errors_total[5m]) > 0` | Errors on an interface |
| `axion_pluggable_state > 0` | Light, bias, temperature or voltage of a module is beyond its limits: 1 warning, 2 alarm |
| `axion_dns_up == 0` | A DNS server does not answer |
| `axion_dns_signatures_expiry_seconds - time() < 5 * 86400` | Signatures of a zone were not renewed |
| `axion_gateway_up == 0` | The gateway of a static route does not answer |
| `axion_routing_connection_up == 0` | An RPKI cache or BMP collector is gone |
| `rate(axion_login_failures_total[10m]) > 0.1` | Somebody guesses |
| `axion_backup_success == 0` | The configuration, or contents of zones, cannot be pushed to git |
| `axion_certificate_expiry_seconds - time() < 86400 * 7` | A certificate was not renewed |
| `increase(axion_service_restarts_total[1h]) > 0` | A service or a part of the daemon failed |

## Who uses the bandwidth

With sFlow, the router sends samples of packets to a collector, which shows the addresses,
networks and protocols behind the traffic. Collectors are for example
[Akvorado](https://github.com/akvorado/akvorado), ntopng and pmacct.

```axion
interfaces {
    eth0 {
        description "Internet";
        family inet {
            address 192.0.2.2/30;
        }
    }
}
telemetry {
    sflow {
        sample-rate 1000;
        agent-address 192.0.2.2;
        collector flows {
            address 198.51.100.20;
        }
        interface eth0;
    }
}
```

One of 1000 packets, chosen at random, is sent: its first 128 bytes, its length and the
interface. The collector multiplies. Every 30 seconds, the counters of these interfaces
follow.

* **On a router with one uplink**, sample only that, as above. It sees what arrives and what
  leaves.
* **To see all traffic**, sample all interfaces with `direction incoming`. Each packet is then
  counted once. With both directions, or with a unit and the card below it, it would be counted
  twice.
* **The rate:** 1000 is good up to about 1 Gbit/s. Use 10000 for 10 Gbit/s and more, and 100
  for a slow line. Large flows are accurate with any rate, small ones may not be seen.
* `agent-address` is how the collector knows this router. Without it, this is the address that
  the first connection to a collector came from, until the configuration changes.
* A collector can be in a [routing instance](vrf.md): `routing-instance mgmt`. There can be up
  to four.

**The samples are not encrypted.** They show who talks to whom, and the beginning of what is
not encrypted itself. If you sample a WireGuard interface, this is the beginning of what the
tunnel protects. Use a network for management or a tunnel, if the collector is elsewhere.

`show sflow` tells what was sent, and by which number a collector knows an interface:

```
admin@edge1> show sflow
Agent address: 192.0.2.2
Lost samples:  0

Interface  Index  Rate    Samples
eth0       2      1/1000  81,234

Collector flows
  Address:   198.51.100.20:6343
  Datagrams: 13,539 sent, 0 failed
```

* Nothing is stored for each connection, so an attack does not use up the memory. At most
  5000 packets per second are sampled. The others are in `Lost samples`, and the collector
  learns their number. Use a higher `sample-rate` if this happens all the time.
* Network cards and the kernel join packets of one connection to large ones. They count as one
  packet, so the number of bytes is right, and the number of packets may be too low.
* The length is what the packet says. If that is a lie, it is at most wrong by a factor of two.
* Samples have no AS numbers and next hops. Collectors find them from a BGP session or a
  database.
* `telemetry` sends the rest: [logs](#logs) and [metrics](#metrics).
