# Management

Who may log in and how, and the machine itself. Other pages are about
[certificates](certificates.md), a [backup to git](backup.md), and
[logs and metrics](monitoring.md).
All statements are in the [reference](reference/configuration.md#system).

* [Users](#users): classes, and what they may do
* [SSH](#ssh): keys and passwords
* [Time](#time): NTP, and setting the clock
* [Serial console](#serial-console): cables, speed
* [Who is logged in](#who-is-logged-in): `show users`
* [Log out who is not there](#log-out-who-is-not-there): after some minutes without a key
* [Failed logins](#failed-logins): when an address is locked out
* [API](#api): tokens, and the command line from elsewhere
* [Virtual machines](#virtual-machines): power button and guest agent
* [Messages](#messages): before and after the login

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
  metric `axion_clock_synchronized` is made for an alert. It exists if servers are configured.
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
