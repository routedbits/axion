# System management

User accounts, access over SSH, the serial console, and the API, and the system clock. Related
pages: [TLS certificates](certificates.md), [Configuration backup](backup.md), and [Logging and
metrics](monitoring.md). All statements are in the [reference](reference/configuration.md#system).

* [Users](#users): login classes
* [SSH](#ssh): keys, passwords, key exchange
* [API](#api): tokens, remote command line
* [Logged-in users](#logged-in-users): list and end sessions
* [Idle timeout](#idle-timeout): end unused sessions
* [Failed logins](#failed-logins): lockout of addresses
* [Login banner and message](#login-banner-and-message): text before and after the login
* [Time](#time): NTP, manual setting
* [Serial console](#serial-console): port settings, speed

## Users

| Class | Permissions |
|---|---|
| `read-only` | View everything except secrets |
| `operator` | In addition: ping, capture packets, restart services and sessions, reboot. Cannot change the configuration or the system images |
| `super-user` | All permissions |

The console requires a login as soon as a user is configured. At least one user must be a
`super-user` with a password. To regain access after a lost password, see
[Recovery](upgrade.md#recovery).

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

By default, the router only accepts public keys (Ed25519, ECDSA, or RSA with at least 3072 bits),
modern ciphers, and **key exchange that resists quantum computers** (ML-KEM-768 with X25519).

| Requirement | Statement |
|---|---|
| Clients older than OpenSSH 9.9, which report "no matching key exchange method" | `allow-classical-key-exchange`, or upgrade the client |
| Password authentication | `allow-passwords` |

Commands run directly: `ssh admin@edge1 show bgp`. See [Scripts](command-line.md#scripts) for more.
There is no shell, no SFTP, and no port forwarding. `show system` prints the fingerprint of the
host key. Compare it at the first connection.

If you change a password or remove a key, sessions that used it end: immediately for the API, and
within 30 seconds for SSH. This includes your own session. If you used `commit confirmed`, confirm
the commit from the new session.

To restrict who can reach SSH, use an [input filter](firewall.md#firewall-filters) or a [management
instance](vrf.md#management-instance).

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

`request api-token` generates a token and prints the statements that enable it. The router only
stores the hash. See [API](api.md).

The command line also runs on another computer, with the same binary:

```sh
axion -router edge1.example.net -fingerprint <sha256> show bgp
```

`show system` prints the fingerprint of the self-signed certificate. With a [trusted
certificate](certificates.md), `-fingerprint` is not needed.

## Logged-in users

```
admin@edge1> show users
  ID  User   Class       Service  From            Idle  Since
  4   jo     read-only   api      2001:db8:7::9  12m4s  2026-12-30 09:58:10 UTC
  5   admin  super-user  console  -               3h5m  2026-12-30 10:02:31 UTC
* 9   admin  super-user  ssh      198.51.100.20     0s  2026-12-30 13:07:45 UTC
```

`*` marks your own session. A program that logs in to the API with a password stays in the list
until it logs out, or for 12 hours. API tokens are not sessions and are not listed. `show log`
contains the changes that were made with them.

A super-user can end the sessions of other users:

```
request system logout session 5     end one session, by its ID
request system logout user jo       end all sessions of a user
```

* Interactive sessions end immediately, with a message that names who ended them. SSH connections
  close within 10 seconds, with all sessions on them. A request that is in progress, such as a
  commit, is completed, but the user can do nothing further.
* `configure exclusive` ends as in a normal logout, and its changes are discarded. Other
  uncommitted changes stay in the candidate.
* `logout user` does not end your own session if you are the same user.
* **The user can log in again immediately.** To deny access, first remove the user, the key, or the
  password from the configuration and commit. This also ends the sessions that depend on it.
* To revoke an API token, remove it from the configuration.
* The log records who ended which session.

## Idle timeout

Sessions have no idle timeout by default. This statement ends command line sessions, over SSH and
on the console, after 15 minutes without a key press:

```
set system login idle-timeout 15
```

* A warning appears one minute before. Any key keeps the session open.
* The timeout also applies to sessions that are already open, including the warning.
* Commands that end on their own, such as an upgrade, are completed first. Continuous displays,
  such as `monitor`, do not keep the session open.
* Uncommitted changes stay in the candidate, but are discarded with `configure exclusive`. An
  unconfirmed `commit confirmed` is rolled back.
* The command line on another computer, `axion -router`, behaves the same way.
* The timeout does not apply to API tokens, programs, commands without a terminal, or a console
  without a login.
* The log records each session that was ended.

## Failed logins

After 6 failed logins over SSH or the API, the router refuses the source address for 10 minutes,
without checking keys or passwords. This protection is always active. To change its limits:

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

* For IPv6, a /64 counts as one address.
* The time starts at the last failed login. A successful login resets the counter, unless there
  were attempts for other users.
* Every wrong password counts, including several attempts on one connection.
* A connection to the SSH port without a login also counts. Add monitoring systems that probe the
  port to `exempt`.
* Open sessions, API tokens, the console, and traffic other than logins are not affected. BGP with
  the same address continues.

List and clear the lockouts:

```
admin@edge1> show system lockout
Source             Locked out until         Failures  Last user  Service
198.51.100.7       2026-12-30 10:22:44 UTC         6  root       ssh
2001:db8:7:1::/64  -                               2  jo         api
admin@edge1> show log | match login
admin@edge1> clear system lockout 198.51.100.7
```

For stronger protection, make management services unreachable from untrusted networks with an
[input filter](firewall.md#firewall-filters) or a [management
instance](vrf.md#management-instance).

## Login banner and message

```axion
system {
    login {
        banner "Authorized access only.\nAll actions are logged.";
        message "Provider contact: noc@example.net";
    }
}
```

`banner` appears before the login, and `message` after it. Without a `message`, the router shows
its logo if the terminal has at least 65 columns and 20 rows. An interactive login then prints a
short summary: version, uptime, memory, BGP sessions, and current problems. `hide-status` disables
the summary and the logo.

## Time

Certificates, logs, and DNSSEC signatures require a correct clock. Many virtual machines get the
time from their host, but do not rely on this. Configure at least three NTP servers:

```axion
system {
    ntp {
        server [ 0.pool.ntp.org 1.pool.ntp.org 2.pool.ntp.org ];
    }
}
```

* The router compares the servers and ignores those that disagree with the majority. With one or
  two servers, it cannot detect a wrong one.
* A large offset is corrected at once. After that, the clock is only adjusted gradually, so the
  time never jumps.
* A name can resolve to several servers. The router uses up to four of them.
* `routing-instance` selects the routing instance that the servers are reached through.
* NTP is not encrypted. If others on the path must not be able to change your clock, use servers in
  your own network.
* The router is not an NTP server. A container uses the clock of its host.

```
show system clock                               state, offset, and problems of each server
request system clock set 2026-12-30 14:05:00    set the clock manually, in UTC
```

Set the clock manually if there is no NTP server, or if a wrong clock prevents the router from
accepting a certificate before NTP responds. Once an NTP server responds, its time is used. The
metric `axion_clock_synchronized` is intended for alerts. It exists if servers are configured.

## Serial console

The first serial port (`ttyS0`, COM1) provides the boot menu, kernel messages, and the same login
as the screen. It is always active. Press Enter after you connect.

| Setting | Value |
|---|---|
| Speed | 115200 baud by default |
| Data | 8 data bits, no parity, 1 stop bit (8N1) |
| Flow control | None |
| Terminal size | 80 columns, 24 lines |

```
screen /dev/ttyUSB0 115200                from a computer with a USB adapter
virsh console router1                     virtual machine with libvirt
qm terminal 100                           Proxmox VE, after: qm set 100 --serial0 socket
ipmitool -I lanplus -H ... sol activate   management controller of a server
```

A management controller must use the first port. Many servers have a setting for this in the
firmware setup.

To change the speed to 9600, 19200, 38400, 57600, or 115200 baud:

```axion
system {
    console {
        serial {
            speed 9600;
        }
    }
}
```

* The speed of the login changes with the commit. The boot menu and the kernel use it from the next
  start, in both slots, even if the commit is not confirmed yet.
* If you are connected through the serial port, use `commit confirmed`, change the speed of your
  terminal, and confirm. Otherwise, the previous speed is restored. The screen and SSH are not
  affected.
* The ISO always uses 115200 baud, and so does the first start after an installation from it.
  Recovery uses the speed of the boot menu.
* The boot menu is not updated by an upgrade. Routers that were installed with version 0.1.0-rc.3
  or earlier only change the speed of the login.
* At 9600 baud, a full screen takes two seconds, so `monitor` is slow.
* If the speed cannot be set at startup, the router logs an error and applies the rest of the
  configuration.
* Other serial ports are not supported. Containers have no serial console.
