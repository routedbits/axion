# Configuration management

Changes are collected in a *candidate configuration* and have no effect until `commit`. A commit
first validates the whole candidate, including a check by BIRD and nftables, and then applies it as
a whole. If a part cannot be applied, the previous configuration is restored.

* [Commit and rollback](#commit-and-rollback): compare, commit with automatic rollback, history
* [Rename and copy](#rename-and-copy): change names with all references
* [Load a configuration from a URL](#load-a-configuration-from-a-url): merge, replace, or run set commands
* [Multiple administrators](#multiple-administrators): the shared candidate, and the exclusive lock

See also [Configuration backup](backup.md) to save and restore the configuration, and the
[configuration reference](reference/configuration.md) for all statements.

## Commit and rollback

A typical change, with a comment for the history:

```
admin@edge1> configure
[edit]
admin@edge1# set protocols bgp group transit neighbor 192.0.2.5 disable
[edit]
admin@edge1# show | compare
[edit protocols bgp group transit neighbor 192.0.2.5]
+  disable;
[edit]
admin@edge1# commit confirmed 5 comment "Provider B: circuit change"
[edit]
admin@edge1# run show bgp
[edit]
admin@edge1# commit
```

**Use `commit confirmed` for every change that could interrupt your own access.** Without a second
`commit`, the router restores the previous configuration after the given number of minutes, or when
it reboots. The prompt shows the remaining time.

| Command | Purpose |
|---|---|
| `show \| compare` | Show the uncommitted changes |
| `commit check` | Validate the candidate without activating it |
| `commit` | Activate the candidate, or confirm a `commit confirmed` |
| `commit confirmed 5` | Activate the candidate, and roll back after 5 minutes unless confirmed |
| `commit comment "new peer"` | Add a comment to the history |
| `rollback 1` | Load the configuration before the last commit into the candidate |
| `rollback 0` | Discard the uncommitted changes |
| `run show system commit` | List the last 50 commits with time, user, and comment |
| `run show system commit 3` | Show what commit 3 changed |
| `run show system rollback 3` | Show what a rollback to commit 3 would change |
| `run show system rollback compare 5 2` | Compare two earlier configurations |
| `exit` | Leave configuration mode. Asks before it discards uncommitted changes |
| `exit discard` | Leave and discard uncommitted changes without asking |

Commits are numbered backward from the newest one, which is 0:

```
admin@edge1> show system commit
Commit  Time                     User   Comment
     0  2027-01-02 13:03:10 UTC  admin  Provider B back
     1  2027-01-02 13:03:09 UTC  admin  Provider B: circuit change
     2  2027-01-02 13:01:29 UTC  -      startup configuration
```

`rollback` only changes the candidate. Review it with `show | compare`, and `commit` it. This
creates a new commit, so the history is preserved. Commit 0 is the active configuration, unless the
running version [cannot use it](upgrade.md#how-slots-work).

In configuration mode, `show` displays the candidate. `run` executes commands of operational mode,
such as `run show interfaces`.

## Rename and copy

Every named element can be renamed, or copied with its contents:

```
rename policy-options policy-statement IN to policy-statement IMPORT-TRANSIT
copy firewall filter EDGE term web to term web-test
edit protocols bgp
copy group UPSTREAMS neighbor 192.0.2.1 to neighbor 192.0.2.9
rename group UPSTREAMS neighbor 192.0.2.1 to group OTHERS neighbor 192.0.2.1
```

* The target after `to` is a new name at the same place, or a path relative to the current level,
  where the same type of element is allowed. It can be in a routing instance. The name must not
  exist.
* `rename` updates all references to the old name and lists them. `copy` changes nothing else.
* Names in the arguments of a policy, such as `IN(list=NETS)`, and in the default of a parameter
  are not updated, because their meaning is ambiguous. Parameters and variables can be copied, but
  not renamed.
* If a rename or copy fails, the candidate is unchanged.
* A renamed element keeps its position in the order. A copy is placed directly after the original.
  Use `insert` to move it.
* A copy includes the addresses and VLAN tags of the original. Where these must be unique, the
  commit fails until you change them.

**Renaming a BGP neighbor or a routing instance restarts its sessions**, because BGP and the kernel
treat it as a new object. Renaming an interface moves its configuration to another port. Renaming a
certificate that the router obtains by ACME requests a new certificate. Policies, filters, and
groups can be renamed while in use.

## Load a configuration from a URL

```
load merge https://config.example.net/edge1.conf
load replace https://config.example.net/edge1.conf
load set https://config.example.net/commands.txt
```

`load merge` adds to the candidate, `load replace` replaces it, and `load set` runs `set` and
`delete` commands. Without a URL, all three read from the terminal until Ctrl-D. Only the candidate
changes: review it with `show | compare` before the commit. If loading fails, the candidate is
unchanged.

* `https` verifies the certificate of the server. `http` requires the checksum of the file at the
  end of the command: `sha256 <checksum>`.
* The router downloads the file itself, up to 8 MB, through the [management
  instance](vrf.md#management-instance). It refuses its own addresses and link-local addresses.
* A URL can include credentials: `https://user:password@...`. The log only contains the name of the
  server, but the terminal shows what you type. A configuration contains secrets, so consider
  [sending the file over SSH](backup.md#save-and-restore-over-ssh) instead.
* Put a URL that contains `?`, `;`, `[`, or `]` in quotes:
  `load merge "https://[2001:db8::1]/edge1.conf"`.

## Multiple administrators

All users share one candidate, and a `commit` activates the changes of everyone. If you leave
configuration mode with uncommitted changes, you are asked whether to discard them, including
changes of other users. Users who changed nothing are not asked, and the changes of others remain.
Changes also remain if a session is interrupted.

To prevent others from changing the configuration, lock it:

```
configure exclusive
```

Other users can view the configuration, but not change or commit it. The lock ends when you leave
configuration mode or your session ends, and a few minutes after a network failure. Uncommitted
changes are then discarded, so nobody else activates an incomplete change. Leaving asks first.

```
show system configuration-lock      who holds the lock, and since when
clear system configuration-lock     remove the lock, as a super-user
```

* A user whose lock was removed gets an error at the next change, and nothing is committed by
  accident.
* The lock requires a candidate without uncommitted changes. Commit them, or discard them with
  `rollback 0`.
* The configuration cannot be locked while a `commit confirmed` waits for confirmation, because
  nobody else could confirm it.
