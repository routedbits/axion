# Configuration management

* [Commit and rollback](#commit-and-rollback): and how not to lock yourself out
* [Rename and copy](#rename-and-copy): parts of the configuration
* [Load a configuration from a URL](#load-a-configuration-from-a-url): with a checksum
* [More than one administrator](#more-than-one-administrator): who changes what, and locks

## Commit and rollback

Changes collect in the *candidate* and do nothing until `commit`. A commit is
checked completely first, by BIRD and nftables too, and applied as a whole. If
a part fails, the configuration before is restored.

| Command | |
|---|---|
| `show \| compare` | What would change |
| `commit check` | Only check |
| `commit confirmed 5` | Go back in 5 minutes unless you `commit` again. **Use it for everything that may lock you out** |
| `commit comment "new peer"` | Leave a note |
| `run show system commit` | History: the last 50 commits, with date, user and comment |
| `run show system commit 3` | What commit 3 changed |
| `run show system rollback 3` | What would change if you went back to commit 3 |
| `run show system rollback compare 5 2` | The difference between two of them |
| `rollback 1`, then `commit` | The configuration before the last commit |
| `rollback 0` | Forget the changes in the candidate |
| `exit` | Leave. Asks before it discards changes that you have not committed |
| `exit discard` | Leave and discard them, without the question |

`run` works with every command of operational mode, such as `run show interfaces` or
`run ping 192.0.2.1`. Without it, `show` is about the candidate.

The numbers count back from the newest commit, which is 0. Press `?` or Tab
behind `rollback` for a list with the dates. `rollback 3` only fills the
candidate: look at it with `show | compare`, change it further if you want, and
`commit`. That is a new commit, so nothing is ever lost by going back.

Commits are kept on the router. To keep them [in a git
repository](backup.md) as well takes a few lines.

Until then, the prompt of configuration mode shows how much time is left.

A confirmed commit that nobody confirms is undone by a reboot as well.

Continue with [BGP](bgp.md).

## Rename and copy

Everything in the configuration that has a name can get another one, or be copied with
all that is in it:

```
rename policy-options policy-statement IN to policy-statement IMPORT-TRANSIT
copy firewall filter EDGE term web to term web-test
edit protocols bgp
copy group UPSTREAMS neighbor 192.0.2.1 to neighbor 192.0.2.9
rename group UPSTREAMS neighbor 192.0.2.1 to group OTHERS neighbor 192.0.2.1
```

* Behind `to` is another name at the same place, or a path from the current level to
  another place for the same kind of thing, also in a routing instance.
* `rename` changes everything that refers to the old name, and lists it. `copy` changes
  nothing else.
* Names in the arguments of a policy, such as `IN(list=NETS)`, and in the default of a
  parameter stay as they are, because they could mean anything. Parameters and variables
  themselves can be copied but not renamed.
* The new name must not exist. If anything does not fit, nothing changes.
* What is renamed keeps its place in the order, a copy comes directly behind the original.
  `insert` moves it.
* A copy also has the addresses and VLAN tags of the original. The commit fails until they
  are different, where that is necessary.
* **For BGP and the kernel, a neighbor or routing instance with another name is a new one:
  its sessions start again.** To rename an interface moves its configuration to another
  card. For a certificate that the router gets by itself, it asks for a new one.
  Policies, filters and groups can be renamed while they are in use.

## Load a configuration from a URL

```
load merge https://config.example.net/edge1.conf
load replace https://config.example.net/edge1.conf
load set https://config.example.net/commands.txt
```

* Only the candidate changes: look at it with `show | compare` before the `commit`. If
  something fails, it stays as it was.
* `https` checks the certificate. `http` needs the checksum of the file at the end:
  `sha256 <checksum>`.
* The router downloads the file by itself, up to 8 MB. It does not ask itself or
  link-local addresses. Its `management-instance` applies.
* A configuration has secrets. For files with a login, `https://user:password@...`
  works. The log only has the name of the server, but the terminal shows what you type.
  Another way is to [send the file](backup.md#backup-with-ssh) with SSH.
* A URL with `?`, `;`, `[` or `]` has to be in quotes:
  `load merge "https://[2001:db8::1]/edge1.conf"`.

## More than one administrator

The candidate is shared: everybody edits the same one, and a `commit` activates the
changes of all. If you leave configuration mode with changes that are not committed, you
are asked whether to discard them, which includes those of others. Whoever only looked
is not asked, and leaves them alone. `exit discard` does the same without the question,
from any level. If a session breaks off, its changes stay.

To work alone:

```
configure exclusive
```

Others can look at the configuration, but neither change nor commit it, until you leave
configuration mode. The lock also ends with your session, however that ends; if the
network fails, after a few minutes. What you have not committed by then is discarded, so
that nobody else activates half of your work. Leaving asks first.

```
show system configuration-lock      who has it, and since when
clear system configuration-lock     take it away, as a super-user
```

Whoever lost it gets an error at the next change, and nothing is committed by accident.
To start, the candidate must have no open changes: `commit` them, or discard them with
`rollback 0`. It also cannot be locked while a `commit confirmed` waits, as nobody else
could confirm it.
