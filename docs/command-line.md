# Command line

The [command reference](reference/cli.md) lists everything. The router has the
manual too:

```
help                                contents
help bgp                            this manual, page by page
help bgp multihop                   only what is said about multihop
help show route                     a command and its options
help configuration hold-time        a statement, wherever it is
help search blackhole               search everything
```

`man` does the same. `?` lists what may follow, Tab completes. `<enter>` in the list means that the
command can be run as it is.

## Output

| Behind a command | |
|---|---|
| `\| display json` | For programs; every command that shows data can do it |
| `\| match <text>` | Only lines with this text, also in columns that the terminal is too narrow for |
| `\| no-more` | Do not stop when the screen is full |
| `\| refresh [seconds]` | Repeat on a full screen until `q` |
| `\| display request` | The request to the API behind the command, see [API](api.md#find-the-right-request) |
| `\| display set` | Configuration as `set` commands |

In a session, long output of `show` stops when the screen is full. Space goes on by a
page, Enter or the down arrow by a line, `G` to the end, and `q` leaves the rest out.
The up arrow goes back, and `/` searches: `n` finds the next line, `N` the one before. The
left and right arrows show the rest of long lines. What was printed
stays in the history of your terminal. To copy everything, add `| no-more`.

Lists of routes come in parts of 1000, ordered by prefix. In a session the next ones follow when
you get there, and `G` goes on for 10,000. Search and going back know the parts that were
loaded. Elsewhere, and for `| match`, `after <prefix>` continues:
`show route after 10.0.0.0/8`.

Scripts and single commands never stop.

Tables fit the width of the terminal; a serial console has 80 columns. If it is too narrow,
long descriptions are shortened and less important columns are left out:

```
admin@edge1> show bgp
Neighbor        AS  State        For   Description
192.0.2.2    65001  Established  1d3h  Transit A, circuit 4711-ABC
192.0.2.6    65003  Disabled     2h    Exchange, route server 2
2001:db8::3  65002  Active       3m    Peering B
```

`show bgp`, `show interfaces`, `show route` and `show vrrp` have one line for each entry, so that `| match`
finds all of it. Addresses, names, AS numbers and states are never cut: if they do not
fit, the line is longer than the terminal. `-` is what is unknown or does not apply. The
instance has a column if an entry is not in the default one. Errors and everything else are
in `show bgp neighbor 2001:db8::3` and `show interfaces eth0`.

A wider terminal, `| display json` and `| match` have everything, and so do commands without
a terminal.

Without a terminal, colors are left out:
`ssh admin@edge1 'show bgp | display json' | jq '.[].state'`.

Commands can also come from a file. They run until one fails, whose line is
reported:

```sh
ssh admin@edge1 <<'EOF'
configure
set interfaces eth1 description "Exchange"
load merge
policy-options { prefix-list MORE { prefix 198.18.0.0/16; } }
.
commit comment "from a script"
EOF
```

A line with a single dot ends what follows `load`.
