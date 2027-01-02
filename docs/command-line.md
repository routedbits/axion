# Command line interface

The command line is available on the console, over SSH, and from other machines [through the
API](management.md#api). It starts in operational mode (`>`), which shows the state of the router
and runs commands. `configure` enters configuration mode (`#`), see [Configuration
management](configuration-management.md).

* [Help](#help): the manual on the router, completion
* [Output filters](#output-filters): JSON, match, refresh
* [Paging](#paging): keys, long lists of routes
* [Tables](#tables): column width, missing values
* [Scripts](#scripts): commands over SSH and from a file

The [command reference](reference/cli.md) lists all commands.

## Help

This manual is also part of the router, in the version that matches its software:

```
help                                list of pages
help bgp                            one page
help bgp multihop                   sections of a page that mention multihop
help show route                     a command and its options
help configuration hold-time        a configuration statement
help search blackhole               search all pages
```

`man` is the same as `help`. Press `?` to list what can follow, and Tab to complete a word.
`<enter>` in the list means that the command is complete as typed.

## Output filters

Add a filter after a command:

| Filter | Result |
|---|---|
| `\| display json` | JSON, for every command that shows data |
| `\| match <text>` | Only lines that contain the text, including columns that do not fit the terminal |
| `\| no-more` | No paging |
| `\| refresh [seconds]` | Repeat on a full screen until `q` is pressed |
| `\| display request` | The [API request](api.md#find-the-request-for-a-command) behind the command |
| `\| display set` | Configuration as `set` commands |
| `\| compare` | In configuration mode: the uncommitted changes |

```
admin@edge1> show bgp | match Provider
192.0.2.1      64500  Established  1m42s     2     -  Provider A, IPv4
192.0.2.5      64501  Established  1m42s     1     -  Provider B, IPv4
2001:db8:a::1  64500  Established  1m41s     -     1  Provider A, IPv6
2001:db8:b::1  64501  Established  1m41s     -     1  Provider B, IPv6
```

## Paging

In an interactive session, long output stops when the screen is full:

| Key | Action |
|---|---|
| Space | Next page |
| Enter, down arrow | Next line |
| Up arrow | Previous line |
| `G` | End of the output |
| `/` | Search; `n` finds the next match, `N` the previous one |
| Left and right arrow | Scroll long lines sideways |
| `q` | Quit |

The printed text stays in the history of your terminal. To copy all of it, add `| no-more`.

Route lists are loaded in parts of 1000, sorted by prefix. In a session, the next part is loaded
when you reach it, and `G` loads up to 10,000 more. Searching and scrolling back cover the parts
that are loaded. Without a session, and with `| match`, continue with `after <prefix>`:
`show route after 10.0.0.0/8`.

## Tables

Tables adapt to the width of the terminal. A serial console has 80 columns. On a narrow terminal,
long descriptions are shortened and less important columns are omitted:

```
admin@edge1> show bgp
Neighbor        AS  State        For   Description
192.0.2.2    64500  Established  1d3h  Transit A, circuit 4711-ABC
192.0.2.6    64502  Disabled     2h    Exchange, route server 2
2001:db8::3  64501  Active       3m    Peering B
```

* `show bgp`, `show interfaces`, `show route`, and `show vrrp` print one line for each entry, so
  `| match` always returns complete entries.
* Addresses, names, AS numbers, and states are never shortened. If they do not fit, the line is
  longer than the terminal.
* `-` means unknown or not applicable.
* A column for the routing instance appears if an entry is not in the default instance.
* Errors and other details are in the detailed commands, such as `show bgp neighbor 2001:db8::3`
  and `show interfaces eth0`.

A wider terminal, `| display json`, and commands without a terminal show all columns.

## Scripts

Commands that are passed to SSH run without paging and without colors:

```sh
ssh admin@edge1 'show bgp | display json' | jq '.[].state'
```

Commands can also be read from standard input. They run until one fails, and the error names its
line:

```sh
ssh admin@edge1 <<'EOF'
configure
set interfaces eth1 description "Exchange"
load merge
policy-options { prefix-list MORE { prefix 198.51.100.0/24; } }
.
commit comment "from a script"
EOF
```

A line with a single dot ends the input of `load`. For automation, consider the [API](api.md),
which reports errors as status codes.
