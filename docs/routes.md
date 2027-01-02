# Displays

```
show bgp summary               all sessions, and totals
show bgp                       all sessions, and their accepted routes
show bgp neighbor 192.0.2.1    one of them, with timers and counters
show bgp neighbor 192.0.2.1 detail
                               also what both sides can do, limits, and what
                               happened to all updates
show route 1.1.1.1             best match, with all paths
show route 1.1.1.1 detail      all attributes of these paths, such as communities
show route www.example.com     best match for each address of a name
show route summary             size of the tables, memory of BIRD
show route after 10.0.0.0/8    routes behind a prefix
monitor bgp                    sessions and update rates, live
```

`IPv4` and `IPv6` count the routes of a neighbor that the import policy has accepted. Those
that were rejected or advertised are in `show bgp neighbor 192.0.2.1`.

`Passive` is a session that waits for the neighbor, such as a range of addresses for dynamic
neighbors. `Disabled` is one that is switched off: by `disable`, for maintenance, or
[for want of memory](memory.md#when-the-memory-does-not-suffice). `Down` is one
that the router has stopped because of an error, such as more routes than `prefix-limit`.
`show bgp neighbor` has the error. In the API and JSON, `state` is `Down` for both, and
`disabled` tells them apart.

## Why a route is not the active one

`show route 192.0.2.1 detail` tells for each path that is not active what the active one is better
at, as `Inactive reason`. Paths are compared in this order, and the first difference decides:

1. Preference: static routes before BGP, for example
2. There is a route to the next hop
3. Not stale, which is what `long-lived-graceful-restart-time` keeps of a neighbor that is gone
4. Higher local preference
5. Lower accumulated IGP metric (AIGP)
6. Shorter AS path; a set counts as one AS
7. Origin: IGP, EGP, incomplete
8. Lower MED, between paths from the same neighbor AS
9. From an external neighbor
10. Lower metric to the next hop
11. Lower router ID of the neighbor, or originator ID
12. Shorter cluster list
13. Lower address of the neighbor

With `multipath` in `routing-options forwarding-table`, paths also carry traffic that differ from
the active one only in AIGP or in 11 to 13. They are shown as not active nevertheless.

The reason is missing where it is not certain: if only some of the routes are asked for, such as
those of one neighbor, or if an AS path is too long to be shown. The same goes for paths that are
equal up to 8 if a session is down, or if both are from the same neighbor.

With RPKI servers, `RPKI` tells whether the origin of a path is valid. Lists of routes have it,
too.

In the API and JSON, these are `inactive_reason` and `rpki`. The reasons there are, in the order
above: `preference`, `next-hop`, `stale`, `local-preference`, `aigp`, `as-path-length`, `origin`,
`metric`, `external`, `igp-metric`, `router-id`, `cluster-list-length` and `neighbor-address`.

## Find routes

| Question | Command |
|---|---|
| What does AS 13335 announce? | `show route bgp origin-as 13335` |
| What passes AS 174? | `show route bgp through-as 174` |
| What comes directly from AS 174? | `show route bgp neighbor-as 174` |
| Where is 13335 right behind 174, at the end? | `show route bgp as-path "174 13335$"` |
| Which paths are longer than 8? | `show route bgp as-path-length 9-100` |
| Which routes carry a community? | `show route bgp community 174:*` |
| Which routes are invalid? | `show route bgp rpki invalid` |
| What is inside of a prefix? | `show route 10.0.0.0/8 orlonger` |
| How many? | `show route bgp origin-as 13335 count` |

All of them can be combined, also with `inet6`, `vrf`, `neighbor`, `active` and `orlonger`.
They work for the routes of a neighbor, too:
`show bgp neighbor 192.0.2.1 received-routes through-as 174`. Communities are written as in [policies](policy.md).
With a full table, a search takes about one to two seconds.

With an RPKI server in the configuration, lists of BGP routes have a column with the state of
each route: `valid`, `invalid` or `unknown`. Until a server has sent its data, all are `unknown`.

`rpki` judges by the last AS in the path, as policies do. A route from your own AS has an
empty path inside of it, and is `invalid` if a ROA covers it.

`as-path` takes a regular expression whose smallest unit is an AS, not a digit. In a session,
it needs quotes if it has spaces or brackets. From another shell, quote the whole command:
`ssh admin@edge1 'show route bgp as-path "174 13335$"'`.

| | |
|---|---|
| `174` | AS 174 anywhere in the path, but not 1745 |
| `174 13335` | One behind the other; `_` is the same as a space |
| `^174`, `13335$` | First, last |
| `^$` | Empty path, from your own AS |
| `.` | Any AS |
| `.*`, `.+` | Any number of them, at least one |
| `174+` | Once or more, such as with prepending |
| `[64512-65534]`, `(174\|3356)` | One of these |
| `^174 \| 3356$` | One or the other expression |
