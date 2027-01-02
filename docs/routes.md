# Route lookup and path selection

Query the routing table, find out why a path is preferred, and search routes by AS path, community,
or RPKI state.

## Route lookup

| Command | Output |
|---|---|
| `show route` | IPv4 routing table. `inet6` for IPv6 |
| `show route 198.18.1.1` | Longest matching prefix for an address, with all paths |
| `show route 198.18.1.1 detail` | All attributes of these paths, such as communities |
| `show route www.example.com` | The same for each address of a name |
| `show route 10.0.0.0/8 orlonger` | All routes inside a prefix |
| `show route after 10.0.0.0/8` | Continue a long list after a prefix |
| `show route summary` | Number of routes, and memory of BIRD |
| `show route instance customer-a` | Routes of a [routing instance](vrf.md) |

`*` marks the active route:

```
admin@edge1> show route 198.18.1.1
  Prefix         Protocol  Next hop   Interface  Age  AS path
* 198.18.0.0/16  BGP       192.0.2.1  eth0       18s  64500
  198.18.0.0/16  BGP       192.0.2.5  eth1       18s  64501
```

## Best path selection

`show route 198.18.1.1 detail` prints the `Inactive reason` for every path that is not active:

```
admin@edge1> show route 198.18.1.1 detail
198.18.0.0/16, BGP
  State:             active
  Age:               18s
  Type:              unicast
  Next hop:          192.0.2.1 on eth0
  Preference:        100
  BGP next hop:      192.0.2.1
  AS path:           64500 (length 1)
  Origin:            IGP
  Local preference:  120
  Only to customer:  64500

198.18.0.0/16, BGP
  State:             not active
  Inactive reason:   lower local preference
  Age:               18s
  Type:              unicast
  Next hop:          192.0.2.5 on eth1
  Preference:        100
  BGP next hop:      192.0.2.5
  AS path:           64501 (length 1)
  Origin:            IGP
  Local preference:  100
  Only to customer:  64501
```

Paths are compared in this order, and the first difference decides:

| | The active path has | Reason in JSON and the API |
|---|---|---|
| 1 | Higher preference, such as static before BGP | `preference` |
| 2 | A reachable next hop | `next-hop` |
| 3 | Not stale. `long-lived-graceful-restart-time` keeps stale routes of a failed neighbor | `stale` |
| 4 | Higher local preference | `local-preference` |
| 5 | Lower accumulated IGP metric (AIGP) | `aigp` |
| 6 | Shorter AS path. A set counts as one AS | `as-path-length` |
| 7 | Lower origin: IGP, EGP, incomplete | `origin` |
| 8 | Lower MED, between paths from the same neighbor AS | `metric` |
| 9 | An external neighbor | `external` |
| 10 | Lower metric to the next hop | `igp-metric` |
| 11 | Lower router ID of the neighbor, or originator ID | `router-id` |
| 12 | Shorter cluster list | `cluster-list-length` |
| 13 | Lower address of the neighbor | `neighbor-address` |

* With `multipath` in `routing-options forwarding-table`, paths that only differ in AIGP or in
  steps 11 to 13 also carry traffic. They are still listed as not active.
* The reason is omitted if it is not certain: if the command only returns some of the routes, such
  as those of one neighbor, or if an AS path is too long to be shown. This also applies to paths
  that are equal up to step 8 if a session is down, or if both are from the same neighbor.
* With [RPKI servers](rpki.md), `RPKI` shows the validation state of each path. In JSON and the
  API, the fields are `inactive_reason` and `rpki`.

## Filter routes

| Question | Command |
|---|---|
| Which prefixes does an AS originate? | `show route bgp origin-as 64510` |
| Which routes pass through an AS? | `show route bgp through-as 64500` |
| Which routes come directly from an AS? | `show route bgp neighbor-as 64500` |
| Where is 64510 the origin, directly behind 64500? | `show route bgp as-path "64500 64510$"` |
| Which paths have more than 8 AS numbers? | `show route bgp as-path-length 9-100` |
| Which routes have a community? | `show route bgp community 64500:*` |
| Which routes are RPKI invalid? | `show route bgp rpki invalid` |
| Which routes are inside a prefix? | `show route 10.0.0.0/8 orlonger` |
| How many routes match? | Add `count`, such as `show route bgp origin-as 64510 count` |

```
admin@edge1> show route bgp origin-as 64500
  Prefix          Protocol  Next hop   Interface  Age  AS path
* 198.18.0.0/16   BGP       192.0.2.1  eth0       18s  64500
* 198.18.64.0/18  BGP       192.0.2.1  eth0       18s  64500
```

* Filters can be combined with each other, and with `inet6`, `instance`, `neighbor`, `active`, and
  `orlonger`.
* They also apply to the [routes of a neighbor](bgp.md#routes-of-a-neighbor):
  `show bgp neighbor 192.0.2.1 received-routes through-as 64500`.
* Communities have the same format as in [policies](policy.md#communities).
* With a full table, a search takes one to two seconds.
* With an RPKI server, lists of BGP routes have a column with the state `valid`, `invalid`, or
  `unknown`. All routes are `unknown` until a server has sent its data. The state depends on the
  last AS in the path, as in policies. Inside your network, a route from your own AS has an empty
  path, and is `invalid` if a ROA covers it.

### AS path expressions

`as-path` is a regular expression whose smallest unit is an AS number, not a digit:

| Expression | Matches |
|---|---|
| `64500` | AS 64500 anywhere in the path |
| `64500 64510` | 64510 directly after 64500. `_` is the same as a space |
| `^64500`, `64510$` | First AS, last AS |
| `^$` | Empty path, from your own AS |
| `.` | Any AS |
| `.*`, `.+` | Any number of AS numbers; at least one |
| `64500+` | One or more, for example with prepending |
| `[64512-65534]`, `(64500\|64501)` | One of these |
| `^64500 \| 64501$` | Either expression |

In a session, quote an expression that contains spaces or brackets. From another shell, quote the
whole command: `ssh admin@edge1 'show route bgp as-path "64500 64510$"'`.
