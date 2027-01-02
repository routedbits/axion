# RPKI origin validation

RPKI origin validation checks whether the origin AS of a route is authorized to announce the
prefix. The router receives validated data from an RPKI cache, such as
[Routinator](https://routinator.docs.nlnetlabs.nl), over the RTR protocol. Use it on sessions with
providers, peers, and customers to reject hijacked and misconfigured routes. All statements are in
the [reference](reference/configuration.md#routing-options).

* [Configuration](#configuration): caches, and a policy that rejects invalid routes
* [Validation states](#validation-states): valid, invalid, unknown
* [Verification](#verification): servers and prefixes
* [Timers and protocol version](#timers-and-protocol-version): options of a server
* [Operational notes](#operational-notes): memory, outages

## Configuration

Two caches, and an import policy that rejects invalid routes:

```axion
routing-options {
    router-id 192.0.2.2;
    autonomous-system 64496;
    rpki {
        server cache1 {
            address 198.51.100.53;
            port 3323;
        }
        server cache2 {
            address 198.51.100.54;
            port 3323;
        }
    }
}
policy-options {
    policy-statement TRANSIT-IN {
        term invalid {
            from rpki invalid;
            then reject;
        }
        term rest {
            then accept;
        }
    }
}
protocols {
    bgp {
        group transit {
            type external;
            import TRANSIT-IN;
            family inet {
                prefix-limit 1300000;
            }
            neighbor 192.0.2.1 {
                peer-as 64500;
            }
        }
    }
}
```

The policy is reduced to the validation. In a policy that you already use, keep the other filters,
and add `term invalid` before the terms that accept routes. The [dual-homed edge
router](bgp.md#dual-homed-edge-router) shows both together.

**Reject `invalid`, and not "everything except `valid`".** While no cache responds, all routes are
`unknown`. Routes to prefixes without a ROA are also `unknown`.

`address` is an address or a DNS name. A name requires `system name-server`. The router resolves it
again every five minutes and follows a change. If DNS fails, it keeps the last address. If the name
was never resolved, the server is `down` in `show rpki`, and the log contains the reason. Use
`routing-instance` if the cache is not reachable through the default instance.

## Validation states

| State | Condition |
|---|---|
| `valid` | An entry covers the prefix, with the origin AS of the route and a maximum length that allows it |
| `invalid` | Entries cover the prefix, but none matches the origin AS and the length |
| `unknown` | No entry covers the prefix |

AS 0 in an entry means that nobody may announce the prefix.

## Verification

| Command | Output |
|---|---|
| `show rpki` | All servers, and the number of prefixes from each |
| `show rpki server cache1` | One connection: address, instance, protocol, serial number, last and next update, and the expiration of the data |
| `show rpki prefixes 192.0.2.0/24` | Entries that cover a prefix or address |
| `show rpki prefixes as 64510` | Prefixes that an AS may announce |
| `show rpki prefixes server cache1` | Only the entries of one server, to compare servers |
| `show route bgp rpki invalid` | Invalid routes in the routing table |
| `clear rpki server cache1` | Reconnect immediately |

```
admin@edge1> show rpki prefixes 192.0.2.0/24
Prefix        Up to     AS  Servers
192.0.2.0/24    /24  64510  cache1 cache2
192.0.0.0/16    /20  64511  cache1 cache2
```

`Up to` is the maximum length that the entry allows.

## Timers and protocol version

The server suggests its timers. Configured values take precedence:

| Statement | Default | Meaning |
|---|---|---|
| `refresh-time` | 3600 | Seconds between queries for new data |
| `retry-time` | 600 | Seconds until the next attempt after a failure |
| `expire-time` | 7200 | Seconds until the data is discarded if the server is unreachable |
| `version` | 1 | Highest version of the RTR protocol. Use 0 if an old server closes the connection immediately. The state is then `Transport-Error` although the port is reachable |

## Operational notes

* When the data of a cache changes or arrives, the router evaluates the affected routes again. For
  this, it stores the received routes of neighbors whose import policy uses `rpki`, as with
  `keep-filtered`.
* The data uses about 540 MB of [memory](memory.md#memory-usage).
* If the memory is exhausted, the router [stops BGP and all RPKI servers
  temporarily](memory.md#memory-protection). `show rpki` then shows `stopped`, and
  `show rpki server` the time of the next start.
* `set routing-options rpki server cache1 disable` disables a server and keeps its configuration.
  Its data is discarded immediately. Without another server, all routes are then `unknown`.
