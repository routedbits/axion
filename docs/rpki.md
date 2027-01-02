# RPKI

Every `rpki server` is a cache such as
[Routinator](https://routinator.docs.nlnetlabs.nl) that speaks RTR.
`address` is an address or a DNS name; names need `system name-server`. The router
looks them up again every five minutes and follows a change. If DNS fails, it keeps
the last address. As long as a name was never found, the server is `down` in
`show rpki`, and the log says why.

`set routing-options rpki server cache1 disable` turns a server off and keeps its
configuration; `delete` the word to use it again. What it said is forgotten at once, so
that without another server all routes are `unknown`.

If the memory does not suffice, the router stops BGP and all RPKI servers
[for a while](memory.md#when-the-memory-does-not-suffice). They are `stopped` in
`show rpki` then, and `show rpki server` says until when.

`from rpki invalid` matches in policies. When the data of the cache changes, or arrives
after the routes, as it does after a start, the routes are evaluated again. For that, the
router remembers what neighbors with such an import policy sent, as with `keep-filtered`. As long as no cache answers, all routes are `unknown`, so reject `invalid` and not
"everything but valid". The data needs [memory](memory.md#what-needs-memory), about 540 MB.

| | |
|---|---|
| `show rpki` | All servers, and how many prefixes each has sent |
| `show rpki server cache1` | One connection: address, instance, protocol, serial number of the data, when it was updated last and will be next, and when the data expires if the cache stays away |
| `show rpki prefixes 192.0.2.0/24` | The entries that decide about a prefix or address: its own, and those of larger networks around it |
| `show rpki prefixes as 65001` | What an AS may announce |
| `show rpki prefixes server cache1` | Only what this server says, to compare it with another one |
| `clear rpki server cache1` | Connect anew now, without waiting for the next attempt |

```
admin@edge1> show rpki prefixes 192.0.2.0/24
Prefix        Up to     AS  Servers
192.0.2.0/24    /24  65001  cache1 cache2
192.0.0.0/16    /20  65003  cache1 cache2
```

A route is `valid` if one of the entries has its origin AS and allows its length ("Up to"),
`invalid` if there are entries but none fits, and `unknown` without any. AS 0 means that
nobody may announce the prefix.

Settings of a server that are seldom needed. The server suggests times itself; yours come
first:

| | |
|---|---|
| `refresh-time` | Seconds between questions for new data (3600) |
| `retry-time` | Seconds until the next attempt after a failure (600) |
| `expire-time` | Seconds until the data is dropped if the server stays away (7200) |
| `version` | Newest version of the RTR protocol to use (1). Set 0 if an old server hangs up at once: the state is then `Transport-Error`, although its port can be reached |
