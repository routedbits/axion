# Take a router out of service

Before work on a router, a neighbor or an interface, move the traffic away while everything still
works. Then nothing is lost.

```
request maintenance start text "new fans" minutes 120
show maintenance                 until the traffic is gone
request maintenance shutdown     closes the sessions
request system reboot            or whatever there is to do
request maintenance stop
```

For a single BGP neighbor or `listen-range`, all of these take `neighbor` with the
address or prefix, and `vrf` if it is in a routing instance:

```
request maintenance start neighbor 192.0.2.1
request maintenance stop neighbor 192.0.2.1
```

`start` leaves all sessions up and changes the preference of routes:

* Routes that this router advertises get the community `graceful-shutdown` (RFC 8326).
  A neighbor that honors it sends its traffic another way.
* Routes that it receives get the local preference 0, also for the other routers of the AS.
  If the whole router is in maintenance, those from internal neighbors keep theirs, as they
  are the other way.
* A static [`backup`](static.md#backup-routes), or a default route from DHCP or router
  advertisements, only takes over from BGP once the sessions are closed: with `shutdown`, or with
  the restart of `drain`, which closes them by itself. Until then, traffic without another way in
  BGP stays where it is.

That happens after the normal policies, to routes that these accept. Policies of this
router that match on the local preference go on with the one from before, so that no other
routes are advertised than usual. The other routers of the AS only see the 0: if their
policies select routes by local preference, use communities for that instead.

If the whole router is in maintenance, it also leaves its [shared addresses](vrrp.md#maintenance)
to another router that is ready.

If your neighbors expect
something else, set [your own policies](#policies-for-maintenance) for it.

`show maintenance` has a line for each session. `Active` are the routes that are used
although any other would be preferred: there is no other way. They work until the
session is closed. `Input` and `Output` are the rates of the interface that the neighbor
is on. On a shared network, such as an exchange, that is the traffic of all neighbors
there.

`shutdown` asks before it closes sessions that are up. The neighbors get the text, if their
software can show it (RFC 9003), so it must not have more than 128 characters.

Maintenance is no part of the configuration. Commits do not end it, and it survives
a reboot: the sessions stay closed until `stop`, or until the minutes are over. `start`
again sets another text and end. The login message shows that a router is in
maintenance, and so does the metric `axion_maintenance`. It has the neighbors, also those of an
interface; `axion_maintenance_interface` has the interfaces with their units and tunnels, and
`axion_maintenance_gateway` the gateways of static routes over them.

Good to know:

* Static routes are only moved for an interface. What others send here because of their own
  static routes is never moved.
* A neighbor that cannot send its routes again (RFC 2918) would need a new session for another
  local preference. Its routes keep theirs, and `show maintenance` says so. If it only connects
  during the maintenance, its session starts again at the end.
* If you are logged in over the router's own BGP routes, `shutdown` may cut you off. With
  `minutes`, the router comes back by itself. After a reboot with a wrong clock, that takes at
  most as long again. A clock that is ahead ends it early.

## An interface

Before work on a cable, a card or the switch behind it, take the interface out of service with
everything that runs over it:

```
request maintenance start interface eth0 text "new cable"
show maintenance
request maintenance shutdown interface eth0
request maintenance stop interface eth0
```

* **Units and tunnels** of the interface belong to it. A tunnel does if its `local-address` is an
  address of the interface, or its `local-interface` is the interface. Without them, or with an
  address on `dum0`, its packets can take any way, and it does not belong to one interface.
* **BGP sessions** are drained and closed like those of a single neighbor if the neighbor is
  directly connected: its address is in a network of the interface, or it is link-local there.
  Neighbors behind another router do not belong to the interface, and neither do those of
  which only a static route or `allowed-ips` says where they are.
* A **`listen-range`** belongs to it if all of the range is in a network of the interface. A
  link-local range is for all interfaces, so it never does, and neither does one of which a part is
  in a smaller network of another interface.
* If several interfaces have the same network, its neighbors and gateways belong to each of them.
  Those with `disable` do not count.
* **Shared addresses** on it go to [another router](vrrp.md#maintenance) that is ready.
* **Static routes** over it come behind all others to the same prefix, as if the gateway did
  not answer. So a `backup` or a route from BGP takes over. Without one that works, the route
  stays in use, also if there is a backup with `discard` or `reject`. Of several next hops, the
  others take all of the traffic while they work. Other routers of the AS get these routes with the
  local preference 0.
* A route from BGP whose next hop is only reachable through such a static route takes its place if
  it is to the same prefix, and then leads nowhere.
* **Default routes from DHCP and router advertisements** over it come behind a static `backup` over
  another interface. Without one that works, they stay in use.

The interface itself stays up with its addresses, also after `shutdown`, so logins over it go on
working. `show maintenance` has its traffic in both directions, with that of its units:

```
Interface eth0, draining
  Since:   2027-01-02 09:14:31 UTC, 2m10s
  Text:    new cable
  Input:   12.1 kbps
  Output:  8.40 kbps
  Neighbor   State        Active  Advertised      Input     Output  Interface
  192.0.2.1  Established       0          12  12.1 kbps  8.40 kbps  eth0
```

Not moved is the traffic of hosts on the interface that have this router as their only gateway.

A bridge belongs to an interface if all of its members do, such as units and VXLAN tunnels. If it
also has others, `start` refuses, as the bridge goes on without the interface.

Members of bundles and bridges cannot be in maintenance, only the whole `bond0` or `bridge0`. Linux
turns a card off when it leaves a bundle, before the other side knows. What is on its way is lost,
as if the cable was pulled.

## Restart without loss

`drain` does all of it for a restart, also after an [upgrade](upgrade.md):

```
request system reboot drain text "new kernel"
show maintenance
```

1. Traffic is moved away as with `request maintenance start`.
2. Once it is gone, the sessions are closed and the machine restarts. It is gone when no
   interface had more than 1 Mbit/s in any direction for 30 seconds.
3. After the start the sessions come up, but the other routers still prefer other ways.
4. Once the routes are there, the router returns to service. They are there when all
   sessions from before had at least 90 % of their routes for 30 seconds.

It waits for the traffic for up to 10 minutes, and as long for the routes, counted from
the start of the router. `minutes` sets another time. When that is over, it goes on
anyway: with traffic that has no other way, or without the routes that are missing. The
log says which of the two it was, each time.

`show maintenance` shows the rate of the busiest interface before the restart. After it,
there is how the first wait has ended, and how many sessions and routes are back:

```
Router, returning to service
  Since:      2027-01-02 09:14:31, 2m10s
  Until:      2027-01-02 09:26:02
  Text:       new kernel
  Restarted:  after the traffic was gone
  Sessions:   3, before 4
  Routes:     1,204,331, before 1,310,022
```

`request maintenance stop` cancels the restart while the traffic is moved away, and returns to
service at once after it. While the machine is going down, it is refused.

If the machine restarts for another reason meanwhile, such as a power failure, it returns to
service in the same way and does not restart again. If it cannot restart, or still runs
after two minutes, it returns to service as well.

Traffic that reaches the router over static routes, or a shared address that no other router
takes, is not moved before the restart. It counts for the 1 Mbit/s.

## Policies for maintenance

[`request maintenance start`](#take-a-router-out-of-service) moves traffic away
from a router, a neighbor or an interface. By default, advertised routes get the community
`graceful-shutdown` and received ones the local preference 0. Policies replace that, here
for a provider that does not know the community:

```axion
routing-options {
    router-id 192.0.2.1;
    autonomous-system 64496;
}
policy-options {
    community GRACEFUL_SHUTDOWN {
        members graceful-shutdown;
    }
    policy-statement IMPORT {
        term maintenance {
            from {
                community GRACEFUL_SHUTDOWN;
            }
            then {
                local-preference 0;
                accept;
            }
        }
        term all {
            then accept;
        }
    }
    policy-statement EXPORT {
        term own {
            from {
                protocol static;
            }
            then accept;
        }
    }
    policy-statement PREPEND {
        term all {
            then {
                as-path-prepend 3;
            }
        }
    }
}
protocols {
    bgp {
        group provider {
            type external;
            peer-as 64500;
            import IMPORT;
            export EXPORT;
            maintenance {
                export PREPEND;
            }
            neighbor 198.51.100.1;
        }
    }
}
```

`maintenance` can be in a neighbor, in a group or directly in `bgp`; the closest one
counts. Its policies get the routes that the normal ones accept. A route that they neither
accept nor reject is used with what they changed. With `reject`, it is withdrawn. A static
[`backup`](static.md#backup-routes) waits until the route is withdrawn or the session closed.

If an `import` policy for maintenance sets a local preference and the `export` policy of an
internal group sets another one, the other routers of the AS see the latter. A policy for
maintenance that matches `rpki` needs memory for a copy of what the neighbor sent, also
while there is no maintenance.

The first term of `IMPORT` is the other side of it: when a neighbor wants its traffic
moved away, its routes are only used if there are no others. This is not done without a
policy, because it lets the neighbor decide where your traffic goes.
