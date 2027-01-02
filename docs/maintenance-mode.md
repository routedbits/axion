# Maintenance mode

Maintenance mode moves traffic away from a router, a BGP neighbor, or an interface before you work
on it, while all sessions are still established. Traffic that has another path is not interrupted.

* [Drain a router](#drain-a-router): the basic procedure
* [Drain a neighbor](#drain-a-neighbor): one BGP session
* [Drain an interface](#drain-an-interface): everything that uses a link
* [Reboot with drain](#reboot-with-drain): drain, restart, and return automatically
* [Monitor the progress](#monitor-the-progress): what show maintenance displays
* [How traffic is moved](#how-traffic-is-moved): BGP, static routes, VRRP
* [Custom BGP policies](#custom-bgp-policies): replace the default behavior
* [Limitations and notes](#limitations-and-notes): traffic that is not moved

## Drain a router

1. Start maintenance mode, with a reason and a time limit:

```
request maintenance start text "new fans" minutes 120
```

2. Wait until the traffic has moved:

```
show maintenance
```

3. Close the sessions. The command asks for confirmation if sessions are established:

```
request maintenance close-sessions
```

4. Do the work, for example `request system reboot`.
5. Return to service:

```
request maintenance stop
```

`request maintenance stop` first restores the preference of received routes and waits until the
neighbors have sent them again. Only then does the router tell them that they can use it. Otherwise,
it could send their packets back to them. This takes a few seconds, or up to a minute with large
tables. A neighbor that sends nothing for 5 seconds is not waited for. Meanwhile, `show maintenance`
shows `returning to service`.

`text` is sent to the neighbors when their sessions are closed, if their software supports it (RFC
9003). It is limited to 128 characters. With `minutes`, maintenance ends automatically after this
time. Run `start` again to change the text or the time.

**Maintenance mode is not part of the configuration.** Commits do not end it, and it persists
across a reboot: sessions remain closed until `stop`, or until the time expires. The login message
and the metric `axion_maintenance` show that a router is in maintenance mode.

## Drain a neighbor

For a single BGP neighbor or `listen-range`, add `neighbor` to the same commands. Add `instance` if
it is in a routing instance:

```
request maintenance start neighbor 192.0.2.1 text "circuit change"
show maintenance
request maintenance close-sessions neighbor 192.0.2.1
request maintenance stop neighbor 192.0.2.1
```

## Drain an interface

Use this before you work on a cable, a network card, or the switch that an interface is connected
to:

```
request maintenance start interface eth0 text "new optics" minutes 60
show maintenance
request maintenance close-sessions interface eth0
request maintenance stop interface eth0
```

The interface itself stays up with its addresses, also after `close-sessions`, so logins over it
continue to work. Maintenance mode covers everything that depends on the interface:

* **Units** of the interface.
* **Tunnels** whose `local-address` is an address of the interface, or whose `local-interface` is
  the interface. A tunnel without a source address, or with an address on `dum0`, can use any path
  and is not covered.
* **BGP neighbors** that are directly connected: their address is in a network of the interface, or
  is link-local on it. They are drained and closed like a single neighbor. Neighbors behind another
  router are not covered, including those that are only reachable through a static route or
  `allowed-ips`.
* **`listen-range`**, if the whole range is in a network of the interface. Link-local ranges are
  never covered, because they apply to all interfaces. A range that overlaps a smaller network of
  another interface is not covered either.
* **VRRP addresses** on the interface. They move to [another router](vrrp.md#maintenance-mode) that
  is ready.
* **Static routes** that use the interface. They become the least preferred, as if the gateway
  failed its check. A `backup` or a BGP route takes over. Of several next hops, the others carry
  all traffic while they work.
* **Default routes from DHCP and router advertisements** that were learned on the interface. They
  become less preferred than a static `backup` through another interface.

Note the following:

* If no alternative works, a route remains in use, even if there is a backup with `discard` or
  `reject`.
* Other routers of the AS receive the affected static routes with local preference 0.
* A BGP route to the same prefix takes the place of such a static route, even if its next hop is
  only reachable through this static route. It then leads nowhere.
* If several interfaces have the same network, its neighbors and gateways belong to each of them.
  Interfaces with `disable` do not count.
* A bridge is included if all of its members belong to the interface, such as units and VXLAN
  tunnels. If it also has other members, `start` refuses, because the bridge continues to work
  without the interface.
* Members of aggregated interfaces and bridges cannot be drained individually, only the whole
  `bond0` or `bridge0`. Linux disables a port when it leaves an aggregated interface, before the
  remote end knows, so packets in transit are lost as with a disconnected cable.
* Traffic of hosts that use this router as their only gateway is not moved.

## Reboot with drain

`drain` performs the whole procedure for a restart, also after an [upgrade](upgrade.md):

```
request system reboot drain text "new kernel"
show maintenance
```

1. The router moves traffic away, as with `request maintenance start`.
2. When no interface has carried more than 1 Mbit/s in either direction for 30 seconds, the router
   closes the sessions and restarts.
3. The sessions are established again, while other routers still prefer other paths.
4. When all previous sessions have had at least 90 % of their routes for 30 seconds, the router
   returns to service.

The router waits up to 10 minutes for the traffic to move, and up to 10 minutes for the routes,
counted from its start. `minutes` changes both limits. After this time, it continues anyway: with
traffic that has no other path, or without the missing routes. The log records the reason in each
case.

`show maintenance` shows the rate of the busiest interface before the restart. After the restart,
it shows how the first wait ended, and how many sessions and routes have returned:

```
Router, returning to service
  Since:      2027-01-02 09:14:31, 2m10s
  Until:      2027-01-02 09:26:02
  Text:       new kernel
  Restarted:  after the traffic was gone
  Sessions:   3, before 4
  Routes:     1,204,331, before 1,310,022
```

* `request maintenance stop` cancels the restart while traffic is being moved. After the restart, it
  returns to service without waiting for missing routes. It is refused while the machine is shutting
  down.
* If the machine restarts for another reason in the meantime, such as a power failure, it returns
  to service in the same way and does not restart again.
* If the restart fails, or the machine still runs after two minutes, it returns to service.
* Traffic that arrives through static routes of other devices, or through a virtual address that no
  other router takes over, is not moved. It counts toward the 1 Mbit/s.

## Monitor the progress

```
admin@edge1> show maintenance
Interface eth0, draining
  Since:   2027-01-02 13:03:33 UTC, 3s
  Until:   2027-01-02 14:03:33 UTC
  Text:    new optics
  Input:   553 bps
  Output:  616 bps
  Neighbor       State        Active  Advertised    Input   Output  Interface
  192.0.2.1      Established       1           2  553 bps  616 bps  eth0
  2001:db8:a::1  Established       0           2  553 bps  616 bps  eth0
```

* `Active` counts routes that are still in use because there is no alternative. They work until the
  session is closed. In this example, one prefix is only available from provider A.
* `Input` and `Output` are the rates of the interface of the neighbor. On a shared network, such as
  an exchange, they include the traffic of all neighbors.
* The metric `axion_maintenance` lists the neighbors, `axion_maintenance_interface` the interfaces
  with their units and tunnels, and `axion_maintenance_gateway` the gateways of static routes.

## How traffic is moved

`start` changes the preference of routes after the normal policies:

* **Advertised routes** get the community `graceful-shutdown` (RFC 8326). Neighbors that honor it
  select another path.
* **Received routes** get local preference 0, also toward the other routers of the AS. If the whole
  router is in maintenance mode, routes from internal neighbors keep their local preference,
  because they are the alternative path.
* **VRRP:** if the whole router is in maintenance mode, its [virtual
  addresses](vrrp.md#maintenance-mode) move to another router that is ready.
* **Static backups:** a static [`backup`](static.md#backup-routes), or a default route from DHCP or
  router advertisements, only replaces a BGP route after the session is closed, by `close-sessions` or
  by the restart of `drain`. Until then, traffic without another BGP path is not moved.

Policies of this router that match the local preference still see the original value, so the router
does not advertise other routes than usual. Other routers of the AS only see 0. If their policies
select routes by local preference, use communities instead.

## Custom BGP policies

If a neighbor does not support `graceful-shutdown`, replace the default behavior with your own
policies. This example prepends the AS number instead:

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

* `maintenance` can be configured for a neighbor, for a group, or under `bgp`. The most specific
  one applies.
* Its policies receive the routes that the normal policies accept. If they neither accept nor
  reject a route, the modified route is used. `reject` withdraws it. A static
  [`backup`](static.md#backup-routes) takes over when the route is withdrawn or the session is
  closed.
* If an `import` policy for maintenance sets a local preference, and the `export` policy of an
  internal group sets another one, other routers of the AS see the latter.
* A maintenance policy that matches `rpki` requires memory for a copy of the received routes, even
  when no maintenance is active.

**Support maintenance of your neighbors.** The first term of `IMPORT` in the example lowers the
preference of routes that a neighbor marks with `graceful-shutdown`. This requires a policy and is
not enabled by default, because it lets the neighbor influence your path selection.

## Limitations and notes

* Traffic that other devices send because of their own static routes is not moved.
* If a neighbor does not support route refresh (RFC 2918), its routes keep their local preference,
  because a change would require a new session. `show maintenance` reports this. If such a neighbor
  connects during maintenance, its session is restarted at the end.
* If your own access depends on BGP routes of the router, `close-sessions` can interrupt it. Use
  `minutes` so that the router returns to service automatically. After a reboot with an incorrect
  clock, this takes up to the same time again. A clock that is ahead ends it early.
