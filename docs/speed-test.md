# Measure the throughput

`request speed-test` measures how much fits through a line, a tunnel or a limit. The other
side needs iperf3 as a server: `iperf3 -s`.

```
admin@edge1> request speed-test 192.0.2.10 bidirectional duration 2
Testing 192.0.2.10 port 5201 with TCP for 2 seconds
Seconds         Sent     Received  Retransmits
0-1      941.20 Mbps  938.70 Mbps  0
1-2      940.90 Mbps  939.10 Mbps  2
Total    941.00 Mbps  938.90 Mbps  2
```

| Option | |
|---|---|
| `reverse` | The other side sends. Without it, the router does |
| `bidirectional` | Both send at the same time |
| `duration`, `streams` | Up to 60 seconds and 8 connections; 10 and 1 by default |
| `udp bitrate 100m` | UDP at this rate, with the packets that were lost |
| `bitrate` | Not faster than this, for all connections of a direction together |
| `port`, `source`, `vrf`, `family` | Where to, and from where |

* A test fills the line. Traffic of others loses packets meanwhile, and BGP sessions over a
  slow line may end. Use `bitrate` on lines in use.
* It measures the router as an end of connections, which is work for its processor. It can
  forward much more than that. To measure forwarding, test between two machines behind it.
* Only one test runs at a time. Ctrl-C ends it. Users need the class `operator`.

## Let others measure

The router can be the other side itself, for machines with iperf3 or for other routers:

```axion
system {
    services {
        speed-test {
            allow [ 192.0.2.0/24 2001:db8::/32 ];
        }
    }
}
```

They run `iperf3 -c <address of the router>` or `request speed-test`. `show speed-test`
has the last ten tests.

| Statement | |
|---|---|
| `allow` | Networks that may use it. Nobody else can, also if a filter or a disabled `control-plane` protection would let them. Needed, as anybody could fill the line otherwise |
| `port` | TCP and UDP port, 5201 by default. An `input` filter must let it pass, too |
| `max-duration` | Longer tests are refused. 60 seconds by default. Somebody who asks for less and does not stop is cut off up to half a minute later |
| `bitrate-limit` | Tests that ask for more are refused. One without a limit of its own ends after a few seconds if it is faster, so clients need `iperf3 -b` or `bitrate` |
| `routing-instance` | Where it can be reached. The default instance without it |

* Names and passwords of iperf3 are not supported.
* One test runs at a time. Others are told that the server is busy.
* Without the statement nothing runs.
