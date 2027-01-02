# Throughput tests

`request speed-test` measures the throughput of a connection, a tunnel, or a configured limit with
iperf3. The router can also be the server for tests from other systems. All statements are in the
[reference](reference/configuration.md#system).

## Run a test

Start a server with `iperf3 -s` on the remote system, or use another axion router with a [test
server](#provide-a-test-server). Then run:

```
admin@edge1> request speed-test 192.0.2.10 bidirectional duration 2
Testing 192.0.2.10 port 5201 with TCP for 2 seconds
Seconds         Sent     Received  Retransmits
0-1      941.20 Mbps  938.70 Mbps  0
1-2      940.90 Mbps  939.10 Mbps  2
Total    941.00 Mbps  938.90 Mbps  2
```

| Option | Default | Meaning |
|---|---|---|
| `reverse` | | The remote system sends. By default, the router sends |
| `bidirectional` | | Both send at the same time |
| `duration` | 10 | Seconds, up to 60 |
| `streams` | 1 | Parallel connections, up to 8 |
| `bitrate 500m` | unlimited | Maximum rate of all connections in one direction |
| `udp bitrate 100m` | | Use UDP at this rate, and report lost packets |
| `port` | 5201 | Port of the server |
| `source`, `instance`, `family` | | Source address, routing instance, and address family |

* **A test saturates the connection.** Other traffic loses packets, and BGP sessions over a slow
  connection can be interrupted. Use `bitrate` on connections in use.
* The result includes the processing of TCP connections in the router. Forwarding is much faster.
  To measure forwarding, test between two systems behind the router.
* Only one test runs at a time. Press Ctrl-C to cancel it. The command requires the class
  `operator`.

## Provide a test server

The server only runs while it is configured, and only accepts tests from the networks in `allow`:

```axion
system {
    services {
        speed-test {
            allow [ 192.0.2.0/24 2001:db8::/32 ];
        }
    }
}
```

Other systems connect with `iperf3 -c <address of the router>` or `request speed-test`.
`show speed-test` lists the last ten tests.

| Statement | Default | Meaning |
|---|---|---|
| `allow` | required | Networks that can use the server. All others are blocked, even if a filter or a disabled `control-plane` protection would accept them |
| `port` | 5201 | TCP and UDP port. An `input` filter must accept it |
| `max-duration` | 60 | Maximum duration in seconds. Longer tests are refused. A client that requests less and does not stop is disconnected up to 30 seconds later |
| `bitrate-limit` | none | Maximum rate. Tests that request more are refused. Tests without a limit of their own end after a few seconds if they are faster, so clients must use `iperf3 -b` or `bitrate` |
| `routing-instance` | default instance | Instance where the server is reachable |

* One test runs at a time. Other clients receive a message that the server is busy.
* User names and passwords of iperf3 are not supported.
