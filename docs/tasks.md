# Task index

Common tasks, and the section that explains each of them. For complete configurations, see
[Configuration examples](examples.md).

* [Install and manage](#install-and-manage): installation, users, configuration
* [Interfaces and connectivity](#interfaces-and-connectivity): providers, VLANs, tunnels
* [Routing](#routing): BGP, static routes, policies, VRFs
* [Security](#security): filters, NAT, validation
* [Services for hosts](#services-for-hosts): addresses, DNS, QoS, gateway redundancy
* [Monitoring and troubleshooting](#monitoring-and-troubleshooting): routes, traffic, alerts
* [Maintenance and upgrades](#maintenance-and-upgrades): drain, upgrade, recover

## Install and manage

| Task | Section |
|---|---|
| Try axion without installing it | [Try axion in a lab](containerlab.md) |
| Install axion and enable SSH | [Getting started](getting-started.md) |
| Commit with automatic rollback | [Commit and rollback](configuration-management.md#commit-and-rollback) |
| Create users with limited rights | [Users](management.md#users) |
| Separate management from transit traffic | [Management instance](vrf.md#management-instance) |
| Synchronize the clock | [Time](management.md#time) |
| Use the serial console | [Serial console](management.md#serial-console) |
| End the session of another user | [Logged-in users](management.md#logged-in-users) |
| Install a trusted TLS certificate | [TLS certificates](certificates.md) |
| Trust a private certificate authority | [Private certificate authorities](certificates.md#private-certificate-authorities) |
| Save and restore the configuration | [Save and restore over SSH](backup.md#save-and-restore-over-ssh) |
| Store every commit in git | [Back up to git](backup.md#back-up-to-git) |
| Change the configuration from a program | [Change the configuration](api.md#change-the-configuration) |
| Run axion in a container | [Containers](containers.md) |

## Interfaces and connectivity

| Task | Section |
|---|---|
| Get an address by DHCP or router advertisements | [Dynamic addresses](addresses.md#dynamic-addresses) |
| Configure VLANs | [VLANs](interfaces.md#vlans) |
| Aggregate several ports | [Link aggregation](bridges.md#link-aggregation) |
| Bridge ports on layer 2 | [Bridging](bridges.md#bridging) |
| Connect sites with an encrypted tunnel | [WireGuard](tunnels.md#wireguard) |
| Extend an Ethernet network to another site | [L2TPv3](tunnels.md#l2tpv3), or [VXLAN](tunnels.md#vxlan) for more than two sites |
| Find out which switch port a cable leads to | [LLDP](interfaces.md#lldp) |

## Routing

| Task | Section |
|---|---|
| Connect to a provider with BGP | [Minimal configuration](bgp.md#minimal-configuration) |
| Connect to two providers and a customer | [Dual-homed edge router](bgp.md#dual-homed-edge-router) |
| Distribute routes inside an AS | [Internal BGP and route reflection](bgp.md#internal-bgp-and-route-reflection) |
| Use a second provider as a backup | [Backup routes](static.md#backup-routes), with a [gateway check](static.md#gateway-checks) |
| Use one policy for many neighbors | [Parameters and variables](policy.md#parameters-and-variables) |
| Separate customers with overlapping addresses | [Routing instances](vrf.md) |
| Reject routes with an invalid origin | [RPKI origin validation](rpki.md) |

## Security

| Task | Section |
|---|---|
| Allow or block traffic | [Firewall filters](firewall.md#firewall-filters) |
| Drop packets with spoofed source addresses | [Source address validation](firewall.md#source-address-validation) |
| Share one public address | [NAT](nat.md#source-nat-and-port-forwarding) |
| Forward a port to an internal server | [NAT](nat.md#source-nat-and-port-forwarding) |
| Connect IPv6-only hosts to IPv4 | [NAT64](nat.md#nat64) |
| Lock out addresses after failed logins | [Failed logins](management.md#failed-logins) |
| Protect a network from address scans | [Address scans](firewall.md#address-scans) |
| Blackhole an address during a DDoS attack | [DDoS mitigation](firewall.md#ddos-mitigation) |
| Honor blackhole requests from customers | [Honor blackhole requests from a neighbor](policy.md#honor-blackhole-requests-from-a-neighbor) |

## Services for hosts

| Task | Section |
|---|---|
| Advertise IPv6 prefixes to hosts | [Router advertisements](addresses.md#router-advertisements) |
| Relay DHCP to a server | [DHCP relay](dhcp-relay.md) |
| Provide a redundant default gateway | [VRRP](vrrp.md) |
| Prioritize voice over bulk traffic | [QoS examples](qos.md#examples) |
| Limit the rate of an interface | [Shaping](qos.md#traffic-shaping) |
| Assign a rate to each customer | [Customers on VLANs](qos.md#customers-on-vlans) |
| Serve your own DNS zones | [Authoritative DNS server](dns.md) |
| Update a DNS name when an address changes | [Dynamic DNS](dynamic-dns.md) |

## Monitoring and troubleshooting

| Task | Section |
|---|---|
| Choose the right diagnostic command | [Troubleshooting](troubleshooting.md) |
| Find out why a route is missing | [Routes of a neighbor](bgp.md#routes-of-a-neighbor) |
| Find out why a path is not preferred | [Best path selection](routes.md#best-path-selection) |
| Search the routing table | [Filter routes](routes.md#filter-routes) |
| See which flows use the bandwidth | [sFlow](sflow.md) |
| Measure throughput | [Throughput tests](speed-test.md) |
| Send logs to a server | [Logging](monitoring.md#logging) |
| Monitor all routers | [Grafana dashboards](grafana.md) |
| Monitor BGP sessions and peerings | [Peering dashboards](grafana.md#peering) |
| Receive alerts | [Alerts](grafana.md#alerts) |
| Find the process that uses the CPU | [CPU usage](system-health.md#cpu-usage) |

## Maintenance and upgrades

| Task | Section |
|---|---|
| Drain a router, a neighbor, or an interface | [Maintenance mode](maintenance-mode.md) |
| Install a new version, or return to the previous one | [Upgrade and recovery](upgrade.md) |
| Upgrade with minimal packet loss | [Upgrade with drain](upgrade.md#upgrade-with-drain) |
| Recover from a lost password | [Recovery](upgrade.md#recovery) |
| Reduce memory usage | [Reduce memory usage](memory.md#reduce-memory-usage) |
