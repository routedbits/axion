# What do you want to do?

Tasks, and where they are explained.

* [Set up a router](#set-up-a-router): install, users, backup
* [Connect networks](#connect-networks): providers, VLANs, tunnels
* [Serve hosts](#serve-hosts): addresses, NAT, DNS, QoS
* [Decide about routes and packets](#decide-about-routes-and-packets): policies and filters
* [Find out what is wrong](#find-out-what-is-wrong): routes, traffic, alerts
* [Keep it running](#keep-it-running): upgrades, maintenance, automation

## Set up a router

| Task | Page |
|---|---|
| Install it, and reach it over SSH | [Getting started](getting-started.md) |
| Change something without locking yourself out | [Commit and rollback](getting-started.md#commit-and-rollback) |
| Let others log in, with fewer rights | [Users](management.md#users) |
| Keep management apart from the traffic | [A network for management](vrf.md#management) |
| Set the clock | [Time](management.md#time) |
| Have a certificate that browsers trust | [Certificates](certificates.md) |
| Connect to servers with certificates of my own authority | [Private certificate authorities](certificates.md#private-certificate-authorities) |
| Use the serial console | [Serial console](management.md#serial-console) |
| Save and restore the configuration | [Backup](operations.md#backup) |
| Keep each configuration in git | [Backup to git](backup.md) |
| Run it as a container, or a lab of several | [Containers](containers.md) |

## Connect networks

| Task | Page |
|---|---|
| Get an address from a provider | [Addresses from the provider](addresses.md#addresses-from-the-provider) |
| Connect to a provider with BGP | [A hobby ASN](bgp.md#a-hobby-asn) |
| Use a second line if the first one fails | [Backup routes](static.md#backup-routes), and [a check of the gateway](static.md#check-the-gateway) |
| Divide a card into VLANs | [VLANs](interfaces.md#vlans) |
| Use several cards as one | [Bundles](bridges.md#bundles) |
| Connect cards like a switch | [Bridges](bridges.md#bridges) |
| Connect sites over the internet | [WireGuard](tunnels.md#wireguard) |
| Have the same Ethernet network in two places | [L2TPv3](tunnels.md#l2tpv3), or [VXLAN](tunnels.md#vxlan) for more than two |
| Keep customers apart, with the same addresses | [Routing instances](vrf.md) |

## Serve hosts

| Task | Page |
|---|---|
| Give hosts IPv6 addresses | [Addresses for hosts](addresses.md#addresses-for-hosts) |
| Pass DHCP on to a server | [DHCP relay](addresses.md#dhcp-relay) |
| Share one public address | [NAT](nat.md) |
| Reach a server behind NAT | [NAT](nat.md) |
| Have a gateway that survives a router | [VRRP](vrrp.md) |
| Keep calls clear while a line is full | [Examples for QoS](qos.md#examples) |
| Send less than a card can | [Shaping](interfaces.md#shaping) |
| Give each customer a rate | [Customers on VLANs](qos.md#customers-on-vlans) |
| Answer for your own domains | [DNS](dns.md) |
| Have a name that follows a changing address | [Dynamic DNS](dynamic-dns.md) |

## Decide about routes and packets

| Task | Page |
|---|---|
| Announce your own prefixes only | [A hobby ASN](bgp.md#a-hobby-asn) |
| Use one policy for many neighbors | [Parameters and variables](policy.md#parameters-and-variables) |
| Drop routes that others may not announce | [RPKI](bgp.md#rpki) |
| Block or allow traffic | [Filters](firewall.md#filters) |
| Drop packets with forged addresses | [Source addresses that cannot be right](firewall.md#source-addresses-that-cannot-be-right) |
| Log somebody out, now | [Log out others](management.md#log-out-others) |
| See who tries passwords | [Failed logins](management.md#failed-logins) |
| Keep scans from causing ARP | [Scans of your networks](firewall.md#scans-of-your-networks) |
| Hold out during an attack | [Under attack](firewall.md#under-attack) |

## Find out what is wrong

| Task | Page |
|---|---|
| Know where to look first | [Troubleshooting](operations.md#troubleshooting) |
| See why a route is missing | [The routes of a neighbor](bgp.md#the-routes-of-a-neighbor) |
| See why a route is not used | [Why a route is not the active one](bgp.md#why-a-route-is-not-the-active-one) |
| Find a route | [Find routes](bgp.md#find-routes) |
| See who uses the bandwidth | [sFlow](monitoring.md#who-uses-the-bandwidth) |
| Measure a line | [Measure the throughput](operations.md#measure-the-throughput) |
| Let others measure a line to this router | [Let others measure](operations.md#let-others-measure) |
| See the state of all routers | [Grafana dashboards](grafana.md) |
| Hear about problems | [Alerts](grafana.md#alerts) |
| Keep the log | [Logs](monitoring.md#logs) |
| Get back in without a password | [Recovery](operations.md#recovery) |

## Keep it running

| Task | Page |
|---|---|
| Install a new version, or go back | [Upgrade](operations.md#upgrade) |
| Work on a router without losing packets | [Take a router out of service](operations.md#take-a-router-out-of-service) |
| Make it fit into little memory | [Need less memory](memory.md#need-less) |
| Change the configuration with a program | [Change the configuration with the API](api.md#change-the-configuration) |
