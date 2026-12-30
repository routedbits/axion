# Release notes

`show system version` tells which version a router runs, and `help releases` shows these
notes for it.

Versions are `MAJOR.MINOR.PATCH`. Until 1.0, a new minor version may change the
configuration, commands, API or metrics; what you have to do is then listed under
*Before you upgrade*. A patch version only fixes something. From 1.0 on, only a new major
version may break anything.

## 0.1.0 (2026-12-30)

The first version with a number.

### What it does

* **Routing:** BGP for IPv4 and IPv6 with BIRD 3.4, route policies with parameters, RPKI,
  BFD, BMP, listen ranges, add-path, graceful restart. Static routes. Routing instances
  (VRF).
* **Interfaces:** Ethernet with VLANs and QinQ, WireGuard, dummy; DHCP for both families,
  shaping.
* **Firewall and NAT:** stateful filters. BGP is open to configured neighbors only.
* **Configuration:** candidate, `commit confirmed`, rollback, history, an exclusive lock,
  copies in git repositories.
* **Command line:** live displays, ping, traceroute, mtr and packet capture, JSON output,
  and the API request behind each command.
* **Management:** HTTPS API with roles and tokens, SSH with post-quantum key exchange,
  lockout after failed logins, certificates from ACME servers or your own.
* **Monitoring:** searchable logs, Loki, syslog, and Prometheus metrics by remote write.
* **System:** signed read-only images in two slots with automatic fallback, a daemon
  without root, protection when the memory runs out. ISO and disk image for
  virtual machines and real servers, and a container.

### Before you upgrade

Nothing needs to change on routers that run an earlier build. They can be upgraded, and can
go back.

If you have scripts for an earlier build:

* `show interfaces optics` is now `show interfaces pluggables`, and
  `GET /v1/optics` is `GET /v1/pluggables`. The metrics have changed their names too.
* `show bgp <neighbor>` is now `show bgp neighbor <neighbor>`, and `clear bgp <neighbor>`
  is `clear bgp neighbor <neighbor>`. `peer_capabilities` of a session are objects.
* Only super-users can change system images. Operators can still reboot.
* `exit` from configuration mode discards changes that are not committed. In a script, it
  does so without asking.

### Known limits

* No OSPF, IS-IS or LACP.
* It has been tested in virtual machines and containers, not yet with neighbors on the
  internet, nor on real servers or
  with real SFP modules.
* RPKI data needs about 540 MB of memory. With a full table, take a VM with 2 GB.
* In a container, WireGuard and routing instances need modules of the host.
