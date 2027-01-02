# Virtual machines

axion runs as a virtual machine on QEMU/KVM and platforms based on it, such as Proxmox VE. For the
installation, see [Getting started](getting-started.md). For the memory of the machine, see
[Memory](memory.md#requirements).

## Shutdown by the hypervisor

QEMU-based hypervisors can press a virtual power button. The router then shuts down cleanly. This
requires no configuration.

VMware and Hyper-V require their own agents to shut down a guest, which the router does not
support. Use `request system poweroff` there.

## QEMU guest agent

The router implements the protocol of the QEMU guest agent, which Proxmox VE, libvirt, and others
use. With it, the host can:

* display the host name, version, and addresses of the router,
* shut down or restart it,
* suspend writes to the disk briefly, for consistent backups and snapshots.

Enable the agent on the host. In Proxmox VE, this is *Options, QEMU Guest Agent*. The setting takes
effect after the machine is shut down and started again. Physical machines have no channel for the
agent.

Unlike other implementations, the router does not support commands, file access, or password
changes by the host. The agent is not reachable from the network. It is only available to the host,
which can turn off the machine and read its disk in any case.

To restrict it further:

```axion
system {
    guest-agent {
        no-shutdown;
        no-addresses;
    }
}
```

| Statement | Effect |
|---|---|
| `no-shutdown` | Refuse to shut down or restart. In Proxmox VE, a shutdown then fails while the agent is enabled there |
| `no-addresses` | Do not report addresses |
| `no-freeze` | Refuse to suspend writes to the disk |
| `disable` | Disable the agent |

`show system guest-agent` shows what the host is allowed to do, and what it has requested. The log
contains each shutdown, each suspension of disk writes, and each refused request.

While disk writes are suspended, routing continues, but a commit waits. If the host does not resume
writes, they resume automatically after 10 seconds.

## Related topics

* [Bridges in virtual machines](bridges.md): MAC address filters of the hypervisor
* [Gateway checks](static.md#gateway-checks): detect a failed gateway although the virtual link
  stays up
* [CPU usage](system-health.md#cpu-usage): detect an overloaded host by the value `Stolen`
