# Virtual machines

QEMU and what builds on it, such as Proxmox VE, can press a virtual **power button**. The
router then shuts down in an orderly way. That needs no configuration.

It also answers requests of the **QEMU guest agent**, as Proxmox VE, libvirt and others
use it. With it, the host

* shows the host name, the version and the addresses of the router,
* turns it off or restarts it,
* has it stop writing to the disk for a moment, so that backups and snapshots are
  consistent.

The agent only works if the host offers it: in Proxmox VE under *Options, QEMU Guest
Agent*, which takes effect when the machine is turned off and on again. Physical machines
have no such channel, so there is no agent on them. The host cannot run commands, read files or set
passwords: other agents can do that, this one has no code for it.

Nothing of this can be reached from the network, but only by who controls the host, and
could turn off the machine or read its disk anyway. If you still want to allow less:

```axion
system {
    guest-agent {
        no-shutdown;
        no-addresses;
    }
}
```

`no-freeze` refuses to stop writing to the disk, and `disable` turns everything off. With
`no-shutdown`, turning off the machine in Proxmox VE fails as long as the agent is enabled
there.

`show system guest-agent` tells what the host may do, and what it has asked for. The log
has each shutdown, each freeze, and what was refused.

While the disk is frozen, routing goes on, but a commit waits. If the host does not
end it, it ends after 10 seconds.

VMware and Hyper-V have agents of their own, which the router does not support, and need
them to shut down a guest. There, use `request system poweroff`.
