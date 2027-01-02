# Backup to git

Each configuration that is saved can be pushed to a git repository, on GitHub,
GitLab, Gitea or any server with git over https or ssh.
All statements are in the [reference](reference/configuration.md#system).

```axion
system {
    host-name edge1;
    backup {
        github {
            url git@github.com:example/routers.git;
            host-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        }
        internal {
            url https://git.example.net/network/routers.git;
            password "access token";
            branch routers;
        }
    }
}
```

* A push follows each `commit`, and with `commit confirmed` the second `commit`
  that makes it permanent. What goes back by itself is never pushed.
* The git commit has the user, the time and the comment of the commit on the
  router. If the server cannot be reached, commits wait and are pushed later,
  all of them and in order.
* Each router has **a directory of its own**, named like the host in lower case, with the
  file `axion.conf`. All routers can share a repository and its branch `main`:

  ```
  README.md
  edge1/axion.conf
  edge2/axion.conf
  ```

  A router changes nothing outside of its directory, and never forces a push. If two push
  at the same time, the second one tries again.
* If somebody else has changed the directory, nothing happens until you allow it with
  `request system backup push github adopt`. That replaces the whole directory; what was
  there stays in the history. So two routers with the same host name notice it, and a
  router that was installed anew asks before it goes on. Give each router a `host-name`.
* With a new host name, a new directory begins with the current configuration. The router
  does not touch the old one any more, and never deletes it: do that yourself in the
  repository, or keep it. If the router gets its old name back, it goes on there if the
  directory has one of its last 50 configurations. Otherwise it stops until you allow it
  with `adopt`.
* **Passwords and keys are left out**, and appear as `SECRET-DATA`. After loading
  such a backup, set them again. Keys are checked when they are loaded: delete
  their lines with `SECRET-DATA` from the file before. `include-secrets` stores them too: only use it
  with a private repository, as git never forgets.

* A git server with a certificate of an authority of your own works with https as soon as
  that authority is [installed](certificates.md#private-certificate-authorities).

## Backup with SSH

```sh
ssh admin@edge1 show configuration > edge1.conf
```

As super-user this contains secrets. To restore it:

```sh
(echo configure; echo load replace; cat edge1.conf; echo .; echo commit confirmed 5) | ssh admin@edge1
```

## Contents of zones

With `include-zones`, the directory of a [DNS server](dns.md) also has the contents of its
zones, exactly as they were sent:

```axion
system {
    host-name edge1;
    backup {
        internal {
            url https://git.example.net/network/routers.git;
            password "access token";
            include-zones;
        }
    }
}
dns {
    server ns1 {
        address 198.51.100.1;
        zone example.net;
        zone 0/25.2.0.192.in-addr.arpa;
    }
}
interfaces {
    eth0 {
        family inet {
            address 198.51.100.1/24;
        }
    }
}
```

```
edge1/axion.conf
edge1/dns/ns1/example.net
edge1/dns/ns1/0+25.2.0.192.in-addr.arpa
```

* **The repository must be private if the names in the zones are.** Git never forgets them.
  Private keys are in the configuration only, where they are left out like all secrets.
* A push follows each change, with the user who has made it. If a zone changes several times
  while the server cannot be reached, only the last contents arrive.
* Zones that are not configured any more stay until `request dns delete`. Contents that are
  damaged on the disk never replace those in the repository.
* If somebody else has changed a zone in the repository, or the router has forgotten what it
  pushed and does not have these contents any more, **configurations wait too**, until you
  allow it with `adopt`.
* Without `include-zones`, the router does not touch the directory `dns` in its own. So if you
  remove the statement, the last copies stay there; delete them yourself. `adopt`
  only replaces them if the router does not recognize the rest of the directory.

To restore a router, load its `axion.conf`, set the passwords and keys again and commit. Then
send each zone with [`request dns load` or the API](dns.md): the files are what these expect.
Until all zones are there, the backup reports that somebody else has changed the directory. Do
not use `adopt` before, as it removes the other zones from the branch.

## Access

With **ssh** the router logs in with a key and needs no password. It makes one by itself:

1. Configure the backup with an address for ssh, and commit.
2. `show system backup <name>` prints the public key.
3. Allow it to read and write, on GitHub under *Settings, Deploy keys*, with
   *Allow write access*.

This is best with a key for each router: nobody has to copy a private key, and if a
router is lost, you remove its key alone.

To use **a key of your own** instead, for example because GitHub accepts a deploy key for one
repository only and the router has two, paste it in configuration mode:

```
admin@edge1# load backup-key github
[Paste the private key. Type ^D at a new line to end input]
```

It becomes the statement `private-key` of this backup, which is a secret like a password.
It must not have a passphrase. `ssh-keygen -t ed25519 -N "" -f backup` makes one. After
`delete system backup github private-key` the router uses its own again.

`host-key` is something else: by it, the router knows the server. Without `host-key`,
the error message tells the key of the server: compare it with the one that the
operator of the server publishes, then configure it. The one above is that of
GitHub.

With **https**, `password` is an access token that may write to this repository
only (GitHub: a fine-grained token with *Contents: read and write*).

The connection uses the default instance unless there is a
[`routing-instance`](vrf.md#management).
