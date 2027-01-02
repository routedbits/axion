# Configuration backup

Save the configuration manually over SSH, or push every commit to a git repository automatically.
All statements are in the [reference](reference/configuration.md#system).

* [Save and restore over SSH](#save-and-restore-over-ssh): one file
* [Back up to git](#back-up-to-git): a push for each commit
* [Repository access](#repository-access): SSH keys, tokens
* [Conflicts and host names](#conflicts-and-host-names): when the router stops pushing
* [DNS zones](#dns-zones): include zone contents
* [Restore from git](#restore-from-git): steps for a new router

The router also keeps its last 50 commits locally, see [Commit and
rollback](configuration-management.md#commit-and-rollback).

## Save and restore over SSH

```sh
ssh admin@edge1 show configuration > edge1.conf
```

For a super-user, the output contains secrets. Store the file accordingly. To restore it:

```sh
(echo configure; echo load replace; cat edge1.conf; echo .; echo commit confirmed 5) | ssh admin@edge1
```

Log in again within 5 minutes and run `commit` in configuration mode to confirm.

## Back up to git

The router pushes each saved configuration to a repository on GitHub, GitLab, Gitea, or any other
server with git over https or ssh:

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

Each router uses **its own directory**, named after its host name in lower case. Several routers
can share a repository and its branch `main`:

```
README.md
edge1/axion.conf
edge2/axion.conf
```

* The router pushes after each `commit`. With `commit confirmed`, it pushes after the confirmation.
  A configuration that is rolled back automatically is never pushed.
* The git commit contains the user, the time, and the comment of the commit on the router. If the
  server is unreachable, commits are queued and pushed later, all of them and in order.
* The router changes nothing outside its directory, and never forces a push. If two routers push at
  the same time, the second one retries.
* **Passwords and keys are omitted** and appear as `SECRET-DATA`. `include-secrets` stores them as
  well. Only use it with a private repository, because git keeps every version.
* A server with a certificate from a private CA works over https after the [CA is
  installed](certificates.md#private-certificate-authorities).
* The connection uses the default instance, unless [`routing-instance`](vrf.md#management-instance)
  selects another one.

```
show system backup                          state of all backups
show system backup github                   one backup, with its public key and last error
request system backup push github           push now
```

## Repository access

**SSH with a key of the router.** The router generates a key pair:

1. Configure the backup with an SSH address, and commit.
2. Run `show system backup <name>` to print the public key.
3. Grant the key read and write access. On GitHub, this is *Settings, Deploy keys* with *Allow
   write access*.

With a separate key for each router, nobody has to copy a private key, and you can revoke the key
of a single router.

**SSH with your own key.** Use this if one key has to work for several repositories, as GitHub
accepts a deploy key for one repository only:

```
admin@edge1# load backup-key github
[Paste the private key. Type ^D at a new line to end input]
```

The key is stored as the secret `private-key` of this backup. It must not have a passphrase.
`ssh-keygen -t ed25519 -N "" -f backup` generates one. After
`delete system backup github private-key`, the router uses its generated key again.

**Host key of the server.** `host-key` identifies the server to the router. Without it, the error
message contains the key that the server presented. Compare it with the key that the operator of
the server publishes, and configure it. The example above contains the key of GitHub.

**HTTPS.** `password` is an access token. Limit it to writing to this repository. On GitHub, use a
fine-grained token with *Contents: read and write*.

## Conflicts and host names

If the directory was changed by someone else, the router stops pushing until you allow it to
continue:

```
request system backup push github adopt
```

`adopt` replaces the whole directory. The previous content stays in the git history. This check
detects two routers with the same host name, and a reinstalled router that would overwrite the
backup of its predecessor. Assign a unique `host-name` to each router.

After a change of the host name, the router starts a new directory with its current configuration.
It never changes or deletes the old one. If the router gets its previous name back, it continues in
the old directory if this contains one of its last 50 configurations. Otherwise, it requires
`adopt`.

## DNS zones

With `include-zones`, the directory also contains the zones of the [DNS servers](dns.md), exactly
as they were sent to the router:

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

* **If the names in the zones are confidential, the repository must be private**, because git keeps
  every version. Private keys are part of the configuration, and are omitted like all secrets.
* The router pushes after each change, with the user who made it. If a zone changes several times
  while the server is unreachable, only the last version is pushed.
* Zones that are no longer configured stay until `request dns delete`. Damaged contents on the disk
  never replace those in the repository.
* If someone else changed a zone in the repository, or the router no longer has the contents that
  it pushed, **configurations also wait** until you allow the push with `adopt`.
* Without `include-zones`, the router does not change the directory `dns`. If you remove the
  statement, the last copies stay. Delete them manually. `adopt` only replaces them if the router
  does not recognize the rest of the directory.

## Restore from git

1. If the file contains `SECRET-DATA` in place of keys, delete these lines. Keys are validated when
   they are loaded.
2. Load `axion.conf` with `load replace`.
3. Set the passwords and keys again, and commit.
4. If the router serves DNS zones, send each zone with [`request dns load` or the
   API](dns.md#zone-contents). The files have the expected format.

Until all zones are loaded, the backup reports that the directory was changed by someone else. Do
not use `adopt` before that, because it removes the missing zones from the branch.
