# Upgrade and recovery

An upgrade installs a signed image in the unused one of two slots. The configuration is kept, and
the previous version remains available. If the new version does not start correctly, the router
returns to the previous one automatically.

* [Upgrade a router](#upgrade-a-router): install, restart, verify
* [Roll back](#roll-back): return to the previous version
* [Upgrade with drain](#upgrade-with-drain): with minimal packet loss
* [Install now, activate later](#install-now-activate-later): staged images
* [Image verification](#image-verification): signatures and checksums
* [Verify the build provenance](#verify-the-build-provenance): attestations of GitHub
* [How slots work](#how-slots-work): trial start and automatic fallback
* [Recovery](#recovery): lost password, failed version

## Upgrade a router

**Routing stops while the router restarts.** Schedule the restart, or use
[drain](#upgrade-with-drain). Read the release notes before the upgrade. To upgrade a container,
use a new [container image](containers.md) instead.

1. Install the image `axion-<version>.img` (not the ISO). From your computer over SSH:

```sh
ssh admin@edge1 'request system software add -' < axion-1.5.0.img
```

Or let the router download it:

```
admin@edge1> request system software add https://example.net/axion-1.5.0.img
```

2. Restart. The running version does not change before this step:

```
admin@edge1> request system reboot
```

3. After about a minute, log in and verify the result:

```
admin@edge1> show system version
admin@edge1> show system software
admin@edge1> show bgp summary
```

The boot menu on the console lists the version in each slot, and marks the one that starts:

```
*Axion 1.5.0 (slot b)
 Axion 1.4.0 (slot a)
 Recovery: Axion 1.5.0 (slot b) without its configuration
```

## Roll back

To return to the previous version:

```
admin@edge1> request system software rollback
admin@edge1> request system reboot
```

If the new version does not start at all, the router returns to the previous one at the next start.
Without access, select the other slot in the boot menu.

## Upgrade with drain

With a redundant path, an upgrade causes minimal packet loss. The first command returns after the image
is installed and verified. If the image is refused, `&&` prevents the restart:

```sh
ssh admin@edge1 'request system software add -' < axion-1.5.0.img &&
ssh admin@edge1 'request system reboot drain text "version 1.5.0"'
```

The router [moves its traffic away, restarts, and returns to
service](maintenance-mode.md#reboot-with-drain). If you upgrade several routers, wait until
`show maintenance` prints `None.` on one before you continue with the next.

* The new version must [prove itself](#how-slots-work) as after any other restart. Missing routes
  do not count as a failure.
* The router only returns to service after the new version is confirmed. If it fails, the router
  restarts with the previous version, still without traffic, and then returns to service. The time
  limit for the routes starts again.
* To roll back in the same way, use `request system software rollback` and then
  `request system reboot drain`.
* If the other version is too old to support `drain`, it returns to service at the end of the time
  limit.

With the [API](api.md), use `PUT /v1/system/software` or `POST /v1/system/software/fetch`, and then
`POST /v1/maintenance/restart`.

## Install now, activate later

With `stage`, the image is installed and verified, but the router continues to start the running
version until you select the other slot:

```
request system software add https://example.net/axion.img stage
request system software select b
request system reboot
```

* `select` accepts `a` or `b`. Selecting the running slot cancels an upgrade or an earlier `select`,
  until you restart.
* A selected slot is always tried once, and only becomes the default if it works.
* A new image replaces a staged one, because there is only one unused slot. It also replaces the
  previous version, so a rollback is not possible until the new version runs.

## Image verification

| Source | Requirement |
|---|---|
| `https://...` | Valid certificate |
| `http://... sha256 <checksum>` | The checksum is required |
| `-` (standard input) | `sha256 <checksum>` is optional |

**The router only accepts images with a valid signature** of a key that it trusts: the key that its
own image was built with, or the standby key. After the installation, it reads the slot back and
verifies it again. Only super-users can install images. The router refuses downloads from its own
addresses and from link-local addresses.

For an additional check, compare the SHA-256 checksum with the one that was published with the
image, in `axion-<version>.sha256`:

```
admin@edge1> request system software add https://example.net/axion.img sha256 <checksum>
admin@edge1> show system software
Slot  State             Version  Built                    SHA-256
a     running, default  1.4      2026-11-02 10:12:44 UTC  5f0c7f2be91d…
b     next boot         1.5      2026-12-30 03:32:10 UTC  91ae0417c6b8…
```

* With `sha256`, an image with a different checksum is refused. `show system software b` prints the
  complete checksum, as `sha256sum` does for the file.
* `show system software` reads both slots and verifies their signature and content each time. It
  reports a damaged slot.
* MD5 and SHA-1 are not supported, because files with the same checksum can be created
  deliberately.
* A checksum from the same location as the file only shows that the download is complete. To verify
  the origin of the file, see [Verify the build provenance](#verify-the-build-provenance).
* The ISO has its own checksum in the same file. Verify it before you boot from it.

## Verify the build provenance

For each file of a release, and for the container image, GitHub attests which workflow built it. To
verify this, you need the GitHub command line [gh](https://cli.github.com), version 2.102 or later,
because older versions perform less strict checks, and any GitHub account (`gh auth login`). Run
this on your computer, not on the router:

```sh
VERSION=1.5.0
gh attestation verify "axion-$VERSION.img" --repo routedbits/axion \
  --signer-workflow routedbits/axion/.github/workflows/release.yml \
  --source-ref "refs/tags/v$VERSION"
```

The command fails if any of these conditions is not met. It works for all files of the release,
except for the list of checksums, and the *Source code* archives that GitHub adds itself. For the
image in the registry, specify its name instead of a file:

```sh
gh attestation verify "oci://ghcr.io/routedbits/axion:$VERSION" --repo routedbits/axion \
  --signer-workflow routedbits/axion/.github/workflows/release.yml \
  --source-ref "refs/tags/v$VERSION"
```

A tag such as `1.5.0` can be moved to another image later. To run exactly the image that you
verified, use the digest that the command prints: `ghcr.io/routedbits/axion@sha256:...`.

| | |
|---|---|
| Proves | The file is identical to one that the release workflow of this repository built on GitHub from the source with this tag. If someone replaces a file of the release afterward, the verification fails |
| Does not prove | That the source code is trustworthy or free of errors, or that the build tools are. Anyone who can push to the repository can also change the workflow, and obtain an attestation for any file. You also have to trust GitHub, which runs the build and issues the attestation |

* Releases from before attestations were introduced, and images that you build yourself, have no
  attestation.
* The router does not check attestations. It verifies the signature of the image, which uses a
  separate key and requires no internet access.

## How slots work

The disk has two slots. An upgrade uses the one that is not running, and the router starts it once
as a trial. The new version becomes the default when it has applied the configuration and BIRD
responds. If it does not, if it crashes, or if the power fails, the next start uses the previous
version.

If the new version cannot use the saved configuration, for example because a statement has a new
name, the router restarts with the previous version immediately, and keeps its configuration. The
login message, `show system`, and `show system software <slot>` of the previous version display the
reason:

```
  ! version 1.5.0 was not kept: it cannot use the saved configuration: line 12: unknown statement "example"
```

Change the configuration as described in the [release notes](releases.md), and try the version
again with `request system software select` and a restart. The image is still in its slot. The
message disappears when the version is kept, with the next upgrade, or when you select the running slot.

The same applies if you select an older version: if it cannot use the saved configuration, the
router returns to the newer one. Versions up to 0.1.0-rc.3 do not check this, and use the newest
commit that they can read. Only the log reports this. Before you select one, commit a configuration
that it supports.

The router does not return to the previous version in these cases:

* The version has already become the default.
* You select the slot in the boot menu yourself. On routers that were installed with version
  0.1.0-rc.3 or earlier, this also leads back to the previous version.
* The other slot is empty or damaged, or the boot loader cannot write to the disk.
* axion runs in a [container](containers.md), which has no slots.

It then uses the newest commit that it can read, or no configuration if there is none. The login
message, `show system`, and the log display which configuration is active. The newer commit remains
saved, but `rollback 0` cannot load it. To keep the active configuration, commit it again.

| Command | Purpose |
|---|---|
| `show system version` | Running versions of axion, BIRD, and the kernel |
| `show system software` | Versions and checksums in both slots |
| `show system software b` | One slot, and its problems |
| `request system software select b` | Select the slot for the next start |
| `request system software rollback` | Select the other slot for the next start |

## Recovery

| Problem | Solution |
|---|---|
| A commit has locked you out | With `commit confirmed`, the router reverts the change automatically. Otherwise, log in on the console, and use `rollback 1` and `commit` |
| The password is lost | See below |
| A version does not work | Select the other slot in the boot menu |
| An older configuration is active after a restart | `show log` displays the reason. See [How slots work](#how-slots-work) |
| The disk is damaged | [Install](getting-started.md#install) again, and [restore the configuration](backup.md) |

To set a new password:

1. Restart the machine, and select *Recovery* in the boot menu on the console. The system starts
   without its configuration and without a login.
2. Load the last configuration, set a new password, and commit:

```
axion> configure
axion# rollback 0
axion# set system login user admin authentication plain-text-password "a new long password"
axion# commit
```

**Whoever has access to the console and the boot menu controls the router.** Protect the account at
your hosting provider, and the physical access.
