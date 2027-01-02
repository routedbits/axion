# Upgrade

* [Upgrade without loss](#upgrade-without-loss)
* [Where images come from](#where-images-come-from)
* [Check where a file was built](#check-where-a-file-was-built)
* [Install now, boot later](#install-now-boot-later)
* [Recovery](#recovery): a lost password, a broken image

The configuration stays, and the previous version remains on the disk. Routing stops
while the router restarts, so choose the time or see
[Install now, boot later](#install-now-boot-later).

**1. Install the new image.** It is the file `axion-<version>.img`, not the ISO. From your
computer, over SSH:

```
ssh admin@edge1 'request system software add -' < axion-1.5.0.img
```

Or on the router, which downloads it from a web server:

```
admin@edge1> request system software add https://example.net/axion-1.5.0.img
```

**2. Restart.** What runs does not change before that:

```
admin@edge1> request system reboot
```

To move traffic away first, use `request system reboot drain` instead, see
[Upgrade without loss](#upgrade-without-loss).

The boot menu on the console shows the version in each slot and which one starts:

```
*Axion 1.5.0 (slot b)
 Axion 1.4.0 (slot a)
 Recovery: Axion 1.5.0 (slot b) without its configuration
```

**3. Check it.** After a minute, log in again:

```
admin@edge1> show system version
admin@edge1> show system software
admin@edge1> show bgp summary
```

**If something is wrong,** go back to the version before:

```
admin@edge1> request system software rollback
admin@edge1> request system reboot
```

If the new version does not start at all, the router goes back by itself after the next
start. Without a login, select the other slot in the boot menu.

A container is upgraded with a new [container image](containers.md) instead.

## Upgrade without loss

The first command returns once the image is on the disk and verified. Nothing has changed until
then, and if the image is refused, `&&` keeps the second one from running:

```
ssh admin@edge1 'request system software add -' < axion-1.5.0.img &&
ssh admin@edge1 'request system reboot drain text "version 1.5.0"'
```

The router [moves its traffic away, restarts, and returns to service](maintenance-mode.md#restart-without-loss).
For several routers, wait until `show maintenance` of one says `None.` before the next.

* The new version is [judged](#where-images-come-from) as after any other restart. Missing
  routes do not count against it.
* The router does not return to service before the new version has proved itself. If that
  fails, it restarts with the previous version, still without traffic, and then
  returns to service. The time for the routes begins again.
* `request system software rollback` with the same restart goes back without loss.
* An older version that knows nothing of `drain` returns to service at the end of the time.

With the [API](api.md), it is `PUT /v1/system/software` or `POST /v1/system/software/fetch`,
and then `POST /v1/maintenance/restart`.

## Where images come from

There are two slots. An upgrade goes to the unused one and is tried once.

| Source | |
|---|---|
| `https://...` | The certificate is checked |
| `http://... sha256 <checksum>` | Only with a checksum |
| `-` | Standard input, as in step 1; `sha256 <checksum>` is possible |

Only super-users can change images. Downloads from the router itself and from link-local
addresses are refused.

However it arrives, an image is only accepted with a valid signature of a key
that this system trusts: the one it was built with, or the one in reserve. What is installed on the disk is read back and
checked again.

To check for yourself, compare the SHA-256 checksum with the one that was
published with the image (`axion-<version>.sha256`):

```
admin@edge1> request system software add https://example.net/axion.img sha256 <checksum>
admin@edge1> show system software
Slot  State             Version  Built                    SHA-256
a     running, default  1.4      2026-11-02 10:12:44 UTC  5f0c7f2be91d…
b     next boot         1.5      2026-12-30 03:32:10 UTC  91ae0417c6b8…
```

`show system software b` has the whole checksum, as sha256sum prints it for the file.

* With `sha256`, an image with any other checksum is refused.
* `show system software` reads both slots each time, the running one too, and
  checks signature and content again. A damaged slot is reported.
* MD5 and SHA-1 are not offered: files with the same checksum can be made on
  purpose, so they prove nothing.
* An ISO has a checksum of its own in the same file. Check it before you boot it.
* A checksum from the same place as the file only shows that the download is complete. See
  [Check where a file was built](#check-where-a-file-was-built) for more.

After the reboot the new version must apply the configuration and reach BIRD;
then it becomes the default. If it does not, or crashes, or the power fails,
the machine is back in the old version after the next start.

```
show system version                     what runs: axion, BIRD, kernel, image
show system software                    versions and checksums in both slots
show system software b                  one of them, and what is wrong with it
request system software rollback        boot the other one next time
```

## Check where a file was built

GitHub attests for each file of a release, and for the container image, which workflow has built
it. To check that, you need [gh](https://cli.github.com), the command line of GitHub, version 2.102
or newer, as older ones check less strictly, and any account there (`gh auth login`). On your
computer, not on the router:

```sh
VERSION=1.5.0
gh attestation verify "axion-$VERSION.img" --repo routedbits/axion \
  --signer-workflow routedbits/axion/.github/workflows/release.yml \
  --source-ref "refs/tags/v$VERSION"
```

The command fails if anything of this is not true. It works the same for all other files of the
release, except for the list of checksums and the *Source code* archives, which GitHub adds
itself. For the image in the registry, give its name instead of a file:

```sh
gh attestation verify "oci://ghcr.io/routedbits/axion:$VERSION" --repo routedbits/axion \
  --signer-workflow routedbits/axion/.github/workflows/release.yml \
  --source-ref "refs/tags/v$VERSION"
```

A tag such as `1.5.0` can be moved to another image later. To run exactly what you have checked,
name the image by the digest that the command prints:
`ghcr.io/routedbits/axion@sha256:...`.

| | |
|---|---|
| It proves | The file is, bit by bit, one that the release workflow of this repository has made on GitHub, from the source with this tag. If somebody replaces a file of the release afterwards, the check fails |
| It does not prove | That the source is good or without bugs, or that the tools of the build are honest. Whoever may push to the repository can also change the workflow, and get an attestation for anything. You also have to trust GitHub, which runs the build and vouches for it |

* Releases from before this was introduced, and images that you build yourself, have no attestation.
* The router does not look at it. It checks the signature of the image, which is made with
  a key of its own and needs no internet.

## Install now, boot later

With `stage`, an image is installed and checked, but restarts go on with the
running version until you select the other slot:

```
request system software add https://example.net/axion.img stage
request system software boot b          when the time has come
request system reboot
```

* `boot` takes `a` or `b`. Selecting the running slot takes back what an upgrade
  or `boot` has selected, as long as you have not restarted.
* Whatever way the other slot is selected, it is tried once and becomes the
  default only if it works.
* A new image replaces a staged one: there is only one unused slot. It also
  replaces the previous version, so there is nothing to roll back to until the
  new one runs.

## Recovery

| Problem | |
|---|---|
| Locked out by a commit | It undoes itself if you used `commit confirmed`. Otherwise use the console: `rollback 1`, `commit` |
| Password lost | Select *Recovery* in the boot menu: the system starts without the configuration and without a login. `configure`, `rollback 0`, set a new password, `commit` |
| Version does not work | Select the other slot in the boot menu |

Whoever reaches the console and the boot menu controls the router. Protect the
account at your provider.
