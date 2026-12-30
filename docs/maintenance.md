# Updates and vulnerabilities

For whoever builds the images. To install a new image on a router, see
[Upgrade](operations.md#upgrade).

## What is locked

The same commit always builds from the same parts:

| Part | Locked in |
|---|---|
| Alpine packages, with all that they need: kernel, BIRD, nftables, BusyBox, GRUB, and the tools for building | `build/packages.lock`: version and SHA-256 |
| Go libraries | `go.mod` and `go.sum` |
| Go itself, and the images that builds run in | Digests in the `Dockerfile`s and the `Makefile` |
| GitHub actions | Commits in `.github/workflows` |

`build/packages.txt` lists which packages are wanted, `packages.lock` is written
from it. Builds install from `cache/apk` without network, after checking the
checksums and the signatures of Alpine.

**Keep `cache/apk`** if you want to build old versions again: the mirrors of
Alpine delete a package when there is a newer one. `make packages` downloads
everything that is locked.

## Is anything vulnerable?

```sh
make audit
```

* Alpine packages that ship are compared with the security database of Alpine
  and with the newest versions.
* `govulncheck` looks for vulnerable functions that the Go program really calls,
  in libraries and in Go itself.

It fails if something is found. A workflow runs it every day, and GitHub sends a
mail if it fails.

Two limits: the database of Alpine only has vulnerabilities that are **fixed**
there, and hardly any of the **kernel**, which publishes many per week. Treat
each newer kernel in the output as a security update, and follow the
announcements of [BIRD](https://bird.nic.cz) if you want to be early.

Each build writes `axion-<version>.cdx.json`, a list of all parts in the CycloneDX
format. Scanners such as Grype, Trivy or Dependency-Track read it, and tell
later what is wrong with an image that you built long ago. The router has the
same list: `show system packages`, or `GET /v1/system/packages`.

## Update

```sh
make update                 newest versions of everything, shows what changed
make lint test image e2e    do they work together?
git commit -a
```

Then [upgrade](operations.md#upgrade) the routers. If a router does not work with
the new image, it goes back to the old one by itself.

`make update` stays within the release of Alpine, which gets fixes for two years.
For the next release, change `ALPINE` in the `Makefile` and the tags of the base
images in the `Dockerfile`s and the `Makefile`, then do the same.

## Testing an upgrade

`make e2e OLD=out/axion-1.0.0.qcow2 E2E="-run TestUpgradeFromOlder"` installs an older
version, upgrades it, goes back and upgrades again. The older images must be signed
with the same key. Run it before a release.

## Release

1. Write what is new for users into [Release notes](releases.md), with the version and date:
   `## 1.2.3 (2026-12-30)`. Between releases, collect it under `## Next`. Commit it.
2. Make the release:

```sh
make release VERSION=1.2.3 OLD=out/axion-1.2.2.qcow2
```

This runs all tests, builds all images as that version, and tests these. Only when
everything has passed, it tags the commit as `v1.2.3` and writes the
checksums and notes next to the images. It does not push or publish anything, unless
you add `PUBLISH=yes`.

`OLD` is optional: the disk image of an earlier version, signed with the
same key, to test the upgrade from it.

| Number | Raise it for |
|---|---|
| Major | A change that breaks configurations, scripts or clients of the API; before 1.0 the minor one |
| Minor | Something new |
| Patch | Fixes, and updates of packages |

All files have the version in their names, such as `out/axion-1.2.3.iso` and
`axion-1.2.3-container.tar.gz`, with their checksums in `axion-1.2.3.sha256`. Nothing deletes older builds. `out/axion.iso` and the like are links
to the newest one.

### On GitHub

`make publish VERSION=1.2.3` pushes the tag of a finished release and uploads its files to
the releases of the repository, with the notes. It needs `gh` with a login.

The workflow *Release* does all of it on a runner: start it on `main` with the version, once the
notes are there. It also tests the upgrade from the last release. It needs the signing
key as a secret:

```sh
gh secret set RELEASE_KEY <keys/release.key
```

Whoever may push to the repository can get at this secret with a workflow of their own.
Only use it if you trust all of them.

### Names

Builds in between are named after the last release, such as `1.2.3-4-gabcdef0`: four
commits later.

## Replace the signing key

Whoever has `keys/release.key` can make images that your routers accept, and without it you
cannot make any. **Keep a copy offline.**

Routers also trust the keys in `build/image/trusted-keys`. There is one in reserve, the
standby key, so that the signing key can be replaced at any time, even if it is lost or
stolen. **Keep the private standby key offline and away from the signing key**, never in GitHub.

To replace the signing key:

1. Create the next standby key: `make key NAME=standby-2027`. In `build/image/trusted-keys`,
   replace the line of the current standby key with the new one, and commit it.
2. Sign with the current standby key from now on: on GitHub with
   `gh secret set RELEASE_KEY <standby.key`, for builds on your machine by copying it to
   `keys/release.key`.
3. Make a release and upgrade all routers to it.

A router stops trusting the old key once it runs that release. Until then, it accepts
images that are signed with either key: hurry if the old one was stolen. Afterwards, it refuses
the images from before, also the one in its other slot. If the old key was not stolen, you can
leave a line with its public key in `trusted-keys` for one more release, so that routers can
still go back.

A router that has missed two replacements knows neither key. Upgrade it to the release after
the first one, then to the current one.
