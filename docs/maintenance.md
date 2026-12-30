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

Each build writes `out/sbom.cdx.json`, a list of all parts in the CycloneDX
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

`make e2e OLD=../axion-1.0/out E2E="-run TestUpgradeFromOlder"` installs an older
version, upgrades it, goes back and upgrades again. The older images must be signed
with the same key. Run it before a release.
