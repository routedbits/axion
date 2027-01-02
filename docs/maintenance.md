# Building and releasing

This page is for developers who build the images. It describes how versions are locked, updated,
audited, tested, and released. To install an image on a router, see [Upgrade and
recovery](upgrade.md). To take a router out of service, see [Maintenance mode](maintenance-mode.md).

* [Locked versions](#locked-versions): packages, libraries, build images
* [BIRD](#bird): patches and version changes
* [Vulnerability audit](#vulnerability-audit): make audit, SBOM
* [Update versions](#update-versions): make update
* [Weekly update pull requests](#weekly-update-pull-requests): automatic proposals
* [Licenses and source](#licenses-and-source): license texts, source archive
* [Pull request checks](#pull-request-checks): what runs on GitHub
* [Random input](#random-input): nightly fuzzing
* [Upgrade test](#upgrade-test): from an earlier version
* [Website](#website): this manual on GitHub Pages
* [Release](#release): publish a version
* [Replace the signing key](#replace-the-signing-key): lost or compromised key

## Locked versions

A commit always builds from the same components:

| Component | Locked in |
|---|---|
| Alpine packages with all dependencies: kernel, BIRD, nftables, BusyBox, GRUB, and the build tools | `build/packages.lock`: version and SHA-256 |
| Source of BIRD, and the patches for it | `build/bird`: version and SHA-256 |
| Go libraries | `go.mod` and `go.sum` |
| Go, and the images that builds run in | Digests in the `Dockerfile`s and the `Makefile` |
| GitHub actions | Commits in `.github/workflows` |
| containerlab, for the test of the [lab](containerlab.md) | `.github/workflows/checks.yml`: version and SHA-256. `make update` does not change it |
| FRR, in the same lab | `examples/containerlab/frr.clab.yml`: version and digest. `make update` does not change it |

`build/packages.txt` lists the required packages. `packages.lock` is generated from it. Builds
install packages from `cache/apk` without network access, after they have verified the checksums
and the signatures of Alpine.

**Keep the directory `cache`** if you want to build old versions again. The mirrors of Alpine
delete a package when a newer one is available. `make packages` downloads everything that is
locked.

## BIRD

The program `bird` is compiled from source with the patches in `build/bird`. All images and tests
use it. All other files of BIRD are from the Alpine package, which must have the same version. Each
patch describes its reason, and when it can be removed.

If `make update` finds another BIRD package, even if only the number after `-r` is new, builds fail
until `build/bird/source` names it:

* **New version of BIRD:** enter its URL and checksum, and remove the patches that it already
  contains.
* **Same version:** examine the changes in `community/bird` of Alpine's
  [aports](https://gitlab.alpinelinux.org/alpine/aports). Add a fix for BIRD to `build/bird` as
  another patch.

When no patches are left, remove `build/bird` and all references to it. The Alpine package is then
sufficient.

## Vulnerability audit

```sh
make audit
```

* Compares the Alpine packages that ship with the security database of Alpine, and with the latest
  versions.
* Runs `govulncheck`, which finds vulnerable functions that the Go program actually calls, in
  libraries and in Go itself.

The command fails if it finds a problem. A workflow runs it every day, and GitHub sends an email if
it fails.

The audit has two limitations. The database of Alpine only contains vulnerabilities that are
**fixed** there. It contains very few vulnerabilities of the **kernel**, which publishes many every
week. Treat each newer kernel in the output as a security update, and follow the announcements of
[BIRD](https://bird.nic.cz) for early information.

Each build writes `axion-<version>.cdx.json`, a software bill of materials (SBOM) in the CycloneDX
format. Scanners such as Grype, Trivy, or Dependency-Track can use it to find vulnerabilities in
images that were built earlier. The router provides the same list with `show system packages`, or
`GET /v1/system/packages`.

## Update versions

```sh
make update                 update everything to the latest versions, and show the changes
make lint test image e2e    test the result
git commit -a
```

Then [upgrade](upgrade.md) the routers. If the new image does not work on a router, the router
returns to the previous one automatically.

If tests report a missing or changed license, see [Licenses and source](#licenses-and-source).

`make update` stays within the current release of Alpine, which receives fixes for two years. To
move to the next release, change `ALPINE` in the `Makefile`, and the tags of the base images in the
`Dockerfile`s and the `Makefile`. Then follow the same steps.

## Weekly update pull requests

Every week, two systems create pull requests with newer versions:

| System | Updates |
|---|---|
| Workflow *Weekly update* | Alpine packages, and the digests of the images in the `Makefile`, like `make update-packages` |
| Dependabot | Go libraries, GitHub actions, and the images in the `Dockerfile`s |

The workflow creates one pull request from the branch `alpine-packages`. It lists the old and new
versions, and the work that is required before the merge: for a new [BIRD](#bird) package, a
package that did not ship before, a changed license, or [copyright notices](#licenses-and-source)
that must be collected again.

The workflow also starts the workflow *Checks* for the branch with the complete tests, including
virtual machines with all types of disks. The line *Complete tests* in the pull request shows the
result, with a link to the run. Tests that this commit has already passed do not run again.

| Situation | Action |
|---|---|
| Ready to merge | Choose *Approve workflows to run* in the pull request. GitHub only then starts the checks that `main` requires, because a workflow created the pull request. Merge when these checks and *Complete tests* have passed |
| Work is required, such as on `build/bird` | Push commits to the branch. The workflow does not overwrite a branch that contains commits of people. If there are even newer packages, it fails with a message. Delete the branch to get a new pull request. To run the complete tests for your commits, choose *Run workflow* on the page of the workflow *Checks*, and select the branch |
| Not merged yet | The next run updates the branch and the text. The checks must be approved again |
| The update fails | GitHub sends an email to the person who last changed the schedule in `.github/workflows/weekly.yml`. The page of the run contains the reason |
| The complete tests fail | No email is sent, because a workflow started them. Check the line in the pull request |
| A fix is urgent | Choose *Run workflow* on the page of the workflow |

### Required settings

* Enable *Actions*, *General*, *Allow GitHub Actions to create and approve pull requests*. Without
  this setting, the workflow pushes the branch and tests it, and then fails with a link that
  creates the pull request. If a person creates it, the checks start without an approval.
* This setting allows every workflow whose token can write pull requests to create and also to
  approve them. As long as `main` requires no approval, this has no further effect. If you require
  approvals later, disable the setting, because a workflow could otherwise approve a pull request.
* In a public repository without activity for 60 days, GitHub disables scheduled workflows,
  including the audit. Enable them again on the page of the workflow.

### Security of the workflow

New packages only run in the tests, which cannot write to the repository, and whose caches GitHub
separates from those of `main`. The job with write access takes two files from the update,
`build/packages.lock` and the `Makefile`. It refuses them if the `Makefile` differs in anything
other than the digests of its images, or if the lock is not a well-formed list of packages for the
sets in `build/packages.txt` (`build/proposal.sh`).

## Licenses and source

Each image contains the license texts of all of its components in `/usr/share/axion/licenses.txt`.
The texts for packages are in `build/licenses`. The file `packages` in this directory assigns them
to packages. The texts for Go libraries are taken from their source during the build.

Tests and builds fail if a package that ships has no license text, or if Alpine lists a different
license than before. In this case, read the files `COPYING` or `LICENSE` in the source, and add
what is missing. For software under the GPL or LGPL, the license text and any additions by its
authors are sufficient. For all other licenses, include the complete file with its copyright
notices.

Some software under such licenses contains notices of additional authors in many source files. For
the packages in `build/licenses/notices.txt`, `make notices` collects them in
`build/licenses/notices`. `make update` runs it as well. Do not edit these files: `make sources`
fails if they differ from the source. The other texts are not compared with the source
automatically.

### Source archive

```sh
make sources VERSION=1.2.3
```

This command downloads the source of all packages that ship, in the locked versions, and writes
`out/axion-1.2.3-sources.tar` (about 380 MB). It contains the original files, the patches and build
recipes of Alpine, Go with its libraries, and axion with the patches for BIRD. Files that were
downloaded before are taken from `cache/sources`.

The GPL requires anyone who distributes the images to offer this source, so it is part of each
release. Delete it only together with the images of the release.

### Firmware

The firmware for network cards has no source. Alpine lists its license as `custom`:

| Package | Files | Permissions of the manufacturer |
|---|---|---|
| `linux-firmware-bnx2x` | all | Redistribution with the copyright notice |
| `linux-firmware-rtl_nic` | for PCI cards (`r8169`) | Redistribution with the copyright notice |
| `linux-firmware-rtl_nic` | for USB adapters (`r8152`) | Redistribution and use without changes, with the notice. Reverse engineering is prohibited |

## Pull request checks

| Check | Content |
|---|---|
| Checks / Lint | `make lint` |
| Checks / Tests | `make test`. Requires a coverage of at least 85 % |
| Checks / Container | Builds and tests the container image |
| Checks / Topology | Tests networks of several routers in containers, and runs the commands of [Try axion in a lab](containerlab.md) |
| Checks / VM tests | Builds the images and boots them |
| Checks / Coverage report | Adds the coverage of the changed files to the pull request |
| Checks / All passed | Summary of the checks above, except for the report |
| Pull request / Title | The title has the format of a commit message |

* The virtual machine tests of a pull request are limited to the most important ones: installation
  and upgrade, two routers, and insufficient memory. If a pull request changes the images or these
  tests (`build/changes.sh` decides this), all of them run, but with two of the five types of
  disks. After a merge and for a release, all tests run.
* The memory requirement of a full table is only measured manually:
  `AXION_MEMORY=1024 make e2e E2E="-run TestFullTable"`.
* If only the documentation changes, only its tests run, and the other checks pass immediately. An
  exception is `docs/containerlab.md`, because a test runs its commands. To run it on your computer,
  install containerlab, and use `make container lab-test`. It requires `sudo` without a password.
* All checks run on machines of GitHub. Pull requests can contain any code, so never run them on
  your own machines.

### Repository settings

* Protect `main`: require a pull request and the checks *All passed* and *Title*, but no approval.
* Allow only squash merges, so that the titles become the commit messages.
* Delete branches automatically after the merge.

## Random input

The workflow *Fuzzing* runs `make fuzz` every night on `main`. Each parser of untrusted input
receives random data for five minutes. Inputs that reach new code are kept for the next night. Pull
requests do not run this workflow or wait for it.

A failure can be a vulnerability, and the log of a workflow is public. Therefore, the log only
states that a failure occurred. The name of the test, its output, and the input are in an alert
under *Security*, *Code scanning*, which is only visible to people with write access to the
repository.

**Never approve a workflow run for someone else before you have read their changes in `.github`**
and in the scripts that workflows run. A pull request from a fork could change a workflow so that
it reads the alerts. Keep the setting *Actions*, *Require approval for all external contributors*.
With the other options, anyone who has had a pull request merged no longer needs an approval.

### Handle a failure

1. Write the input to the file that the alert names, and run the command in the alert. There is no
   input if the system terminated the test, usually because of insufficient memory.
2. Fix the problem. If an attacker could use it to stop a router or worse, treat it like a
   [vulnerability report](https://github.com/routedbits/axion/security/policy): work in a private
   advisory until a release is available.
3. Commit the input together with the fix, so that all tests use it from then on.
4. Close the alert after the fix is on `main`. It does not close automatically.

* The same problem creates the same alert every night. A different problem at the same place in the
  code also uses this alert, so examine the input again before you close it.
* If the test fails at this place again, the workflow reopens the alert, regardless of the reason
  for closing it. Closing it early, or as *Won't fix*, therefore has no lasting effect.
* An input that takes longer than 10 seconds is also a failure. Each fuzz test starts with
  `fuzz.Limit(t)` for this purpose.

## Upgrade test

```sh
make e2e OLD=out/axion-1.0.0.qcow2 E2E="-run TestUpgradeFromOlder"
```

This test installs an earlier version, upgrades it, rolls back, and upgrades it again. The earlier
image must be signed with the same key. Run the test before a release.

## Website

`make site` builds a website from `docs/` in `out/site` with
[mdBook](https://rust-lang.github.io/mdBook/). View it with any web server, such as
`python3 -m http.server -d out/site`. Each change of `docs/` on `main` is published on GitHub
Pages. This requires the setting *Pages*, *Source: GitHub Actions*.

* Add new pages to `build/site/SUMMARY.md` and to the list in `docs/docs.go`.
* If you move or rename a page or a section, add a redirect to `build/site/book.toml`, so that
  existing links continue to work.
* The versions and checksums of mdBook and the typefaces are in `build/site/Dockerfile`. `make
  update` does not change them.
* The theme in `build/site/theme` depends on the HTML of mdBook. After an update of mdBook, run
  `make site` and `go test ./test/docs`, and look at some pages.

## Release

Releases are created on GitHub and require no commit:

1. On the *Releases* page, choose *Draft a new release*.
2. Enter a new tag such as `v1.2.3`, on `main`.
3. Choose *Generate release notes*, and edit them. They list the pull requests since the last
   release, but not changes that were pushed without one. Describe the steps that are required
   before an upgrade, if any.
4. Choose *Publish release*.

The workflow *Release* first changes the release back to a draft, so that it is not visible without
its files. It then performs these steps:

1. Run all tests, and build everything with the new version.
2. Test the images, and the upgrade from the last release.
3. Add the files, and the source of all components.
4. Push the container image to `ghcr.io/routedbits/axion`.
5. Attest where the files and the image were built.
6. Publish the release.

If a step fails, the release remains a draft. Run the failed job again, or delete the draft and its
tag, fix the problem, and start over with the next number.

* The notes become part of the images. `help releases` displays them.
* The container image is tagged with the version, and with `latest`. Pre-releases are only tagged
  with `latest` until the first full release. If you abandon a release whose image was already
  pushed, delete this version under *Packages*. The image has its own visibility setting there. It
  must be public, so that it can be downloaded without a login.
* To test the whole process, use a version such as `v1.2.3-rc.1`, and select *Set as a
  pre-release*.

### Version numbers

| Number | Increase it for |
|---|---|
| Major | Changes that are incompatible with existing configurations, scripts, or API clients. Before 1.0, increase the minor number instead |
| Minor | New features |
| Patch | Fixes and package updates |

All files contain the version in their names, such as `out/axion-1.2.3.iso` and
`axion-1.2.3-container.tar.gz`. Their checksums are in `axion-1.2.3.sha256`. Older builds are not
deleted automatically. `out/axion.iso` and similar names are links to the latest build.

Builds between releases are named after the last release, such as `1.2.3-4-gabcdef0` for a build
four commits later.

### Attestations

The attestations are signed by [Sigstore](https://www.sigstore.dev) with a key that only exists for
this run, so there is no key to store or renew. The job that requests them only receives the
checksums, and neither the source nor the signing key. They are listed under *Actions*,
*Attestations*.

A public log, from which nobody can delete, also records the repository, the tag, and the commit,
even if you abandon the release. Its files still pass the verification afterward. Therefore, **use
a new version number** once something was attested.

After a release, verify one file and the container image [as users
do](upgrade.md#verify-the-build-provenance).

### Signing key on GitHub

The workflow requires the signing key as a secret of the environment `release`:

```sh
gh secret set RELEASE_KEY --env release <keys/release.key
```

Only runs for tags `v*` can use this environment, and only administrators of the repository can
create, move, or delete such tags. In a fork, set up both first, under *Environments* and *Rules*.
Otherwise, anyone who can push to the repository can obtain the key with their own workflow.
**Never store the key as a secret of the whole repository**, which every branch can read.

Everything that is on `main` when you create a release runs with access to the key. Review what
others have merged.

### Local release builds

`make release VERSION=1.2.3` performs the same tests and builds, but does not create a tag or
publish anything.

* `OLD=<disk image>` adds the [upgrade test](#upgrade-test) from this version, which must be signed
  with the same key.
* `NOTES=<file>` adds the release notes.

## Replace the signing key

Whoever has `keys/release.key` can create images that your routers accept. Without it, you cannot
create any. **Keep a copy offline.**

Routers trust all keys in `build/image/trusted-keys`. One of them is a standby key, so that the
signing key can be replaced at any time, even if it is lost or stolen. **Keep the private standby
key offline and separate from the signing key**, and never store it on GitHub.

To replace the signing key:

1. Create the next standby key with `make key NAME=standby-2027`. In `build/image/trusted-keys`,
   replace the line of the current standby key with the new one, and commit the change.
2. Sign with the current standby key from now on. On GitHub, use
   `gh secret set RELEASE_KEY --env release <standby.key`. For local builds, copy it to
   `keys/release.key`.
3. Create a release, and upgrade all routers to it.

A router stops trusting the old key when it runs this release. Until then, it accepts images that
are signed with either key, so upgrade quickly if the old key was stolen. Afterward, it refuses
the earlier images, including the one in its other slot. If the old key was not stolen, you can
keep its public key in `trusted-keys` for one more release, so that routers can still roll back.

A router that has missed two replacements does not know any current key. Upgrade it to the release
after the first replacement, and then to the current one.
