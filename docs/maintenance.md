# Updates and vulnerabilities

For whoever builds the images. To install a new image on a router, see
[Upgrade](operations.md#upgrade).

* [What is locked](#what-is-locked): versions of everything that ships
* [Is anything vulnerable?](#is-anything-vulnerable): the audit
* [Update](#update): move the versions
* [Weekly proposals](#weekly-proposals): GitHub looks for newer versions
* [Licenses and source](#licenses-and-source): of the software of others
* [Testing an upgrade](#testing-an-upgrade): from an older image
* [Pull requests](#pull-requests): what GitHub checks
* [Random input](#random-input): what runs every night
* [Website](#website): this manual with GitHub Pages
* [Release](#release): how a version is published
* [Replace the signing key](#replace-the-signing-key): if it is lost or stolen

## What is locked

The same commit always builds from the same parts:

| Part | Locked in |
|---|---|
| Alpine packages, with all that they need: kernel, BIRD, nftables, BusyBox, GRUB, and the tools for building | `build/packages.lock`: version and SHA-256 |
| The source of BIRD, and our patches for it | `build/bird`: version and SHA-256 |
| Go libraries | `go.mod` and `go.sum` |
| Go itself, and the images that builds run in | Digests in the `Dockerfile`s and the `Makefile` |
| GitHub actions | Commits in `.github/workflows` |

`build/packages.txt` lists which packages are wanted, `packages.lock` is written
from it. Builds install from `cache/apk` without network, after checking the
checksums and the signatures of Alpine.

**Keep `cache`** if you want to build old versions again: the mirrors of
Alpine delete a package when there is a newer one. `make packages` downloads
everything that is locked.

### BIRD

The program `bird` is compiled from the source, with the patches in `build/bird`. All
images and the tests use it. Everything else of BIRD is from the package of Alpine, which
has to be of the same version. Each patch says why it is there and when it can go.

If `make update` brings another package of BIRD, even if only the number after `-r` is new,
builds stop until `build/bird/source` names it:

* **Another version of BIRD:** enter its address and checksum, and remove the patches that it
  contains already.
* **The same version:** see what has changed in `community/bird` of Alpine's
  [aports](https://gitlab.alpinelinux.org/alpine/aports). A fix for BIRD goes to
  `build/bird` as another patch.

Without any patches left, remove `build/bird` and what refers to it: the package of Alpine is
enough then.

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

If tests say that a package has no license text or another license now, see
[Licenses and source](#licenses-and-source).

`make update` stays within the release of Alpine, which gets fixes for two years.
For the next release, change `ALPINE` in the `Makefile` and the tags of the base
images in the `Dockerfile`s and the `Makefile`, then do the same.

## Weekly proposals

Every week, GitHub proposes newer versions as pull requests. Two parts share the work, so that
nothing is proposed twice:

| | Moves |
|---|---|
| The workflow *Weekly update* | Alpine packages, and the digests of the images in the `Makefile`: what `make update-packages` does |
| Dependabot | Go libraries, GitHub actions, and the images in the `Dockerfile`s |

The workflow opens one pull request from the branch `alpine-packages`. It lists the old and new
versions, and first what has to be done before a merge: for another package of [BIRD](#bird), a
package that did not ship before, one with another license, or one whose
[copyright notices](#licenses-and-source) have to be collected again. It starts the workflow *Checks*
for the branch at once, with the complete tests, also those in virtual machines on all kinds of
disk. Their result is the line *Complete tests* in the pull request, with a link to the run. Tests
that this commit has passed already do not run again.

* **To merge it**, choose *Approve workflows to run* in the pull request. GitHub starts the checks
  that `main` requires only then, because a workflow has opened it. Merge when they and *Complete
  tests* have passed.
* **If it needs work**, such as on `build/bird`, push commits to the branch. The workflow does not
  replace a branch with commits of people. If there are even newer packages, it fails and says so.
  Delete the branch to get a new proposal. For the complete tests of your commits, choose *Run
  workflow* on the page of the workflow *Checks*, and the branch.
* **Otherwise it stays up to date:** the next run replaces the branch and the text, and the checks
  have to be approved again.
* **If the update fails**, GitHub sends a mail to whoever has last changed the schedule in
  `.github/workflows/weekly.yml`. The page of the run says why.
* **If the complete tests fail**, nobody gets a mail, because a workflow has started them: look at
  the line in the pull request.

To start it at another time, such as for a fix that cannot wait, choose *Run workflow* on the page
of the workflow.

It needs the setting *Actions*, *General*, *Allow GitHub Actions to create and approve pull
requests*. Without it, the workflow pushes the branch and tests it, then fails with a link that
opens the pull request. If a person does that, the checks start without an approval. The
setting lets every workflow whose token may write pull requests open and also approve them. As
long as `main` requires no approval, that permits nothing else. If you require approvals one day,
switch it off, or a workflow could give one.

GitHub stops workflows with a schedule if nothing has happened in a public repository for 60 days,
also the audit. Switch them on again on the page of the workflow.

New packages only run in the tests, which cannot write to the repository, and whose caches GitHub
keeps apart from those of `main`. The job that can write takes two files from the update,
`build/packages.lock` and the `Makefile`. It refuses them if the `Makefile`
differs in more than the digests of its images, or the lock is not a well-formed list of packages
for the sets in `build/packages.txt` (`build/proposal.sh`).

## Licenses and source

Each image has the license texts of everything in it, in `/usr/share/axion/licenses.txt`. The
texts of packages are in `build/licenses`, and its file `packages` says which package needs
which. Those of Go libraries come from their source while building.

Tests and builds fail if a package that ships has no text, or if Alpine names another license
than before. Then look at the files `COPYING` or `LICENSE` in its source, and add what is
missing. Software under the GPL or LGPL only needs the text of that license and what its authors
add to it; for all other licenses, take over the file with its copyright notices.

Some software under such licenses has notices of more authors in many of its files. For what
`build/licenses/notices.txt` lists, `make notices` collects them in `build/licenses/notices`;
`make update` does that, too. Do not edit them: `make sources` fails if they are not what
the source says. Nothing compares the other texts with the source.

```sh
make sources VERSION=1.2.3
```

downloads the source of all packages that ship, at the versions that are locked, and packs it
into `out/axion-1.2.3-sources.tar`, about 380 MB: the files of the authors, the patches and
build recipes of Alpine, Go with its libraries, and axion itself with the patches for BIRD. Whoever
passes on the images has to offer this, as the GPL demands, so it is part of each release.
Delete it only together with the images of that release. What has been downloaded before is
taken from `cache/sources`.

The firmware for network cards has no source. Alpine calls its license `custom`:

| Package | Files | What the makers allow |
|---|---|---|
| `linux-firmware-bnx2x` | all | To pass it on with the copyright notice |
| `linux-firmware-rtl_nic` | for PCI cards (`r8169`) | To pass it on with the copyright notice |
| `linux-firmware-rtl_nic` | for USB adapters (`r8152`) | To pass on and use it unchanged with the notice. Reverse engineering is forbidden |

## Testing an upgrade

`make e2e OLD=out/axion-1.0.0.qcow2 E2E="-run TestUpgradeFromOlder"` installs an older
version, upgrades it, goes back and upgrades again. The older images must be signed
with the same key. Run it before a release.

## Pull requests

| Check | What it does |
|---|---|
| Checks / Lint | `make lint` |
| Checks / Tests | `make test`, and refuses a coverage below 85 % |
| Checks / Container | Builds and tests the container image |
| Checks / Topology | Connects several routers in containers and tests what they do together |
| Checks / VM tests | Builds the images and boots them |
| Checks / Coverage report | Writes the coverage of the changed files into the pull request |
| Checks / All passed | Sums up those above, except for the report |
| Pull request / Title | The title has the format of a commit message |

To save time, the virtual machines of a pull request run the most important tests only:
installation and upgrade, two routers, and too little memory. If it changes the images or these
tests (`build/changes.sh` decides), all of them run, but on two of five kinds of disk. Nothing
is left out after a merge and for a release. How much memory a full table needs is only
measured by hand: `AXION_MEMORY=1024 make e2e E2E="-run TestFullTable"`. If only
documentation changes, just its own tests run, and the other checks pass at once.

All of this runs on machines of GitHub. Pull requests can contain anything, so never let them
run on your own.

Settings of the repository on GitHub: protect `main`, so that it requires a pull request and the
checks *All passed* and *Title*, but no approval. Allow squash merges only, so that titles become
the commits. Delete branches automatically once they are merged.

## Random input

The workflow *Fuzzing* runs `make fuzz` every night on `main`: each parser of what strangers
send gets random input for five minutes. Inputs that reach new code are kept for the next
night. Pull requests do not wait for it, and it does not run for them.

A failure may be a vulnerability, and everybody can read the log of a workflow. So the log only
says that there is one. Which test failed, its output and the input are an alert under
*Security*, *Code scanning*, which only people see who may write to the repository.

A pull request from a fork can change a workflow so that it reads the alerts. **Never approve
the run of a workflow for somebody else without reading what they change in `.github`** and in
the scripts that workflows run. Keep the setting *Actions*, *Require approval for all external
contributors*: with the others, whoever had a pull request merged needs no approval anymore.

An input that takes longer than 10 seconds is a failure, too. Each fuzz test starts with
`fuzz.Limit(t)` for that.

1. Write the input to the file that the alert names, and run the command in it. There is no
   input if the system has killed the test, mostly because it ran out of memory.
2. Fix the problem. If strangers can use it to stop a router or worse, treat it like a
   [report of a vulnerability](https://github.com/routedbits/axion/security/policy): work in a
   private advisory until there is a release.
3. Commit the input together with the fix, so that all tests use it from now on, and close the
   alert. It does not close by itself.

The same problem is the same alert every night. Another one at the same place in the code is, too,
so look at the input again before you close it. If the test fails at that place once more, the
workflow opens a closed alert again, whatever the reason was for closing it. So it does not help
to close an alert before the fix is on `main`, or as *Won't fix*.

## Website

`make site` turns `docs/` into a website in `out/site`, with [mdBook](https://rust-lang.github.io/mdBook/).
Look at it with any web server, such as `python3 -m http.server -d out/site`. Each change of
`docs/` on `main` is published with GitHub Pages. That needs the setting *Pages*, *Source:
GitHub Actions*.

A new page goes into `build/site/SUMMARY.md`. The version of mdBook and its checksum are in
`build/site/Dockerfile`; `make update` does not move them.

## Release

Releases are made on GitHub, without a commit for them:

1. On the *Releases* page, choose *Draft a new release*.
2. Enter a new tag such as `v1.2.3`, on `main`.
3. Choose *Generate release notes* and edit them. They list the pull requests since the last
   release, so changes that were pushed without one are missing. Say what one has to do before an
   upgrade, if anything.
4. Choose *Publish release*.

The workflow *Release* then takes the release back into a draft, so that nobody sees it without
its files. It runs all tests, builds everything as that version, and tests the images and the
upgrade from the last release. Then it adds the files and the source of everything in them,
pushes the container image to `ghcr.io/routedbits/axion`, attests where all of this was built, and
publishes the release. If something fails, it stays a draft: run the failed job again, or delete
the draft and its tag, fix the problem, and start over with the next number.

The notes become part of the images: `help releases` shows them.

The container image gets the version as its tag, and `latest` unless it is a pre-release. If you
give up a release whose image was pushed already, delete that version under *Packages*. The
visibility of the image is a setting of its own there, and must be public, so that nobody needs a
login to pull it.

The attestations are signed by [Sigstore](https://www.sigstore.dev) with a key that exists for this
one run, so there is nothing to keep or to renew. The job that asks for them gets only the
checksums, no source and no signing key. They show up under *Actions*, *Attestations*. A public log
that nobody can delete from also keeps the repository, the tag and the commit, even if you give up
the release. Its files still pass the check then, so **use a new version number** once something
was attested. Check one file and the container image
[as users do](operations.md#check-where-a-file-was-built) after a release.

To try the whole process, use a version such as `v1.2.3-rc.1` and select *Set as a pre-release*.

| Number | Raise it for |
|---|---|
| Major | A change that breaks configurations, scripts or clients of the API; before 1.0 the minor one |
| Minor | Something new |
| Patch | Fixes, and updates of packages |

All files have the version in their names, such as `out/axion-1.2.3.iso` and
`axion-1.2.3-container.tar.gz`, with their checksums in `axion-1.2.3.sha256`. Nothing deletes older builds. `out/axion.iso` and the like are links
to the newest one.

### The signing key

The workflow needs it as a secret of the environment `release`:

```sh
gh secret set RELEASE_KEY --env release <keys/release.key
```

Only runs for tags `v*` can use this environment, and only administrators of the repository can
create, move or delete such tags. In a fork, set up both first, under *Environments* and *Rules*:
otherwise whoever may push gets at the key with a workflow of their own. Never store it as a secret
of the whole repository, which every branch can read.

What is on `main` when you make a release runs next to the key. Look at what others have merged.

### On your machine

`make release VERSION=1.2.3` does the same tests and builds, but tags and publishes nothing.
`OLD=<disk image>` adds the test of the upgrade from that version, which must be signed
with the same key, and `NOTES=<file>` the notes.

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
   `gh secret set RELEASE_KEY --env release <standby.key`, for builds on your machine by copying it to
   `keys/release.key`.
3. Make a release and upgrade all routers to it.

A router stops trusting the old key once it runs that release. Until then, it accepts
images that are signed with either key: hurry if the old one was stolen. Afterwards, it refuses
the images from before, also the one in its other slot. If the old key was not stolen, you can
leave a line with its public key in `trusted-keys` for one more release, so that routers can
still go back.

A router that has missed two replacements knows neither key. Upgrade it to the release after
the first one, then to the current one.
