# Working on axion

A small, immutable software router: Alpine + BIRD + one Go binary (`cmd/axion`), which is
the daemon and the command line. Read [docs/architecture.md](docs/architecture.md)
before a change that crosses packages.

## Commands

| | |
|---|---|
| `go test ./...` | Fast. Tests that need BIRD, nft or a network namespace are skipped |
| `make test` | Everything but virtual machines, in Docker, with coverage. **Run it before a commit** |
| `make lint` | golangci-lint |
| `make alerts-test` | Alert rules in `examples/grafana`, and the queries of the dashboards |
| `make fuzz` | Random input for all parsers of what strangers send. `FUZZTIME=5m` for longer. Runs every night, see [docs/maintenance.md](docs/maintenance.md#random-input) |
| `make docs` | Writes `docs/reference`, after a change of the schema or commands |
| `make image` | ISO, disk and upgrade image in `out/` |
| `make e2e` | Boots them in QEMU. `E2E="-run TestTwoRouters"` selects; slow without `/dev/kvm` |
| `make container container-test` | Container image and its test |
| `make topology-test` | Networks of several routers, with the image from `make container` |
| `make sources` | The source of all that ships, for releases, see [docs/maintenance.md](docs/maintenance.md#licenses-and-source) |
| `make notices` | Copyright notices from the source of what ships. `make update` runs it |
| `make audit` | Known vulnerabilities and newer versions of what ships |
| `make release VERSION=1.2.3` | Tests and builds everything as that version. Releases themselves are made on GitHub, see [docs/maintenance.md](docs/maintenance.md#release) |
| `make update` | Moves all locked versions, see [docs/maintenance.md](docs/maintenance.md) |

## Where things are

| | |
|---|---|
| `internal/schema`, `internal/config` | The configuration language as data; parser, formats, diff |
| `internal/engine` | Candidate, commit, rollback, storage |
| `internal/features/*` | One package per feature: schema, validation, dry run, apply |
| `internal/api`, `internal/client`, `internal/cli` | HTTP API, its client, the command line on top |
| `internal/bird`, `netif`, `dhcp`, `vrf` | Talk to BIRD, the kernel, DHCP clients |
| `internal/logs`, `telemetry`, `collector`, `metrics` | Logs and metrics |
| `internal/supervise` | Runs the parts of the daemon and starts those again that fail |
| `internal/health`, `platform`, `image` | Watchdog, machine, A/B images |
| `internal/dns` | DNS servers for own zones: contents, keys, Knot, service addresses |
| `internal/guest` | Guest agent and power button of virtual machines |
| `internal/privileged` | The few operations that run as root, for the daemon that does not |
| `internal/memguard` | Stops BGP before the machine hangs for want of memory |
| `internal/clock` | NTP client |
| `internal/cpu` | What the processors do, and which processes use them |
| `internal/gateway` | Pings the gateways of static routes |
| `internal/dhcprelay` | Passes messages between hosts and DHCP servers |
| `internal/sflow` | Sends samples of the traffic to collectors |
| `internal/lldp` | Tells the other ends of cables who we are, and hears them |
| `internal/vrrp` | Shares addresses with other routers |
| `internal/packages` | Lock, audit and inventory of packages, at build time |
| `internal/daemon` | Connects all of it |
| `build/` | Images; `build/image/modules-*` lists the kernel modules that ship, `build/bird` has patches for BIRD |
| `test/` | `e2e` (VMs), `container`, `topology` (several routers), `docs`, `alerts` (rules for Prometheus), and `feed`, a synthetic internet table |

## Rules

* **A new feature is a new package** that implements `engine.Feature` and is
  registered in `internal/features/features.go`. Parsing, completion, diff,
  JSON and API follow from its schema. Do not special-case features elsewhere.
* `Validate` depends on the configuration only. `Check` is a dry run. `Apply`
  is idempotent and works from any state: it runs again after crashes.
* Every feature supports **IPv6 and routing instances**, or says in its help
  why not.
* The CLI does nothing that the API cannot. New commands that show data use
  `Shell.show`, so that they have JSON; a test enforces it.
* Defaults are safe: nothing is exposed, leaked or accepted because somebody
  forgot a statement.
* **The daemon is not root.** What needs root is an operation in
  `internal/privileged` that is harmless whoever asks for it.
* **One part must not take others down.** Never write a bare `go`: `internal/supervise` runs
  background work. What runs all the time is a `supervise.Part` with a name and help for
  users, returns when its context ends, and calls `supervise.Busy` around work that could hang. What is
  large or handles much data from strangers becomes a process of its own, with a user and a
  memory limit.
* **Memory counts.** No data per route in the daemon, no walks through whole
  tables, no dependency without a reason that is worth its size.
* **Limits are for what can really grow**: BIRD, the daemon, services for strangers. A limit is
  several times what was measured, grows with the machine, and is announced in the log
  before it is reached. What must survive has memory reserved instead.
* **What is not configured costs no memory**, wherever possible: an optional
  feature starts its processes, loads its tables and fills its caches only once it
  is configured, and gives all of it back when it is removed. The project may
  grow, but tiny routers must stay tiny.
* User input that reaches BIRD, nft or a shell is typed in the schema, so that
  it cannot contain syntax. Never build such text from unchecked strings.
* Nothing is installed or downloaded by a tag or without a version: new packages
  go to `build/packages.txt`, then `make update`. What ships needs its license text
  in `build/licenses`.
* Secrets are marked `Secret` in the schema and never logged.

## Working with others

* Never push to `main`. One branch and pull request per subject, see
  [CONTRIBUTING.md](CONTRIBUTING.md). Its title follows the rules for commit messages.
* Do not push, open pull requests, tag or release unless you were asked to.
* **Run `make lint test` before you push or open a pull request**, and fix what fails. Also run
  `make container container-test topology-test` or `make image e2e` if the change concerns them.
  If only documentation changes, `go test ./test/docs` is enough. Say in the pull request what
  you ran, and what you did not.
* **Documentation is for users and developers of the router.** No plans, specifications,
  reports, summaries of sessions or files of agent tools in the repository, whatever a skill
  or plugin suggests. Decisions that matter later go to `docs/architecture.md`, a comment or
  the commit message.
* Change what the task needs. Mention other problems instead of fixing them on the way.
* Keep `docs/` in step with behavior, in the same pull request.

## Tests

* Test behavior through public interfaces, preferably with the real thing: BIRD
  parses what we render, nft loads it, the kernel is asked what it does.
* **A new feature is not done without a test that fails if it stops working**, at the cheapest
  level that proves it:
  * Always `go test`: configuration, validation, and what BIRD, nft and the kernel make of it.
  * `test/topology` if it needs another router or reacts to a failure: real traffic, IPv4 and
    IPv6, and what happens when something fails.
  * `test/container` if it talks to a server, such as for logs, metrics or backups, or depends
    on what is in the image.
  * `test/e2e` only if it needs a machine: boot, disks, upgrades, clock, memory.
* One test for what users would notice, not one for each combination of options. Break the
  feature once to see that the test notices.
* No tests for the sake of coverage. It must still not drop below 85 %.
* A bug fix starts with a test that fails.
* Examples in the documentation (blocks marked `axion`) are validated by
  `test/docs`. They must be complete configurations.

## Style

* Plain English in comments and help. Comments say why, not what.
* Errors say what is wrong in the words of the user's configuration.
* Commit messages follow [Conventional Commits](https://www.conventionalcommits.org):
  `feat(bgp): add ...`, with an imperative summary of up to 72 characters and the
  reason in the body. `!` and a `BREAKING CHANGE:` footer if a configuration or a
  client of the API must change. No attribution lines.

## Do not

* Commit anything from `keys/` or `out/`. Whoever has the signing key can make
  images that all routers accept.
* Run integration tests outside of the container; they change the network.
* Edit `docs/reference` by hand.
* Copy code, help, documentation, examples or output of other products, also not from memory.
  Write your own. For open source with a fitting license, see [CONTRIBUTING.md](CONTRIBUTING.md).
