# Contributing

You need Docker, make and, for quick tests, Go (the version in `go.mod`). Everything else
is downloaded with locked versions.

## Your first change

```sh
gh repo fork routedbits/axion --clone && cd axion   # maintainers clone it directly
go test ./...            # seconds; skips what needs BIRD or a network of its own
make container           # a router to play with, see docs/containers.md
git switch -c my-change
# change something, with a test
make lint test           # what pull requests run too, minutes
git push -u origin my-change && gh pr create
```

[AGENTS.md](AGENTS.md) has the rules for code, tests and commit messages, and says where
things are. It is for people and for coding agents alike (`CLAUDE.md` is a link to it).

## How we work together

* **`main` always works.** Changes come as pull requests, and maintainers merge them when all
  checks pass.
* **Your changes get the license of axion**, GPL version 3 or later. Submit only what you may
  give away under it.
* **One subject per pull request.** The title follows the rules for commit messages, because
  the release notes are made of titles. Say what a user notices, and how you tested it.
* **Test before you open a pull request**: `make lint test` has to pass on your machine, or
  `go test ./test/docs` if only documentation changes. The checks on GitHub are there to confirm
  it, not to find out. Say what you could not run, such as virtual machines.
* **Ask first** in an issue if a change is large, breaks existing configurations or adds a
  dependency.
* **One part must not take others down.** Background work runs under `internal/supervise`, and says
  when it is busy, so that a part that hangs is found.
* **Never copy from other products**: no code, help, documentation, examples or output of
  commands, neither by hand nor through a coding agent. Similar features are fine, in our own
  words and code. Open source with a license that fits the GPL version 3 is an exception: say in
  the pull request what it is and where it comes from, and keep its notices.
* **A bug report** has the output of `show system version`, the part of the configuration
  that matters, and what you expected. `show configuration` shows passwords and
  keys to super-users: remove them.
* **Problems with security** do not belong in an issue, a pull request or a discussion.
  [Report them privately on GitHub](https://github.com/routedbits/axion/security/advisories/new):
  tab *Security*, *Report a vulnerability*. Only the maintainers see the report, and answer
  there. Say which version it is, what somebody could do and how to reproduce it, without
  real passwords and keys. If GitHub does not offer this, write to a maintainer directly.

## Try it in a virtual machine

```sh
make image                                   # out/axion.iso, .qcow2 and .img
make e2e E2E="-run TestTwoRouters"           # or all of them, which takes long without KVM
```

The first build creates **your own** signing key in `keys/`. A router accepts upgrades only
from the key of the image that it was installed with, and the reserve key of the project. So
a router with a release does not accept your builds, and the other way round: install yours
from the ISO.

## With a coding agent

You are the author: read what you submit, be able to explain it, and make sure that it is not
copied from somewhere. Agents find their rules
in `AGENTS.md`. Plans, design notes, reports and settings of your tools stay out of the
repository. What later readers need goes into `docs/`, comments and commit messages.
