**What changes for a user, and why**

**How it was tested**

- [ ] `make lint test` passes
- [ ] A test fails if what is new or fixed stops working ([which kind](../blob/main/AGENTS.md#tests))
- [ ] Background work runs under `internal/supervise`, and others go on when it fails
- [ ] `docs/` is up to date (`make docs` after a change of the schema or commands)
- [ ] IPv6 and routing instances work too, or the help says why not
