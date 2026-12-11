# Host prerequisites for the integration suite

The behavioural tests deliberately exercise the **real, pinned MPM
backend** (`/home/v/.mpm/current/bin/mpm-mcp`) and a locally seeded pilot
workspace. Neither can exist on a generic GitHub runner: they are
operator-local, contain no credentials, and must never be shipped in the
repository. CI therefore runs the portable gates (format, vet, build,
unit tests) and skips host-dependent integration tests with `-short`.

To run the full suite locally, from a fresh checkout:

```bash
python3 scripts/pin-pilot-paths.py   # point config at this checkout
./scripts/seed-pilot.sh              # needs the pinned local MPM binary
./scripts/seed-canaries.sh
go test -count=1 ./...               # full behavioural suite
go test -race -count=1 ./internal/...
```

`go test -short ./...` is the portable subset. The full results and
evidence are recorded in ACCEPTANCE-RESULTS.md and the RCN-002 report.
