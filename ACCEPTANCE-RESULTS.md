# ACCEPTANCE-RESULTS

Date: 2026-12-10. Binary: `build/release/mpm-gateway`
(`v0.1.0-rcn002`, commit `fa475b4`, built 2026-12-10T14:13:31Z).
Digest: `e6b286a4d2545eb8491672d49b769d2f6f1cf4379b7596902646e7ec89472f88`
(`build/release/mpm-gateway.sha256`).
Backend: `/home/v/.mpm/current/bin/mpm-mcp`
(`0.1.0-dev+gfab4d63f.t1796722349`,
sha256 `9f16bfc9b6fb9c2a873f7ee652494a7bec8c8eb4b4b7b58dc8ee17da1216cc08`,
mtime 2026-12-08 — unchanged throughout).

## Functional (all behavioural, against the sandboxed backend)

| # | Check | Evidence |
|---|---|---|
| F1 | Clean build from fresh checkout | `go build ./...` green; `gofmt -l` empty; `go vet ./...` clean |
| F2 | Version identity | `version` prints gateway `v0.1.0-rcn002/fa475b4`, backend live==pinned `match: true` |
| F3 | MCP negotiation | `initialize` (2025-06-18) via stdio backend + Streamable HTTP client in tests |
| F4 | Exactly five public tools | `ListTools` asserts the exact name set; `tools` command shows mappings |
| F5 | Each op retrieves fixtures | `TestEndToEndFixtures`: mem `alpha`, memory by id, decisions `bubblewrap`, decision by id, lessons `audit` — all contain fixture ids |
| F6 | Known fixtures | 15 seeded ids (`.fixtures.env`); soft-deleted `foxtrot` excluded from search |
| F7 | Equivalent enforcement both transports | one handler, one policy; HTTP e2e + stdio backend path share `ValidateAndTranslate`; 401 tests prove HTTP frontage |

## Security

| # | Check | Evidence |
|---|---|---|
| S1 | Unknown tools refused | `mpm_system/memory/work/context` via gateway → MCP method-not-found error |
| S2 | Prohibited actions refused | no parameter reaches a non-read action; unknown-field catalogue in `TestRefusals` (19 cases incl. `action`/`scope`/`projection`/`workspace` smuggling, `memoryId`, path traversal, bad limits) |
| S3 | Malformed params refused | wrong types, empty query/id, fractional/string limits — all refused |
| S4 | Workspace override refused | config rejects prod/relative paths; symlinked workspace fails `New`; `MPM_REQUIRED_DB_PATH` double-gates the backend itself |
| S5 | Path traversal / symlink escape | id charset test; symlink test; sandbox binds only the real pilot dir |
| S6 | Production inaccessible | `AssertProdInvisible`: `/home/v/.mpm` **and** prod DB path absent under exact binds; backend tests `TestSandboxHidesProduction` green |
| S7 | Env secrets inaccessible | canary test: planted `GW_TEST_CANARY` + fake `MINIMAX`/`OPENAI` keys absent from child `env`; only 7 explicit vars present |
| S8 | Missing boundary prevents startup | `TestMissingIsolatorFailsClosed` (bad `Bwrap` path → `New` fails); config rejects non-`bubblewrap` mechanisms; `doctor` FAILs with remediation |
| S9 | Unsafe listener refused | `0.0.0.0`, hostname listeners refused by validation (3 config tests); HTTP without bearer env refused by `doctor` and `serve` |
| S10 | No admin path via gateway | S1 + policy unit tests; backend exposes all tools but is unreachable except through the 5-op translation |

## Reliability

| # | Check | Evidence |
|---|---|---|
| R1 | Backend unavailable | `/usr/bin/false` backend → `Call` fails closed |
| R2 | Terminated during request | hang fixture + `Close()` mid-call → error (bounded by timeout; see note) |
| R3 | Malformed backend response | garbage-line fixture → initialize/call fails closed |
| R4 | Request timeout | 1 ms backend timeout → deadline error, no partial data |
| R5 | Oversized request | 9 KiB args → error result |
| R6 | Oversized response | 40-byte cap config → `response too large` error result (no truncation) |
| R7 | Concurrent requests | 8 parallel searches, all succeed (semaphore = 8) |
| R8 | Graceful shutdown | HTTP `Shutdown` → new connections refused; backend child closed; audit closed |

Note on R2: `Close()` does not promptly unblock an in-flight MCP call —
the failure surfaces at the configured backend timeout. Termination is
therefore fail-closed *and* time-bounded, not instantaneous. The lifecycle
test asserts error-within-deadline rather than instant error.

## Preservation

| # | Check | Evidence |
|---|---|---|
| P1 | Knowledge unchanged | `TestMain` content hash over `memories` + `lessons_base`: identical before/after (`5945052a…216ce453f`) |
| P2 | Incidental writes accounted | `tool_invocations` 69→85 (+16 authorised audit rows); `retrieval_metadata` 6→6; access timestamps metadata-only |
| P3 | Production untouched | never bound, never pathed: config rejection + sandbox invisibility + backend-side `REQUIRED_DB_PATH` (triple barrier); no prod process spawned, no prod file opened |
| P4 | No MPM changes | `git -C ~/.mpm status` clean apart from pre-existing bundle-layout deletions (untouched by this work); installed runtime only executed read-only as a pinned file |
| P5 | No services/scheduler/agent changes | no installs, no units, no integration edits; local repo only (`git log` single commit, no remote) |

## Gates

- `gofmt -l .` — clean. `go vet ./...` — clean.
- `go test ./...` — all packages pass (backend 13, gateway 9 + preservation, policy 4, config 4 test funcs).
- `go test -race` (policy, config, gateway, backend) — clean.
- `govulncheck` — **could not run**: the tool crashes fetching its
  vulnerability DB in this environment (network-restricted). Recorded as
  an honest skip. Mitigation: minimal dependency surface —
  `mcp-go v0.55.1` (identical to MPM's own pinned version) + stdlib;
  `go list -m all` retained in the repo history via `go.sum`.

## Deviations from the assignment (all reported, none silent)

1. Initial pinned SHA transcription dropped two hex chars; `doctor`
   caught it (FAIL, fail-closed) before any serving. Corrected to the
   verified live value; binary unchanged (mtime Dec 8).
2. Multi-token FTS phrases (e.g. `bubblewrap isolation`) do not match in
   the backend — FTS phrase semantics, not a gateway defect. Tests and
   TOOL-CONTRACT document single-token querying.
3. `govulncheck` unavailable (above).
4. R2 timing semantics (above).
5. `tools` command shows an explicit static mapping table rather than
   demo-translating (id-based ops have no valid no-arg call).
