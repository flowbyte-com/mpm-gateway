# RCN-002 — Implementation Report

**Disposition: RCN-002 IMPLEMENTATION COMPLETE: ISOLATED MPM GATEWAY READY
FOR INDEPENDENT REVIEW.**

## What was built

`~/projects/mpm-gateway` — independent Go module + local Git repo (one
commit `fa475b4`, **no remote configured, nothing pushed**). A small
standalone binary (`build/release/mpm-gateway`, digest
`e6b286a…ec89472f88`) that serves five read operations over a bubblewrap-
sandboxed `mpm-mcp` backend pinned to a disposable synthetic pilot
workspace. Verified by 26 behavioural test functions plus a preservation
`TestMain` gate; `gofmt`/`vet`/`test`/`-race` clean.

## Relation to prior work

RCN-001/001A/001B are untouched. The 001B probe validated the tunnel
transport against ChatGPT; this gateway answers the other half — a safe
local front door. The two have never been connected (no tunnel activation
under RCN-002) and must only meet via the runbook below after independent
review and explicit authorisation.

## Architectural decisions

1. **Backend = sandboxed `mpm-mcp` over MCP stdio**, not `mpm call`
   subprocesses and not a reimplementation. Rationale: one persistent
   child, real MCP framing both sides, no shell, no re-parsing of CLI
   output. The backend's full inventory is unreachable — the gateway only
   ever sends the five translated `{action, params}` pairs.
2. **Same `mcp-go v0.55.1` MPM uses.** Wire-identical framing; no version-
   skew surprises. `go get` initially pulled v1.8.0 — pinned back
   explicitly.
3. **Isolation = bubblewrap + backend-side `MPM_REQUIRED_DB_PATH`.**
   OS invisibility plus an application-level invariant, either of which
   alone would suffice; together they make the wrong-database accident
   structurally near-impossible.
4. **Logical read-scope, not read-only mount** (per RCN-001A): incidental
   writes land in the pilot and are inventoried, never denied.
5. **No `list` operations** — search covers discovery with one semantic,
   avoiding the per-tool default-filter confusion (`pending` vs `all`).
6. **`serve` demands explicit `--config`** so no default path can ever
   resolve to production.

## Hard-stop compliance

No production MPM access (never bound/pathed/opened) · no production
data export (fixtures synthetic, seeded locally) · no MPM core changes ·
no MH-001 interference (separate checkout, no shared processes) · no
public endpoint (loopback only, validated) · no tunnel/DNS/credentials/
purchases · no OAuth (deferred) · no correspondence/assignments ·
no maintenance · no global install/services · no remote publication.

## Deviations

See ACCEPTANCE-RESULTS.md §Deviations (5 items: SHA transcription catch,
FTS phrase semantics, govulncheck skip, R2 timing, `tools` mapping
table). Nothing else diverged from the assignment.

## Subsequent private-tunnel integration runbook (NOT activated)

Prerequisites: independent review sign-off + explicit tunnel
authorisation + a fresh `doctor RESULT ok`.

1. Operator creates/associates the tunnel (Platform settings; org +
   workspace), keeps `tunnel_id`; runtime key least-privilege
   (Tunnels Read+Use), exported only in the operator shell.
2. `tunnel-client init --profile mpm-gateway --tunnel-id <id> \
   --mcp-command "/home/v/projects/mpm-gateway/build/release/mpm-gateway serve --config /home/v/projects/mpm-gateway/mpm-gateway.json --transport stdio"`
   (stdio transport: no bearer, no port — least to go wrong. HTTP only
   if a second transport review passes.)
3. `tunnel-client doctor --explain`, then `run` (foreground, keep up).
4. ChatGPT Plugins → Add custom MCP server → Tunnel → tunnel → **No
   authentication** (synthetic pilot corpus only) → risk ack → Create →
   Install → `@`-mention, single search prompt → compare against fixture
   ids in `pilot-workspace/.fixtures.env`.
5. Fail-safe drill: stop `tunnel-client`, confirm calls fail closed,
   restart, confirm recovery.
6. Teardown in reverse: stop client → uninstall/delete plugin → delete
   tunnel → revoke key. Never point any step at a non-pilot config.

Independent review should re-run, at minimum: `seed-pilot.sh`,
`doctor`, the full `go test ./... -count=1`, and the preservation hash
comparison — all documented in README.md and ACCEPTANCE-RESULTS.md.
