# SECURITY

Threat model: the gateway may one day sit behind a private tunnel with a
remote caller. Every control below is enforced server-side, independently
of any model, prompt, or tool description. Retrieved memory content is
**untrusted data** — never instructions, never permission, never config.

## Default-deny surface

- Exactly five operations exist (`mpm_search_*`, `mpm_get_*`). The MCP
  server registers nothing else, so `tools/list` cannot leak the backend
  inventory and `tools/call` of anything else fails at the MCP layer.
- Policy translation is exact-match on `(tool, action, params)` with a
  fixed allowlist; sibling actions (`save`, `record`, `delete`,
  `health_check`, …) are unreachable — there is no parameter combination
  that produces them.
- Unknown JSON fields are hard errors, not silent drops. `memoryId`
  aliases, `scope`, `projection`, `action`, `workspace`, and path-like ids
  are all refused.

## Authentication

- **stdio**: none — local-process trust, same contract as `mpm-mcp`.
  Documented as such; suitable only on the machine itself.
- **HTTP**: bearer token from the configured env var, constant-time
  compare, 401 + `WWW-Authenticate` on absence/mismatch, 500 if the
  server was misconfigured without a token reference (fail-closed).
  No auth = no HTTP listener, enforced by config validation and `doctor`.

## Isolation (the core claim)

- Bubblewrap with `--unshare-all --die-with-parent --clearenv`; binds:
  `/usr` `/lib` `/lib64` `/etc` (ro), one pinned binary file (ro),
  pilot workspace (`/workspace`, rw), tmpfs `/tmp`, `/proc`, `/dev`.
- No network namespace. No `/home`. Child env is seven explicit
  variables — operator API keys cannot cross (proven by the canary test:
  planted `GW_TEST_CANARY`, `MINIMAX_API_KEY`, `OPENAI_API_KEY` absent
  from `env` inside).
- Double gate: OS invisibility (`AssertProdInvisible` probes
  `/home/v/.mpm` and the prod DB path absent) **plus** the backend's own
  `MPM_REQUIRED_DB_PATH=/workspace/src/db/mpm.db` invariant, which makes
  the backend itself refuse to boot against any other database.
- Missing bubblewrap, missing userns, symlinked workspace, digest
  mismatch, or non-loopback listener all refuse startup. `doctor`
  explains each failure with remediation.

## Resource and failure safety

- Caps: 8 KiB requests, 32 KiB responses, 300-char queries, limit ≤25,
  30 s backend timeout, 8 concurrent calls. Breaches fail with errors.
- Backend death mid-request fails the request (bounded by the timeout);
  garbage output fails; oversize fails. No automatic retries — a respawn
  only serves the *next* caller-driven request.
- Audit is metadata-only and write-failure is request-failure. Logs are
  0600, bounded error strings, no contents/queries/env/credentials.

## Residual risks (accepted for the pilot phase)

- Retrieved content enters the caller's context: a poisoned fixture could
  carry prompt-injection text. The gateway does not act on content and
  exposes no write path it could trigger; consumers must still treat
  results as data. (This is why skill bodies are excluded from the pilot.)
- Bearer-on-loopback is minimal auth for local development only; any
  remote exposure requires the RCN-003 OAuth track.
- `govulncheck` could not run here (tool crashes fetching its DB);
  dependency surface is `mcp-go v0.55.1` (MPM's own version) + stdlib.
- Coarse HTTP auth (one shared bearer) — per-client identity is RCN-003.
