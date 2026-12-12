# CONFIGURATION

One strict-decoded JSON file at an operator-chosen path, mode **0600**.
`DisallowUnknownFields` is in force: typos and unknown keys are errors, not
silent defaults. No data-selecting path has a default, and **no literal
credential is ever stored in config**. `[ACCEPTED discipline]`

 > **Status legend.** `[ACCEPTED]` = enforced at the RCN-002 baseline
> `fd611b3`. [IMPLEMENTED — RCN-003B1-O] = delivered in this change per
> RCN-003 §15 and the B1 handoff.
>
> Configuration is operator-owned. Implementation acceptance and independent
> review use `synthetic_pilot` only; `authorised_live` needs a separate
> explicit operator approval and is never entered by an install, update,
> `setup`, synthetic test or tool argument.

## Accepted config (head `fd611b3`) `[ACCEPTED]`

```jsonc
{
  "backend": {
    "binary":    "/home/v/.mpm/current/bin/mpm-mcp", // pinned file, digest-checked
    "sha256":    "9f16…216cc08",                     // pinned digest, refuse on mismatch
    "workspace": "/home/v/projects/mpm-gateway/pilot-workspace",
    "db_path":   "…/pilot-workspace/src/db/mpm.db",  // MPM_REQUIRED_DB_PATH (backend gate)
    "pilot_root": "…/pilot-workspace",               // exact authorised pilot root
    "session_id": "gw-pilot-001"                     // audit attribution
  },
  "transports": {
    "stdio": { "enabled": true },
    "http":  { "enabled": false, "listen": "127.0.0.1:0",
               "bearer_token_env": "MPM_GATEWAY_BEARER" } // http.enabled MUST be false
  },
  "limits": {
    "max_query_chars": 300, "default_limit": 10, "max_limit": 25,
    "max_request_bytes": 8192, "max_response_bytes": 32768,
    "backend_timeout_ms": 30000, "max_concurrency": 8
  },
  "audit": { "path": "…/pilot-workspace/audit/gateway.log" },
  "isolation": { "backend": "bubblewrap" }           // only verified mechanism
}
```

Validation rules, all fail-closed:

- `backend.binary`, `backend.workspace`, `backend.db_path`, `backend.pilot_root`
  and `audit.path` are required and must be absolute; `backend.sha256` and
  `backend.session_id` are required.
- `workspace` and `pilot_root` must resolve (no symlinks) to the **same exact
  root**. The root must never be `/home/v/.mpm` or beneath it. `db_path` must
  equal `<root>/src/db/mpm.db`. `audit.path` must be inside the root.
- **HTTP is not an operational transport.** `config.Validate` refuses any
  config with `transports.http.enabled: true`; `serve` also refuses it; the
  launcher refuses to launch it. There is no bearer-based HTTP front door to
  configure. The old loopback/bearer rules are inert legacy fields only.
- `isolation.backend` must be `"bubblewrap"`.
- Ranges: query 1–2000, default/max limit 1–50 (`default ≤ max`), request
  bytes 1–65536, response bytes 1–262144, backend timeout 1–110000 ms,
  concurrency 1–32. Breaches fail with an error, never truncation.

`serve` requires `--config` explicitly and refuses all direct invocations
without the launcher's sealed token, boundary proof and backend. `version`,
`doctor` and `tools` default to `./mpm-gateway.json` when `--config` is
omitted. `[ACCEPTED]`

## Target config surface (RCN-003B1) [IMPLEMENTED — RCN-003B1-O]

The managed config adds operator-owned fields. These describe the intended
schema; the current binary does **not** decode them (`DisallowUnknownFields`
would reject them today). Implementation is required before use.

| Field | Requirement |
|---|---|
| `tunnel_id` | Full OpenAI tunnel identifier, operator-supplied; never inferred from conversation or tool arguments. |
| `credential_ref` | Reference to the restricted runtime key: `file:/path/to/runtime.key` (0600, private directory) preferred for services, or `env:CONTROL_PLANE_API_KEY`. No literal value. |
| `tunnel_client_executable` | Absolute path to the official `tunnel-client` binary; digest pinned and verified. |
| `gateway_executable` | Absolute path to the accepted gateway binary; digest pinned and verified by the launcher/manifest. |
| `backend_executable` | Explicit `mpm-mcp` override; absolute, regular file, digest pinned. Distinct from the `mpm` CLI executable — discovery must not conflate them. |
| `mode` | Exactly `synthetic_pilot` or `authorised_live`; operator-approved, never implicit, never caller-selectable. |
| `workspace_root` / `db_path` | Synthetic mode: disposable pilot root with the accepted `config.Validate` semantics. Live mode: exact root `/home/v/.mpm` and DB `/home/v/.mpm/src/db/mpm.db` (plus WAL/SHM sidecars and the locking directory); no secondary store or replica. |
| `fixed_identity` | `agent_id=omega`, `project_id=cpj-f2fe1ca0fc4475d6`, `address=omega`; trusted launch configuration, not caller input. |
| `permitted_operations` | Exact allowlist of gateway operations; unknown operations and backend tool names refused. |
| `audit_path` / `log_path` | Metadata-only append-only audit (0600, inside the authorised root) and bounded operational log; no credentials or contents. |

Shared verb flags (target): `--config PATH` required for every operational
verb; `--json` for `status`/`doctor`/`config`; `--limit N` for `logs`.
**No credential value is ever passed as a flag or argument.** [IMPLEMENTED — RCN-003B1-O]

### Credential references

The user-facing environment name `OPENAI_TUNNEL_API_KEY` is an
**operator-facing convenience**, not a documented OpenAI variable. The
trusted launcher boundary maps it to the official client's
`CONTROL_PLANE_API_KEY` reference — either `env:CONTROL_PLANE_API_KEY` or,
preferred for services, `file:/path/to/runtime.key`. Do not assume the
official tunnel client reads `OPENAI_TUNNEL_API_KEY` automatically. The
restricted runtime key authorises daemon polling; a Platform admin key is
for tunnel CRUD only and is never used for normal start/stop. Confined
gateway and backend processes inherit neither credential. [IMPLEMENTED — RCN-003B1-O]

### Two-mode semantics

| Mode | Root / DB | Activation |
|---|---|---|
| `synthetic_pilot` | Disposable pilot workspace and DB; accepted isolation unchanged | Development and independent review only |
| `authorised_live` | Exact `/home/v/.mpm` root and `/home/v/.mpm/src/db/mpm.db` with reviewed minimal filesystem visibility | Only after explicit operator approval at the production gate |

Live-mode filesystem visibility is limited to the DB, its `-wal`/`-shm`
sidecars, the directory needed for SQLite locking, the pinned backend
executable and narrowly determined read-only assets actually opened by
allowlisted operations. The whole MPM home, credentials, private config,
unrelated files and runtime administration facilities are **not** exposed.
Any config, mode, digest, workspace or DB mismatch refuses start and every
request. [IMPLEMENTED — RCN-003B1-O]

## Backend identity, discovery and invariants

RCN-003B1-I re-pinned the approved backend to an `mpm-mcp` built from MPM head
`4fb716b15f003af927a0054f81441e3a2de28f99` (sha256
`7305012058aeaaeb891944b1060fd4aa725f1792b2c583475ce9857c74179eb6`). The
previous `9f16bfc9…` backend lost reference FTS hits for records present in the
synthetic institutional store; the re-pinned backend was verified to return the
authoritative reference record. Operator-supplied configs must use the new
digest; `setup` and `doctor` fail closed on mismatch.

- Convenient discovery finds the installed `mpm-mcp` in the installed
  release, but the result is an **overrideable candidate, never an
  authority**. The resolved absolute path and SHA-256 are recorded and
  re-verified at every spawn (accepted `internal/sealed` + `backend.go`
  behaviour). `[ACCEPTED]`
- Bytes are sealed into a private, gateway-owned location and verified with
  `O_NOFOLLOW` immediately before each spawn/respawn. A mutable installed
  path is never bound into the sandbox, and a changed `/home/v/.mpm/current`
  pointer is never silently followed. `[ACCEPTED]`
- `MPM_REQUIRED_DB_PATH` is set inside the child so the backend itself
  refuses any other database. In synthetic mode it is
  `/workspace/src/db/mpm.db`; under the launcher it is
  `/pilot/src/db/mpm.db`. `[ACCEPTED]`
- `MPM_EXPOSE_ALL_TOOLS=1` is a required backend invariant for the expanded
  read surface. It is set in the accepted child environment; `mpm gateway
  doctor` must verify it explicitly and fail closed when absent.
  `[ACCEPTED env]` / `[IMPLEMENTED — doctor verifies]`
- Before/after an MPM update, record installed release identity, backend
  digest and workspace/DB path; flag changes. Revalidation: `mpm gateway
  doctor` → operator approves new identity → config update → `mpm gateway
  restart` → readiness and synthetic smoke check. No automatic config
  rewrite, credential re-read, service restart or remote activation merely
  because MPM was installed or updated. [IMPLEMENTED — RCN-003B1-O]

## Doctor `[ACCEPTED now; PLANNED additions implemented]`

At head `fd611b3` `doctor --config P` emits `CHECK … PASS/WARN/FAIL` lines
and `RESULT ok|fail` (exit 1 on any FAIL): config load, backend binary
digest, workspace (exists, directory, no symlinks), database (WARN if not
yet created), bubblewrap preflight + user-namespace and production-
invisibility probes, and audit path creation. HTTP auth/listen checks are
inert because HTTP is refused.

Target additions: report `mode` and `fixed_identity`, tunnel-client
`doctor --explain`, credential-reference presence (value never displayed),
explicit `MPM_EXPOSE_ALL_TOOLS` check, and live-mode root/DB identity plus
minimal-path checks. Structured/JSON envelope and exit codes 0/1/2. [IMPLEMENTED — RCN-003B1-O]

## Never in configuration

No literal credentials or API keys; no caller-selected identity; no mode
selection from a tool argument or MCP metadata; no project ACL; no generic
HTTP listener; no secondary authoritative database, replica or shadow store.
No command argument may carry a literal credential; no config, source
control, log or support export may contain one.

## RCN-003B1-O-R1 clarifications

- `managed.config_path` is the single canonical operator config path. setup
  writes it; unit, tunnel profile and readiness smoke all use it. An absent,
  relocated or unreadable canonical config is a hard failure, not a silent
  default.
- `credential_ref` is validated as exactly `file:<absolute path>` or
  `env:<NAME>` by setup, config loading, doctor and start. A bare literal is
  refused before any file is written and is never displayed.
- `tunnel.id` must match `tunnel_<32 lowercase hex>` with an optional
  four-character namespace; newline/control-character injection is refused.
- `start` revalidates all requirements on every invocation (no reliance on an
  earlier setup or doctor run). A FAIL exits nonzero before service startup.
- Live-mode binds refuse symlink components at the database, WAL, SHM, audit
  and asset paths. A test live-root override is honoured only when the pinned
  gateway binary is a `managedtest` build; the release build cannot be
  redirected by a leaked environment variable.
- `status` reports `unit_active`, `mcp_ready` (bounded retrieval smoke bound to
  current config and service identity) and `tunnel_connected` (fresh health
  observation) as distinct values. Unknown values remain null; health URLs are
  never printed.
- `serve` requires kernel-observed confinement and launcher ancestry; a
  caller-created proof file, token or namespace claim cannot activate worker
  mode. Remaining trust assumption: the local operator and trusted launcher
  binary are inside the trusted computing base; no resistance to a hostile
  privileged host administrator is claimed.
