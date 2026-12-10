# ARCHITECTURE

```
MCP client (local tool / tunnel-client / curl)
  │  stdio  OR  Streamable HTTP on 127.0.0.1 (bearer)
  ▼
internal/gateway — 5 tools, one handler path:
  size-check → strict unmarshal → policy translate → backend call
  → size-check → audit → respond. Anything else: refused.
  │  BackendCall{tool, action, params}
  ▼
internal/backend — one sandboxed mpm-mcp child per gateway process:
  bwrap (--unshare-all, --clearenv, minimal binds) → /backend/mpm-mcp
  spoken to as an MCP client (mcp-go) over stdio. Lazy spawn, respawn on
  recorded failure (never a retry of a killed request), Close on shutdown.
  │  pinned binary + workspace, fail-closed on mismatch
  ▼
pilot-workspace/src/db/mpm.db (WAL) — synthetic fixtures only.
```

## Separation of concerns

- **Transport** (`internal/gateway`): stdio (`ServeStdio`) and HTTP
  (`NewStreamableHTTPServer` at `/mcp`) share one `*server.MCPServer` and
  one handler. No transport-specific policy anywhere.
- **Identity/auth**: stdio = local-process trust (documented, like
  mpm-mcp). HTTP = bearer token from a named env var, constant-time
  compare, 401 + `WWW-Authenticate` otherwise. No other auth exists;
  OAuth is explicitly RCN-003.
- **Capability policy** (`internal/policy`): the only place that knows the
  five operations. Pure function `ValidateAndTranslate(op, args, cfg) →
  BackendCall`. Both transports and both list/call paths enforce it.
- **Request validation**: byte cap on raw args, object shape, exact keys,
  query length, id charset, integer limits — before translation.
- **Backend adapter** (`internal/backend`): owns the child lifecycle,
  per-call timeouts, concurrency semaphore, digest pinning, fail-closed
  errors. It never interprets results beyond the response byte cap.
- **Workspace isolation** (`internal/sandbox`): argv builder + preflight
  probes. The backend sees: pinned binary (one file, ro), pilot dir at
  `/workspace`, tmpfs `/tmp`, `/usr`+`/lib*`+`/etc` ro, `/proc`, `/dev`.
  No network namespace, no `/home`, minimal env. `AssertProdInvisible`
  proves `/home/v/.mpm` absent under the exact bind set.
- **Audit** (`internal/audit`): append-only JSONL, 0600, fsync per line.
  Metadata only — no contents, queries, env, or credentials. A failed
  audit write fails the request (the log is a compliance record, unlike
  the substrate's best-effort audit).
- **Resource management**: `MaxRequestBytes` (8 KiB), `MaxResponseBytes`
  (32 KiB), query length (300), limit (≤25), backend timeout (30 s),
  concurrency (8). Breaches fail with errors, never truncations.

## Key flows

- **Serve**: validate config → doctor checks → open audit → `backend.New`
  (preflight + digest + invisibility) → serve transport until SIGTERM/INT
  → graceful shutdown (HTTP drains ≤10 s), child reaped.
- **Call**: MCP request → handler (transport labelled) → policy →
  `Backend.Call` (semaphore → session → `tools/call` with
  `{action, params}`) → marshal → cap → audit → MCP text result.
- **Failure**: backend death, garbage output, timeout, or oversize all
  surface as MCP error results; the session is marked broken and the next
  call respawns. Nothing is retried automatically.

## Deliberate non-goals

No policy language, no identity platform, no orchestration, no caching
layer, no pointer-resolution service, no public listener, no tunnel code.
The gateway is a narrow, auditable pipe — and stays one.
