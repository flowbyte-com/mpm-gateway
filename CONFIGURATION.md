# CONFIGURATION

Single JSON file, strict decoding (`DisallowUnknownFields` — typos and
unknown keys are errors, not silent defaults). `serve` requires `--config`
explicitly; nothing ever falls back to the production workspace.

```jsonc
{
  "backend": {
    "binary": "/home/v/.mpm/current/bin/mpm-mcp",   // pinned file (digest-checked)
    "sha256": "9f16…216cc08",                        // pinned digest (refuse on mismatch)
    "workspace": "/home/v/projects/mpm-gateway/pilot-workspace", // must be absolute, never /home/v/.mpm
    "db_path": "…/pilot-workspace/src/db/mpm.db",    // MPM_REQUIRED_DB_PATH (backend-side gate)
    "session_id": "gw-pilot-001"                     // audit attribution for backend rows
  },
  "transports": {
    "stdio": { "enabled": true },
    "http": { "enabled": true, "listen": "127.0.0.1:0", "bearer_token_env": "MPM_GATEWAY_BEARER" }
  },
  "limits": {
    "max_query_chars": 300, "default_limit": 10, "max_limit": 25,
    "max_request_bytes": 8192, "max_response_bytes": 32768,
    "backend_timeout_ms": 30000, "max_concurrency": 8
  },
  "audit": { "path": "/home/v/projects/mpm-gateway/audit/gateway.log" },
  "isolation": { "backend": "bubblewrap" }           // only verified mechanism
}
```

## Validation rules (all fail-closed)

- Every path absolute; workspace must not be `/home/v/.mpm` or beneath it.
- At least one transport enabled. `http.listen` must be loopback
  (`127.x` or `::1`, host:port form) — anything else refused.
  HTTP requires `bearer_token_env` naming a variable that is set at
  `serve`/`doctor` time (the value is never read into config or logs).
- `isolation.backend` must be `"bubblewrap"`.
- Ranges: limits as in the schema above (max_limit ≤ 50, timeout ≤ 110 s
  to stay inside the 120 s tunnel budget, concurrency ≤ 32).

## Operator commands

- `version --config P` — gateway build identity + live-vs-pinned backend digest.
- `doctor --config P` — CHECK lines (PASS/WARN/FAIL) with remediation;
  exit 1 on any FAIL. WARN only for a not-yet-created pilot DB.
- `tools --config P` — the five operations with backend mappings.
- `serve --config P --transport stdio|http` — run. Requires explicit
  `--config`; refuses to start on any failed gate.
