# TOOL-CONTRACT

Public surface: five tools. Schemas use `additionalProperties: false`.
All limits below are enforced before anything reaches the backend.

## mpm_search_memories

- args: `query` string required (1–300 chars); `limit` integer 1–25 (default 10).
- maps to: `mpm_memory` / `query` with `{query, limit, scope:"local", projection:"summary"}`.
- returns: backend result envelope wrapped as `{success, operation, backend_tool, backend_action, result}`.

## mpm_get_memory

- args: `id` required, `^[A-Za-z0-9_-]{1,128}$` (rejects `../`, `/`, spaces, aliases).
- maps to: `mpm_memory` / `show` with `{memory_id:id, projection:"summary"}`.
- note: the legacy `memoryId` alias is deliberately **not** accepted.

## mpm_search_decisions

- args: `query` required; `limit` as above.
- maps to: `mpm_decisions` / `query` with `{query, limit}`.
- note: single-token FTS terms match reliably; multi-token phrases follow
  the backend's FTS semantics (adjacent/phrase matching may exclude).
  Tests use single tokens.

## mpm_get_decision

- args: `id` required (same charset rule).
- maps to: `mpm_decisions` / `show` with `{id}`.

## mpm_search_lessons

- args: `query` required; `limit` as above.
- maps to: `mpm_lessons` / `search` with `{query, limit, projection:"summary"}`.

## Refusal catalogue (all covered by tests)

Unknown operation · backend tool names as operations (`mpm_memory`,
`mpm_system`, …) · unknown fields (incl. `workspace`, `action`, `scope`,
`projection`, `memoryId`) · wrong types · empty query · missing required
field · bad id charset · limit 0/negative/fractional/string/over-max ·
query > 300 chars · request JSON > 8 KiB · result > 32 KiB (fail, no
truncation) · unauthenticated HTTP (401) · non-loopback listen (config
refusal) · missing bearer (serve/doctor refusal).

## Explicitly out of scope

No `full` projections, no pointer resolution (`mpm_resolve` unexposed —
spill envelopes pass through as opaque strings, never followed), no
`list` actions (search covers discovery with one consistent semantic), no
writes of any kind, no maintenance, no admin surfaces. See RCN-002 §4:
future capabilities are not smuggled in via parameters.
