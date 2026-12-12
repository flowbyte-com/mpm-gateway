# TOOL-CONTRACT

The public surface is an **exact allowlist**. Nothing else is registered:
`tools/list` cannot leak the backend inventory, and `tools/call` of anything
outside the allowlist fails at the MCP layer before any backend call.
Every schema uses `additionalProperties: false`; all limits are enforced
before anything reaches the backend. `[ACCEPTED mechanism]`

 > **Status legend.** `[ACCEPTED]` = present at the RCN-002 baseline
> `fd611b3`. [IMPLEMENTED — RCN-003B1-O] = delivered in this change per
> RCN-003 §07 and the B1 handoff; the `omega_*` operations below are now
> callable through the launcher-mediated stdio transport.
>
> All operations execute under the fixed institutional identity
> `omega` / `cpj-f2fe1ca0fc4475d6` / `omega`. Caller input cannot select,
> override or impersonate an identity; tunnel IDs, session IDs, `_meta`
> fields and model-supplied identifiers are correlation only, never authority.

## Accepted surface — five logical-read operations `[ACCEPTED]`

### `mpm_search_memories`
- args: `query` string required (1–300 chars at the pilot limit); `limit`
  integer 1–25 (default 10).
- maps to: `mpm_memory` / `query` with
  `{query, limit, scope:"local", projection:"summary"}`.

### `mpm_get_memory`
- args: `id` required, `^[A-Za-z0-9_-]{1,128}$` (rejects `../`, `/`, spaces,
  aliases).
- maps to: `mpm_memory` / `show` with `{memory_id:id, projection:"summary"}`.
- the legacy `memoryId` alias is deliberately **not** accepted.

### `mpm_search_decisions`
- args: `query` required; `limit` as above.
- maps to: `mpm_decisions` / `query` with `{query, limit}`.
- single-token FTS terms match reliably; multi-token phrases follow backend
  FTS semantics (adjacent/phrase matching may exclude).

### `mpm_get_decision`
- args: `id` required (same charset rule).
- maps to: `mpm_decisions` / `show` with `{id}`.

### `mpm_search_lessons`
- args: `query` required; `limit` as above.
- maps to: `mpm_lessons` / `search` with `{query, limit, projection:"summary"}`.

**Result envelope** (all successful operations):
`{success, operation, backend_tool, backend_action, result}`. Errors are MCP
error results with a bounded generic message; raw backend text never reaches
the caller or the audit log.

## Expanded read allowlist — RCN-003B1 target [IMPLEMENTED — RCN-003B1-O]

Reads cover the **complete selected institutional store** under the exact
allowlist — not unrestricted database/file access and not project-scoped
enforcement (there is no project ACL; conversational project context is a
relevance/navigation hint only). Operations are named `omega_*`; each maps
to one explicit `(tool, action, params)` backend call with strict schemas.
Tool annotations are descriptive metadata, not authority.

| Operation | Backend facility | Constraint |
|---|---|---|
| `omega_get_context` | `mpm_context read_wake_context` (compact), `read_directives`, `recent_activity`, bounded `contextual_*` | No full projections; no secret directives; use non-marking reads (peek, not consume) |
| `omega_search_memories` / `omega_get_memory` | `mpm_memory query/show` | Summary only; no `save/patch/promote/challenge/commit_milestone` |
| `omega_search_decisions` / `omega_get_decision` | `mpm_decisions query/list/show` | `list` preferred for status; no mutations |
| `omega_list_theories` / `omega_get_theory` | `mpm_theories list/show/query` | Pending/resolved filtering; no `propose/resolve` |
| `omega_search_lessons` / `omega_get_lesson` | `mpm_lessons search/list/show` | Trusted lessons only |
| `omega_list_lesson_proposals` | narrow pending-proposal read (ADAPTATION) | If required; no `propose/promote` |
| `omega_list_evidence` | `mpm_evidence list` | Requires `artifact_id` **and** `artifact_type`; no global listing; no `add` |
| `omega_search_references` / `omega_get_reference` | `mpm_references search/read/list` | Read source document, not just the search summary; no `add/import` |
| `omega_list_work` / `omega_get_work` | `mpm_work list/show/history` | No `create/update/complete/note/archive` |
| `omega_assignment_inbox` / `omega_assignment_show` | `mpm_assignment inbox/show/history/tree/lineage` | Read-only; no delivery/claim/complete/handoff |
| `omega_handoff_list` / `omega_handoff_read` | `mpm_handoff list/read` | `mark_read` must be false; no `write/shred` |
| `omega_pigeonhole_check` / `omega_pigeonhole_read` / `omega_pigeonhole_history` / `omega_pigeonhole_sent` / `omega_pigeonhole_conversation` | `mpm_pigeonhole` query verbs | Non-destructive check; `read` records first read only; bounded pagination |
| `omega_skills_list` / `omega_skills_read` / `omega_skills_verify` / `omega_skills_files` / `omega_skills_read_file` | `mpm_skills` read verbs | Bounded package reads; no execution |
| `omega_resolve_pointer` | `mpm_resolve` / `show` | Whitelist `mpm://memory\|work\|lesson\|theory\|blob`; decision IDs via `mpm_decisions show`; no arbitrary URLs/paths |

**Backend invariant:** `MPM_EXPOSE_ALL_TOOLS=1` must be present on the
approved backend for the expanded read surface. It is set in the accepted
child environment; `mpm gateway doctor` and acceptance must verify it
explicitly and fail closed when absent. `[ACCEPTED env]` /
`[IMPLEMENTED — doctor verifies]`

**Readiness:** an end-to-end authorised read through the MCP surface is
required before MCP readiness is reported; liveness (`/healthz`) alone is
insufficient. [IMPLEMENTED — RCN-003B1-O]

## Narrow write operations — deferred, not B1 `[DEFERRED / implemented]`

`omega_pigeonhole_send`, `omega_pigeonhole_reply`, `omega_pigeonhole_ack`,
`omega_skills_save` are specified for a later slice with fixed Omega sender
or author, recipient/address checks, idempotency keys and audit categories
`correspondence_sent` / `correspondence_acknowledged` / `skill_authored`.
They are **not part of the RCN-003B1 implementation** and are not callable
at head `fd611b3`. Do not treat them as available.

## Refusal catalogue `[ACCEPTED]`

Unknown operation · backend tool names as operations (`mpm_memory`,
`mpm_system`, …) · unknown fields (including `workspace`, `action`, `scope`,
`projection`, `memoryId`) · wrong types · empty query · missing required
field · bad ID charset · `limit` 0/negative/fractional/string/over-max ·
query over the configured maximum · request JSON over the byte cap · result
over the response byte cap (fail, no truncation) · any direct `serve`
invocation without launcher proof · any HTTP transport · cancellation before
completion · missing or failed audit write.

## Enforcement invariants

- Request path: bounded frame → strict unmarshal → query-length check →
  policy translate → backend call (deadline from admission, concurrency
  semaphore) → response size check → audit → response. A failed audit write
  refuses the request; no result is delivered without it. `[ACCEPTED]`
- Backend failures, garbage output, timeouts and death mid-call surface as
  errors; a respawn serves only the **next** caller-driven request and never
  replays a killed call. `[ACCEPTED]`
- Audit is metadata-only: request ID, transport label, operation, backend
  tool/action, outcome, timing, byte counts and an allowlisted error category.
  The audit row has **no caller identity field**; Omega's identity is fixed in
  trusted launch configuration and the gateway refuses caller-supplied
  attribution parameters. No credentials, queries, message bodies, skill
  contents, retrieved knowledge, raw errors or claimed individual callers.
  `[PRECISION — RCN-003B1-I]`
- "Reads" are logical, not physically read-only: incidental retrieval
  telemetry, access metadata and gateway audit are written by design,
  disclosed and excluded from knowledge-preservation digests. `[ACCEPTED]`
- Fail-closed on config, mode, digest, workspace or DB identity mismatch;
  no secondary authoritative store or replica. `[ACCEPTED synthetic]` /
  [IMPLEMENTED — live mode tested with disposable fixtures only]

## Explicitly out of scope

No `full` projections, no arbitrary pointer following (`mpm_resolve` is
unexposed at head; spill envelopes pass through as opaque strings), no
generic `mpm call` or backend passthrough, no `mpm_system` administration,
no arbitrary SQL/shell/filesystem access or credential reads, no knowledge
writes, no assignment or lease transitions, no decision/theory/lesson
mutation, no skill activation/execution, no remote identity selection, no
project ACL, and no native HTTP transport in the confined gateway. See RCN-003
§07/§08/§17: future capabilities are not smuggled in via parameters, and
implementation acceptance grants no live connectivity.
