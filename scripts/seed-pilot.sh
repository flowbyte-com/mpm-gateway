#!/bin/bash
# seed-pilot.sh — build the disposable synthetic pilot workspace.
#
# Runs the pinned mpm binary with MPM_WORKSPACE pointed at the pilot,
# inside a bubblewrap sandbox that hides the production workspace.
# No production data is read or copied. Idempotent: wipes generated
# state (keeping the checked-in config + README) and reseeds.
set -euo pipefail

PROJECT="$(cd "$(dirname "$0")/.." && pwd)"
PILOT="$PROJECT/pilot-workspace"
MPM_BIN="/home/v/.mpm/current/bin/mpm"

if [ ! -x "$MPM_BIN" ]; then
  echo "seed: pinned mpm binary not executable: $MPM_BIN" >&2
  exit 1
fi

find "$PILOT" -mindepth 1 -maxdepth 1 ! -name 'mpm_config.json' ! -name 'README.md' -exec rm -rf {} +
mkdir -p "$PILOT/home"

bwrap \
  --unshare-all --die-with-parent --clearenv \
  --ro-bind /usr /usr --ro-bind /lib /lib --ro-bind /lib64 /lib64 --ro-bind /etc /etc \
  --ro-bind "$MPM_BIN" /bin/mpm-seed \
  --bind "$PILOT" /workspace \
  --tmpfs /tmp --proc /proc --dev /dev \
  --setenv MPM_WORKSPACE /workspace \
  --setenv HOME /workspace/home \
  --setenv TMPDIR /tmp \
  --setenv MPM_PROVENANCE_FRAMEWORK mpm-gateway-seed \
  --setenv MPM_SESSION_ID gw-seed-001 \
  /usr/bin/bash -c '
set -euo pipefail
cd /workspace
SEED=/bin/mpm-seed

mem()  { $SEED memory add --json --tags "$2" "$1" 2>/dev/null | python3 -c "import json,sys; print(json.load(sys.stdin)[\"id\"])"; }
dec()  { $SEED decision add context="$1" choice="$2" rationale="$3" --json 2>/dev/null | python3 -c "import json,sys; print(json.load(sys.stdin)[\"id\"])"; }
les()  { $SEED lesson add "$1" --type "$2" --tags "$3" --json 2>/dev/null | python3 -c "import json,sys; print(json.load(sys.stdin)[\"id\"])"; }

{
echo "mem_alpha=$(mem "RCN-002 pilot fixture alpha: the gateway speaks to a sandboxed backend over stdio." "pilot,gateway")"
echo "mem_bravo=$(mem "RCN-002 pilot fixture bravo: retrieval is lexical FTS while embeddings stay disabled." "pilot,retrieval")"
echo "mem_charlie=$(mem "RCN-002 pilot fixture charlie: the production workspace must never be touched by the gateway." "pilot,boundary")"
echo "mem_delta=$(mem "RCN-002 pilot fixture delta: decisions are immutable records; supersede rather than edit." "pilot,decisions")"
echo "mem_echo=$(mem "RCN-002 pilot fixture echo: lessons arrive trusted, so creation stays operator-only." "pilot,lessons")"
M6=$(mem "RCN-002 pilot fixture foxtrot: retired note, soft-deleted before any retrieval test." "pilot,retired")
$SEED memory delete "$M6" >/dev/null 2>&1
echo "mem_deleted=$M6"

echo "dec_isolation=$(dec "RCN-002 gateway needs OS-level containment" "Use bubblewrap for backend isolation" "Verified mechanism, no root, fail-closed probes")"
echo "dec_pinning=$(dec "RCN-002 supply-chain safety" "Pin backend binary by SHA-256 digest" "Refuse to run on mismatch")"
echo "dec_surface=$(dec "RCN-002 capability surface" "Expose five read operations only" "Default-deny, explicit allowlist")"
echo "dec_logical=$(dec "RCN-002 read semantics" "Logical read scope on an isolated copy" "Physical read-only breaks boot, spill and WAL")"

echo "les_strict=$(les "RCN-002 pilot lesson: validate unknown fields strictly; silent drops hide bugs." "practice" "pilot,validation")"
echo "les_pin=$(les "RCN-002 pilot lesson: pin dependency versions; latest drifts break wire compatibility." "practice" "pilot,deps")"
echo "les_audit=$(les "RCN-002 pilot lesson: audit logs must never contain contents or credentials." "warning" "pilot,audit")"
echo "les_failclosed=$(les "RCN-002 pilot lesson: fail closed when the isolation boundary is unavailable." "warning" "pilot,isolation")"
echo "les_lexical=$(les "RCN-002 pilot lesson: deterministic lexical retrieval beats external embeddings for fixtures." "insight" "pilot,retrieval")"
} | tee /workspace/.fixtures.env
echo "seed complete: $(grep -c . /workspace/.fixtures.env) fixture ids recorded"
'
echo "seed done"
