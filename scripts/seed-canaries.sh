#!/bin/bash
# seed-canaries.sh — add distinguishable retrieval canaries to an existing
# pilot workspace. No production data. Reproducible: run after seed-pilot.sh.
set -euo pipefail
PROJECT="$(cd "$(dirname "$0")/.." && pwd)"
PILOT="$PROJECT/pilot-workspace"
MPM=/home/v/.mpm/current/bin/mpm
for i in 1 2 3; do
  MPM_WORKSPACE="$PILOT" HOME="$PILOT/home" MPM_SESSION_ID=gw-canary-$i \
    MPM_PROVENANCE_FRAMEWORK=mpm-gateway-canary MPM_SHARED_DB="$PILOT/shared.db" \
    $MPM memory add --json --tags pilot,canary \
    "RCN-002 CANARY-$i: unique retrieval marker GW-CANARY-$i-7f3a9c; must appear only when explicitly queried by its marker." >/dev/null 2>&1
done
echo "seeded 3 retrieval canaries (GW-CANARY-1-7f3a9c ... GW-CANARY-3-7f3a9c)"
