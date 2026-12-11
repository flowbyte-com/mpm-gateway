#!/usr/bin/env python3
"""Prove the single outer boundary: both PIDs confined, no secrets, no prod."""
import json, os, subprocess, sys
sys.path.insert(0, "/home/v/incident-evidence/rcn-002/remediation-r2")
from mcplib import StdioClient

EV = "/home/v/incident-evidence/rcn-002/remediation-r2"
os.makedirs(EV, exist_ok=True)
root = "/home/v/projects/mpm-gateway/pilot-workspace"
launch = ["python3", "/home/v/projects/mpm-gateway/scripts/launch-sandbox.py",
          "--manifest", root + "/launch-manifest.json",
          "--config", "/home/v/projects/mpm-gateway/mpm-gateway.json"]
c = StdioClient(launch, env={**os.environ, "RCN002_OUTER_CANARY": "sensitive-canary-9f3a"})
kind, init = c.initialize(timeout=15)
kind2, tools = c.read_response(c.send("tools/list", {}), timeout=15)
rid = c.send("tools/call", {"name": "mpm_search_memories", "arguments": {"query": "alpha"}})
kind3, call = c.read_response(rid, timeout=30)

tree = subprocess.run(["ps", "-eo", "pid,ppid,args"], capture_output=True, text=True).stdout
procs = [l for l in tree.splitlines() if "/gateway" in l or "/backend" in l]
ns, envs = {}, {}
for l in procs:
    pid = l.split()[0]
    for f in ("mnt", "net", "user"):
        ns.setdefault(f, {})[pid] = subprocess.run(
            ["readlink", f"/proc/{pid}/ns/{f}"], capture_output=True, text=True).stdout.strip()
    try:
        envs[pid] = open(f"/proc/{pid}/environ", "rb").read().decode("utf8", "replace")
    except Exception as e:
        envs[pid] = f"ERR {e}"

res = {
    "init_kind": kind,
    "tool_count": len(tools.get("result", {}).get("tools", [])),
    "call_iserror": call.get("result", {}).get("isError"),
    "procs": procs,
    "ns": ns,
    "canary_visible": {p: "RCN002_OUTER_CANARY" in e for p, e in envs.items()},
    "cred_names_visible": {p: [k for k in ("OPENAI_API_KEY", "CHATGPT_TUNNEL_API_KEY", "MINIMAX_API_KEY") if k in e] for p, e in envs.items()},
}
c.close(graceful=True)
json.dump(res, open(EV + "/outer-boundary.json", "w"), indent=2)
print(json.dumps(res, indent=2))
