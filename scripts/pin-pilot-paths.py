#!/usr/bin/env python3
"""Rewrite absolute pilot paths in mpm-gateway.json to the current checkout.

The committed config is a template pinned to the original developer path.
On any other checkout (CI included) run this script after cloning, before
seeding or testing. It never falls back to production paths: the only
values rewritten are the pilot workspace, its DB, and the local audit log.
"""
import json
import pathlib
import sys

root = pathlib.Path(__file__).resolve().parent.parent
p = root / "mpm-gateway.json"
cfg = json.loads(p.read_text())
cfg["backend"]["workspace"] = str(root / "pilot-workspace")
cfg["backend"]["db_path"] = str(root / "pilot-workspace" / "src" / "db" / "mpm.db")
cfg["backend"]["pilot_root"] = str(root / "pilot-workspace")
cfg["audit"]["path"] = str(root / "pilot-workspace" / "audit" / "gateway.log")
p.write_text(json.dumps(cfg, indent=2) + "\n")
print(f"pilot config pinned to checkout: {root}")
