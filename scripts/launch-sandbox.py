#!/usr/bin/env python3
"""Trusted local launcher for mpm-gateway (RCN-002R4 + RCN-003B1-O).

Establishes ONE outer bubblewrap boundary around the gateway and its backend.
Both executables are copied into sealed memfds whose bytes are verified BEFORE
the boundary is entered. Credential variables are dropped in the trusted
launcher; confined processes receive only the explicit allowlist below.

Usage:
  launch-sandbox.py --manifest <operator-controlled.json> --config <gateway.json>
"""
import argparse, ctypes, hashlib, json, os, secrets, subprocess, sys

F_ADD_SEALS = 1033
F_SEAL_SEAL = 0x0001
F_SEAL_WRITE = 0x0008
F_SEAL_GROW = 0x0004
F_SEAL_SHRINK = 0x0002
SEALS = F_SEAL_SEAL | F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK
libc = ctypes.CDLL("libc.so.6", use_errno=True)

# Never let operator or tunnel credentials cross into the confined boundary.
CREDENTIAL_KEYS = (
    "OPENAI_API_KEY", "OPENAI_TUNNEL_API_KEY", "CHATGPT_TUNNEL_API_KEY",
    "CONTROL_PLANE_API_KEY", "OPENAI_ADMIN_KEY", "MINIMAX_API_KEY",
    "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY",
)

LIVE_ROOT = "/home/v/.mpm"


def sealed_memfd(data: bytes, label: str):
    fd = os.memfd_create(label, 0x0002)
    os.write(fd, data)
    os.lseek(fd, 0, os.SEEK_SET)
    if libc.fcntl(fd, F_ADD_SEALS, SEALS) != 0:
        raise OSError(ctypes.get_errno(), "F_ADD_SEALS failed")
    return fd


def digest(data): return hashlib.sha256(data).hexdigest()


def gateway_build_class(path):
    out = subprocess.check_output([path, "version"], text=True,
                                  stderr=subprocess.DEVNULL)
    for line in out.splitlines():
        if line.startswith("build_class:"):
            return line.split(":", 1)[1].strip()
    return "unknown"


def verified_bytes(path, expected, label):
    st = os.lstat(path)
    if not os.path.isfile(path) or os.path.islink(path):
        raise SystemExit(f"{label}: must be a regular non-symlink file: {path}")
    data = open(path, "rb").read()
    if digest(data) != expected:
        raise SystemExit(f"{label}: digest mismatch (expected {expected}, found {digest(data)})")
    return data


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--config", required=True)
    args = ap.parse_args()
    for k in list(os.environ):
        if k in CREDENTIAL_KEYS:
            os.environ.pop(k, None)

    man = json.load(open(args.manifest))
    cfg = json.load(open(args.config))
    mode = cfg.get("mode", "synthetic_pilot")
    if mode not in ("synthetic_pilot", "authorised_live"):
        raise SystemExit("mode must be synthetic_pilot or authorised_live")
    root = os.path.realpath(man["pilot_root"])
    if not os.path.isdir(root):
        raise SystemExit("pilot_root is not a directory")
    if mode == "synthetic_pilot":
        # Synthetic mode derives its disposable root from the trusted manifest;
        # only the live-root restriction is reserved for authorised-live mode.
        if root == LIVE_ROOT or os.path.commonpath([root, LIVE_ROOT]) == LIVE_ROOT:
            raise SystemExit("synthetic mode cannot use the live workspace")
    else:
        override = os.environ.get("MPM_GATEWAY_TEST_LIVE_ROOT")
        expected_root = LIVE_ROOT
        if override:
            # A fixture override is honoured only when the pinned gateway
            # binary is itself a managedtest build. The ordinary release
            # binary cannot be redirected by a leaked environment variable.
            if gateway_build_class(man["gateway_binary"]) != "managedtest":
                raise SystemExit("live-root override requires a managedtest gateway binary")
            expected_root = os.path.realpath(override)
        if root != expected_root:
            raise SystemExit("pilot_root invalid for selected mode")
    for key, want in [("workspace", root), ("pilot_root", root),
                      ("db_path", os.path.join(root, "src/db/mpm.db"))]:
        if cfg["backend"].get(key) != want:
            raise SystemExit(f"config backend.{key} differs from manifest authority")
    audit = os.path.realpath(cfg["audit"]["path"])
    if mode == "authorised_live":
        audit_root = os.path.realpath(cfg["audit"].get("root", ""))
        if not audit_root or os.path.commonpath([audit_root, audit]) != audit_root:
            raise SystemExit("live-mode audit.path outside audit.root")
        if os.path.commonpath([root, audit]) == root:
            raise SystemExit("live-mode audit.path inside institutional data directory")
    elif os.path.commonpath([root, audit]) != root:
        raise SystemExit("audit.path outside manifest pilot_root")
    if cfg["transports"]["http"]["enabled"]:
        raise SystemExit("HTTP transport deferred to RCN-003; refusing to launch")
    if cfg["transports"]["stdio"]["enabled"] is not True:
        raise SystemExit("stdio transport must be enabled")

    gw_fd = sealed_memfd(verified_bytes(man["gateway_binary"], man["gateway_sha256"], "gateway"), "gw-binary")
    be_fd = sealed_memfd(verified_bytes(man["backend_binary"], man["backend_sha256"], "backend"), "backend-binary")
    sandbox_cfg = json.loads(json.dumps(cfg))
    sandbox_cfg["backend"]["workspace"] = "/pilot"
    sandbox_cfg["backend"]["pilot_root"] = "/pilot"
    sandbox_cfg["backend"]["db_path"] = "/pilot/src/db/mpm.db"
    # Confined workers never see tunnel credentials or service metadata.
    sandbox_cfg["tunnel"] = {}
    sandbox_cfg.pop("managed", None)
    if mode == "synthetic_pilot":
        sandbox_cfg["audit"]["path"] = "/pilot/audit/gateway.log"
    else:
        sandbox_cfg["audit"]["path"] = "/audit/gateway.log"
        sandbox_cfg["audit"]["root"] = "/audit"
    cfg_fd = sealed_memfd(json.dumps(sandbox_cfg).encode(), "gw-config")

    fault_mode = os.environ.get("MPM_GATEWAY_TEST_AUDIT_FAULT", "")
    worker_token = secrets.token_hex(32)
    host_ns = {}
    for kind in ("mnt", "net", "user"):
        host_ns[kind] = os.readlink(f"/proc/self/ns/{kind}")
    proof = json.dumps({"token": worker_token, "host_ns": host_ns})
    proof_fd = sealed_memfd(proof.encode(), "gw-boundary-proof")
    for fd in (gw_fd, be_fd, cfg_fd, proof_fd):
        os.set_inheritable(fd, True)

    argv = [
        "/usr/bin/bwrap",
        "--unshare-all", "--die-with-parent", "--clearenv",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind", "/lib64", "/lib64",
        "--ro-bind", "/etc", "/etc",
        "--file", str(gw_fd), "/gateway",
        "--chmod", "0555", "/gateway",
        "--file", str(be_fd), "/backend",
        "--chmod", "0555", "/backend",
        "--ro-bind-data", str(cfg_fd), "/gateway-config.json",
        "--ro-bind-data", str(proof_fd), "/gateway-boundary-proof",
    ]
    if mode == "synthetic_pilot":
        argv += ["--bind", root, "/pilot"]
    else:
        # Authoritative live mode: expose only the exact database, its SQLite
        # sidecars, the locking directory and narrowly determined read-only
        # assets actually opened by allowlisted operations.
        argv += ["--tmpfs", "/pilot", "--dir", "/pilot/src", "--dir", "/pilot/src/db"]
        db = os.path.join(root, "src", "db", "mpm.db")
        def require_no_symlink(host, label, required=False):
            if os.path.islink(host):
                raise SystemExit(f"{label}: symlink sources are refused: {host}")
            if required and not os.path.isfile(host):
                raise SystemExit(f"{label}: required regular file missing: {host}")

        for host, dest, needed in (
            (db, "/pilot/src/db/mpm.db", True),
            (db + "-wal", "/pilot/src/db/mpm.db-wal", False),
            (db + "-shm", "/pilot/src/db/mpm.db-shm", False),
        ):
            if os.path.lexists(host):
                require_no_symlink(host, "database", needed)
                argv += ["--bind", host, dest]
            elif needed:
                raise SystemExit("database: required regular file missing")
        for asset in ("mpm_config.json", "toxicphrases.txt"):
            host = os.path.join(root, asset)
            if os.path.lexists(host):
                require_no_symlink(host, "asset")
                argv += ["--ro-bind", host, "/pilot/" + asset]
        require_no_symlink(audit, "audit log", True)
        argv += ["--dir", "/audit", "--bind", audit, "/audit/gateway.log"]
    argv += [
        "--chdir", "/pilot",
        "--tmpfs", "/tmp", "--proc", "/proc", "--dev", "/dev",
        "--setenv", "MPM_GATEWAY_WORKER_TOKEN", worker_token,
        "--setenv", "MPM_GATEWAY_TEST_AUDIT_FAULT", fault_mode,
        "--setenv", "MPM_GATEWAY_BOUNDARY_PROOF", "/gateway-boundary-proof",
        "--setenv", "MPM_GATEWAY_BACKEND", "/backend",
        "--setenv", "HOME", "/pilot",
        "--setenv", "TMPDIR", "/tmp",
        "/gateway", "serve", "--config", "/gateway-config.json", "--transport", "stdio",
    ]
    os.execv("/usr/bin/bwrap", argv)


if __name__ == "__main__":
    main()
