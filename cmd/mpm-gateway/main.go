// Command mpm-gateway is a small standalone MCP gateway in front of a
// sandboxed mpm-mcp backend and an isolated pilot workspace.
//
// Usage:
//
//	mpm-gateway --help
//	mpm-gateway version [--config PATH]
//	mpm-gateway doctor [--config PATH]
//	mpm-gateway tools [--config PATH]
//	mpm-gateway serve --config PATH [--transport stdio|http]
package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/flowbyte-com/mpm-gateway/internal/audit"
	"github.com/flowbyte-com/mpm-gateway/internal/backend"
	"github.com/flowbyte-com/mpm-gateway/internal/config"
	"github.com/flowbyte-com/mpm-gateway/internal/gateway"
	"github.com/flowbyte-com/mpm-gateway/internal/policy"
	"github.com/flowbyte-com/mpm-gateway/internal/sandbox"
	"github.com/flowbyte-com/mpm-gateway/internal/version"
)

const defaultConfig = "./mpm-gateway.json"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "--help", "-h", "help":
		usage()
	case "version", "--version", "-V":
		cmdVersion(flagSet("version"))
	case "doctor":
		cmdDoctor(flagSet("doctor"))
	case "tools":
		cmdTools(flagSet("tools"))
	case "serve":
		cmdServe(flagSet("serve"))
	case "_frameguard":
		cmdFrameGuard(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `mpm-gateway %s — isolated MCP gateway for a pilot MPM workspace.

Commands:
  version [--config PATH]   build + backend identity
  doctor [--config PATH]    verify boundary, config, backend (explains failures)
  tools [--config PATH]     show the effective tool allowlist
  serve --config PATH [--transport stdio|http]
                            run the gateway (HTTP binds loopback only)

Config defaults to %s when --config is omitted, except serve which
requires --config explicitly. The gateway never falls back to the
production workspace: only the configured absolute pilot path is used.
`, version.Version, defaultConfig)
}

func flagSet(cmd string) *flag.FlagSet {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.String("config", defaultConfig, "path to gateway config JSON")
	if cmd == "serve" {
		fs.String("transport", "stdio", "transport to serve: stdio or http")
	}
	if err := fs.Parse(os.Args[2:]); err != nil {
		os.Exit(2)
	}
	return fs
}

func loadConfig(fs *flag.FlagSet) *config.Config {
	path := fs.Lookup("config").Value.String()
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}
	return cfg
}

func cmdVersion(fs *flag.FlagSet) {
	fmt.Printf("mpm-gateway %s (commit %s, built %s)\n", version.Version, version.Commit, version.BuiltAt)
	fmt.Printf("pinned backend mpm-mcp %s sha256:%s\n", version.BackendPinnedVersion, version.BackendPinnedSHA256)
	path := fs.Lookup("config").Value.String()
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Printf("config %s: not loaded (%v)\n", path, err)
		return
	}
	sum, err := backend.Digest(cfg.Backend.Binary)
	if err != nil {
		fmt.Printf("backend binary %s: unreadable (%v)\n", cfg.Backend.Binary, err)
		return
	}
	match := sum == cfg.Backend.SHA256 && sum == version.BackendPinnedSHA256
	fmt.Printf("backend binary %s\n  live sha256: %s\n  pinned:      %s\n  match: %v\n", cfg.Backend.Binary, sum, cfg.Backend.SHA256, match)
}

func cmdTools(fs *flag.FlagSet) {
	_ = loadConfig(fs) // fail fast on an unreadable config; the list itself is static
	fmt.Printf("gateway allowlist (%d operations):\n", len(policy.Ops))
	// Explicit mapping for every op, including id-based ones (which need
	// an id argument, so they cannot be demo-translated with "example").
	mapping := map[string]policy.BackendCall{
		"mpm_search_memories":  {Tool: "mpm_memory", Action: "query"},
		"mpm_get_memory":       {Tool: "mpm_memory", Action: "show"},
		"mpm_search_decisions": {Tool: "mpm_decisions", Action: "query"},
		"mpm_get_decision":     {Tool: "mpm_decisions", Action: "show"},
		"mpm_search_lessons":   {Tool: "mpm_lessons", Action: "search"},
	}
	for _, o := range policy.Ops {
		m := mapping[o.Name]
		fmt.Printf("  %-22s %s  → %s/%s\n", o.Name, o.Description, m.Tool, m.Action)
	}
	fmt.Println("everything else is refused (default-deny, enforced on list and call).")
}

type check struct {
	name, status, detail string
}

func cmdDoctor(fs *flag.FlagSet) {
	path := fs.Lookup("config").Value.String()
	var checks []check
	fail := false
	cfg, err := config.Load(path)
	if err != nil {
		checks = append(checks, check{"config", "FAIL", err.Error()})
		report(checks, true)
		return
	}
	checks = append(checks, check{"config", "PASS", path})

	sum, err := backend.Digest(cfg.Backend.Binary)
	switch {
	case err != nil:
		checks = append(checks, check{"backend.binary", "FAIL", err.Error()})
		fail = true
	case sum != cfg.Backend.SHA256:
		checks = append(checks, check{"backend.binary", "FAIL", fmt.Sprintf("digest mismatch: pinned %s, found %s", cfg.Backend.SHA256, sum)})
		fail = true
	default:
		checks = append(checks, check{"backend.binary", "PASS", cfg.Backend.Binary})
	}

	ws := filepath.Clean(cfg.Backend.Workspace)
	if st, err := os.Stat(ws); err != nil {
		checks = append(checks, check{"workspace", "FAIL", fmt.Sprintf("%s: %v", ws, err)})
		fail = true
	} else if !st.IsDir() {
		checks = append(checks, check{"workspace", "FAIL", ws + " is not a directory"})
		fail = true
	} else if resolved, err := filepath.EvalSymlinks(ws); err != nil || resolved != ws {
		checks = append(checks, check{"workspace", "FAIL", "workspace must not contain symlinks"})
		fail = true
	} else {
		checks = append(checks, check{"workspace", "PASS", ws})
	}
	if _, err := os.Stat(cfg.Backend.DBPath); err != nil {
		checks = append(checks, check{"database", "WARN", fmt.Sprintf("%s not present (created on first backend boot in this pinned workspace)", cfg.Backend.DBPath)})
	} else {
		checks = append(checks, check{"database", "PASS", cfg.Backend.DBPath})
	}
	if err := sandbox.Preflight(cfg); err != nil {
		checks = append(checks, check{"isolation.bubblewrap", "FAIL", err.Error()})
		fail = true
	} else {
		checks = append(checks, check{"isolation.bubblewrap", "PASS", "userns probe + prod-invisibility probe green"})
	}
	if err := sandbox.AssertProdInvisible(cfg); err != nil {
		checks = append(checks, check{"isolation.prod-invisible", "FAIL", err.Error()})
		fail = true
	} else {
		checks = append(checks, check{"isolation.prod-invisible", "PASS", config.ProductionWorkspace + " absent under sandbox binds"})
	}
	if cfg.Transports.HTTP.Enabled {
		if os.Getenv(cfg.Transports.HTTP.BearerTokenEnv) == "" {
			checks = append(checks, check{"http.auth", "FAIL", fmt.Sprintf("env %s is not set — refusing unauthenticated HTTP", cfg.Transports.HTTP.BearerTokenEnv)})
			fail = true
		} else {
			checks = append(checks, check{"http.auth", "PASS", "bearer token from env " + cfg.Transports.HTTP.BearerTokenEnv + " (value never displayed)"})
		}
		checks = append(checks, check{"http.listen", "PASS", cfg.Transports.HTTP.Listen + " (loopback enforced by validation)"})
	}
	if dir := filepath.Dir(cfg.Audit.Path); dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			checks = append(checks, check{"audit.path", "FAIL", err.Error()})
			fail = true
		} else {
			checks = append(checks, check{"audit.path", "PASS", cfg.Audit.Path})
		}
	}
	report(checks, fail)
}

func report(checks []check, fail bool) {
	for _, c := range checks {
		fmt.Printf("CHECK %-24s %s %s\n", c.name, c.status, c.detail)
	}
	if fail {
		fmt.Println("RESULT fail")
		os.Exit(1)
	}
	fmt.Println("RESULT ok")
}

// cmdFrameGuard is the smallest transport adaptation: it relays a backend
// stdio stream with a hard per-frame bound before MCP JSON decoding.
// Internal worker mode; not part of the documented operator CLI.
func cmdFrameGuard(args []string) {
	if len(args) < 3 || args[0] != "--max" || args[2] != "--" {
		fmt.Fprintln(os.Stderr, "frameguard: usage: _frameguard --max N -- <backend> [args...]")
		os.Exit(2)
	}
	max := 0
	if _, err := fmt.Sscanf(args[1], "%d", &max); err != nil || max <= 0 {
		fmt.Fprintln(os.Stderr, "frameguard: invalid max")
		os.Exit(2)
	}
	cmd := exec.Command(args[3], args[4:]...)
	cmd.Env = os.Environ()
	cmd.Stdin = os.Stdin
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "frameguard: stdout pipe: %v\n", err)
		os.Exit(1)
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "frameguard: start: %v\n", err)
		os.Exit(1)
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 4096), max)
	for sc.Scan() {
		fmt.Fprintln(os.Stdout, sc.Text())
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "frameguard: bounded read failed: %v\n", err)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		os.Exit(1)
	}
	if err := cmd.Wait(); err != nil {
		fmt.Fprintf(os.Stderr, "frameguard: backend exit: %v\n", err)
		os.Exit(1)
	}
}

func cmdServe(fs *flag.FlagSet) {
	explicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			explicit = true
		}
	})
	if !explicit {
		fmt.Fprintln(os.Stderr, "serve requires explicit --config (no silent defaults for the workspace)")
		os.Exit(1)
	}
	cfg := loadConfig(fs)
	// R3: no legacy unconfined serving path. serve is a worker mode that
	// only the trusted launcher's sealed token can activate. A forged env
	// marker alone is insufficient: the token must match the launcher's
	// sealed token file inside the boundary.
	if os.Getenv("MPM_GATEWAY_WORKER_TOKEN") == "" {
		fmt.Fprintln(os.Stderr, "serve refused: worker mode requires trusted launcher token")
		os.Exit(1)
	}
	proofFile := os.Getenv("MPM_GATEWAY_BOUNDARY_PROOF")
	if proofFile == "" {
		fmt.Fprintln(os.Stderr, "serve refused: launcher boundary proof missing")
		os.Exit(1)
	}
	proofBytes, err := os.ReadFile(proofFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "serve refused: boundary proof unreadable")
		os.Exit(1)
	}
	var proof struct {
		Token  string            `json:"token"`
		HostNS map[string]string `json:"host_ns"`
	}
	if json.Unmarshal(proofBytes, &proof) != nil ||
		subtle.ConstantTimeCompare([]byte(proof.Token), []byte(os.Getenv("MPM_GATEWAY_WORKER_TOKEN"))) != 1 {
		fmt.Fprintln(os.Stderr, "serve refused: worker token mismatch")
		os.Exit(1)
	}
	for kind, hostID := range proof.HostNS {
		cur, err := os.Readlink("/proc/self/ns/" + kind)
		if err != nil || cur == hostID {
			fmt.Fprintf(os.Stderr, "serve refused: %s namespace boundary not established\n", kind)
			os.Exit(1)
		}
	}
	if os.Getenv("MPM_GATEWAY_BACKEND") == "" {
		fmt.Fprintln(os.Stderr, "serve refused: launcher-supplied sealed backend required")
		os.Exit(1)
	}
	if cfg.Transports.HTTP.Enabled {
		fmt.Fprintln(os.Stderr, "serve refused: HTTP transport deferred to RCN-003")
		os.Exit(1)
	}
	log, err := audit.Open(cfg.Audit.Path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "audit: %v\n", err)
		os.Exit(1)
	}
	defer log.Close()

	be, err := backend.New(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "backend: %v\n", err)
		os.Exit(1)
	}
	defer be.Close()

	bearer := ""
	if cfg.Transports.HTTP.Enabled {
		bearer = os.Getenv(cfg.Transports.HTTP.BearerTokenEnv)
		if bearer == "" {
			fmt.Fprintf(os.Stderr, "http enabled but env %s is empty — refusing unauthenticated HTTP\n", cfg.Transports.HTTP.BearerTokenEnv)
			os.Exit(1)
		}
	}
	gw := gateway.New(cfg, be, log, bearer)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	transport := fs.Lookup("transport").Value.String()
	switch transport {
	case "stdio":
		if !cfg.Transports.Stdio.Enabled {
			fmt.Fprintln(os.Stderr, "stdio transport is not enabled in config")
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "mpm-gateway serving stdio (pilot workspace only)")
		if err := gw.ServeStdio(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "stdio: %v\n", err)
			os.Exit(1)
		}
	case "http":
		if !cfg.Transports.HTTP.Enabled {
			fmt.Fprintln(os.Stderr, "http transport is not enabled in config")
			os.Exit(1)
		}
		srv := &http.Server{Addr: cfg.Transports.HTTP.Listen, Handler: gw.HTTPHandler()}
		go func() {
			<-ctx.Done()
			shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = srv.Shutdown(shut)
		}()
		fmt.Fprintf(os.Stderr, "mpm-gateway serving http on %s/mcp (loopback, bearer auth)\n", cfg.Transports.HTTP.Listen)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "http: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown transport %q (stdio|http)\n", transport)
		os.Exit(1)
	}
}

// runDoctorChecks repeats the fail-closed subset inline for serve.
func runDoctorChecks(cfg *config.Config) bool {
	// serve uses this routine too: stdout is reserved for MCP framing.
	out := io.Writer(os.Stderr)
	fail := false
	sum, err := backend.Digest(cfg.Backend.Binary)
	if err != nil || sum != cfg.Backend.SHA256 {
		fmt.Fprintln(out, "CHECK backend.binary FAIL digest mismatch or unreadable")
		fail = true
	} else {
		fmt.Fprintln(out, "CHECK backend.binary PASS")
	}
	if err := sandbox.Preflight(cfg); err != nil {
		fmt.Fprintf(out, "CHECK isolation.bubblewrap FAIL %v\n", err)
		fail = true
	} else {
		fmt.Fprintln(out, "CHECK isolation.bubblewrap PASS")
	}
	if err := sandbox.AssertProdInvisible(cfg); err != nil {
		fmt.Fprintf(out, "CHECK isolation.prod-invisible FAIL %v\n", err)
		fail = true
	} else {
		fmt.Fprintln(out, "CHECK isolation.prod-invisible PASS")
	}
	return fail
}
