// Package version carries gateway build identity, stamped via ldflags.
package version

// Defaults when built without ldflags (dev builds). Release builds stamp
// these via -X github.com/flowbyte-com/mpm-gateway/internal/version.X=...
var (
	Version = "0.1.0-dev"
	Commit  = "unknown"
	BuiltAt = "unknown"
)

// BackendPinnedSHA256 is the pinned mpm-mcp backend digest this gateway
// release was verified against. Updated per release by the build script
// after doctor --verify-backend passes.
const BackendPinnedSHA256 = "7305012058aeaaeb891944b1060fd4aa725f1792b2c583475ce9857c74179eb6"

// BackendPinnedVersion is the human-readable backend version string. RCN-003B1-I
// re-pinned to an mpm-mcp built from approved MPM head 4fb716b after joint
// integration found that the older 9f16bfc9 backend lost reference FTS hits.
const BackendPinnedVersion = "0.1.0-dev+4fb716b15f00"
