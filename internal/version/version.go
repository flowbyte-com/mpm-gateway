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
const BackendPinnedSHA256 = "9f16bfc9b6fb9c2a873f7ee652494a7bec8c8eb4b4b7b58dc8ee17da1216cc08"

// BackendPinnedVersion is the human-readable backend version string.
const BackendPinnedVersion = "0.1.0-dev+gfab4d63f.t1796722349"
