//go:build !managedtest

package version

// BuildClass records whether this binary may honour disposable live-mode
// fixtures. Only managedtest builds may do so.
const BuildClass = "release"
