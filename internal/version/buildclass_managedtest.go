//go:build managedtest

package version

// BuildClass records that this binary is a controlled test build. Only this
// class may honour a disposable live-root override in the trusted launcher.
const BuildClass = "managedtest"
