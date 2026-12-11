//go:build !managedtest

package config

// liveRootDefault keeps the accepted binary bound to the authoritative root.
func liveRootDefault() string { return "" }
