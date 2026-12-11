//go:build auditfault

package audit

import "os"

// FaultMode comes from an env var read ONLY by build-tagged test binaries.
var FaultMode = os.Getenv("MPM_GATEWAY_TEST_AUDIT_FAULT")

func faultAfterWrite() bool { return FaultMode == "write" }
func faultAfterSync() bool  { return FaultMode == "sync" }
