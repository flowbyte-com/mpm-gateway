//go:build !auditfault

package audit

func faultAfterWrite() bool { return false }
func faultAfterSync() bool  { return false }
