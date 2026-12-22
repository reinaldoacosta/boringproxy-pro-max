//go:build !linux
// +build !linux

package boringproxy

import "errors"

// KillOrphanedTunnelListener is only implemented on Linux, where sshd sessions
// can be inspected and cleaned up through /proc.
func KillOrphanedTunnelListener(port int) ([]int, error) {
	return nil, errors.New("orphaned listener cleanup is only supported on Linux")
}
