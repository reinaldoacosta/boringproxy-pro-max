//go:build unix

package main

import (
	"os"
	"syscall"
)

func terminateProcess(p *os.Process) error {
	return p.Signal(syscall.SIGTERM)
}

func terminationSignals() []os.Signal {
	return []os.Signal{syscall.SIGTERM}
}
