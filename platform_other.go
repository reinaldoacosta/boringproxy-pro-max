//go:build !unix && !windows

package main

import "os"

func terminateProcess(p *os.Process) error {
	return p.Kill()
}

func terminationSignals() []os.Signal {
	return nil
}
