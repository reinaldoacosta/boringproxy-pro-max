//go:build !linux || !amd64

package torbin

import "errors"

// Available reports whether this build contains an embedded Tor runtime.
func Available() bool { return false }

// Extract writes the embedded Tor binary and its shared libraries into destDir.
func Extract(destDir string) error {
	return errors.New("embedded Tor is only available on linux/amd64; use -socks5 with an external SOCKS5 proxy")
}
