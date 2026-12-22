//go:build linux && amd64

package torbin

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

//go:embed assets/tor-linux-amd64-0.4.9.18.tar.gz
var archive []byte

// Extracted file names and modes. All files stay owner-only inside the
// private runtime directory; the tor binary must be executable.
var expectedFiles = map[string]os.FileMode{
	"tor":               0o700,
	"libevent-2.1.so.7": 0o700,
	"libssl.so.3":       0o700,
	"libcrypto.so.3":    0o700,
}

// Available reports whether this build contains an embedded Tor runtime.
func Available() bool { return true }

// Extract writes the embedded Tor binary and its shared libraries into destDir.
func Extract(destDir string) error {
	if destDir == "" {
		return errors.New("Tor extraction directory is empty")
	}

	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("reading embedded Tor archive: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	seen := make(map[string]bool, len(expectedFiles))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("reading embedded Tor archive: %w", err)
		}

		name := strings.TrimPrefix(path.Clean(hdr.Name), "./")
		mode, ok := expectedFiles[name]
		if !ok {
			return fmt.Errorf("unexpected entry %q in embedded Tor archive", hdr.Name)
		}
		if seen[name] {
			return fmt.Errorf("duplicate entry %q in embedded Tor archive", name)
		}
		if hdr.Typeflag != tar.TypeReg {
			return fmt.Errorf("unexpected entry type for %q in embedded Tor archive", name)
		}
		if hdr.Size <= 0 {
			return fmt.Errorf("empty entry %q in embedded Tor archive", name)
		}

		target := filepath.Join(destDir, filepath.FromSlash(name))
		f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			return fmt.Errorf("extracting Tor runtime file %s: %w", name, err)
		}
		written, copyErr := io.Copy(f, tr)
		closeErr := f.Close()
		if copyErr != nil {
			return fmt.Errorf("extracting Tor runtime file %s: %w", name, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("extracting Tor runtime file %s: %w", name, closeErr)
		}
		if written != hdr.Size {
			return fmt.Errorf("short write extracting Tor runtime file %s", name)
		}
		// OpenFile modes are subject to umask; chmod explicitly.
		if err := os.Chmod(target, mode); err != nil {
			return fmt.Errorf("setting permissions on Tor runtime file %s: %w", name, err)
		}
		seen[name] = true
	}

	for name := range expectedFiles {
		if !seen[name] {
			return fmt.Errorf("embedded Tor archive is missing %s", name)
		}
	}
	return nil
}
