package torbin

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestExtractEmbeddedRuntime(t *testing.T) {
	if !Available() {
		t.Skip("embedded Tor is only available on linux/amd64")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("embedded Tor is only available on linux/amd64")
	}

	dir := t.TempDir()
	if err := Extract(dir); err != nil {
		t.Fatalf("Extract: %v", err)
	}

	for name := range expectedFiles {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Errorf("%s permissions = %o, want 700", name, info.Mode().Perm())
		}
	}

	cmd := exec.Command(filepath.Join(dir, "tor"), "--version")
	cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("running embedded tor --version: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "Tor version "+Version) {
		t.Fatalf("tor --version output %q does not contain version %s", out, Version)
	}
}

func TestExtractRejectsEmptyDir(t *testing.T) {
	if err := Extract(""); err == nil {
		t.Fatal("Extract empty dir = nil, want error")
	}
}
