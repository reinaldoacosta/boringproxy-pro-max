package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func writeFakeTor(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fake-tor")
	script := "#!/bin/sh\n" + body
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatalf("writing fake tor: %v", err)
	}
	return path
}

func newTestLogger() (*log.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return log.New(&buf, "", 0), &buf
}

func TestStartTorWithFakeProcess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake tor uses a shell script")
	}

	script := writeFakeTor(t, `echo "Dec 22 19:08:23.477 [notice] Socks listener listening on port 43210."
echo "Dec 22 19:08:23.000 [notice] Bootstrapped 50% (loading_descriptors): Loading relay descriptors"
echo "Dec 22 19:08:30.000 [notice] Bootstrapped 100% (done): Done"
exec sleep 60
`)
	logger, logs := newTestLogger()
	dataDir := filepath.Join(t.TempDir(), "data")
	proc, err := StartTor(context.Background(), TorOptions{
		BinaryPath:       script,
		DataDir:          dataDir,
		BootstrapTimeout: 5 * time.Second,
		Logf:             logger.Printf,
	})
	if err != nil {
		t.Fatalf("StartTor: %v", err)
	}
	if proc.SocksAddr != "127.0.0.1:43210" {
		t.Errorf("SocksAddr = %q, want 127.0.0.1:43210", proc.SocksAddr)
	}
	if _, err := os.Stat(proc.runtimeDir); err != nil {
		t.Errorf("runtime dir missing while running: %v", err)
	}
	select {
	case <-proc.Done():
		t.Fatal("fake tor exited while it should still be running")
	default:
	}

	if err := proc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(proc.runtimeDir); !os.IsNotExist(err) {
		t.Errorf("runtime dir still exists after Close: %v", err)
	}
	if err := proc.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	gotLogs := logs.String()
	if !strings.Contains(gotLogs, "bootstrapped 50% (loading_descriptors)") {
		t.Errorf("logs missing bootstrap progress: %s", gotLogs)
	}
	if !strings.Contains(gotLogs, "bootstrapped 100% (done)") {
		t.Errorf("logs missing bootstrap completion: %s", gotLogs)
	}
	if info, err := os.Stat(dataDir); err != nil {
		t.Errorf("data dir missing: %v", err)
	} else if info.Mode().Perm() != 0o700 {
		t.Errorf("data dir permissions = %o, want 700", info.Mode().Perm())
	}
}

func TestStartTorExitsBeforeBootstrap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake tor uses a shell script")
	}

	script := writeFakeTor(t, `echo "Dec 22 19:08:23.000 [err] Problem bootstrapping. Stuck at 5%."
exit 1
`)
	logger, _ := newTestLogger()
	proc, err := StartTor(context.Background(), TorOptions{
		BinaryPath:       script,
		DataDir:          t.TempDir(),
		BootstrapTimeout: 5 * time.Second,
		Logf:             logger.Printf,
	})
	if err == nil {
		_ = proc.Close()
		t.Fatal("StartTor succeeded, want error")
	}
	if !strings.Contains(err.Error(), "exited before bootstrap") {
		t.Fatalf("error = %v, want exited before bootstrap", err)
	}
	if !strings.Contains(err.Error(), "Problem bootstrapping") {
		t.Fatalf("error = %v, want last Tor log included", err)
	}
}

func TestStartTorBootstrapTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake tor uses a shell script")
	}

	script := writeFakeTor(t, `echo "Dec 22 19:08:23.000 [notice] Bootstrapped 5% (conn): Connecting to a relay"
exec sleep 60
`)
	logger, _ := newTestLogger()
	tempRoot := t.TempDir()
	t.Setenv("TMPDIR", tempRoot)
	_, err := StartTor(context.Background(), TorOptions{
		BinaryPath:       script,
		DataDir:          t.TempDir(),
		BootstrapTimeout: 150 * time.Millisecond,
		Logf:             logger.Printf,
	})
	if err == nil {
		t.Fatal("StartTor succeeded, want timeout error")
	}
	if !strings.Contains(err.Error(), "did not bootstrap within") {
		t.Fatalf("error = %v, want bootstrap timeout", err)
	}
	entries, readErr := os.ReadDir(tempRoot)
	if readErr != nil {
		t.Fatalf("reading temp root: %v", readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("runtime temp directories left behind: %v", entries)
	}
}

func TestStartTorCanceledDuringBootstrap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake tor uses a shell script")
	}

	script := writeFakeTor(t, `echo "Dec 22 19:08:23.000 [notice] Bootstrapped 5% (conn): Connecting to a relay"
exec sleep 60
`)
	logger, _ := newTestLogger()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err := StartTor(ctx, TorOptions{
		BinaryPath:       script,
		DataDir:          t.TempDir(),
		BootstrapTimeout: 5 * time.Second,
		Logf:             logger.Printf,
	})
	if err == nil {
		t.Fatal("StartTor succeeded, want context error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want context deadline exceeded", err)
	}
}

func TestStartTorMissingBinary(t *testing.T) {
	_, err := StartTor(context.Background(), TorOptions{
		BinaryPath: filepath.Join(t.TempDir(), "does-not-exist"),
		DataDir:    t.TempDir(),
		Logf:       func(string, ...any) {},
	})
	if err == nil {
		t.Fatal("StartTor succeeded, want start error")
	}
	if !strings.Contains(err.Error(), "starting Tor") {
		t.Fatalf("error = %v, want starting Tor", err)
	}
}

func TestBuildTorTorrc(t *testing.T) {
	torrc := buildTorTorrc("/tmp/My Data")
	for _, want := range []string{
		"DataDirectory \"/tmp/My Data\"\n",
		"SocksPort 127.0.0.1:auto\n",
		"ClientOnly 1\n",
		"SafeLogging 1\n",
		"Log notice stdout\n",
	} {
		if !strings.Contains(torrc, want) {
			t.Errorf("torrc missing %q:\n%s", want, torrc)
		}
	}
}

func TestTorProcessEnv(t *testing.T) {
	env := []string{"PATH=/bin", "LD_LIBRARY_PATH=/old/lib", "HOME=/home/test"}
	got := torProcessEnv(env, "/new/lib")
	var found []string
	for _, kv := range got {
		if strings.HasPrefix(kv, "LD_LIBRARY_PATH=") {
			found = append(found, kv)
		}
	}
	want := "LD_LIBRARY_PATH=/new/lib" + string(os.PathListSeparator) + "/old/lib"
	if len(found) != 1 || found[0] != want {
		t.Fatalf("LD_LIBRARY_PATH entries = %v, want [%s]", found, want)
	}
}

func TestDefaultTorDataDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses XDG_CACHE_HOME")
	}
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	got, err := defaultTorDataDir()
	if err != nil {
		t.Fatalf("defaultTorDataDir: %v", err)
	}
	want := filepath.Join(cache, "boringproxy", "tor", "data")
	if got != want {
		t.Fatalf("defaultTorDataDir = %q, want %q", got, want)
	}
}

func TestRunClientCommandTorValidation(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "tor and socks5 together",
			args:    []string{"-server", "bp.example.com", "-token", "tok", "-tor", "-socks5", "127.0.0.1:9050"},
			wantErr: "-tor and -socks5 cannot be used together",
		},
		{
			name:    "tor with quic",
			args:    []string{"-server", "bp.example.com", "-token", "tok", "-tor", "-transport", "quic"},
			wantErr: "-tor requires TCP transport",
		},
		{
			name:    "invalid transport",
			args:    []string{"-server", "bp.example.com", "-token", "tok", "-transport", "bogus"},
			wantErr: "invalid transport",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := runClientCommand(tt.args)
			if err == nil {
				t.Fatal("runClientCommand succeeded, want error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}
