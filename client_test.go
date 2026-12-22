package boringproxy

import (
	"context"
	"testing"
	"time"
)

// BoreTunnel used to return immediately when ssh.Dial failed, leaving the
// tunnel cached without any retry until the config changed. It should keep
// retrying until its context is cancelled.
func TestBoreTunnelRetriesAfterDialFailure(t *testing.T) {
	_, privKey, err := MakeSSHKeyPair()
	if err != nil {
		t.Fatalf("failed to make SSH key pair: %v", err)
	}

	c := &Client{}
	tunnel := Tunnel{
		Domain:           "test.example.com",
		ServerAddress:    "127.0.0.1",
		ServerPort:       1, // nothing listening: dial fails immediately
		Username:         "test",
		TunnelPort:       12345,
		TunnelPrivateKey: privKey,
		TlsTermination:   "passthrough",
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- c.BoreTunnel(ctx, tunnel)
	}()

	select {
	case err := <-done:
		t.Fatalf("BoreTunnel exited after a dial failure instead of retrying: %v", err)
	case <-time.After(300 * time.Millisecond):
		// Still running and retrying, as expected.
	}

	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("BoreTunnel did not stop after context cancellation")
	}
}
