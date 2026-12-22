package main

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// The session loop must keep retrying after a dial failure instead of exiting.
func TestRunSessionLoopRetriesAfterDialFailure(t *testing.T) {
	c := &Client{
		server:     "127.0.0.1",
		serverHost: "127.0.0.1",
		tunnelPort: 1,
		clientName: "test-client",
		metrics:    newMetrics(),
		dialSession: func(ctx context.Context, addr string, tlsConfig *tls.Config, quicConfig *quic.Config) (MultiplexedSession, error) {
			return nil, errors.New("dial failed")
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{}, 1)
	go func() {
		c.runSessionLoop(ctx)
		done <- struct{}{}
	}()

	select {
	case <-done:
		t.Fatal("runSessionLoop exited after a dial failure instead of retrying")
	case <-time.After(300 * time.Millisecond):
	}

	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runSessionLoop did not stop after context cancellation")
	}
}
