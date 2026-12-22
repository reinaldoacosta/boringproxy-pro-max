//go:build linux
// +build linux

package boringproxy

import "testing"

func TestParseProcNetEntries(t *testing.T) {
	data := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 123456 1 0\n" +
		"   1: 0100007F:1F91 0100007F:9999 01 00000000:00000000 00:00000000 00000000  1000        0 123457 1 0\n"

	entries := parseProcNetEntries(data)
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if entries[0].port != 8080 || entries[0].state != "0A" || entries[0].uid != 1000 || entries[0].inode != "123456" {
		t.Fatalf("unexpected first entry: %+v", entries[0])
	}
	if entries[1].port != 8081 || entries[1].state != "01" {
		t.Fatalf("unexpected second entry: %+v", entries[1])
	}
}

func TestKillOrphanedTunnelListenerInvalidPort(t *testing.T) {
	if _, err := KillOrphanedTunnelListener(0); err == nil {
		t.Fatal("expected error for invalid port")
	}
	if _, err := KillOrphanedTunnelListener(70000); err == nil {
		t.Fatal("expected error for invalid port")
	}
}
