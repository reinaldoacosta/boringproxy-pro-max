package main

import (
	"crypto/tls"
	"net"
	"time"

	"github.com/caddyserver/certmagic"
)

// serveServerTLSStream terminates TLS on the server for server-tls tunnels and
// forwards the decrypted byte stream over a multiplexed tunnel stream.
func (p *Server) serveServerTLSStream(conn net.Conn, tunnel Tunnel, certConfig *certmagic.Config) {
	if !p.admission.AcquireHandshake() {
		if p.metrics != nil {
			p.metrics.RejectedConnections.Add(1)
		}
		_ = conn.Close()
		return
	}

	tlsConfig := &tls.Config{
		GetCertificate: certConfig.GetCertificate,
		NextProtos:     []string{"http/1.1", "h2", "acme-tls/1"},
		MinVersion:     tls.VersionTLS12,
	}

	tlsConn := tls.Server(conn, tlsConfig)
	_ = conn.SetDeadline(time.Now().Add(tlsHandshakeTimeout))
	err := tlsConn.Handshake()
	p.admission.ReleaseHandshake()
	if err != nil {
		if p.metrics != nil {
			p.metrics.TLSHandshakeErrors.Add(1)
		}
		_ = tlsConn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})

	if tlsConn.ConnectionState().NegotiatedProtocol == "acme-tls/1" {
		_ = tlsConn.Close()
		return
	}

	p.serveRawStream(tlsConn, tunnel)
}
