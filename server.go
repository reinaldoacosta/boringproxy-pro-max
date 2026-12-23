package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/quic-go/quic-go"
)

type Server struct {
	config           *Config
	db               *Database
	tunMan           *TunnelManager
	sessionTransport SessionTransport
	sessions         *SessionRegistry
	metrics          *Metrics
	logs             *LiveLogHub
	behindProxy      bool
	certConfig       *certmagic.Config
	auth             *Auth
	api              *Api
	webUi            *WebUiHandler
	proxies          sync.Map
	httpListener     *PassthroughListener
	autoCerts        bool
	altSvc           string
}

func hostOnly(host string) string {
	if i := strings.IndexByte(host, ':'); i >= 0 {
		if strings.HasPrefix(host, "[") {
			if h, _, err := net.SplitHostPort(host); err == nil {
				return h
			}
		}
		return host[:i]
	}
	return host
}

func (p *Server) handleHTTPRequest(w http.ResponseWriter, r *http.Request) {
	if p.altSvc != "" && r.TLS != nil {
		w.Header().Set("Alt-Svc", p.altSvc)
	}
	host := hostOnly(r.Host)
	routes := p.db.RouteSnapshot()

	if routes.AdminDomain != "" && host == routes.AdminDomain {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.StripPrefix("/api", p.api).ServeHTTP(w, r)
		} else {
			p.webUi.handleWebUiRequest(w, r)
		}
		return
	}

	tunnel, exists := routes.Tunnels[host]
	if !exists {
		http.Error(w, fmt.Sprintf("No tunnel attached to %s", host), http.StatusNotFound)
		return
	}
	if r.ProtoAtLeast(3, 0) && tunnel.TlsTermination != "server" {
		http.Error(w, "Tunnel does not support HTTP/3", http.StatusMisdirectedRequest)
		return
	}

	p.serveHTTPProxy(w, r, tunnel)
}

func (p *Server) handleConnection(clientConn net.Conn, certConfig *certmagic.Config) {
	_ = clientConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	clientHello, clientReader, err := peekClientHello(clientConn)
	if err != nil {
		if p.metrics != nil {
			p.metrics.TLSHandshakeErrors.Add(1)
		}
		_ = clientConn.Close()
		return
	}
	_ = clientConn.SetReadDeadline(time.Time{})

	passConn := NewProxyConn(clientConn, clientReader)

	// Connectors using a TCP/TLS transport (for example through Tor/SOCKS5)
	// negotiate the same tunnel ALPN on the HTTPS TCP port.
	if hasALPN(clientHello.SupportedProtos, tunnelALPN) {
		p.serveTCPTunnelConnection(passConn, certConfig)
		return
	}

	routes := p.db.RouteSnapshot()
	tunnel, exists := routes.Tunnels[clientHello.ServerName]

	if exists && tunnel.TlsTermination == "passthrough" {
		p.serveRawStream(passConn, tunnel)
		return
	}
	if exists && tunnel.TlsTermination == "server-tls" {
		p.serveServerTLSStream(passConn, tunnel, certConfig)
		return
	}

	p.httpListener.PassConn(passConn)
}

func (p *Server) serveTCPTunnelConnection(conn net.Conn, certConfig *certmagic.Config) {
	tlsConfig := &tls.Config{
		GetCertificate: certConfig.GetCertificate,
		NextProtos:     []string{tunnelALPN},
		MinVersion:     tls.VersionTLS13,
	}
	tlsConn := tls.Server(conn, tlsConfig)
	_ = tlsConn.SetDeadline(time.Now().Add(tcpTunnelHandshakeTimeout))
	ctx, cancel := context.WithTimeout(context.Background(), tcpTunnelHandshakeTimeout)
	err := tlsConn.HandshakeContext(ctx)
	cancel()
	if err != nil {
		if p.metrics != nil {
			p.metrics.TLSHandshakeErrors.Add(1)
		}
		_ = tlsConn.Close()
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
	p.serveTCPTunnelTLS(tlsConn)
}

func (p *Server) serveTCPTunnelTLS(tlsConn *tls.Conn) {
	if proto := tlsConn.ConnectionState().NegotiatedProtocol; proto != tunnelALPN {
		_ = tlsConn.Close()
		return
	}
	session, err := newTCPMultiplexedSession(tlsConn, true)
	if err != nil {
		if p.metrics != nil {
			p.metrics.TLSHandshakeErrors.Add(1)
		}
		_ = tlsConn.Close()
		return
	}
	p.handleIncomingSession(context.Background(), session)
}

func (p *Server) serveRawStream(conn net.Conn, tunnel Tunnel) {
	start := time.Now()
	kind := logKindStream
	if tunnel.TlsTermination == "server-tls" {
		kind = logKindTLS
	}
	base := TrafficLogEvent{
		Kind:     kind,
		Domain:   tunnel.Domain,
		Owner:    tunnel.Owner,
		Client:   tunnel.ClientName,
		Target:   tunnelTarget(tunnel),
		ClientIP: clientIPFromAddr(conn.RemoteAddr()),
	}

	ctx, cancel := context.WithTimeout(context.Background(), streamOpenTimeout)
	stream, err := p.sessions.OpenStream(ctx, tunnel.Owner, tunnel.ClientName, StreamHeader{
		Kind:   streamKindTCP,
		Domain: tunnel.Domain,
	})
	cancel()
	if err != nil {
		if p.metrics != nil {
			p.metrics.StreamOpenErrors.Add(1)
		}
		if p.logs != nil {
			ev := base
			ev.Event = "error"
			ev.Message = truncateString(err.Error(), 512)
			p.logs.Add(ev)
		}
		_ = conn.Close()
		return
	}

	if p.logs != nil {
		ev := base
		ev.Event = "open"
		p.logs.Add(ev)
	}

	proxyBidirectionalTracked(conn, stream, p.metrics, func(bytesUp, bytesDown int64) {
		if p.logs == nil {
			return
		}
		ev := base
		ev.Event = "close"
		ev.BytesIn = bytesUp
		ev.BytesOut = bytesDown
		ev.DurationMS = time.Since(start).Milliseconds()
		p.logs.Add(ev)
	})
}

// serveTunnelSessions accepts outbound connector sessions and authenticates
// them using the first registration stream they open.
func (p *Server) serveTunnelSessions(ctx context.Context, transport SessionTransport) {
	for {
		session, err := transport.AcceptSession(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, quic.ErrServerClosed) {
				return
			}
			if p.metrics != nil {
				p.metrics.TLSHandshakeErrors.Add(1)
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		go p.handleIncomingSession(ctx, session)
	}
}

func (p *Server) handleIncomingSession(ctx context.Context, session MultiplexedSession) {
	regCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	header, regStream, err := session.AcceptStream(regCtx)
	cancel()
	if err != nil {
		if p.metrics != nil {
			p.metrics.StreamOpenErrors.Add(1)
		}
		_ = session.Close()
		return
	}

	identity, authErr := authorizeConnector(p.db, header)
	if authErr != nil {
		_ = writeJSONFrame(regStream, &RegisterResponse{Error: authErr.Error()})
		_ = regStream.Close()
		// Give the peer a moment to read the rejection before tearing down
		// the QUIC connection (closing immediately can discard the response).
		go func() {
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			select {
			case <-session.Context().Done():
			case <-timer.C:
				_ = session.Close()
			}
		}()
		return
	}

	active := p.sessions.Add(identity, session)
	resp := &RegisterResponse{
		OK:         true,
		SessionID:  active.ID,
		Owner:      identity.Owner,
		ClientName: identity.ClientName,
	}
	if err := writeJSONFrame(regStream, resp); err != nil {
		_ = regStream.Close()
		p.sessions.Remove(active)
		return
	}
	_ = regStream.Close()
}
