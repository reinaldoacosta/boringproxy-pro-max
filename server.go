package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/quic-go/quic-go"
	"github.com/takingnames/namedrop-go"
)

type Server struct {
	config           *Config
	db               *Database
	tunMan           *TunnelManager
	sessionTransport SessionTransport
	sessions         *SessionRegistry
	metrics          *Metrics
	behindProxy      bool
	certConfig       *certmagic.Config
	auth             *Auth
	api              *Api
	webUi            *WebUiHandler
	proxies          sync.Map
	httpListener     *PassthroughListener
	namedropClient   *namedrop.Client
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
	if r.URL.Path == "/namedrop/callback" {
		p.handleNamedropCallback(w, r)
		return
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

func (p *Server) handleNamedropCallback(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()

	errorParam := r.Form.Get("error")
	requestId := r.Form.Get("state")
	code := r.Form.Get("code")

	if errorParam != "" {
		p.db.DeleteDNSRequest(requestId)
		http.Redirect(w, r, "/alert?message=Domain request failed", 303)
		return
	}

	namedropTokenData, err := p.namedropClient.GetToken(requestId, code)
	if err != nil {
		w.WriteHeader(500)
		io.WriteString(w, err.Error())
		return
	}

	domain := namedropTokenData.Scopes[0].Domain
	host := namedropTokenData.Scopes[0].Host

	recordType := "AAAA"
	if IsIPv4(p.config.PublicIp) {
		recordType = "A"
	}

	createRecordReq := namedrop.Record{
		Domain: domain,
		Host:   host,
		Type:   recordType,
		Value:  p.config.PublicIp,
		TTL:    300,
	}

	err = p.namedropClient.CreateRecord(createRecordReq)
	if err != nil {
		w.WriteHeader(500)
		io.WriteString(w, err.Error())
		return
	}

	fqdn := host + "." + domain

	if p.db.GetAdminDomain() == "" {
		p.db.SetAdminDomain(fqdn)
		p.namedropClient.SetDomain(fqdn)

		if p.autoCerts {
			err := p.certConfig.ManageSync(r.Context(), []string{fqdn})
			if err != nil {
				log.Fatal(err)
			}
		}

		url := fmt.Sprintf("https://%s", fqdn)

		// Automatically log using the first found admin token. This is safe to do here
		// because we know that retrieving the admin domain was initiated from the CLI.
		tokens := p.db.GetTokens()
		for token, tokenData := range tokens {
			if tokenData.Owner == "admin" {
				code, codeErr := p.auth.CreateLoginCode(token)
				if codeErr == nil {
					url = url + "/login?code=" + code
				}
				break
			}
		}

		http.Redirect(w, r, url, 303)
	} else {
		adminDomain := p.db.GetAdminDomain()
		http.Redirect(w, r, fmt.Sprintf("https://%s/edit-tunnel?domain=%s", adminDomain, fqdn), 303)
	}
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

func (p *Server) serveRawStream(conn net.Conn, tunnel Tunnel) {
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
		_ = conn.Close()
		return
	}

	proxyBidirectional(conn, stream, p.metrics)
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
