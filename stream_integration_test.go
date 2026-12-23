package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func testTLSCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "test.example.com"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return cert, pool
}

func testTLSConfigs(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	cert, pool := testTLSCertificate(t)
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{tunnelALPN},
		MinVersion:   tls.VersionTLS13,
	}
	clientTLS := &tls.Config{
		RootCAs:    pool,
		ServerName: "localhost",
		NextProtos: []string{tunnelALPN},
		MinVersion: tls.VersionTLS13,
	}
	return serverTLS, clientTLS
}

type testStack struct {
	db        *Database
	server    *Server
	transport *QUICTransport
	addr      string
	token     string
	serverTLS *tls.Config
	clientTLS *tls.Config
}

func newTestStack(t *testing.T) *testStack {
	t.Helper()
	serverTLS, clientTLS := testTLSConfigs(t)
	dir := t.TempDir() + string(os.PathSeparator)
	db, err := NewDatabase(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if err := db.AddUser("admin", true); err != nil {
		t.Fatal(err)
	}
	token, err := db.AddToken("admin", "")
	if err != nil {
		t.Fatal(err)
	}
	metrics := newMetrics()
	sessions := NewSessionRegistry(metrics)
	srv := &Server{
		db:       db,
		sessions: sessions,
		metrics:  metrics,
		logs:     NewLiveLogHub(),
	}
	transport, err := NewQUICTransport("127.0.0.1:0", serverTLS, defaultQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go srv.serveTunnelSessions(ctx, transport)
	t.Cleanup(func() {
		cancel()
		_ = transport.Close()
	})
	return &testStack{
		db:        db,
		server:    srv,
		transport: transport,
		addr:      transport.Addr().String(),
		token:     token,
		serverTLS: serverTLS,
		clientTLS: clientTLS,
	}
}

func (s *testStack) startConnector(t *testing.T, tunnels map[string]Tunnel, connections int) context.CancelFunc {
	t.Helper()
	_, portStr, err := net.SplitHostPort(s.addr)
	if err != nil {
		t.Fatal(err)
	}
	// Parse port via listener address below to keep numeric handling simple.
	_ = portStr
	udpAddr, ok := s.transport.Addr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("unexpected listener addr type %T", s.transport.Addr())
	}
	client := &Client{
		server:      net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", udpAddr.Port)),
		serverHost:  "127.0.0.1",
		tunnelPort:  udpAddr.Port,
		token:       s.token,
		clientName:  "test-client",
		metrics:     newMetrics(),
		tlsConfig:   s.clientTLS,
		dialSession: defaultDialSession,
	}
	client.tunnels.Store(tunnels)

	ctx, cancel := context.WithCancel(context.Background())
	for i := 0; i < connections; i++ {
		go client.runSessionLoop(ctx)
	}

	deadline := time.Now().Add(5 * time.Second)
	for s.server.sessions.Count() < connections && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := s.server.sessions.Count(); got < connections {
		cancel()
		t.Fatalf("expected %d connector sessions, got %d", connections, got)
	}
	t.Cleanup(cancel)
	return cancel
}

func TestQUICSessionRegistryAndHTTPProxy(t *testing.T) {
	stack := newTestStack(t)

	observed := make(chan *http.Request, 4)
	echoCh := make(chan string, 4)
	wsDone := make(chan struct{}, 1)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			observed <- r.Clone(context.Background())
			w.Header().Set("X-Backend", "yes")
			io.WriteString(w, "hello from backend")
		case "/stream":
			flusher, _ := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			for i := 0; i < 3; i++ {
				fmt.Fprintf(w, "chunk %d\n", i)
				if flusher != nil {
					flusher.Flush()
				}
				time.Sleep(5 * time.Millisecond)
			}
		case "/ws":
			if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				http.Error(w, "upgrade required", http.StatusBadRequest)
				return
			}
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			io.WriteString(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			_ = rw.Flush()
			line, err := rw.ReadString('\n')
			if err != nil {
				return
			}
			echoCh <- line
			io.WriteString(rw, "echo:"+line)
			_ = rw.Flush()
			wsDone <- struct{}{}
		default:
			http.NotFound(w, r)
		}
	}))
	defer backend.Close()

	echoListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoListener.Close()
	go func() {
		for {
			conn, err := echoListener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(conn)
		}
	}()

	backendURL, _ := url.Parse(backend.URL)
	backendPort := 0
	fmt.Sscanf(backendURL.Port(), "%d", &backendPort)
	echoPort := echoListener.Addr().(*net.TCPAddr).Port

	httpTunnel := Tunnel{
		Domain:         "test.example.com",
		Owner:          "admin",
		ClientName:     "test-client",
		ClientAddress:  "127.0.0.1",
		ClientPort:     backendPort,
		TlsTermination: "server",
	}
	rawTunnel := Tunnel{
		Domain:         "raw.example.com",
		Owner:          "admin",
		ClientName:     "test-client",
		ClientAddress:  "127.0.0.1",
		ClientPort:     echoPort,
		TlsTermination: "passthrough",
	}
	stack.startConnector(t, map[string]Tunnel{
		httpTunnel.Domain: httpTunnel,
		rawTunnel.Domain:  rawTunnel,
	}, 1)

	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stack.server.serveHTTPProxy(w, r, httpTunnel)
	}))
	defer front.Close()

	resp, err := http.Get(front.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello from backend" {
		t.Fatalf("unexpected response: %d %q", resp.StatusCode, string(body))
	}
	if resp.Header.Get("X-Backend") != "yes" {
		t.Fatalf("response header not forwarded: %q", resp.Header.Get("X-Backend"))
	}
	select {
	case req := <-observed:
		if req.Host != httpTunnel.Domain {
			t.Fatalf("upstream Host = %q, want %q", req.Host, httpTunnel.Domain)
		}
		if req.Header.Get("X-Forwarded-For") == "" {
			t.Fatal("missing X-Forwarded-For")
		}
		if req.Header.Get("X-Forwarded-Proto") != "http" {
			t.Fatalf("X-Forwarded-Proto = %q", req.Header.Get("X-Forwarded-Proto"))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("backend did not observe request")
	}

	streamResp, err := http.Get(front.URL + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	streamBody, _ := io.ReadAll(streamResp.Body)
	streamResp.Body.Close()
	wantStream := "chunk 0\nchunk 1\nchunk 2\n"
	if string(streamBody) != wantStream {
		t.Fatalf("stream body = %q, want %q", string(streamBody), wantStream)
	}

	// WebSocket/HTTP upgrade over the multiplexed stream and reverse proxy.
	frontURL, _ := url.Parse(front.URL)
	wsConn, err := net.DialTimeout("tcp", frontURL.Host, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer wsConn.Close()
	_ = wsConn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(wsConn, "GET /ws HTTP/1.1\r\nHost: "+httpTunnel.Domain+"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	wsReader := bufio.NewReader(wsConn)
	statusLine, err := wsReader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(statusLine, "101") {
		t.Fatalf("upgrade status = %q", statusLine)
	}
	for {
		line, err := wsReader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	io.WriteString(wsConn, "hello ws\n")
	echoed, err := wsReader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if echoed != "echo:hello ws\n" {
		t.Fatalf("websocket echo = %q", echoed)
	}
	select {
	case <-wsDone:
	case <-time.After(2 * time.Second):
		t.Fatal("backend websocket handler did not finish")
	}

	// Raw passthrough stream.
	serverConn, clientConn := net.Pipe()
	go stack.server.serveRawStream(serverConn, rawTunnel)
	_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(clientConn, "hello raw"); err != nil {
		t.Fatal(err)
	}
	rawReply := make([]byte, len("hello raw"))
	if _, err := io.ReadFull(clientConn, rawReply); err != nil {
		t.Fatal(err)
	}
	if string(rawReply) != "hello raw" {
		t.Fatalf("raw stream reply = %q", string(rawReply))
	}
	_ = clientConn.Close()
}

func TestSessionRegistrationRejectsInvalidToken(t *testing.T) {
	stack := newTestStack(t)
	dialer := &QUICDialer{
		Addr:       stack.addr,
		TLSConfig:  stack.clientTLS,
		QUICConfig: defaultQUICConfig(),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	session, err := dialer.DialSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	regCtx, regCancel := context.WithTimeout(ctx, 3*time.Second)
	stream, err := session.OpenStream(regCtx, StreamHeader{
		Kind:       streamKindRegister,
		Version:    streamProtocolVersion,
		Token:      "invalid-token",
		ClientName: "test-client",
	})
	regCancel()
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	var resp RegisterResponse
	if err := readJSONFrame(stream, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.OK {
		t.Fatal("registration with invalid token succeeded")
	}
	if !strings.Contains(resp.Error, "invalid token") {
		t.Fatalf("unexpected error: %q", resp.Error)
	}
	if got := stack.server.sessions.Count(); got != 0 {
		t.Fatalf("registry contains %d sessions after rejected registration", got)
	}
}

func TestMultiConnectionSessionsRoundRobin(t *testing.T) {
	stack := newTestStack(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	defer backend.Close()
	backendURL, _ := url.Parse(backend.URL)
	backendPort := 0
	fmt.Sscanf(backendURL.Port(), "%d", &backendPort)

	tunnel := Tunnel{
		Domain:         "multi.example.com",
		Owner:          "admin",
		ClientName:     "test-client",
		ClientAddress:  "127.0.0.1",
		ClientPort:     backendPort,
		TlsTermination: "server",
	}
	stack.startConnector(t, map[string]Tunnel{tunnel.Domain: tunnel}, 2)

	if got := stack.server.sessions.Count(); got != 2 {
		t.Fatalf("expected 2 sessions, got %d", got)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for i := 0; i < 4; i++ {
		conn, err := stack.server.sessions.OpenStream(ctx, "admin", "test-client", StreamHeader{
			Kind:   streamKindTCP,
			Domain: tunnel.Domain,
		})
		if err != nil {
			t.Fatalf("OpenStream %d: %v", i, err)
		}
		_ = conn.Close()
	}

	sessions := stack.server.sessions.Sessions()
	if len(sessions) != 2 {
		t.Fatalf("expected 2 active sessions, got %d", len(sessions))
	}
	for _, sess := range sessions {
		if sess.totalStreams.Load() != 2 {
			t.Fatalf("session %s opened %d streams, expected 2", sess.ID, sess.totalStreams.Load())
		}
	}
}

func TestDatabaseRouteSnapshotAndLegacyTunnelNormalization(t *testing.T) {
	dir := t.TempDir() + string(os.PathSeparator)
	db, err := NewDatabase(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	db.SetAdminDomain("admin.example.com")
	db.SetTunnel("legacy.example.com", Tunnel{
		Domain:         "legacy.example.com",
		ClientAddress:  "127.0.0.1",
		ClientPort:     8080,
		TlsTermination: "client", // legacy client-side HTTPS maps to server HTTPS
		Owner:          "admin",
		ClientName:     "test-client",
	})
	tun, ok := db.GetTunnel("legacy.example.com")
	if !ok || tun.TlsTermination != "server" {
		t.Fatalf("legacy tunnel not normalized: %+v ok=%v", tun, ok)
	}
	snap := db.RouteSnapshot()
	if snap.AdminDomain != "admin.example.com" || snap.Tunnels["legacy.example.com"].TlsTermination != "server" {
		t.Fatalf("unexpected route snapshot: %+v", snap)
	}
	db.DeleteTunnel("legacy.example.com")
	snap = db.RouteSnapshot()
	if _, exists := snap.Tunnels["legacy.example.com"]; exists {
		t.Fatal("deleted tunnel still present in route snapshot")
	}
}

func TestSharedQUICListenerServesHTTP3AndTunnel(t *testing.T) {
	t.Helper()
	cert, pool := testTLSCertificate(t)
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{tunnelALPN, http3.NextProtoH3},
		MinVersion:   tls.VersionTLS13,
	}
	transport, err := NewQUICTransport("127.0.0.1:0", serverTLS, defaultQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = transport.Close()
	})

	h3Requests := make(chan string, 1)
	transport.SetHTTP3Server(&http3.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h3Requests <- r.Host
			_, _ = io.WriteString(w, "http3-ok")
		}),
	})

	tunnelSessions := make(chan MultiplexedSession, 1)
	go func() {
		sess, err := transport.AcceptSession(ctx)
		if err == nil {
			tunnelSessions <- sess
		}
	}()

	h3Transport := &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
	}
	t.Cleanup(func() { _ = h3Transport.Close() })
	h3Client := &http.Client{Transport: h3Transport, Timeout: 5 * time.Second}
	resp, err := h3Client.Get("https://" + transport.Addr().String() + "/h3")
	if err != nil {
		t.Fatalf("HTTP/3 request failed: %v", err)
	}
	body, readErr := io.ReadAll(resp.Body)
	resp.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "http3-ok" {
		t.Fatalf("unexpected HTTP/3 response: status=%d body=%q", resp.StatusCode, string(body))
	}
	select {
	case host := <-h3Requests:
		if host == "" {
			t.Fatal("HTTP/3 handler received empty Host")
		}
	default:
		t.Fatal("HTTP/3 handler was not called")
	}

	dialer := &QUICDialer{
		Addr: transport.Addr().String(),
		TLSConfig: &tls.Config{
			RootCAs:    pool,
			ServerName: "localhost",
			NextProtos: []string{tunnelALPN},
			MinVersion: tls.VersionTLS13,
		},
	}
	clientSession, err := dialer.DialSession(ctx)
	if err != nil {
		t.Fatalf("tunnel dial failed: %v", err)
	}
	t.Cleanup(func() { _ = clientSession.Close() })

	var serverSession MultiplexedSession
	select {
	case serverSession = <-tunnelSessions:
	case <-time.After(5 * time.Second):
		t.Fatal("tunnel session was not accepted alongside HTTP/3")
	}
	if serverSession == nil {
		t.Fatal("nil server session")
	}
	t.Cleanup(func() { _ = serverSession.Close() })

	opCtx, opCancel := context.WithTimeout(ctx, 5*time.Second)
	defer opCancel()
	clientStream, err := clientSession.OpenStream(opCtx, StreamHeader{
		Kind:   streamKindRegister,
		Domain: "test.example.com",
	})
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer clientStream.Close()
	header, serverStream, err := serverSession.AcceptStream(opCtx)
	if err != nil {
		t.Fatalf("AcceptStream: %v", err)
	}
	defer serverStream.Close()
	if header.Kind != streamKindRegister || header.Domain != "test.example.com" {
		t.Fatalf("unexpected tunnel stream header: %+v", header)
	}
}

func TestHTTP3RejectsNonServerTerminatedTunnels(t *testing.T) {
	stack := newTestStack(t)
	for _, mode := range []string{"passthrough", "server-tls"} {
		domain := mode + ".example.com"
		stack.db.SetTunnel(domain, Tunnel{
			Domain:         domain,
			ClientAddress:  "127.0.0.1",
			ClientPort:     8080,
			TlsTermination: mode,
			Owner:          "admin",
			ClientName:     "test-client",
		})
		req := httptest.NewRequest(http.MethodGet, "https://"+domain+"/", nil)
		req.Proto = "HTTP/3.0"
		req.ProtoMajor = 3
		req.ProtoMinor = 0
		req.Host = domain
		req.TLS = &tls.ConnectionState{}
		rec := httptest.NewRecorder()
		stack.server.handleHTTPRequest(rec, req)
		if rec.Code != http.StatusMisdirectedRequest {
			t.Fatalf("mode %s: expected %d, got %d", mode, http.StatusMisdirectedRequest, rec.Code)
		}
	}
}

func TestMetricsSnapshot(t *testing.T) {
	m := newMetrics()
	m.HTTPRequests.Add(7)
	m.StreamsTotal.Add(3)
	sessions := NewSessionRegistry(m)
	var b strings.Builder
	m.WritePrometheus(&b, sessions)
	out := b.String()
	if !strings.Contains(out, "boringproxy_http_requests_total 7") {
		t.Fatalf("metrics output missing http request counter: %s", out)
	}
	if !strings.Contains(out, "boringproxy_streams_total 3") {
		t.Fatalf("metrics output missing stream counter: %s", out)
	}
	if !strings.Contains(out, "boringproxy_client_sessions 0") {
		t.Fatalf("metrics output missing session gauge: %s", out)
	}
}
