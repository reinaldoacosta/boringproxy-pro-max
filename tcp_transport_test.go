package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

func TestPeekClientHelloDetectsTunnelALPN(t *testing.T) {
	_, clientTLS := testTLSConfigs(t)
	clientSide, serverSide := net.Pipe()
	defer serverSide.Close()
	go func() {
		defer clientSide.Close()
		tlsConn := tls.Client(clientSide, clientTLS)
		_ = tlsConn.Handshake()
	}()

	hello, _, err := peekClientHello(serverSide)
	if err != nil {
		t.Fatal(err)
	}
	if !hasALPN(hello.SupportedProtos, tunnelALPN) {
		t.Fatalf("peeked ClientHello did not include %q: %v", tunnelALPN, hello.SupportedProtos)
	}
}

func TestTCPTLSSessionAndHTTPProxy(t *testing.T) {
	serverTLS, clientTLS := testTLSConfigs(t)

	db, err := NewDatabase(t.TempDir())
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
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				tlsConn := tls.Server(raw, serverTLS)
				if err := tlsConn.Handshake(); err != nil {
					_ = raw.Close()
					return
				}
				srv.serveTCPTunnelTLS(tlsConn)
			}(raw)
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		for _, active := range sessions.Sessions() {
			_ = active.Session.Close()
		}
	})

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tcp-ok")
	}))
	defer backend.Close()
	parsedBackend, _ := url.Parse(backend.URL)
	backendPort, err := strconv.Atoi(parsedBackend.Port())
	if err != nil {
		t.Fatal(err)
	}

	tunnel := Tunnel{
		Domain:         "tcp.example.com",
		Owner:          "admin",
		ClientName:     "test-client",
		ClientAddress:  "127.0.0.1",
		ClientPort:     backendPort,
		TlsTermination: "server",
	}

	port := listener.Addr().(*net.TCPAddr).Port
	client := &Client{
		server:     net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		serverHost: "127.0.0.1",
		tunnelPort: port,
		httpsPort:  port,
		transport:  "tcp",
		token:      token,
		clientName: "test-client",
		metrics:    newMetrics(),
		tlsConfig:  clientTLS,
	}
	client.tunnels.Store(map[string]Tunnel{tunnel.Domain: tunnel})
	go client.runSessionLoop(ctx)

	deadline := time.Now().Add(5 * time.Second)
	for srv.sessions.Count() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := srv.sessions.Count(); got != 1 {
		t.Fatalf("expected 1 TCP connector session, got %d", got)
	}
	active := srv.sessions.Sessions()[0]
	if active.Session.RemoteAddr() == nil {
		t.Fatal("TCP session has nil remote address")
	}

	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.serveHTTPProxy(w, r, tunnel)
	}))
	defer front.Close()

	resp, err := http.Get(front.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "tcp-ok" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
	}
}

func TestSOCKS5DialContextAndConnectOverride(t *testing.T) {
	echoListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echoListener.Close() })
	go func() {
		for {
			conn, err := echoListener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(conn)
		}
	}()

	proxyAddr, requested := startTestSOCKS5Proxy(t, echoListener.Addr().String())
	base := &net.Dialer{Timeout: 3 * time.Second}

	cases := []struct {
		name         string
		connectAddr  string
		requestAddr  string
		expectedDest string
	}{
		{
			name:         "onion inherits port",
			connectAddr:  "hidden.example.onion",
			requestAddr:  "admin.example.com:443",
			expectedDest: "hidden.example.onion:443",
		},
		{
			name:         "onion explicit port",
			connectAddr:  "hidden.example.onion:8443",
			requestAddr:  "admin.example.com:443",
			expectedDest: "hidden.example.onion:8443",
		},
		{
			name:         "clearnet through tor",
			connectAddr:  "",
			requestAddr:  "admin.example.com:443",
			expectedDest: "admin.example.com:443",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dialContext, err := newClientDialContext(proxyAddr, tc.connectAddr, base)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := dialContext(ctx, "tcp", tc.requestAddr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()

			if _, err := io.WriteString(conn, "ping"); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, 4)
			if _, err := io.ReadFull(conn, reply); err != nil {
				t.Fatal(err)
			}
			if string(reply) != "ping" {
				t.Fatalf("echo reply = %q", string(reply))
			}

			select {
			case got := <-requested:
				if got != tc.expectedDest {
					t.Fatalf("SOCKS5 destination = %q, want %q", got, tc.expectedDest)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("SOCKS5 proxy did not receive a request")
			}
		})
	}
}

func TestClientTransportSelectionAndConnectOverride(t *testing.T) {
	mode, err := normalizeClientTransport("auto", "")
	if err != nil || mode != "quic" {
		t.Fatalf("auto without socks = %q, %v", mode, err)
	}
	mode, err = normalizeClientTransport("auto", "127.0.0.1:9050")
	if err != nil || mode != "tcp" {
		t.Fatalf("auto with socks = %q, %v", mode, err)
	}
	mode, err = normalizeClientTransport("", "127.0.0.1:9050")
	if err != nil || mode != "tcp" {
		t.Fatalf("empty with socks = %q, %v", mode, err)
	}
	if _, err := normalizeClientTransport("quic", "127.0.0.1:9050"); err == nil {
		t.Fatal("expected error for QUIC transport with SOCKS5")
	}
	if _, err := normalizeClientTransport("bogus", ""); err == nil {
		t.Fatal("expected error for invalid transport")
	}

	client, err := NewClient(&ClientConfig{
		ServerAddr:  "https://admin.example.com:8443/",
		Token:       "token",
		Socks5Proxy: "127.0.0.1:9050",
		ConnectAddr: "hidden.example.onion",
	})
	if err != nil {
		t.Fatal(err)
	}
	if client.transport != "tcp" || client.httpsPort != 8443 || client.serverHost != "admin.example.com" {
		t.Fatalf("unexpected client config: transport=%q httpsPort=%d serverHost=%q", client.transport, client.httpsPort, client.serverHost)
	}
	httpTransport, ok := client.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatal("client HTTP transport has unexpected type")
	}
	if httpTransport.Proxy != nil || httpTransport.DialContext == nil {
		t.Fatal("expected custom SOCKS5 dialer to replace environment proxy settings")
	}

	if _, err := NewClient(&ClientConfig{ServerAddr: "admin.example.com", Token: "token", Socks5Proxy: "127.0.0.1"}); err == nil {
		t.Fatal("expected error for SOCKS5 address without a port")
	}

	overrideCases := []struct {
		orig, override, want string
	}{
		{"admin.example.com:443", "hidden.example.onion", "hidden.example.onion:443"},
		{"admin.example.com:8443", "hidden.example.onion:443", "hidden.example.onion:443"},
		{"admin.example.com:443", "", "admin.example.com:443"},
	}
	for _, tc := range overrideCases {
		got, err := applyConnectOverride(tc.orig, tc.override)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Fatalf("applyConnectOverride(%q, %q) = %q, want %q", tc.orig, tc.override, got, tc.want)
		}
	}
}

func startTestSOCKS5Proxy(t *testing.T, forwardAddr string) (string, <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	requested := make(chan string, 8)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go handleTestSOCKS5(conn, forwardAddr, requested)
		}
	}()
	return listener.Addr().String(), requested
}

func handleTestSOCKS5(conn net.Conn, forwardAddr string, requested chan<- string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil || header[0] != 5 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[0] != 5 || req[1] != 1 {
		return
	}
	var host string
	switch req[3] {
	case 1:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		host = net.IP(buf).String()
	case 3:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return
		}
		hostBuf := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(conn, hostBuf); err != nil {
			return
		}
		host = string(hostBuf)
	case 4:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		host = net.IP(buf).String()
	default:
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf))
	requested <- net.JoinHostPort(host, strconv.Itoa(port))

	backend, err := net.DialTimeout("tcp", forwardAddr, 2*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer backend.Close()
	if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(backend, conn)
		_ = closeWriteConn(backend)
	}()
	_, _ = io.Copy(conn, backend)
	<-done
}
