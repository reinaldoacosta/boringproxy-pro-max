package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"golang.org/x/net/proxy"
)

const (
	tcpTunnelHandshakeTimeout = 15 * time.Second
	yamuxAcceptBacklog        = 1024
	yamuxKeepAliveInterval    = 30 * time.Second
)

// hasALPN reports whether the client offered the given ALPN protocol.
func hasALPN(protos []string, want string) bool {
	for _, proto := range protos {
		if proto == want {
			return true
		}
	}
	return false
}

// tcpMultiplexedSession implements MultiplexedSession over a TLS/TCP connection
// using yamux. This lets connectors use TCP-only paths such as Tor SOCKS5,
// where QUIC/UDP is not available.
type tcpMultiplexedSession struct {
	conn      net.Conn
	session   *yamux.Session
	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	closeErr  error
}

func newTCPMultiplexedSession(conn net.Conn, serverSide bool) (*tcpMultiplexedSession, error) {
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.AcceptBacklog = yamuxAcceptBacklog
	cfg.KeepAliveInterval = yamuxKeepAliveInterval

	var (
		ys  *yamux.Session
		err error
	)
	if serverSide {
		ys, err = yamux.Server(conn, cfg)
	} else {
		ys, err = yamux.Client(conn, cfg)
	}
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &tcpMultiplexedSession{
		conn:    conn,
		session: ys,
		ctx:     ctx,
		cancel:  cancel,
	}
	go func() {
		select {
		case <-ys.CloseChan():
			cancel()
		case <-ctx.Done():
		}
	}()
	return s, nil
}

func (s *tcpMultiplexedSession) OpenStream(ctx context.Context, header StreamHeader) (net.Conn, error) {
	stream, err := openYamuxStream(ctx, s.session)
	if err != nil {
		return nil, err
	}
	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline {
		_ = stream.SetWriteDeadline(deadline)
	}
	err = writeJSONFrame(stream, header)
	if hasDeadline {
		_ = stream.SetWriteDeadline(time.Time{})
	}
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	return &tcpStreamConn{Stream: stream}, nil
}

func (s *tcpMultiplexedSession) AcceptStream(ctx context.Context) (StreamHeader, net.Conn, error) {
	stream, err := s.session.AcceptStreamWithContext(ctx)
	if err != nil {
		return StreamHeader{}, nil, err
	}
	var header StreamHeader
	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline {
		_ = stream.SetReadDeadline(deadline)
	}
	err = readJSONFrame(stream, &header)
	if hasDeadline {
		_ = stream.SetReadDeadline(time.Time{})
	}
	if err != nil {
		_ = stream.Close()
		return StreamHeader{}, nil, err
	}
	return header, &tcpStreamConn{Stream: stream}, nil
}

func (s *tcpMultiplexedSession) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		s.closeErr = s.session.Close()
	})
	return s.closeErr
}

func (s *tcpMultiplexedSession) Context() context.Context { return s.ctx }

func (s *tcpMultiplexedSession) RemoteAddr() net.Addr {
	if s.conn == nil {
		return nil
	}
	return s.conn.RemoteAddr()
}

// openYamuxStream opens a stream while honoring context cancellation. If the
// context expires while OpenStream is blocked on the accept backlog, the stream
// is closed as soon as it is eventually created.
func openYamuxStream(ctx context.Context, session *yamux.Session) (*yamux.Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type result struct {
		stream *yamux.Stream
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		stream, err := session.OpenStream()
		ch <- result{stream: stream, err: err}
	}()
	select {
	case <-ctx.Done():
		go func() {
			r := <-ch
			if r.stream != nil {
				_ = r.stream.Close()
			}
		}()
		return nil, ctx.Err()
	case r := <-ch:
		return r.stream, r.err
	}
}

// tcpStreamConn adapts a yamux stream to the half-close semantics used by the
// rest of the tunnel code. yamux Stream.Close sends a FIN for the local write
// direction, so it maps directly to CloseWrite.
type tcpStreamConn struct {
	*yamux.Stream
}

func (c *tcpStreamConn) CloseWrite() error { return c.Stream.Close() }

// TCPDialer establishes connector sessions over TLS/TCP with an ALPN matching
// the QUIC tunnel protocol.
type TCPDialer struct {
	Addr        string
	TLSConfig   *tls.Config
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d *TCPDialer) DialSession(ctx context.Context) (MultiplexedSession, error) {
	tlsConfig := d.TLSConfig
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	} else {
		tlsConfig = tlsConfig.Clone()
	}
	if !hasALPN(tlsConfig.NextProtos, tunnelALPN) {
		tlsConfig.NextProtos = append(tlsConfig.NextProtos, tunnelALPN)
	}

	dial := d.DialContext
	if dial == nil {
		nd := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		dial = nd.DialContext
	}

	rawConn, err := dial(ctx, "tcp", d.Addr)
	if err != nil {
		return nil, err
	}

	handshakeCtx := ctx
	cancel := func() {}
	if _, ok := ctx.Deadline(); !ok {
		handshakeCtx, cancel = context.WithTimeout(ctx, tcpTunnelHandshakeTimeout)
	}
	defer cancel()
	if deadline, ok := handshakeCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}
	tlsConn := tls.Client(rawConn, tlsConfig)
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Time{})
	if proto := tlsConn.ConnectionState().NegotiatedProtocol; proto != tunnelALPN {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("server did not negotiate ALPN %q (got %q)", tunnelALPN, proto)
	}

	session, err := newTCPMultiplexedSession(tlsConn, false)
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	return session, nil
}

// normalizeClientTransport resolves the client tunnel transport mode. SOCKS5
// implies TCP because Tor does not carry QUIC/UDP traffic.
func normalizeClientTransport(transport, socks5Proxy string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(transport))
	hasSocks := strings.TrimSpace(socks5Proxy) != ""
	if mode == "" || mode == "auto" {
		if hasSocks {
			return "tcp", nil
		}
		return "quic", nil
	}
	switch mode {
	case "quic":
		if hasSocks {
			return "", errors.New("-socks5 requires TCP transport; use -transport tcp or -transport auto")
		}
		return "quic", nil
	case "tcp":
		return "tcp", nil
	default:
		return "", fmt.Errorf("invalid transport %q (expected auto, quic, or tcp)", transport)
	}
}

func newSOCKS5Dialer(proxyAddr string, forward *net.Dialer) (proxy.ContextDialer, error) {
	raw := strings.TrimSpace(proxyAddr)
	if raw == "" {
		return nil, errors.New("SOCKS5 proxy address is empty")
	}
	if !strings.Contains(raw, "://") {
		raw = "socks5://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid SOCKS5 proxy address: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q (use socks5:// or socks5h://)", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("SOCKS5 proxy address needs a host")
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return nil, fmt.Errorf("SOCKS5 proxy address %q must include a port (for example 127.0.0.1:9050)", proxyAddr)
	}

	var auth *proxy.Auth
	if u.User != nil {
		password, _ := u.User.Password()
		auth = &proxy.Auth{User: u.User.Username(), Password: password}
	}
	dialer, err := proxy.SOCKS5("tcp", u.Host, auth, forward)
	if err != nil {
		return nil, err
	}
	contextDialer, ok := dialer.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("SOCKS5 dialer does not support contexts")
	}
	return contextDialer, nil
}

// newClientDialContext builds the dialer used for both API requests and TCP
// tunnel sessions. When connectAddr is set (for example an .onion address),
// the original destination host is replaced while preserving the port unless
// connectAddr specifies one. SOCKS5 proxy destination resolution is performed
// by the proxy, avoiding local DNS leaks.
func newClientDialContext(socks5Proxy, connectAddr string, base *net.Dialer) (func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	if base == nil {
		base = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	}
	var socksDial proxy.ContextDialer
	if strings.TrimSpace(socks5Proxy) != "" {
		dialer, err := newSOCKS5Dialer(socks5Proxy, base)
		if err != nil {
			return nil, err
		}
		socksDial = dialer
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		target, err := applyConnectOverride(addr, connectAddr)
		if err != nil {
			return nil, err
		}
		if socksDial != nil {
			return socksDial.DialContext(ctx, "tcp", target)
		}
		return base.DialContext(ctx, network, target)
	}, nil
}

func applyConnectOverride(origAddr, override string) (string, error) {
	override = strings.TrimSpace(override)
	if override == "" {
		return origAddr, nil
	}
	_, origPort, err := net.SplitHostPort(origAddr)
	if err != nil {
		return "", fmt.Errorf("invalid target address %q: %w", origAddr, err)
	}
	host := override
	port := origPort
	if h, p, splitErr := net.SplitHostPort(override); splitErr == nil {
		host = h
		port = p
	} else {
		host = strings.Trim(override, "[]")
	}
	if host == "" {
		return "", errors.New("connect address host is empty")
	}
	if port == "" {
		return "", errors.New("connect address port is empty")
	}
	return net.JoinHostPort(host, port), nil
}

func serverHTTPSPort(server string) int {
	if _, portStr, err := net.SplitHostPort(server); err == nil {
		if port, parseErr := strconv.Atoi(portStr); parseErr == nil && port > 0 {
			return port
		}
	}
	return 443
}
