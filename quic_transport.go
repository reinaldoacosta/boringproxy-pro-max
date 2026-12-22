package main

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	defaultTunnelPort          = 443
	defaultTunnelConnections   = 2
	maxTunnelStreams           = 16384
	maxQUICIncomingUniStreams  = 16 // HTTP/3 needs a few unidirectional control streams
	quicHandshakeIdleTimeout   = 10 * time.Second
	quicMaxIdleTimeout         = 60 * time.Second
	quicKeepAlivePeriod        = 15 * time.Second
	quicStreamReceiveWindow    = 1024 * 1024
	quicMaxStreamReceiveWindow = 6 * 1024 * 1024
	quicConnReceiveWindow      = 4 * 1024 * 1024
	quicMaxConnReceiveWindow   = 64 * 1024 * 1024
)

func defaultQUICConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:           quicHandshakeIdleTimeout,
		MaxIdleTimeout:                 quicMaxIdleTimeout,
		KeepAlivePeriod:                quicKeepAlivePeriod,
		MaxIncomingStreams:             maxTunnelStreams,
		MaxIncomingUniStreams:          maxQUICIncomingUniStreams,
		InitialStreamReceiveWindow:     quicStreamReceiveWindow,
		MaxStreamReceiveWindow:         quicMaxStreamReceiveWindow,
		InitialConnectionReceiveWindow: quicConnReceiveWindow,
		MaxConnectionReceiveWindow:     quicMaxConnReceiveWindow,
	}
}

// QUICTransport is the server-side SessionTransport backed by QUIC. It can
// optionally share its UDP listener with an HTTP/3 edge server, dispatching
// connections by their negotiated ALPN.
type QUICTransport struct {
	listener    *quic.Listener
	http3Server *http3.Server
}

func NewQUICTransport(addr string, tlsConfig *tls.Config, quicConfig *quic.Config) (*QUICTransport, error) {
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	}
	if quicConfig == nil {
		quicConfig = defaultQUICConfig()
	}
	listener, err := quic.ListenAddr(addr, tlsConfig, quicConfig)
	if err != nil {
		return nil, err
	}
	return &QUICTransport{listener: listener}, nil
}

// SetHTTP3Server allows public HTTP/3 connections (ALPN "h3") to share the
// tunnel UDP listener. It must be called before serving sessions.
func (t *QUICTransport) SetHTTP3Server(server *http3.Server) {
	t.http3Server = server
}

func (t *QUICTransport) AcceptSession(ctx context.Context) (MultiplexedSession, error) {
	for {
		conn, err := t.listener.Accept(ctx)
		if err != nil {
			return nil, err
		}
		if t.http3Server != nil && conn.ConnectionState().TLS.NegotiatedProtocol == http3.NextProtoH3 {
			go func(conn *quic.Conn) {
				_ = t.http3Server.ServeQUICConn(conn)
			}(conn)
			continue
		}
		return newQUICMultiplexedSession(conn), nil
	}
}

// StartHTTP3Listener serves HTTP/3 over a dedicated QUIC listener. It returns
// a close function that stops accepting new connections.
func StartHTTP3Listener(ctx context.Context, addr string, tlsConfig *tls.Config, quicConfig *quic.Config, server *http3.Server) (func(), error) {
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	}
	tlsConfig = tlsConfig.Clone()
	tlsConfig.NextProtos = []string{http3.NextProtoH3}
	if quicConfig == nil {
		quicConfig = defaultQUICConfig()
	}
	listener, err := quic.ListenAddr(addr, tlsConfig, quicConfig)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			go func(conn *quic.Conn) {
				_ = server.ServeQUICConn(conn)
			}(conn)
		}
	}()
	return func() { _ = listener.Close() }, nil
}

func (t *QUICTransport) Close() error {
	return t.listener.Close()
}

func (t *QUICTransport) Addr() net.Addr {
	return t.listener.Addr()
}

// QUICDialer is the connector-side SessionDialer backed by QUIC.
type QUICDialer struct {
	Addr       string
	TLSConfig  *tls.Config
	QUICConfig *quic.Config
}

func (d *QUICDialer) DialSession(ctx context.Context) (MultiplexedSession, error) {
	tlsConfig := d.TLSConfig
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	}
	quicConfig := d.QUICConfig
	if quicConfig == nil {
		quicConfig = defaultQUICConfig()
	}
	conn, err := quic.DialAddr(ctx, d.Addr, tlsConfig, quicConfig)
	if err != nil {
		return nil, err
	}
	return newQUICMultiplexedSession(conn), nil
}
