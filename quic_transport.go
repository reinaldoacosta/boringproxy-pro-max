package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	defaultTunnelPort          = 443
	defaultTunnelConnections   = 2
	maxTunnelStreams           = 16384
	maxSharedQUICStreams       = 4096
	maxQUICIncomingUniStreams  = 16 // HTTP/3 needs a few unidirectional control streams
	quicHandshakeIdleTimeout   = 10 * time.Second
	quicMaxIdleTimeout         = 60 * time.Second
	quicKeepAlivePeriod        = 15 * time.Second
	quicStreamReceiveWindow    = 1024 * 1024
	quicMaxStreamReceiveWindow = 6 * 1024 * 1024
	quicConnReceiveWindow      = 4 * 1024 * 1024
	quicMaxConnReceiveWindow   = 64 * 1024 * 1024

	publicHTTP3MaxStreams      = 128
	publicHTTP3StreamWindow    = 256 * 1024
	publicHTTP3MaxStreamWindow = 1024 * 1024
	publicHTTP3ConnWindow      = 1024 * 1024
	publicHTTP3MaxConnWindow   = 8 * 1024 * 1024
)

var errTooManyConnections = errors.New("too many connections")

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

// publicHTTP3QUICConfig is used when the public HTTP/3 listener has its own
// UDP socket. It avoids giving unauthenticated browsers the connector-sized
// stream and flow-control limits.
func publicHTTP3QUICConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:           quicHandshakeIdleTimeout,
		MaxIdleTimeout:                 quicMaxIdleTimeout,
		KeepAlivePeriod:                quicKeepAlivePeriod,
		MaxIncomingStreams:             publicHTTP3MaxStreams,
		MaxIncomingUniStreams:          maxQUICIncomingUniStreams,
		InitialStreamReceiveWindow:     publicHTTP3StreamWindow,
		MaxStreamReceiveWindow:         publicHTTP3MaxStreamWindow,
		InitialConnectionReceiveWindow: publicHTTP3ConnWindow,
		MaxConnectionReceiveWindow:     publicHTTP3MaxConnWindow,
	}
}

// quicProtection carries optional admission, per-IP rate limiting, and metrics
// into a QUIC listener.
type quicProtection struct {
	admission   *AdmissionController
	connLimiter *ipRateLimiter
	metrics     *Metrics
}

// QUICTransport is the server-side SessionTransport backed by QUIC. It can
// optionally share its UDP listener with an HTTP/3 edge server, dispatching
// connections by their negotiated ALPN.
type QUICTransport struct {
	listener    *quic.Listener
	http3Server *http3.Server
	transport   *quic.Transport
	packetConn  *net.UDPConn
}

func listenQUIC(addr string, tlsConfig *tls.Config, quicConfig *quic.Config, protection *quicProtection) (*quic.Listener, *quic.Transport, *net.UDPConn, error) {
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	}
	if quicConfig == nil {
		quicConfig = defaultQUICConfig()
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, nil, nil, err
	}
	pc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, nil, nil, err
	}

	transport := &quic.Transport{Conn: pc}
	if protection != nil && protection.connLimiter != nil {
		transport.VerifySourceAddress = func(remote net.Addr) bool {
			return protection.connLimiter.PeekLimited(limitIPKey(remote.String()))
		}
	}
	if protection != nil && (protection.admission != nil || protection.connLimiter != nil) {
		transport.ConnContext = func(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
			ip := limitIPKey(info.RemoteAddr.String())
			acquired := false
			if protection.admission != nil {
				if !protection.admission.AcquireConn(ip) {
					if protection.metrics != nil {
						protection.metrics.RejectedConnections.Add(1)
					}
					return nil, errTooManyConnections
				}
				acquired = true
			}
			if protection.connLimiter != nil {
				if allowed, _ := protection.connLimiter.Allow(ip); !allowed {
					if acquired {
						protection.admission.ReleaseConn(ip)
					}
					if protection.metrics != nil {
						protection.metrics.RejectedConnections.Add(1)
					}
					return nil, errTooManyConnections
				}
			}
			if acquired {
				go func() {
					<-ctx.Done()
					protection.admission.ReleaseConn(ip)
				}()
			}
			return ctx, nil
		}
	}

	listener, err := transport.Listen(tlsConfig, quicConfig)
	if err != nil {
		_ = transport.Close()
		_ = pc.Close()
		return nil, nil, nil, err
	}
	return listener, transport, pc, nil
}

func NewQUICTransport(addr string, tlsConfig *tls.Config, quicConfig *quic.Config, protection ...quicProtection) (*QUICTransport, error) {
	var prot *quicProtection
	if len(protection) > 0 {
		prot = &protection[0]
	}
	listener, transport, pc, err := listenQUIC(addr, tlsConfig, quicConfig, prot)
	if err != nil {
		return nil, err
	}
	return &QUICTransport{listener: listener, transport: transport, packetConn: pc}, nil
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
func StartHTTP3Listener(ctx context.Context, addr string, tlsConfig *tls.Config, quicConfig *quic.Config, server *http3.Server, protection ...quicProtection) (func(), error) {
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	}
	tlsConfig = tlsConfig.Clone()
	tlsConfig.NextProtos = []string{http3.NextProtoH3}
	if quicConfig == nil {
		quicConfig = publicHTTP3QUICConfig()
	}
	var prot *quicProtection
	if len(protection) > 0 {
		prot = &protection[0]
	}
	listener, transport, pc, err := listenQUIC(addr, tlsConfig, quicConfig, prot)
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
	return func() {
		_ = listener.Close()
		_ = transport.Close()
		_ = pc.Close()
	}, nil
}

func (t *QUICTransport) Close() error {
	var err error
	if t.listener != nil {
		err = t.listener.Close()
	}
	if t.transport != nil {
		if closeErr := t.transport.Close(); err == nil {
			err = closeErr
		}
	}
	if t.packetConn != nil {
		if closeErr := t.packetConn.Close(); err == nil {
			err = closeErr
		}
	}
	return err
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
