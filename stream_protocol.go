package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	streamProtocolVersion = 1
	tunnelALPN            = "boringproxy-tunnel/1"
	maxJSONFrameSize      = 16 * 1024
	copyBufferSize        = 32 * 1024
	streamOpenTimeout     = 10 * time.Second
)

const (
	streamKindRegister = "register"
	streamKindHTTP     = "http"
	streamKindTCP      = "tcp"
)

// StreamHeader is the small preamble sent at the start of every multiplexed
// stream. It is transport-agnostic: any multiplexed byte-stream transport can
// carry it.
type StreamHeader struct {
	Kind       string `json:"kind"`
	Domain     string `json:"domain,omitempty"`
	Token      string `json:"token,omitempty"`
	User       string `json:"user,omitempty"`
	ClientName string `json:"client_name,omitempty"`
	Version    int    `json:"version,omitempty"`
}

type RegisterResponse struct {
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	SessionID  string `json:"session_id,omitempty"`
	Owner      string `json:"owner,omitempty"`
	ClientName string `json:"client_name,omitempty"`
}

// MultiplexedSession is a single outbound connection from a connector that can
// carry many independent bidirectional streams in both directions.
type MultiplexedSession interface {
	OpenStream(ctx context.Context, header StreamHeader) (net.Conn, error)
	AcceptStream(ctx context.Context) (StreamHeader, net.Conn, error)
	Close() error
	Context() context.Context
	RemoteAddr() net.Addr
}

// SessionTransport accepts connector sessions on the server.
type SessionTransport interface {
	AcceptSession(ctx context.Context) (MultiplexedSession, error)
	Close() error
	Addr() net.Addr
}

// SessionDialer establishes outbound connector sessions.
type SessionDialer interface {
	DialSession(ctx context.Context) (MultiplexedSession, error)
}

func writeJSONFrame(w io.Writer, value interface{}) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(data) == 0 || len(data) > maxJSONFrameSize {
		return fmt.Errorf("invalid frame size %d", len(data))
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(data)))
	if _, err := w.Write(size[:]); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func readJSONFrame(r io.Reader, value interface{}) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > maxJSONFrameSize {
		return fmt.Errorf("invalid frame size %d", n)
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}

// quicStreamConn adapts a quic-go stream to net.Conn. Close closes the full
// stream (both directions); CloseWrite sends FIN while keeping the read side
// open for half-closed protocols such as raw TCP forwarding.
type quicStreamConn struct {
	stream    *quic.Stream
	conn      *quic.Conn
	closeOnce sync.Once
	closeErr  error
}

func (c *quicStreamConn) Read(p []byte) (int, error)  { return c.stream.Read(p) }
func (c *quicStreamConn) Write(p []byte) (int, error) { return c.stream.Write(p) }

func (c *quicStreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.stream.CancelRead(0)
		c.closeErr = c.stream.Close()
	})
	return c.closeErr
}

func (c *quicStreamConn) CloseWrite() error { return c.stream.Close() }

func (c *quicStreamConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *quicStreamConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

func (c *quicStreamConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *quicStreamConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *quicStreamConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

// quicMultiplexedSession implements MultiplexedSession over a single QUIC
// connection. Header framing lives here so the rest of the application does not
// depend on the transport implementation.
type quicMultiplexedSession struct {
	conn *quic.Conn
}

func newQUICMultiplexedSession(conn *quic.Conn) *quicMultiplexedSession {
	return &quicMultiplexedSession{conn: conn}
}

func (s *quicMultiplexedSession) OpenStream(ctx context.Context, header StreamHeader) (net.Conn, error) {
	stream, err := s.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if err := writeJSONFrame(stream, header); err != nil {
		stream.CancelRead(0)
		stream.CancelWrite(0)
		return nil, err
	}
	return &quicStreamConn{stream: stream, conn: s.conn}, nil
}

func (s *quicMultiplexedSession) AcceptStream(ctx context.Context) (StreamHeader, net.Conn, error) {
	stream, err := s.conn.AcceptStream(ctx)
	if err != nil {
		return StreamHeader{}, nil, err
	}
	var header StreamHeader
	if err := readJSONFrame(stream, &header); err != nil {
		stream.CancelRead(0)
		stream.CancelWrite(0)
		return StreamHeader{}, nil, err
	}
	return header, &quicStreamConn{stream: stream, conn: s.conn}, nil
}

func (s *quicMultiplexedSession) Close() error {
	return s.conn.CloseWithError(0, "")
}

func (s *quicMultiplexedSession) Context() context.Context {
	return s.conn.Context()
}

func (s *quicMultiplexedSession) RemoteAddr() net.Addr {
	return s.conn.RemoteAddr()
}

var copyBufferPool = sync.Pool{
	New: func() interface{} {
		buf := make([]byte, copyBufferSize)
		return &buf
	},
}

func pooledCopy(dst io.Writer, src io.Reader) (int64, error) {
	bufPtr := copyBufferPool.Get().(*[]byte)
	defer copyBufferPool.Put(bufPtr)
	return io.CopyBuffer(dst, src, *bufPtr)
}

func closeWriteConn(conn net.Conn) error {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

func copyHalfClose(dst net.Conn, src net.Conn) (int64, error) {
	n, err := pooledCopy(dst, src)
	_ = closeWriteConn(dst)
	return n, err
}

// proxyBidirectional copies bytes both ways between two connections, retaining
// TCP half-close semantics so long-lived protocols and streaming responses work.
func proxyBidirectional(a net.Conn, b net.Conn, metrics *Metrics) {
	proxyBidirectionalTracked(a, b, metrics, nil)
}

// proxyBidirectionalTracked is proxyBidirectional with an optional completion
// callback receiving bytes copied a->b (up) and b->a (down).
func proxyBidirectionalTracked(a net.Conn, b net.Conn, metrics *Metrics, onDone func(bytesUp, bytesDown int64)) {
	var bytesUp atomic.Int64
	var bytesDown atomic.Int64
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		n, _ := copyHalfClose(b, a)
		bytesUp.Add(n)
		if metrics != nil {
			metrics.BytesUp.Add(uint64(n))
		}
	}()

	go func() {
		defer wg.Done()
		n, _ := copyHalfClose(a, b)
		bytesDown.Add(n)
		if metrics != nil {
			metrics.BytesDown.Add(uint64(n))
		}
	}()

	wg.Wait()
	_ = a.Close()
	_ = b.Close()
	if onDone != nil {
		onDone(bytesUp.Load(), bytesDown.Load())
	}
}

var errNoConnectorSession = errors.New("no connected client session for tunnel")
