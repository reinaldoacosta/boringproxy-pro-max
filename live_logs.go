package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	logKindHTTP   = "http"
	logKindWS     = "ws"
	logKindStream = "stream"
	logKindTLS    = "tls"

	liveLogRingSize         = 1000
	liveLogSubscriberBuffer = 512
	liveLogRecentOnConnect  = 100
	liveLogMaxPathLen       = 2048
	liveLogMaxMessageLen    = 2048
	maxWSMessagePreview     = 512
)

// TrafficLogEvent is a single real-time traffic event shown in the admin live
// logs view. BytesIn are bytes sent from the client toward the application
// (upload); BytesOut are bytes sent from the application back to the client
// (download).
type TrafficLogEvent struct {
	ID         uint64    `json:"id"`
	Time       time.Time `json:"time"`
	Kind       string    `json:"kind"`
	Event      string    `json:"event,omitempty"`
	Domain     string    `json:"domain,omitempty"`
	Owner      string    `json:"owner,omitempty"`
	Client     string    `json:"client,omitempty"`
	Target     string    `json:"target,omitempty"`
	Method     string    `json:"method,omitempty"`
	Path       string    `json:"path,omitempty"`
	Proto      string    `json:"proto,omitempty"`
	Status     int       `json:"status,omitempty"`
	ClientIP   string    `json:"client_ip,omitempty"`
	Direction  string    `json:"direction,omitempty"`
	BytesIn    int64     `json:"bytes_in,omitempty"`
	BytesOut   int64     `json:"bytes_out,omitempty"`
	DurationMS int64     `json:"duration_ms,omitempty"`
	Message    string    `json:"message,omitempty"`
}

// LiveLogHub is an in-memory ring buffer and pub/sub fan-out for traffic
// events. Publishing never blocks the data path: slow subscribers simply drop
// events when their buffer is full.
type LiveLogHub struct {
	mu     sync.Mutex
	events []TrafficLogEvent
	subs   map[chan TrafficLogEvent]struct{}
	nextID atomic.Uint64
}

func NewLiveLogHub() *LiveLogHub {
	return &LiveLogHub{
		events: make([]TrafficLogEvent, 0, liveLogRingSize),
		subs:   make(map[chan TrafficLogEvent]struct{}),
	}
}

func (h *LiveLogHub) Add(ev TrafficLogEvent) TrafficLogEvent {
	if h == nil {
		return ev
	}
	ev.ID = h.nextID.Add(1)
	ev.Time = time.Now().UTC()
	ev.Domain = truncateString(ev.Domain, 255)
	ev.Owner = truncateString(ev.Owner, 255)
	ev.Client = truncateString(ev.Client, 255)
	ev.Target = truncateString(ev.Target, 512)
	ev.Path = truncateString(ev.Path, liveLogMaxPathLen)
	ev.ClientIP = truncateString(ev.ClientIP, 128)
	ev.Message = truncateString(ev.Message, liveLogMaxMessageLen)

	h.mu.Lock()
	h.events = append(h.events, ev)
	if len(h.events) > liveLogRingSize {
		trimmed := make([]TrafficLogEvent, liveLogRingSize)
		copy(trimmed, h.events[len(h.events)-liveLogRingSize:])
		h.events = trimmed
	}
	for ch := range h.subs {
		select {
		case ch <- ev:
		default:
		}
	}
	h.mu.Unlock()
	return ev
}

func (h *LiveLogHub) Recent(limit int) []TrafficLogEvent {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return copyRecentEvents(h.events, limit)
}

func copyRecentEvents(events []TrafficLogEvent, limit int) []TrafficLogEvent {
	if len(events) == 0 {
		return nil
	}
	if limit <= 0 || limit > len(events) {
		limit = len(events)
	}
	out := make([]TrafficLogEvent, limit)
	copy(out, events[len(events)-limit:])
	return out
}

// SubscribeRecent atomically takes a snapshot of recent events and registers a
// live subscriber, so no events between the snapshot and subscription are
// missed.
func (h *LiveLogHub) SubscribeRecent(limit, buffer int) (recent []TrafficLogEvent, ch <-chan TrafficLogEvent, cancel func()) {
	if h == nil {
		closed := make(chan TrafficLogEvent)
		close(closed)
		return nil, closed, func() {}
	}
	if buffer <= 0 {
		buffer = liveLogSubscriberBuffer
	}
	c := make(chan TrafficLogEvent, buffer)

	h.mu.Lock()
	recent = copyRecentEvents(h.events, limit)
	h.subs[c] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	cancel = func() {
		once.Do(func() {
			h.mu.Lock()
			delete(h.subs, c)
			h.mu.Unlock()
		})
	}
	return recent, c, cancel
}

func truncateString(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	// Avoid splitting a UTF-8 rune when truncating.
	cut := max
	for cut > 0 && (s[cut]&0xc0) == 0x80 {
		cut--
	}
	if cut == 0 {
		cut = max
	}
	return s[:cut] + "…"
}

func tunnelTarget(tunnel Tunnel) string {
	host := tunnel.ClientAddress
	if host == "" {
		host = "127.0.0.1"
	}
	if tunnel.ClientPort > 0 {
		return net.JoinHostPort(host, strconv.Itoa(tunnel.ClientPort))
	}
	return host
}

func requestPath(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	if p := r.URL.RequestURI(); p != "" {
		return p
	}
	return r.URL.Path
}

func clientIPForRequest(r *http.Request, behindProxy bool) string {
	if r == nil {
		return ""
	}
	ip := remoteHostOnly(r.RemoteAddr)
	if behindProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if first := strings.TrimSpace(strings.Split(xff, ",")[0]); first != "" {
				ip = first
			}
		}
	}
	return ip
}

func clientIPFromAddr(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return remoteHostOnly(addr.String())
}

// logResponseWriter wraps an http.ResponseWriter to capture status and body
// bytes while preserving streaming (Flush) and protocol upgrades (Hijack).
type logResponseWriter struct {
	http.ResponseWriter
	status     int
	bytes      int64
	hijacked   bool
	proxyError string
	wrapHijack func(net.Conn) net.Conn
}

func (w *logResponseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *logResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func (w *logResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
		return
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *logResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	conn, brw, err := h.Hijack()
	if err != nil {
		return nil, nil, err
	}
	w.hijacked = true
	if w.wrapHijack != nil {
		conn = w.wrapHijack(conn)
	}
	return conn, brw, nil
}

func (w *logResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

type countingReadCloser struct {
	r io.ReadCloser
	n *atomic.Int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n.Add(int64(n))
	}
	return n, err
}

func (c *countingReadCloser) Close() error {
	return c.r.Close()
}

// wsMessage is a complete WebSocket application message (or a close frame).
type wsMessage struct {
	Opcode    byte
	Size      int64
	Preview   []byte
	Truncated bool
}

// wsFrameParser incrementally parses RFC 6455 frames from a byte stream without
// buffering whole frames or modifying the underlying data.
type wsFrameParser struct {
	header []byte

	inFrame        bool
	frameFin       bool
	frameOpcode    byte
	frameMasked    bool
	frameMask      [4]byte
	frameRemaining int64
	frameTotal     int64
	frameRead      int64
	frameControl   []byte

	messageOpcode    byte
	messageSize      int64
	messagePreview   []byte
	messageTruncated bool

	broken bool
	onMsg  func(wsMessage)
}

func newWSFrameParser(onMsg func(wsMessage)) *wsFrameParser {
	return &wsFrameParser{
		header:         make([]byte, 0, 14),
		messagePreview: make([]byte, 0, maxWSMessagePreview),
		onMsg:          onMsg,
	}
}

func (p *wsFrameParser) feed(data []byte) {
	if p == nil || p.broken || len(data) == 0 {
		return
	}
	for len(data) > 0 && !p.broken {
		if !p.inFrame {
			p.header = append(p.header, data[0])
			data = data[1:]
			if !p.parseHeaderIfReady() {
				continue
			}
			if p.broken {
				return
			}
			if p.frameRemaining == 0 {
				p.finishFrame()
			}
			continue
		}
		if p.frameRemaining == 0 {
			p.finishFrame()
			continue
		}
		n := int64(len(data))
		if n > p.frameRemaining {
			n = p.frameRemaining
		}
		p.consumePayload(data[:n])
		data = data[n:]
		p.frameRemaining -= n
		if p.frameRemaining == 0 {
			p.finishFrame()
		}
	}
}

func (p *wsFrameParser) parseHeaderIfReady() bool {
	h := p.header
	if len(h) < 2 {
		return false
	}
	b0, b1 := h[0], h[1]
	fin := b0&0x80 != 0
	opcode := b0 & 0x0f
	masked := b1&0x80 != 0
	lengthCode := b1 & 0x7f

	pos := 2
	var payloadLen int64
	switch lengthCode {
	case 126:
		if len(h) < 4 {
			return false
		}
		payloadLen = int64(binary.BigEndian.Uint16(h[2:4]))
		pos = 4
	case 127:
		if len(h) < 10 {
			return false
		}
		v := binary.BigEndian.Uint64(h[2:10])
		if v > uint64(1<<62) {
			p.broken = true
			return true
		}
		payloadLen = int64(v)
		pos = 10
	default:
		payloadLen = int64(lengthCode)
	}

	if masked {
		if len(h) < pos+4 {
			return false
		}
		copy(p.frameMask[:], h[pos:pos+4])
		pos += 4
	}
	if len(h) < pos {
		return false
	}

	switch opcode {
	case 0, 1, 2, 8, 9, 10:
	default:
		p.broken = true
		return true
	}
	if opcode >= 8 && (payloadLen > 125 || !fin) {
		p.broken = true
		return true
	}
	if opcode == 0 && p.messageOpcode == 0 {
		p.broken = true
		return true
	}
	if opcode != 0 && opcode < 8 && p.messageOpcode != 0 {
		p.broken = true
		return true
	}

	p.header = p.header[:0]
	p.inFrame = true
	p.frameFin = fin
	p.frameOpcode = opcode
	p.frameMasked = masked
	p.frameRemaining = payloadLen
	p.frameTotal = payloadLen
	p.frameRead = 0
	p.frameControl = nil
	if opcode >= 8 {
		p.frameControl = make([]byte, 0, payloadLen)
	}
	if opcode == 1 || opcode == 2 {
		p.messageOpcode = opcode
		p.messageSize = 0
		p.messagePreview = p.messagePreview[:0]
		p.messageTruncated = false
	}
	return true
}

func (p *wsFrameParser) consumePayload(chunk []byte) {
	offset := p.frameRead
	if p.frameOpcode >= 8 {
		for i, raw := range chunk {
			b := raw
			if p.frameMasked {
				b ^= p.frameMask[(offset+int64(i))%4]
			}
			p.frameControl = append(p.frameControl, b)
		}
	} else {
		for i, raw := range chunk {
			b := raw
			if p.frameMasked {
				b ^= p.frameMask[(offset+int64(i))%4]
			}
			if len(p.messagePreview) < maxWSMessagePreview {
				p.messagePreview = append(p.messagePreview, b)
			}
		}
		p.messageSize += int64(len(chunk))
		if p.messageSize > int64(len(p.messagePreview)) {
			p.messageTruncated = true
		}
	}
	p.frameRead += int64(len(chunk))
}

func (p *wsFrameParser) finishFrame() {
	opcode := p.frameOpcode
	fin := p.frameFin
	if opcode >= 8 {
		if opcode == 8 && p.onMsg != nil {
			p.onMsg(wsMessage{
				Opcode:  8,
				Size:    p.frameTotal,
				Preview: append([]byte(nil), p.frameControl...),
			})
		}
	} else if fin && (p.messageOpcode == 1 || p.messageOpcode == 2) {
		msg := wsMessage{
			Opcode:    p.messageOpcode,
			Size:      p.messageSize,
			Preview:   append([]byte(nil), p.messagePreview...),
			Truncated: p.messageTruncated,
		}
		p.messageOpcode = 0
		p.messageSize = 0
		p.messagePreview = p.messagePreview[:0]
		p.messageTruncated = false
		if p.onMsg != nil {
			p.onMsg(msg)
		}
	}
	p.inFrame = false
	p.frameRemaining = 0
	p.frameOpcode = 0
	p.frameControl = nil
}

func formatWSMessage(msg wsMessage) string {
	switch msg.Opcode {
	case 1:
		text := strings.ToValidUTF8(string(msg.Preview), "\uFFFD")
		if msg.Truncated {
			text += "…"
		}
		return "text: " + text
	case 2:
		preview := hex.EncodeToString(msg.Preview)
		if msg.Truncated {
			preview += "…"
		}
		return fmt.Sprintf("binary (%d B): 0x%s", msg.Size, preview)
	case 8:
		if len(msg.Preview) >= 2 {
			code := binary.BigEndian.Uint16(msg.Preview[:2])
			reason := strings.TrimSpace(strings.ToValidUTF8(string(msg.Preview[2:]), "\uFFFD"))
			if reason != "" {
				return fmt.Sprintf("close (%d) %s", code, truncateString(reason, 256))
			}
			return fmt.Sprintf("close (%d)", code)
		}
		return "close"
	default:
		return fmt.Sprintf("frame opcode %d (%d B)", msg.Opcode, msg.Size)
	}
}

// wsLoggingConn wraps a hijacked WebSocket connection and emits parsed
// application messages in both directions.
type wsLoggingConn struct {
	net.Conn
	bytesIn     atomic.Int64
	bytesOut    atomic.Int64
	readParser  *wsFrameParser
	writeParser *wsFrameParser
}

func newWSLoggingConn(conn net.Conn, onMessage func(direction string, msg wsMessage)) *wsLoggingConn {
	c := &wsLoggingConn{Conn: conn}
	c.readParser = newWSFrameParser(func(msg wsMessage) {
		onMessage("in", msg)
	})
	c.writeParser = newWSFrameParser(func(msg wsMessage) {
		onMessage("out", msg)
	})
	return c
}

func (c *wsLoggingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.bytesIn.Add(int64(n))
		c.readParser.feed(p[:n])
	}
	return n, err
}

func (c *wsLoggingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.bytesOut.Add(int64(n))
		c.writeParser.feed(p[:n])
	}
	return n, err
}

func (c *wsLoggingConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
