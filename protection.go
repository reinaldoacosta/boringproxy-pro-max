package main

import (
	"bufio"
	"errors"
	"hash/fnv"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// Per-IP HTTP request budget: 500 requests/second with a 500-request burst.
	// Exceeding it locks the source IP out for 10 seconds. This is deliberately
	// generous for shared/CGNAT connections while still bounding request floods.
	perIPRequestRate    = 500.0
	perIPRequestBurst   = 500.0
	perIPRequestLockout = 10 * time.Second

	// Connection establishment limit per IP. Large enough for browsers and
	// connector reconnects, but prevents one source from cycling handshakes.
	perIPConnectionRate    = 100.0
	perIPConnectionBurst   = 200.0
	perIPConnectionLockout = 10 * time.Second

	rateLimiterShards          = 64
	rateLimiterEntriesPerShard = 1024
	rateLimiterStaleAfter      = 5 * time.Minute

	maxGlobalConnections     = 4096
	maxConnectionsPerIP      = 128
	maxConcurrentHandshakes  = 512
	maxDataPlaneRequests     = 2048
	maxAdminRequests         = 256
	maxTunnelRequests        = 512
	maxSSESubscribers        = 16
	maxPendingTunnelRequests = 256
	maxPendingLoginCodes     = 1024
	maxSessionsPerClient     = 32

	maxHTTPHeaderBytes       = 32 << 10
	maxAdminRequestBodyBytes = 1 << 20
	maxLoginRequestBodyBytes = 64 << 10
	maxAdminBodyDuration     = 30 * time.Second
	tlsHandshakeTimeout      = 10 * time.Second
	httpReadHeaderTimeout    = 10 * time.Second
	httpIdleTimeout          = 60 * time.Second
	httpBodyIdleTimeout      = 30 * time.Second
	httpResponseWriteIdle    = 30 * time.Second

	basicAuthMaxFailures         = 10
	basicAuthFailureWindow       = time.Minute
	basicAuthBlockDuration       = time.Minute
	authFailureLimiterMaxEntries = 10000
)

type ipTokenBucket struct {
	tokens      float64
	last        time.Time
	lockedUntil time.Time
	lastSeen    time.Time
}

type ipRateLimiterShard struct {
	mu      sync.Mutex
	entries map[string]*ipTokenBucket
}

// ipRateLimiter is a bounded, sharded per-IP token bucket. Memory is capped by
// evicting stale entries when a shard reaches its entry limit, so an attacker
// rotating through many source addresses cannot turn the limiter into a memory
// exhaustion vector.
type ipRateLimiter struct {
	rate    float64
	burst   float64
	lockout time.Duration
	shards  [rateLimiterShards]ipRateLimiterShard
}

func newIPRateLimiter(rate, burst float64, lockout time.Duration) *ipRateLimiter {
	l := &ipRateLimiter{rate: rate, burst: burst, lockout: lockout}
	for i := range l.shards {
		l.shards[i].entries = make(map[string]*ipTokenBucket)
	}
	return l
}

func (l *ipRateLimiter) shardFor(ip string) *ipRateLimiterShard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(ip))
	return &l.shards[h.Sum32()%rateLimiterShards]
}

func (l *ipRateLimiter) Allow(ip string) (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	ip = limitIPKey(ip)
	now := time.Now()
	shard := l.shardFor(ip)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	bucket, ok := shard.entries[ip]
	if !ok {
		if len(shard.entries) >= rateLimiterEntriesPerShard {
			pruneRateLimiterShard(shard, now)
		}
		bucket = &ipTokenBucket{tokens: l.burst, last: now, lastSeen: now}
		shard.entries[ip] = bucket
	}
	bucket.lastSeen = now

	if !bucket.lockedUntil.IsZero() {
		if now.Before(bucket.lockedUntil) {
			return false, time.Until(bucket.lockedUntil)
		}
		bucket.lockedUntil = time.Time{}
		bucket.tokens = l.burst
		bucket.last = now
	}

	if elapsed := now.Sub(bucket.last).Seconds(); elapsed > 0 {
		bucket.tokens += elapsed * l.rate
		if bucket.tokens > l.burst {
			bucket.tokens = l.burst
		}
		bucket.last = now
	}

	if bucket.tokens >= 1 {
		bucket.tokens--
		return true, 0
	}

	if l.lockout > 0 {
		bucket.lockedUntil = now.Add(l.lockout)
		bucket.tokens = 0
		return false, l.lockout
	}
	retry := time.Second
	if l.rate > 0 {
		retry = time.Duration(float64(time.Second) / l.rate)
		if retry < time.Millisecond {
			retry = time.Millisecond
		}
	}
	return false, retry
}

// PeekLimited reports whether the IP is already over budget or locked out
// without consuming a token. It is used by QUIC source-address validation to
// decide when to require an extra Retry round trip.
func (l *ipRateLimiter) PeekLimited(ip string) bool {
	if l == nil {
		return false
	}
	ip = limitIPKey(ip)
	now := time.Now()
	shard := l.shardFor(ip)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	bucket, ok := shard.entries[ip]
	if !ok {
		return false
	}
	if !bucket.lockedUntil.IsZero() {
		if now.Before(bucket.lockedUntil) {
			return true
		}
		return false
	}
	tokens := bucket.tokens
	if elapsed := now.Sub(bucket.last).Seconds(); elapsed > 0 {
		tokens += elapsed * l.rate
		if tokens > l.burst {
			tokens = l.burst
		}
	}
	return tokens < 1
}

func pruneRateLimiterShard(shard *ipRateLimiterShard, now time.Time) {
	for key, bucket := range shard.entries {
		if now.Sub(bucket.lastSeen) > rateLimiterStaleAfter && !now.Before(bucket.lockedUntil) {
			delete(shard.entries, key)
		}
	}
	if len(shard.entries) < rateLimiterEntriesPerShard {
		return
	}
	for key, bucket := range shard.entries {
		if !now.Before(bucket.lockedUntil) {
			delete(shard.entries, key)
			if len(shard.entries) < rateLimiterEntriesPerShard {
				return
			}
		}
	}
	for key := range shard.entries {
		delete(shard.entries, key)
		return
	}
}

func retryAfterHeader(d time.Duration) string {
	seconds := int(math.Ceil(d.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	return strconv.Itoa(seconds)
}

// limitIPKey normalizes a remote address or host into a rate-limit key. IPv4
// hosts use the exact address; IPv6 uses the /64 prefix so rotating addresses
// inside one allocation does not bypass the limit.
func limitIPKey(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	if i := strings.IndexByte(addr, '%'); i >= 0 {
		addr = addr[:i]
	}
	if ip := net.ParseIP(addr); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
		return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return addr
}

func clientIPForLimit(r *http.Request) string {
	if r == nil {
		return "unknown"
	}
	return limitIPKey(r.RemoteAddr)
}

type authFailureState struct {
	failures     int
	windowStart  time.Time
	blockedUntil time.Time
}

// failureLimiter tracks authentication failures per IP with a bounded entry
// table. It preserves the existing Basic Auth rule (10 failures/minute ->
// 1 minute block) and is shared by Basic Auth and admin login.
type failureLimiter struct {
	mu         sync.Mutex
	entries    map[string]*authFailureState
	threshold  int
	window     time.Duration
	block      time.Duration
	maxEntries int
}

func newFailureLimiter(threshold int, window, block time.Duration, maxEntries int) *failureLimiter {
	return &failureLimiter{
		entries:    make(map[string]*authFailureState),
		threshold:  threshold,
		window:     window,
		block:      block,
		maxEntries: maxEntries,
	}
}

func (f *failureLimiter) Blocked(ip string) bool {
	if f == nil {
		return false
	}
	ip = limitIPKey(ip)
	now := time.Now()

	f.mu.Lock()
	defer f.mu.Unlock()
	state, ok := f.entries[ip]
	if !ok {
		return false
	}
	if now.Before(state.blockedUntil) {
		return true
	}
	if now.Sub(state.windowStart) > f.window {
		delete(f.entries, ip)
	}
	return false
}

func (f *failureLimiter) RecordFailure(ip string) {
	if f == nil {
		return
	}
	ip = limitIPKey(ip)
	now := time.Now()

	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.entries) >= f.maxEntries {
		for key, state := range f.entries {
			if now.Sub(state.windowStart) > f.window && now.After(state.blockedUntil) {
				delete(f.entries, key)
			}
		}
		if len(f.entries) >= f.maxEntries {
			for key, state := range f.entries {
				if now.After(state.blockedUntil) {
					delete(f.entries, key)
					break
				}
			}
		}
		if len(f.entries) >= f.maxEntries {
			for key := range f.entries {
				delete(f.entries, key)
				break
			}
		}
	}

	state, ok := f.entries[ip]
	if !ok || now.Sub(state.windowStart) > f.window {
		state = &authFailureState{windowStart: now}
		f.entries[ip] = state
	}
	state.failures++
	if state.failures >= f.threshold {
		state.blockedUntil = now.Add(f.block)
		state.failures = 0
		state.windowStart = now
	}
}

func (f *failureLimiter) Clear(ip string) {
	if f == nil {
		return
	}
	ip = limitIPKey(ip)
	f.mu.Lock()
	delete(f.entries, ip)
	f.mu.Unlock()
}

var authFailures = newFailureLimiter(
	basicAuthMaxFailures,
	basicAuthFailureWindow,
	basicAuthBlockDuration,
	authFailureLimiterMaxEntries,
)

func basicAuthBlocked(ip string) bool {
	return authFailures.Blocked(ip)
}

func recordBasicAuthFailure(ip string) {
	authFailures.RecordFailure(ip)
}

func clearBasicAuthFailures(ip string) {
	authFailures.Clear(ip)
}

// AdmissionController enforces bounded concurrency across connections,
// handshakes, requests, tunnels, and SSE subscribers.
type AdmissionController struct {
	connSem      chan struct{}
	connMu       sync.Mutex
	connsByIP    map[string]int
	handshakeSem chan struct{}

	dataSem  chan struct{}
	adminSem chan struct{}

	tunnelMu       sync.Mutex
	tunnelInFlight map[string]int

	sseSem chan struct{}
}

func NewAdmissionController() *AdmissionController {
	return &AdmissionController{
		connSem:        make(chan struct{}, maxGlobalConnections),
		connsByIP:      make(map[string]int),
		handshakeSem:   make(chan struct{}, maxConcurrentHandshakes),
		dataSem:        make(chan struct{}, maxDataPlaneRequests),
		adminSem:       make(chan struct{}, maxAdminRequests),
		tunnelInFlight: make(map[string]int),
		sseSem:         make(chan struct{}, maxSSESubscribers),
	}
}

func (a *AdmissionController) AcquireConn(ip string) bool {
	if a == nil {
		return true
	}
	ip = limitIPKey(ip)
	select {
	case a.connSem <- struct{}{}:
	default:
		return false
	}
	a.connMu.Lock()
	if a.connsByIP[ip] >= maxConnectionsPerIP {
		a.connMu.Unlock()
		<-a.connSem
		return false
	}
	a.connsByIP[ip]++
	a.connMu.Unlock()
	return true
}

func (a *AdmissionController) ReleaseConn(ip string) {
	if a == nil {
		return
	}
	ip = limitIPKey(ip)
	a.connMu.Lock()
	if count := a.connsByIP[ip]; count <= 1 {
		delete(a.connsByIP, ip)
	} else {
		a.connsByIP[ip] = count - 1
	}
	a.connMu.Unlock()
	select {
	case <-a.connSem:
	default:
	}
}

func (a *AdmissionController) AcquireHandshake() bool {
	if a == nil {
		return true
	}
	select {
	case a.handshakeSem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (a *AdmissionController) ReleaseHandshake() {
	if a == nil {
		return
	}
	select {
	case <-a.handshakeSem:
	default:
	}
}

func (a *AdmissionController) AcquireAdminRequest() bool {
	if a == nil {
		return true
	}
	select {
	case a.adminSem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (a *AdmissionController) ReleaseAdminRequest() {
	if a == nil {
		return
	}
	select {
	case <-a.adminSem:
	default:
	}
}

func (a *AdmissionController) AcquireTunnelRequest(domain string) bool {
	if a == nil {
		return true
	}
	select {
	case a.dataSem <- struct{}{}:
	default:
		return false
	}
	a.tunnelMu.Lock()
	if a.tunnelInFlight[domain] >= maxTunnelRequests {
		a.tunnelMu.Unlock()
		<-a.dataSem
		return false
	}
	a.tunnelInFlight[domain]++
	a.tunnelMu.Unlock()
	return true
}

func (a *AdmissionController) ReleaseTunnelRequest(domain string) {
	if a == nil {
		return
	}
	a.tunnelMu.Lock()
	if count := a.tunnelInFlight[domain]; count <= 1 {
		delete(a.tunnelInFlight, domain)
	} else {
		a.tunnelInFlight[domain] = count - 1
	}
	a.tunnelMu.Unlock()
	select {
	case <-a.dataSem:
	default:
	}
}

func (a *AdmissionController) AcquireSSE() bool {
	if a == nil {
		return true
	}
	select {
	case a.sseSem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (a *AdmissionController) ReleaseSSE() {
	if a == nil {
		return
	}
	select {
	case <-a.sseSem:
	default:
	}
}

// admittedConn releases a connection admission slot exactly once when the
// underlying connection is closed.
type admittedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *admittedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.release != nil {
			c.release()
		}
	})
	return err
}

func (c *admittedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// timeoutResponseWriter applies an idle write deadline to normal HTTP
// responses while leaving the underlying ResponseWriter fully accessible
// through Unwrap. WebSocket hijacking clears the deadline so long-lived
// bidirectional connections are not broken.
type timeoutResponseWriter struct {
	http.ResponseWriter
	rc              *http.ResponseController
	lastDeadlineSet time.Time
}

func newTimeoutResponseWriter(w http.ResponseWriter) *timeoutResponseWriter {
	return &timeoutResponseWriter{
		ResponseWriter: w,
		rc:             http.NewResponseController(w),
	}
}

func (w *timeoutResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *timeoutResponseWriter) touchWriteDeadline() {
	now := time.Now()
	if w.lastDeadlineSet.IsZero() || now.Sub(w.lastDeadlineSet) >= time.Second {
		_ = w.rc.SetWriteDeadline(now.Add(httpResponseWriteIdle))
		w.lastDeadlineSet = now
	}
}

func (w *timeoutResponseWriter) WriteHeader(code int) {
	w.ResponseWriter.WriteHeader(code)
}

func (w *timeoutResponseWriter) Write(p []byte) (int, error) {
	w.touchWriteDeadline()
	return w.ResponseWriter.Write(p)
}

func (w *timeoutResponseWriter) Flush() {
	w.touchWriteDeadline()
	_ = w.rc.Flush()
}

func (w *timeoutResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	conn, rw, err := h.Hijack()
	if err == nil {
		_ = conn.SetDeadline(time.Time{})
	}
	return conn, rw, err
}

func (w *timeoutResponseWriter) clearDeadline() {
	_ = w.rc.SetWriteDeadline(time.Time{})
}

// adminBodyDeadlineReader imposes a total deadline on reading a small
// admin/API request body. It prevents slow POST bodies from occupying the
// reserved admin request budget indefinitely.
type adminBodyDeadlineReader struct {
	body     io.ReadCloser
	rc       *http.ResponseController
	deadline time.Duration
	started  bool
}

func (b *adminBodyDeadlineReader) Read(p []byte) (int, error) {
	if !b.started {
		b.started = true
		_ = b.rc.SetReadDeadline(time.Now().Add(b.deadline))
	}
	n, err := b.body.Read(p)
	if err != nil {
		_ = b.rc.SetReadDeadline(time.Time{})
	}
	return n, err
}

func (b *adminBodyDeadlineReader) Close() error {
	err := b.body.Close()
	_ = b.rc.SetReadDeadline(time.Time{})
	return err
}

// idleBodyReader resets a per-read idle deadline for streaming tunnel request
// bodies, allowing long uploads that keep making progress while terminating
// stalled uploads.
type idleBodyReader struct {
	body io.ReadCloser
	rc   *http.ResponseController
	idle time.Duration
}

func (b *idleBodyReader) Read(p []byte) (int, error) {
	_ = b.rc.SetReadDeadline(time.Now().Add(b.idle))
	n, err := b.body.Read(p)
	if err != nil {
		_ = b.rc.SetReadDeadline(time.Time{})
	}
	return n, err
}

func (b *idleBodyReader) Close() error {
	err := b.body.Close()
	_ = b.rc.SetReadDeadline(time.Time{})
	return err
}

func (p *Server) prepareRequestProtection(w *timeoutResponseWriter, r *http.Request, admin bool) {
	if r.Body == nil || r.Body == http.NoBody {
		return
	}
	if admin {
		r.Body = http.MaxBytesReader(w, r.Body, maxAdminRequestBodyBytes)
		r.Body = &adminBodyDeadlineReader{
			body:     r.Body,
			rc:       w.rc,
			deadline: maxAdminBodyDuration,
		}
		return
	}
	r.Body = &idleBodyReader{
		body: r.Body,
		rc:   w.rc,
		idle: httpBodyIdleTimeout,
	}
}

func parseFormLimited(w http.ResponseWriter, r *http.Request, maxBytes int64) error {
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	}
	return r.ParseForm()
}

func isMaxBytesFormError(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

func hardenedHTTP2Config() *http.HTTP2Config {
	return &http.HTTP2Config{
		MaxConcurrentStreams:      128,
		MaxDecoderHeaderTableSize: 4096,
		MaxEncoderHeaderTableSize: 4096,
		WriteByteTimeout:          httpResponseWriteIdle,
		SendPingTimeout:           30 * time.Second,
		PingTimeout:               15 * time.Second,
	}
}

func newHardenedHTTPServer(handler http.Handler, logger *log.Logger) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		IdleTimeout:       httpIdleTimeout,
		MaxHeaderBytes:    maxHTTPHeaderBytes,
		ErrorLog:          logger,
		HTTP2:             hardenedHTTP2Config(),
	}
}
