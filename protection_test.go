package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPerIPRequestRateLimitDefaults(t *testing.T) {
	limiter := newIPRateLimiter(perIPRequestRate, perIPRequestBurst, perIPRequestLockout)
	ip := "192.0.2.10"
	for i := 0; i < 500; i++ {
		ok, _ := limiter.Allow(ip)
		if !ok {
			t.Fatalf("request %d unexpectedly denied within the 500 rps budget", i+1)
		}
	}

	ok, retryAfter := limiter.Allow(ip)
	if ok {
		t.Fatal("501st request should have triggered the lockout")
	}
	if retryAfter < 9*time.Second || retryAfter > 11*time.Second {
		t.Fatalf("lockout duration = %v, want about 10s", retryAfter)
	}
	if ok, _ := limiter.Allow(ip); ok {
		t.Fatal("request while locked out should be denied")
	}
	if ok, _ := limiter.Allow("192.0.2.11"); !ok {
		t.Fatal("a different IP should not be affected by another IP's lockout")
	}
}

func TestIPRateLimiterLockoutExpires(t *testing.T) {
	limiter := newIPRateLimiter(1, 1, 20*time.Millisecond)
	ip := "192.0.2.30"
	if ok, _ := limiter.Allow(ip); !ok {
		t.Fatal("first request should be allowed")
	}
	if ok, _ := limiter.Allow(ip); ok {
		t.Fatal("second immediate request should be denied")
	}
	time.Sleep(30 * time.Millisecond)
	if ok, _ := limiter.Allow(ip); !ok {
		t.Fatal("request after lockout expiry should be allowed again")
	}
}

func TestIPRateLimiterNormalizesIPv6ToPrefix(t *testing.T) {
	limiter := newIPRateLimiter(0, 1, 10*time.Second)
	if ok, _ := limiter.Allow("[2001:db8:1:2::1]:443"); !ok {
		t.Fatal("first request should be allowed")
	}
	if ok, _ := limiter.Allow("[2001:db8:1:2::2]:8443"); ok {
		t.Fatal("a different address in the same /64 should share the same bucket")
	}
	if ok, _ := limiter.Allow("[2001:db8:1:3::1]:443"); !ok {
		t.Fatal("a different /64 should have its own bucket")
	}
}

func TestFailureLimiterThresholdAndBounds(t *testing.T) {
	limiter := newFailureLimiter(2, time.Minute, time.Minute, 3)
	ip := "198.51.100.20"
	if limiter.Blocked(ip) {
		t.Fatal("fresh IP should not be blocked")
	}
	limiter.RecordFailure(ip)
	if limiter.Blocked(ip) {
		t.Fatal("IP should not be blocked after one failure")
	}
	limiter.RecordFailure(ip)
	if !limiter.Blocked(ip) {
		t.Fatal("IP should be blocked after reaching the threshold")
	}
	limiter.Clear(ip)
	if limiter.Blocked(ip) {
		t.Fatal("Clear should remove the failure block")
	}

	for i := 0; i < 100; i++ {
		limiter.RecordFailure(fmt.Sprintf("203.0.113.%d", i+1))
	}
	if len(limiter.entries) > 3 {
		t.Fatalf("failure limiter retained %d entries, want at most 3", len(limiter.entries))
	}
}

func TestAdmissionControllerConnectionCaps(t *testing.T) {
	a := NewAdmissionController()
	ip := "203.0.113.50"
	for i := 0; i < maxConnectionsPerIP; i++ {
		if !a.AcquireConn(ip) {
			t.Fatalf("connection %d denied before per-IP cap", i+1)
		}
	}
	if a.AcquireConn(ip) {
		t.Fatal("per-IP connection cap was not enforced")
	}
	if !a.AcquireConn("203.0.113.51") {
		t.Fatal("a different IP should still be admitted")
	}
	a.ReleaseConn(ip)
	if !a.AcquireConn(ip) {
		t.Fatal("releasing a connection should free a per-IP slot")
	}
}

func TestAdmissionControllerSSECap(t *testing.T) {
	a := NewAdmissionController()
	for i := 0; i < maxSSESubscribers; i++ {
		if !a.AcquireSSE() {
			t.Fatalf("SSE subscriber %d denied before cap", i+1)
		}
	}
	if a.AcquireSSE() {
		t.Fatal("SSE subscriber cap was not enforced")
	}
	a.ReleaseSSE()
	if !a.AcquireSSE() {
		t.Fatal("releasing an SSE slot should allow a new subscriber")
	}
}

func TestHandleHTTPRequestRateLimitResponse(t *testing.T) {
	dir := t.TempDir() + string(os.PathSeparator)
	db, err := NewDatabase(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	metrics := newMetrics()
	s := &Server{
		db:              db,
		metrics:         metrics,
		admission:       NewAdmissionController(),
		httpRateLimiter: newIPRateLimiter(2, 2, 10*time.Second),
	}

	makeReq := func(ip string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "http://unknown.example/", nil)
		req.RemoteAddr = ip
		return req
	}

	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		s.handleHTTPRequest(rec, makeReq("198.51.100.5:4321"))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("request %d status = %d, want %d", i+1, rec.Code, http.StatusNotFound)
		}
	}

	rec := httptest.NewRecorder()
	s.handleHTTPRequest(rec, makeReq("198.51.100.5:4321"))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited request status = %d, want %d", rec.Code, http.StatusTooManyRequests)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("rate-limited response missing Retry-After header")
	}
	if metrics.RateLimitedRequests.Load() != 1 {
		t.Fatalf("rate-limited metric = %d, want 1", metrics.RateLimitedRequests.Load())
	}

	rec = httptest.NewRecorder()
	s.handleHTTPRequest(rec, makeReq("198.51.100.6:4321"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unrelated IP status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestParseFormLimitedRejectsOversizedBody(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("access_token="+strings.Repeat("a", 128)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	err := parseFormLimited(rec, req, 32)
	if err == nil {
		t.Fatal("expected oversized form to be rejected")
	}
	if !isMaxBytesFormError(err) {
		t.Fatalf("expected MaxBytesError, got %v", err)
	}
}

func TestAllowHTTPTLSHost(t *testing.T) {
	routes := &routeSnapshot{
		AdminDomain: "admin.example.com",
		Tunnels: map[string]Tunnel{
			"app.example.com": {Domain: "app.example.com"},
		},
	}
	if !allowHTTPTLSHost("admin.example.com", routes, nil) {
		t.Fatal("admin domain should be allowed")
	}
	if !allowHTTPTLSHost("app.example.com", routes, nil) {
		t.Fatal("configured tunnel should be allowed")
	}
	if allowHTTPTLSHost("unknown.example.com", routes, nil) {
		t.Fatal("unknown SNI should be rejected before TLS handshake")
	}
	if allowHTTPTLSHost("", routes, nil) {
		t.Fatal("empty SNI should be rejected")
	}
	if !allowHTTPTLSHost("new.example.com", routes, []string{"acme-tls/1"}) {
		t.Fatal("ACME TLS-ALPN challenge SNI should be allowed")
	}
}

func TestPublicHTTP3QUICConfigIsStrict(t *testing.T) {
	cfg := publicHTTP3QUICConfig()
	if cfg.MaxIncomingStreams != publicHTTP3MaxStreams {
		t.Fatalf("public HTTP/3 MaxIncomingStreams = %d, want %d", cfg.MaxIncomingStreams, publicHTTP3MaxStreams)
	}
	if cfg.MaxIncomingStreams >= maxTunnelStreams {
		t.Fatalf("public HTTP/3 stream limit %d should be below connector limit %d", cfg.MaxIncomingStreams, maxTunnelStreams)
	}
}
