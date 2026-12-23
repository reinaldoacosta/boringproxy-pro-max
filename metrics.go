package main

import (
	"fmt"
	"io"
	"runtime"
	"sync/atomic"
)

// Metrics holds process-level counters exposed on the admin domain at
// /api/metrics. Counters are updated atomically so the hot path does not take
// locks or log per request.
type Metrics struct {
	ClientSessionsConnected atomic.Int64
	ClientSessionsTotal     atomic.Uint64
	StreamsActive           atomic.Int64
	StreamsTotal            atomic.Uint64
	StreamOpenErrors        atomic.Uint64
	HTTPRequests            atomic.Uint64
	HTTPProxyErrors         atomic.Uint64
	TLSHandshakeErrors      atomic.Uint64
	BackendDialErrors       atomic.Uint64
	Reconnects              atomic.Uint64
	BytesUp                 atomic.Uint64
	BytesDown               atomic.Uint64
	RateLimitedRequests     atomic.Uint64
	RequestsShed            atomic.Uint64
	RejectedConnections     atomic.Uint64
	SSELimitRejections      atomic.Uint64
}

func newMetrics() *Metrics {
	return &Metrics{}
}

func (m *Metrics) WritePrometheus(w io.Writer, sessions *SessionRegistry) {
	var sessionCount int
	if sessions != nil {
		sessionCount = sessions.Count()
	}
	fmt.Fprintf(w, "# HELP boringproxy_client_sessions Current connector sessions.\n")
	fmt.Fprintf(w, "# TYPE boringproxy_client_sessions gauge\n")
	fmt.Fprintf(w, "boringproxy_client_sessions %d\n", sessionCount)
	fmt.Fprintf(w, "# HELP boringproxy_client_sessions_total Connector sessions accepted since start.\n")
	fmt.Fprintf(w, "# TYPE boringproxy_client_sessions_total counter\n")
	fmt.Fprintf(w, "boringproxy_client_sessions_total %d\n", m.ClientSessionsTotal.Load())
	fmt.Fprintf(w, "# HELP boringproxy_streams_active Active multiplexed tunnel streams.\n")
	fmt.Fprintf(w, "# TYPE boringproxy_streams_active gauge\n")
	fmt.Fprintf(w, "boringproxy_streams_active %d\n", m.StreamsActive.Load())
	fmt.Fprintf(w, "# HELP boringproxy_streams_total Multiplexed tunnel streams opened since start.\n")
	fmt.Fprintf(w, "# TYPE boringproxy_streams_total counter\n")
	fmt.Fprintf(w, "boringproxy_streams_total %d\n", m.StreamsTotal.Load())
	fmt.Fprintf(w, "# HELP boringproxy_http_requests_total HTTP requests handled for tunnels.\n")
	fmt.Fprintf(w, "# TYPE boringproxy_http_requests_total counter\n")
	fmt.Fprintf(w, "boringproxy_http_requests_total %d\n", m.HTTPRequests.Load())
	fmt.Fprintf(w, "boringproxy_http_proxy_errors_total %d\n", m.HTTPProxyErrors.Load())
	fmt.Fprintf(w, "boringproxy_stream_open_errors_total %d\n", m.StreamOpenErrors.Load())
	fmt.Fprintf(w, "boringproxy_tls_handshake_errors_total %d\n", m.TLSHandshakeErrors.Load())
	fmt.Fprintf(w, "boringproxy_backend_dial_errors_total %d\n", m.BackendDialErrors.Load())
	fmt.Fprintf(w, "boringproxy_reconnects_total %d\n", m.Reconnects.Load())
	fmt.Fprintf(w, "boringproxy_bytes_up_total %d\n", m.BytesUp.Load())
	fmt.Fprintf(w, "boringproxy_bytes_down_total %d\n", m.BytesDown.Load())
	fmt.Fprintf(w, "boringproxy_rate_limited_requests_total %d\n", m.RateLimitedRequests.Load())
	fmt.Fprintf(w, "boringproxy_requests_shed_total %d\n", m.RequestsShed.Load())
	fmt.Fprintf(w, "boringproxy_rejected_connections_total %d\n", m.RejectedConnections.Load())
	fmt.Fprintf(w, "boringproxy_sse_limit_rejections_total %d\n", m.SSELimitRejections.Load())
	fmt.Fprintf(w, "# HELP boringproxy_goroutines Current goroutine count.\n")
	fmt.Fprintf(w, "boringproxy_goroutines %d\n", runtime.NumGoroutine())
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	fmt.Fprintf(w, "boringproxy_memory_alloc_bytes %d\n", mem.Alloc)
}
