package main

import (
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	basicAuthMaxFailures   = 10
	basicAuthFailureWindow = time.Minute
	basicAuthBlockDuration = time.Minute
)

type basicAuthFailureState struct {
	failures     int
	windowStart  time.Time
	blockedUntil time.Time
}

var basicAuthFailures = struct {
	sync.Mutex
	entries map[string]*basicAuthFailureState
}{entries: make(map[string]*basicAuthFailureState)}

func basicAuthBlocked(ip string) bool {
	basicAuthFailures.Lock()
	defer basicAuthFailures.Unlock()

	now := time.Now()
	state, ok := basicAuthFailures.entries[ip]
	if !ok {
		return false
	}
	if now.Before(state.blockedUntil) {
		return true
	}
	if now.Sub(state.windowStart) > basicAuthFailureWindow {
		delete(basicAuthFailures.entries, ip)
		return false
	}
	return false
}

func recordBasicAuthFailure(ip string) {
	basicAuthFailures.Lock()
	defer basicAuthFailures.Unlock()

	now := time.Now()
	if len(basicAuthFailures.entries) > 10000 {
		for key, state := range basicAuthFailures.entries {
			if now.Sub(state.windowStart) > basicAuthFailureWindow && now.After(state.blockedUntil) {
				delete(basicAuthFailures.entries, key)
			}
		}
	}

	state, ok := basicAuthFailures.entries[ip]
	if !ok || now.Sub(state.windowStart) > basicAuthFailureWindow {
		state = &basicAuthFailureState{windowStart: now}
		basicAuthFailures.entries[ip] = state
	}
	state.failures++
	if state.failures >= basicAuthMaxFailures {
		state.blockedUntil = now.Add(basicAuthBlockDuration)
		state.failures = 0
		state.windowStart = now
	}
}

func clearBasicAuthFailures(ip string) {
	basicAuthFailures.Lock()
	defer basicAuthFailures.Unlock()
	delete(basicAuthFailures.entries, ip)
}

func remoteHostOnly(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

type tunnelProxy struct {
	handler     *httputil.ReverseProxy
	transport   *http.Transport
	tunnel      Tunnel
	behindProxy bool
}

// newTunnelProxy builds a streaming-capable HTTP reverse proxy whose upstream
// connections are QUIC multiplexed streams to the connector for this tunnel.
func newTunnelProxy(tunnel Tunnel, sessions *SessionRegistry, metrics *Metrics, behindProxy bool) *tunnelProxy {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			openCtx, cancel := context.WithTimeout(ctx, streamOpenTimeout)
			defer cancel()
			return sessions.OpenStream(openCtx, tunnel.Owner, tunnel.ClientName, StreamHeader{
				Kind:   streamKindHTTP,
				Domain: tunnel.Domain,
			})
		},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true,
	}

	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			in := pr.In
			out := pr.Out

			out.URL.Scheme = "http"
			out.URL.Host = tunnel.Domain
			out.Host = tunnel.Domain

			scheme := "https"
			if in.TLS == nil {
				scheme = "http"
			}
			out.Header.Set("X-Forwarded-Proto", scheme)
			out.Header.Set("X-Forwarded-Host", in.Host)

			remoteHost := remoteHostOnly(in.RemoteAddr)
			xForwardedFor := remoteHost
			if behindProxy {
				if incoming := in.Header.Get("X-Forwarded-For"); incoming != "" {
					xForwardedFor = incoming + ", " + remoteHost
				}
			}
			out.Header.Set("X-Forwarded-For", xForwardedFor)
			out.Header.Set("Forwarded", fmt.Sprintf("for=%s", remoteHost))
		},
		Transport:     transport,
		FlushInterval: -1, // flush streaming and SSE responses immediately
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if metrics != nil {
				metrics.HTTPProxyErrors.Add(1)
			}
			if lw, ok := w.(*logResponseWriter); ok {
				lw.proxyError = err.Error()
			}
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, err.Error())
		},
	}

	return &tunnelProxy{
		handler:     proxy,
		transport:   transport,
		tunnel:      tunnel,
		behindProxy: behindProxy,
	}
}

type tunnelProxyKey struct {
	Domain         string
	Owner          string
	ClientName     string
	TlsTermination string
}

func (p *Server) getTunnelProxy(tunnel Tunnel) *tunnelProxy {
	key := tunnelProxyKey{
		Domain:         tunnel.Domain,
		Owner:          tunnel.Owner,
		ClientName:     tunnel.ClientName,
		TlsTermination: tunnel.TlsTermination,
	}
	if cached, ok := p.proxies.Load(key); ok {
		return cached.(*tunnelProxy)
	}
	created := newTunnelProxy(tunnel, p.sessions, p.metrics, p.behindProxy)
	actual, _ := p.proxies.LoadOrStore(key, created)
	return actual.(*tunnelProxy)
}

func (p *Server) serveHTTPProxy(w http.ResponseWriter, r *http.Request, tunnel Tunnel) {
	if tunnel.AuthUsername != "" || tunnel.AuthPassword != "" {
		remoteHost := remoteHostOnly(r.RemoteAddr)
		if basicAuthBlocked(remoteHost) {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}

		username, password, ok := r.BasicAuth()
		if !ok {
			w.Header()["WWW-Authenticate"] = []string{"Basic"}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		userOK := subtle.ConstantTimeCompare([]byte(username), []byte(tunnel.AuthUsername))
		passOK := subtle.ConstantTimeCompare([]byte(password), []byte(tunnel.AuthPassword))
		if userOK&passOK != 1 {
			recordBasicAuthFailure(remoteHost)
			w.Header()["WWW-Authenticate"] = []string{"Basic"}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		clearBasicAuthFailures(remoteHost)

		// Do not leak tunnel basic-auth credentials to the upstream service.
		r.Header.Del("Authorization")
		r.Header.Del("Proxy-Authorization")
	}

	start := time.Now()
	baseEvent := TrafficLogEvent{
		Domain:   tunnel.Domain,
		Owner:    tunnel.Owner,
		Client:   tunnel.ClientName,
		Target:   tunnelTarget(tunnel),
		ClientIP: clientIPForRequest(r, p.behindProxy),
		Method:   r.Method,
		Path:     requestPath(r),
		Proto:    r.Proto,
	}
	isWebSocket := strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")

	var requestBytes atomic.Int64
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &countingReadCloser{r: r.Body, n: &requestBytes}
	}

	lw := &logResponseWriter{ResponseWriter: w}
	var wsConn *wsLoggingConn
	if p.logs != nil && isWebSocket {
		lw.wrapHijack = func(conn net.Conn) net.Conn {
			wsConn = newWSLoggingConn(conn, func(direction string, msg wsMessage) {
				if p.logs == nil {
					return
				}
				ev := baseEvent
				ev.Kind = logKindWS
				ev.Event = "message"
				ev.Direction = direction
				if direction == "in" {
					ev.BytesIn = msg.Size
				} else {
					ev.BytesOut = msg.Size
				}
				ev.Message = formatWSMessage(msg)
				p.logs.Add(ev)
			})
			open := baseEvent
			open.Kind = logKindWS
			open.Event = "open"
			open.Status = http.StatusSwitchingProtocols
			p.logs.Add(open)
			return wsConn
		}
	}

	if p.metrics != nil {
		p.metrics.HTTPRequests.Add(1)
	}

	p.getTunnelProxy(tunnel).handler.ServeHTTP(lw, r)

	if p.logs == nil {
		return
	}
	status := lw.status
	if status == 0 {
		if lw.hijacked {
			status = http.StatusSwitchingProtocols
		} else {
			status = http.StatusOK
		}
	}
	ev := baseEvent
	ev.Status = status
	ev.DurationMS = time.Since(start).Milliseconds()
	if isWebSocket && lw.hijacked {
		ev.Kind = logKindWS
		ev.Event = "close"
		if wsConn != nil {
			ev.BytesIn = wsConn.bytesIn.Load()
			ev.BytesOut = wsConn.bytesOut.Load()
		}
	} else {
		ev.Kind = logKindHTTP
		ev.Event = "complete"
		ev.BytesIn = requestBytes.Load()
		ev.BytesOut = lw.bytes
		ev.Message = truncateString(lw.proxyError, 1000)
	}
	p.logs.Add(ev)
}
