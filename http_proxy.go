package boringproxy

import (
	"crypto/subtle"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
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

func proxyRequest(w http.ResponseWriter, r *http.Request, tunnel Tunnel, httpClient *http.Client, address string, port int, behindProxy bool) {

	remoteHost := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remoteHost = h
	}

	if tunnel.AuthUsername != "" || tunnel.AuthPassword != "" {
		if basicAuthBlocked(remoteHost) {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}

		username, password, ok := r.BasicAuth()
		if !ok {
			w.Header()["WWW-Authenticate"] = []string{"Basic"}
			w.WriteHeader(401)
			return
		}

		userOK := subtle.ConstantTimeCompare([]byte(username), []byte(tunnel.AuthUsername))
		passOK := subtle.ConstantTimeCompare([]byte(password), []byte(tunnel.AuthPassword))
		if userOK&passOK != 1 {
			recordBasicAuthFailure(remoteHost)
			w.Header()["WWW-Authenticate"] = []string{"Basic"}
			w.WriteHeader(401)
			return
		}
		clearBasicAuthFailures(remoteHost)
	}

	downstreamReqHeaders := r.Header.Clone()

	// Do not leak tunnel basic-auth credentials to the upstream service.
	if tunnel.AuthUsername != "" || tunnel.AuthPassword != "" {
		downstreamReqHeaders.Del("Authorization")
		downstreamReqHeaders.Del("Proxy-Authorization")
	}

	upstreamAddr := fmt.Sprintf("%s:%d", address, port)
	upstreamUrl := fmt.Sprintf("http://%s%s", upstreamAddr, r.URL.RequestURI())

	upstreamReq, err := http.NewRequestWithContext(r.Context(), r.Method, upstreamUrl, r.Body)
	if err != nil {
		errMessage := fmt.Sprintf("%s", err)
		w.WriteHeader(500)
		io.WriteString(w, errMessage)
		return
	}

	// ContentLength needs to be set manually because otherwise it is
	// stripped by golang. See:
	// https://golang.org/pkg/net/http/#Request.Write
	upstreamReq.ContentLength = r.ContentLength

	upstreamReq.Header = downstreamReqHeaders

	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	upstreamReq.Header["X-Forwarded-Proto"] = []string{scheme}

	upstreamReq.Header["X-Forwarded-Host"] = []string{r.Host}

	xForwardedFor := remoteHost

	if behindProxy {
		incomingForwardedFor := downstreamReqHeaders.Get("X-Forwarded-For")
		if incomingForwardedFor != "" {
			xForwardedFor = incomingForwardedFor + ", " + remoteHost
		}
	}

	upstreamReq.Header.Set("X-Forwarded-For", xForwardedFor)
	upstreamReq.Header.Set("Forwarded", fmt.Sprintf("for=%s", remoteHost))

	// TODO: This might need to be more generic, but using r.Host. However,
	// I think that may have security implications for things like DNS
	// rebinding attacks. Not sure.
	upstreamReq.Host = tunnel.Domain

	upstreamRes, err := httpClient.Do(upstreamReq)
	if err != nil {
		errMessage := fmt.Sprintf("%s", err)
		w.WriteHeader(502)
		io.WriteString(w, errMessage)
		return
	}
	defer upstreamRes.Body.Close()

	var forwardHeaders map[string][]string

	if r.ProtoMajor > 1 {
		forwardHeaders = stripConnectionHeaders(upstreamRes.Header)
	} else {
		forwardHeaders = upstreamRes.Header
	}

	downstreamResHeaders := w.Header()

	for k, v := range forwardHeaders {
		downstreamResHeaders[k] = v
	}

	w.WriteHeader(upstreamRes.StatusCode)
	io.Copy(w, upstreamRes.Body)
}

// Need to strip out headers that shouldn't be forwarded from HTTP/1.1 to
// HTTP/2. See https://tools.ietf.org/html/rfc7540#section-8.1.2.2
var connectionHeaders = []string{
	"Connection", "Keep-Alive", "Proxy-Connection", "Transfer-Encoding", "Upgrade",
}

func stripConnectionHeaders(headers map[string][]string) map[string][]string {
	forwardHeaders := make(map[string][]string)

	for k, v := range headers {
		if stringInArray(k, connectionHeaders) {
			continue
		}

		forwardHeaders[k] = v
	}

	return forwardHeaders
}
