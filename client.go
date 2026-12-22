package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	clientRequestTimeout   = 15 * time.Second
	minReconnectBackoff    = time.Second
	maxReconnectBackoff    = 30 * time.Second
	stableSessionThreshold = 30 * time.Second
	backendDialTimeout     = 10 * time.Second
)

type Client struct {
	httpClient   *http.Client
	server       string
	serverHost   string
	tunnelPort   int
	httpsPort    int
	transport    string
	connectAddr  string
	dialContext  func(ctx context.Context, network, addr string) (net.Conn, error)
	token        string
	clientName   string
	user         string
	behindProxy  bool
	pollInterval int
	connections  int
	previousEtag string
	tunnels      atomic.Value // map[string]Tunnel
	metrics      *Metrics
	tlsConfig    *tls.Config
	dialSession  func(ctx context.Context, addr string, tlsConfig *tls.Config, quicConfig *quic.Config) (MultiplexedSession, error)
}

type ClientConfig struct {
	ServerAddr   string `json:"serverAddr,omitempty"`
	Token        string `json:"token,omitempty"`
	ClientName   string `json:"clientName,omitempty"`
	User         string `json:"user,omitempty"`
	DnsServer    string `json:"dnsServer,omitempty"`
	BehindProxy  bool   `json:"behindProxy,omitempty"`
	PollInterval int    `json:"pollInterval,omitempty"`
	TunnelPort   int    `json:"tunnelPort,omitempty"`
	Connections  int    `json:"connections,omitempty"`
	Transport    string `json:"transport,omitempty"`
	Socks5Proxy  string `json:"socks5Proxy,omitempty"`
	ConnectAddr  string `json:"connectAddr,omitempty"`
}

func NewClient(config *ClientConfig) (*Client, error) {

	if config.DnsServer != "" {
		net.DefaultResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{
					Timeout: 10 * time.Second,
				}
				return d.DialContext(ctx, "udp", fmt.Sprintf("%s:53", config.DnsServer))
			},
		}
	}

	server := strings.TrimSpace(config.ServerAddr)
	server = strings.TrimPrefix(server, "https://")
	server = strings.TrimPrefix(server, "http://")
	server = strings.TrimSuffix(server, "/")
	if server == "" {
		return nil, errors.New("server address is required")
	}

	serverHost, tunnelPort := serverHostAndPort(server, config.TunnelPort)
	httpsPort := serverHTTPSPort(server)
	transportMode, err := normalizeClientTransport(config.Transport, config.Socks5Proxy)
	if err != nil {
		return nil, err
	}

	baseDialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	dialContext, err := newClientDialContext(config.Socks5Proxy, config.ConnectAddr, baseDialer)
	if err != nil {
		return nil, err
	}

	connections := config.Connections
	if connections <= 0 {
		connections = defaultTunnelConnections
	}

	httpTransport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           baseDialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	if strings.TrimSpace(config.Socks5Proxy) != "" || strings.TrimSpace(config.ConnectAddr) != "" {
		httpTransport.Proxy = nil
		httpTransport.DialContext = dialContext
	}

	httpClient := &http.Client{
		Transport: httpTransport,
		// Don't follow redirects
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	c := &Client{
		httpClient:   httpClient,
		server:       server,
		serverHost:   serverHost,
		tunnelPort:   tunnelPort,
		httpsPort:    httpsPort,
		transport:    transportMode,
		connectAddr:  strings.TrimSpace(config.ConnectAddr),
		dialContext:  dialContext,
		token:        config.Token,
		clientName:   config.ClientName,
		user:         config.User,
		behindProxy:  config.BehindProxy,
		pollInterval: config.PollInterval,
		connections:  connections,
		metrics:      newMetrics(),
		tlsConfig: &tls.Config{
			ServerName: serverHost,
			NextProtos: []string{tunnelALPN},
			MinVersion: tls.VersionTLS13,
		},
		dialSession: defaultDialSession,
	}
	c.tunnels.Store(map[string]Tunnel{})
	return c, nil
}

func serverHostAndPort(server string, tunnelPort int) (string, int) {
	host := server
	if h, p, err := net.SplitHostPort(server); err == nil {
		host = h
		if tunnelPort == 0 {
			if parsed, parseErr := strconv.Atoi(p); parseErr == nil {
				tunnelPort = parsed
			}
		}
	}
	if tunnelPort == 0 {
		tunnelPort = defaultTunnelPort
	}
	return strings.Trim(host, "[]"), tunnelPort
}

func defaultDialSession(ctx context.Context, addr string, tlsConfig *tls.Config, quicConfig *quic.Config) (MultiplexedSession, error) {
	dialer := &QUICDialer{
		Addr:       addr,
		TLSConfig:  tlsConfig,
		QUICConfig: quicConfig,
	}
	return dialer.DialSession(ctx)
}

func (c *Client) defaultTCPDialSession(ctx context.Context, addr string, tlsConfig *tls.Config) (MultiplexedSession, error) {
	if c.connectAddr != "" {
		var err error
		addr, err = applyConnectOverride(addr, c.connectAddr)
		if err != nil {
			return nil, err
		}
	}
	dialContext := c.dialContext
	if dialContext == nil {
		nd := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		dialContext = nd.DialContext
	}
	dialer := &TCPDialer{
		Addr:        addr,
		TLSConfig:   tlsConfig,
		DialContext: dialContext,
	}
	return dialer.DialSession(ctx)
}

func (c *Client) Run(ctx context.Context) error {

	if err := c.register(ctx); err != nil {
		return err
	}

	if err := c.PollTunnels(ctx); err != nil && ctx.Err() == nil {
		log.Print(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < c.connections; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.runSessionLoop(ctx)
		}()
	}

	if c.pollInterval > 0 {
		ticker := time.NewTicker(time.Duration(c.pollInterval) * time.Millisecond)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				wg.Wait()
				return nil
			case <-ticker.C:
				if err := c.PollTunnels(ctx); err != nil && ctx.Err() == nil {
					log.Print(err)
				}
			}
		}
	}

	<-ctx.Done()
	wg.Wait()
	return nil
}

// register creates/updates the client on the server. Transient failures
// (network errors, 5xx) are retried with exponential backoff so that a client
// started before the server, or during a server restart, recovers on its own.
func (c *Client) register(ctx context.Context) error {
	url := fmt.Sprintf("https://%s/api/clients/?client-name=%s", c.server, c.clientName)
	if c.user != "" {
		url = url + "&user=" + c.user
	}

	backoff := minReconnectBackoff

	for {
		err, permanent := c.tryRegister(ctx, url)
		if err == nil {
			return nil
		}
		if permanent {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		log.Printf("Failed to register client (retrying in %s): %v", backoff, err)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}

		backoff *= 2
		if backoff > maxReconnectBackoff {
			backoff = maxReconnectBackoff
		}
	}
}

func (c *Client) tryRegister(ctx context.Context, url string) (error, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, clientRequestTimeout)
	defer cancel()

	clientReq, err := http.NewRequestWithContext(reqCtx, "POST", url, nil)
	if err != nil {
		return fmt.Errorf("Failed to create request for URL %s", url), true
	}
	if len(c.token) > 0 {
		clientReq.Header.Add("Authorization", "bearer "+c.token)
	}
	resp, err := c.httpClient.Do(clientReq)
	if err != nil {
		return fmt.Errorf("Failed to create client. Ensure the server is running. URL: %s", url), false
	}
	defer resp.Body.Close()

	if resp.StatusCode == 200 {
		io.Copy(io.Discard, resp.Body)
		return nil, false
	}

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if readErr != nil {
		return fmt.Errorf("Failed to create client. HTTP Status code: %d. Failed to read body", resp.StatusCode), true
	}

	msg := string(body)
	err = fmt.Errorf("Failed to create client. Are the user ('%s') and token correct? HTTP Status code: %d. Message: %s", c.user, resp.StatusCode, msg)

	permanent := resp.StatusCode >= 400 && resp.StatusCode < 500 &&
		resp.StatusCode != http.StatusRequestTimeout &&
		resp.StatusCode != http.StatusTooManyRequests

	return err, permanent
}

func (c *Client) PollTunnels(ctx context.Context) error {

	reqCtx, cancel := context.WithTimeout(ctx, clientRequestTimeout)
	defer cancel()

	url := fmt.Sprintf("https://%s/api/tunnels?client-name=%s", c.server, c.clientName)

	listenReq, err := http.NewRequestWithContext(reqCtx, "GET", url, nil)
	if err != nil {
		return err
	}

	if len(c.token) > 0 {
		listenReq.Header.Add("Authorization", "bearer "+c.token)
	}

	resp, err := c.httpClient.Do(listenReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("Failed to listen (status %d)", resp.StatusCode)
	}

	etag := resp.Header.Get("ETag")

	// If the ETag is present and unchanged, there is nothing to sync.
	// If it is missing, fall through and process the body rather than
	// panicking or silently skipping updates.
	if etag != "" && etag == c.previousEtag {
		io.Copy(io.Discard, resp.Body)
		return nil
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	tunnels := make(map[string]Tunnel)

	err = json.Unmarshal(body, &tunnels)
	if err != nil {
		return err
	}

	c.SyncTunnels(ctx, tunnels)

	if etag != "" {
		c.previousEtag = etag
	}

	return nil
}

func (c *Client) SyncTunnels(ctx context.Context, serverTunnels map[string]Tunnel) {
	next := make(map[string]Tunnel, len(serverTunnels))
	for domain, tunnel := range serverTunnels {
		if tunnel.ClientAddress == "" {
			tunnel.ClientAddress = "127.0.0.1"
		}
		next[domain] = tunnel
	}

	prev := c.tunnelsSnapshot()
	c.tunnels.Store(next)

	for domain := range next {
		if _, existed := prev[domain]; !existed {
			log.Printf("Tunnel available: %s", domain)
		}
	}
	for domain := range prev {
		if _, exists := next[domain]; !exists {
			log.Printf("Tunnel removed: %s", domain)
		}
	}
}

func (c *Client) tunnelsSnapshot() map[string]Tunnel {
	snap, _ := c.tunnels.Load().(map[string]Tunnel)
	if snap == nil {
		return map[string]Tunnel{}
	}
	return snap
}

func (c *Client) tunnelForDomain(domain string) (Tunnel, bool) {
	tunnel, ok := c.tunnelsSnapshot()[domain]
	return tunnel, ok
}

// runSessionLoop keeps one outbound QUIC session connected, reconnecting with
// exponential backoff when it drops.
func (c *Client) runSessionLoop(ctx context.Context) {
	backoff := minReconnectBackoff

	for {
		if ctx.Err() != nil {
			return
		}

		started := time.Now()
		err := c.runStreamSession(ctx)
		if ctx.Err() != nil {
			return
		}

		if err != nil {
			log.Printf("Tunnel session disconnected: %v", err)
		} else {
			log.Printf("Tunnel session disconnected")
		}
		if c.metrics != nil {
			c.metrics.Reconnects.Add(1)
		}

		if time.Since(started) >= stableSessionThreshold {
			backoff = minReconnectBackoff
		}

		log.Printf("Reconnecting tunnel session in %s", backoff)
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		backoff *= 2
		if backoff > maxReconnectBackoff {
			backoff = maxReconnectBackoff
		}
	}
}

func (c *Client) runStreamSession(ctx context.Context) error {
	host := c.serverHost
	if host == "" {
		host, _ = serverHostAndPort(c.server, c.tunnelPort)
	}
	tlsConfig := c.tlsConfig
	if tlsConfig == nil {
		tlsConfig = &tls.Config{
			ServerName: host,
			NextProtos: []string{tunnelALPN},
			MinVersion: tls.VersionTLS13,
		}
	}

	var (
		session MultiplexedSession
		err     error
	)
	if c.transport == "tcp" {
		port := c.httpsPort
		if port == 0 {
			port = 443
		}
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		session, err = c.defaultTCPDialSession(ctx, addr, tlsConfig)
	} else {
		port := c.tunnelPort
		if port == 0 {
			port = defaultTunnelPort
		}
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		if c.connectAddr != "" {
			addr, err = applyConnectOverride(addr, c.connectAddr)
			if err != nil {
				return err
			}
		}
		dial := c.dialSession
		if dial == nil {
			dial = defaultDialSession
		}
		session, err = dial(ctx, addr, tlsConfig, defaultQUICConfig())
	}
	if err != nil {
		return err
	}
	defer session.Close()

	regCtx, cancel := context.WithTimeout(ctx, clientRequestTimeout)
	regStream, err := session.OpenStream(regCtx, StreamHeader{
		Kind:       streamKindRegister,
		Version:    streamProtocolVersion,
		Token:      c.token,
		User:       c.user,
		ClientName: c.clientName,
	})
	cancel()
	if err != nil {
		return err
	}

	var resp RegisterResponse
	if err := readJSONFrame(regStream, &resp); err != nil {
		_ = regStream.Close()
		return err
	}
	_ = regStream.Close()
	if !resp.OK {
		return fmt.Errorf("tunnel session rejected: %s", resp.Error)
	}

	for {
		header, stream, err := session.AcceptStream(ctx)
		if err != nil {
			if ctx.Err() != nil || session.Context().Err() != nil {
				return err
			}
			if c.metrics != nil {
				c.metrics.StreamOpenErrors.Add(1)
			}
			continue
		}
		if header.Kind != streamKindHTTP && header.Kind != streamKindTCP {
			_ = stream.Close()
			continue
		}
		go c.handleTunnelStream(ctx, header, stream)
	}
}

func (c *Client) handleTunnelStream(ctx context.Context, header StreamHeader, stream net.Conn) {
	tunnel, ok := c.tunnelForDomain(header.Domain)
	if !ok || tunnel.ClientPort <= 0 || tunnel.ClientPort > 65535 {
		if c.metrics != nil {
			c.metrics.BackendDialErrors.Add(1)
		}
		_ = stream.Close()
		return
	}

	dialCtx, cancel := context.WithTimeout(ctx, backendDialTimeout)
	defer cancel()

	addr := net.JoinHostPort(tunnel.ClientAddress, strconv.Itoa(tunnel.ClientPort))
	dialer := net.Dialer{Timeout: backendDialTimeout, KeepAlive: 30 * time.Second}
	backend, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		if c.metrics != nil {
			c.metrics.BackendDialErrors.Add(1)
		}
		_ = stream.Close()
		return
	}

	proxyBidirectional(stream, backend, c.metrics)
}

func printJson(data interface{}) {
	d, _ := json.MarshalIndent(data, "", "  ")
	fmt.Println(string(d))
}
