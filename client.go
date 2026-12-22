package boringproxy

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
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"golang.org/x/crypto/ssh"
)

const (
	clientRequestTimeout   = 15 * time.Second
	sshConnectTimeout      = 15 * time.Second
	sshKeepAliveInterval   = 30 * time.Second
	sshKeepAliveTimeout    = 20 * time.Second
	minReconnectBackoff    = time.Second
	maxReconnectBackoff    = 30 * time.Second
	stableSessionThreshold = 30 * time.Second
)

type Client struct {
	httpClient       *http.Client
	tunnels          map[string]Tunnel
	previousEtag     string
	server           string
	token            string
	clientName       string
	user             string
	cancelFuncs      map[string]context.CancelFunc
	cancelFuncsMutex *sync.Mutex
	certConfig       *certmagic.Config
	behindProxy      bool
	pollInterval     int
	knownHostsPath   string
	hostKeysMutex    sync.Mutex
}

type ClientConfig struct {
	ServerAddr     string `json:"serverAddr,omitempty"`
	Token          string `json:"token,omitempty"`
	ClientName     string `json:"clientName,omitempty"`
	User           string `json:"user,omitempty"`
	CertDir        string `json:"certDir,omitempty"`
	AcmeEmail      string `json:"acmeEmail,omitempty"`
	AcmeUseStaging bool   `json:"acmeUseStaging,omitempty"`
	AcmeCa         string `json:"acmeCa,omitempty"`
	DnsServer      string `json:"dnsServer,omitempty"`
	BehindProxy    bool   `json:"behindProxy,omitempty"`
	PollInterval   int    `json:"pollInterval,omitempty"`
}

func NewClient(config *ClientConfig) (*Client, error) {

	if config.DnsServer != "" {
		net.DefaultResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{
					Timeout: time.Millisecond * time.Duration(10000),
				}
				return d.DialContext(ctx, "udp", fmt.Sprintf("%s:53", config.DnsServer))
			},
		}
	}

	// Use random unprivileged port for ACME challenges. This is necessary
	// because of the way certmagic works, in that if it fails to bind
	// HTTPSPort (443 by default) and doesn't detect anything else binding
	// it, it fails. Obviously the boringproxy client is likely to be
	// running on a machine where 443 isn't bound, so we need a different
	// port to hack around this. See here for more details:
	// https://github.com/caddyserver/certmagic/issues/111
	var err error
	certmagic.HTTPSPort, err = randomOpenPort()
	if err != nil {
		return nil, errors.New("Failed get random port for TLS challenges")
	}

	certmagic.DefaultACME.DisableHTTPChallenge = true

	if config.CertDir != "" {
		certmagic.Default.Storage = &certmagic.FileStorage{config.CertDir}
	}

	if config.AcmeEmail != "" {
		certmagic.DefaultACME.Email = config.AcmeEmail
	}

	if config.AcmeUseStaging {
		certmagic.DefaultACME.CA = certmagic.LetsEncryptStagingCA
	}

	if config.AcmeCa != "" {
		certmagic.DefaultACME.CA = config.AcmeCa
	}

	certConfig := certmagic.NewDefault()

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 5 * time.Minute,
	}

	httpClient := &http.Client{
		Transport: transport,
		// Don't follow redirects
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	tunnels := make(map[string]Tunnel)
	cancelFuncs := make(map[string]context.CancelFunc)
	cancelFuncsMutex := &sync.Mutex{}

	return &Client{
		httpClient:       httpClient,
		tunnels:          tunnels,
		previousEtag:     "",
		server:           config.ServerAddr,
		token:            config.Token,
		clientName:       config.ClientName,
		user:             config.User,
		cancelFuncs:      cancelFuncs,
		cancelFuncsMutex: cancelFuncsMutex,
		certConfig:       certConfig,
		behindProxy:      config.BehindProxy,
		pollInterval:     config.PollInterval,
		knownHostsPath:   defaultKnownHostsPath(config.CertDir),
	}, nil
}

func (c *Client) Run(ctx context.Context) error {

	if err := c.register(ctx); err != nil {
		return err
	}

	var pollC <-chan time.Time

	// A polling interval of 0 disables polling. In that case pollC is nil,
	// so the select below blocks until the context is cancelled.
	if c.pollInterval > 0 {
		ticker := time.NewTicker(time.Duration(c.pollInterval) * time.Millisecond)
		defer ticker.Stop()
		pollC = ticker.C
	}

	for {
		err := c.PollTunnels(ctx)
		if err != nil && ctx.Err() == nil {
			log.Print(err)
		}

		select {
		case <-ctx.Done():
			return nil
		case <-pollC:
			// continue
		}
	}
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

	// Client errors (bad token, missing parameters, etc.) will not fix
	// themselves by retrying. Timeouts and rate limits are treated as
	// transient.
	permanent := resp.StatusCode >= 400 && resp.StatusCode < 500 &&
		resp.StatusCode != http.StatusRequestTimeout &&
		resp.StatusCode != http.StatusTooManyRequests

	return err, permanent
}

func (c *Client) PollTunnels(ctx context.Context) error {

	//log.Println("PollTunnels")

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
	log.Println("SyncTunnels")

	// update tunnels to match server
	for k, newTun := range serverTunnels {

		// assume tunnels exists and hasn't changed
		bore := false

		tun, exists := c.tunnels[k]
		if !exists {
			log.Println("New tunnel", k)
			c.tunnels[k] = newTun
			bore = true
		} else if newTun != tun {
			log.Println("Restart tunnel", k)
			c.cancelFuncsMutex.Lock()
			cancel := c.cancelFuncs[k]
			c.cancelFuncsMutex.Unlock()
			if cancel != nil {
				cancel()
			}
			bore = true
		}

		if bore {
			cancelCtx, cancel := context.WithCancel(ctx)

			c.cancelFuncsMutex.Lock()
			c.cancelFuncs[k] = cancel
			c.cancelFuncsMutex.Unlock()

			go func(closureCtx context.Context, tun Tunnel) {
				err := c.BoreTunnel(closureCtx, tun)
				if err != nil {
					log.Println("BoreTunnel error: ", err)
				}
			}(cancelCtx, newTun)
		}
	}

	// delete any tunnels that no longer exist on server
	for k := range c.tunnels {
		_, exists := serverTunnels[k]
		if !exists {
			log.Println("Kill tunnel", k)
			c.cancelFuncsMutex.Lock()
			cancel := c.cancelFuncs[k]
			delete(c.cancelFuncs, k)
			c.cancelFuncsMutex.Unlock()
			if cancel != nil {
				cancel()
			}

			delete(c.tunnels, k)
		}
	}
}

// BoreTunnel keeps a tunnel connected until ctx is cancelled. If the SSH
// connection drops (server restart, network blip, client sleep, etc.) it
// reconnects with exponential backoff instead of silently giving up.
func (c *Client) BoreTunnel(ctx context.Context, tunnel Tunnel) error {

	log.Println("BoreTunnel", tunnel.Domain)

	signer, err := ssh.ParsePrivateKey([]byte(tunnel.TunnelPrivateKey))
	if err != nil {
		return fmt.Errorf("Unable to parse private key: %v", err)
	}

	backoff := minReconnectBackoff

	for {
		if ctx.Err() != nil {
			return nil
		}

		started := time.Now()
		err := c.runTunnelSession(ctx, tunnel, signer)
		if ctx.Err() != nil {
			return nil
		}

		if err != nil {
			log.Printf("Tunnel %s disconnected: %v", tunnel.Domain, err)
		} else {
			log.Printf("Tunnel %s disconnected", tunnel.Domain)
		}

		// If the session was healthy for a while, reset the backoff so a
		// long-lived tunnel reconnects promptly.
		if time.Since(started) >= stableSessionThreshold {
			backoff = minReconnectBackoff
		}

		log.Printf("Reconnecting tunnel %s in %s", tunnel.Domain, backoff)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}

		backoff *= 2
		if backoff > maxReconnectBackoff {
			backoff = maxReconnectBackoff
		}
	}
}

// runTunnelSession establishes a single SSH connection + port forward and
// blocks until the connection fails, the listener closes, or ctx is cancelled.
func (c *Client) runTunnelSession(ctx context.Context, tunnel Tunnel, signer ssh.Signer) error {

	hostKeyCallback, err := c.hostKeyCallbackFor(tunnel)
	if err != nil {
		return err
	}

	config := &ssh.ClientConfig{
		User: tunnel.Username,
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(signer),
		},
		HostKeyCallback: hostKeyCallback,
		Timeout:         sshConnectTimeout,
	}

	sshHost := fmt.Sprintf("%s:%d", tunnel.ServerAddress, tunnel.ServerPort)
	client, err := ssh.Dial("tcp", sshHost, config)
	if err != nil {
		return fmt.Errorf("Failed to dial: %v", err)
	}
	defer client.Close()

	sessionCtx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()

	// Detect half-open connections and close dead SSH clients so the
	// listener/Accept loops unblock and the outer loop can reconnect.
	go c.sshKeepAlive(sessionCtx, client, tunnel.Domain)

	bindAddr := "127.0.0.1"
	if tunnel.AllowExternalTcp {
		bindAddr = "0.0.0.0"
	}
	tunnelAddr := fmt.Sprintf("%s:%d", bindAddr, tunnel.TunnelPort)
	listener, err := client.Listen("tcp", tunnelAddr)
	if err != nil {
		// A previous client crash or dropped connection can leave an
		// orphaned sshd process holding this port. Ask the server to
		// clean it up before the next reconnect attempt.
		c.requestTunnelCleanup(ctx, tunnel)
		return fmt.Errorf("Unable to register tcp forward for %s:%d %v", bindAddr, tunnel.TunnelPort, err)
	}
	defer listener.Close()

	if tunnel.TlsTermination != "passthrough" {
		// Manage certificates asynchronously so slow/failing ACME lookups
		// never prevent the tunnel from serving or reconnecting.
		go func() {
			err := c.certConfig.ManageSync(sessionCtx, []string{tunnel.Domain})
			if err != nil {
				log.Printf("CertMagic error for %s: %v", tunnel.Domain, err)
			}
		}()
	}

	serveErr := make(chan error, 1)

	if tunnel.TlsTermination == "client" {

		tlsConfig := &tls.Config{
			GetCertificate: c.certConfig.GetCertificate,
			NextProtos:     []string{"h2", "acme-tls/1"},
			MinVersion:     tls.VersionTLS12,
		}
		tlsListener := tls.NewListener(listener, tlsConfig)

		httpMux := http.NewServeMux()

		httpMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			proxyRequest(w, r, tunnel, c.httpClient, tunnel.ClientAddress, tunnel.ClientPort, c.behindProxy)
		})

		httpServer := &http.Server{
			Handler:           httpMux,
			ReadHeaderTimeout: 30 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		defer httpServer.Close()

		// TODO: It seems inefficient to make a separate HTTP server for each TLS-passthrough tunnel,
		// but the code is much simpler. The only alternative I've thought of so far involves storing
		// all the tunnels in a mutexed map and retrieving them from a single HTTP server, same as the
		// boringproxy server does.
		go func() {
			err := httpServer.Serve(tlsListener)
			if errors.Is(err, http.ErrServerClosed) {
				err = nil
			}
			serveErr <- err
		}()

	} else {

		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					serveErr <- err
					return
				}

				var useTls bool
				if tunnel.TlsTermination == "client-tls" {
					useTls = true
				} else {
					useTls = false
				}

				go ProxyTcp(conn, tunnel.ClientAddress, tunnel.ClientPort, useTls, c.certConfig)
			}
		}()
	}

	select {
	case <-ctx.Done():
		return nil
	case err := <-serveErr:
		if err == nil {
			return errors.New("tunnel listener closed unexpectedly")
		}
		return err
	}
}

// requestTunnelCleanup asks the server to terminate an orphaned sshd
// listener holding this tunnel's port, if one exists.
func (c *Client) requestTunnelCleanup(ctx context.Context, tunnel Tunnel) {
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cleanupUrl := fmt.Sprintf("https://%s/api/tunnels/cleanup?domain=%s", c.server, url.QueryEscape(tunnel.Domain))

	req, err := http.NewRequestWithContext(reqCtx, "POST", cleanupUrl, nil)
	if err != nil {
		return
	}
	if len(c.token) > 0 {
		req.Header.Add("Authorization", "bearer "+c.token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		log.Printf("Failed to request orphaned listener cleanup for %s: %v", tunnel.Domain, err)
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if resp.StatusCode == 200 {
		log.Printf("Tunnel %s listener cleanup: %s", tunnel.Domain, strings.TrimSpace(string(body)))
	} else {
		log.Printf("Failed to request orphaned listener cleanup for %s: HTTP %d %s", tunnel.Domain, resp.StatusCode, strings.TrimSpace(string(body)))
	}
}

func (c *Client) sshKeepAlive(ctx context.Context, client *ssh.Client, domain string) {
	ticker := time.NewTicker(sshKeepAliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			done := make(chan error, 1)
			go func() {
				_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
				done <- err
			}()

			select {
			case err := <-done:
				if err != nil {
					log.Printf("SSH keepalive failed for tunnel %s: %v", domain, err)
					client.Close()
					return
				}
			case <-time.After(sshKeepAliveTimeout):
				log.Printf("SSH keepalive timed out for tunnel %s", domain)
				client.Close()
				return
			case <-ctx.Done():
				return
			}
		}
	}
}

func printJson(data interface{}) {
	d, _ := json.MarshalIndent(data, "", "  ")
	fmt.Println(string(d))
}
