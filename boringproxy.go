package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/caddyserver/certmagic"
	"github.com/mdp/qrterminal/v3"
	"github.com/quic-go/quic-go/http3"
)

type Config struct {
	TunnelPort int `json:"tunnel_port"`
	autoCerts  bool
}

type SmtpConfig struct {
	Server   string
	Port     int
	Username string
	Password string
}

func Listen() {
	flagSet := flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	newAdminDomain := flagSet.String("admin-domain", "", "Admin Domain")
	tunnelPort := flagSet.Int("tunnel-port", defaultTunnelPort, "QUIC tunnel UDP port")
	dbDir := flagSet.String("db-dir", "", "Database file directory")
	certDir := flagSet.String("cert-dir", "", "TLS cert directory")
	printLogin := flagSet.Bool("print-login", false, "Prints admin login information on every start (also shown automatically on first setup)")
	httpPort := flagSet.Int("http-port", 80, "HTTP (insecure) port")
	httpsPort := flagSet.Int("https-port", 443, "HTTPS (secure) port")
	allowHttp := flagSet.Bool("allow-http", false, "Allow unencrypted (HTTP) requests")
	behindProxy := flagSet.Bool("behind-proxy", false, "Whether we're running behind another reverse proxy")
	acmeEmail := flagSet.String("acme-email", "", "Email for ACME (ie Let's Encrypt)")
	acmeUseStaging := flagSet.Bool("acme-use-staging", false, "Use ACME (ie Let's Encrypt) staging servers")
	acceptCATerms := flagSet.Bool("accept-ca-terms", false, "Automatically accept CA terms")
	acmeCa := flagSet.String("acme-certificate-authority", "", "URI for ACME Certificate Authority")
	err := flagSet.Parse(os.Args[2:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: parsing flags: %s\n", os.Args[0], err)
	}

	log.Println("Starting up")

	db, err := NewDatabase(*dbDir)
	if err != nil {
		log.Fatal(err)
	}

	auth := NewAuth(db)

	autoCerts := true
	if *httpPort != 80 || *httpsPort != 443 {
		fmt.Printf("WARNING: LetsEncrypt only supports HTTP/HTTPS ports 80/443. You are using %d/%d. Disabling automatic certificate management\n", *httpPort, *httpsPort)
		autoCerts = false
	}

	if *certDir != "" {
		certmagic.Default.Storage = &certmagic.FileStorage{Path: *certDir}
	}
	//certmagic.DefaultACME.DisableHTTPChallenge = true
	//certmagic.DefaultACME.DisableTLSALPNChallenge = true

	if *acmeEmail != "" {
		certmagic.DefaultACME.Email = *acmeEmail
	}

	if *acceptCATerms {
		certmagic.DefaultACME.Agreed = true
		log.Print(fmt.Sprintf("Automatic agreement to CA terms with email (%s)", *acmeEmail))
	}

	if *acmeUseStaging {
		certmagic.DefaultACME.CA = certmagic.LetsEncryptStagingCA
	}

	if *acmeCa != "" {
		certmagic.DefaultACME.CA = *acmeCa
	}

	certConfig := certmagic.NewDefault()

	if *newAdminDomain != "" {
		db.SetAdminDomain(*newAdminDomain)
	}

	adminDomain := db.GetAdminDomain()
	firstSetup := adminDomain == "" || len(db.GetUsers()) == 0

	if adminDomain == "" {

		err = setAdminDomain(certConfig, db, autoCerts)
		if err != nil {
			log.Fatal(err)
		}
	} else {
		if autoCerts {
			err = certConfig.ManageSync(context.Background(), []string{adminDomain})
			if err != nil {
				log.Fatal(err)
			}
			log.Print(fmt.Sprintf("Successfully acquired certificate for admin domain (%s)", adminDomain))
		}
	}

	// Add admin user if it doesn't already exist
	users := db.GetUsers()
	if len(users) == 0 {
		db.AddUser("admin", true)
		_, err := db.AddToken("admin", "")
		if err != nil {
			log.Fatal("Failed to initialize admin user")
		}

	}

	if *printLogin || firstSetup {
		for token, tokenData := range db.GetTokens() {
			if tokenData.Owner == "admin" && tokenData.Client == "" {
				printLoginInfo(token, db.GetAdminDomain(), *httpsPort, auth)
				break
			}
		}
	}

	config := &Config{
		TunnelPort: *tunnelPort,
		autoCerts:  autoCerts,
	}

	tunMan := NewTunnelManager(config, db, certConfig)

	metrics := newMetrics()
	admission := NewAdmissionController()
	httpRateLimiter := newIPRateLimiter(perIPRequestRate, perIPRequestBurst, perIPRequestLockout)
	connRateLimiter := newIPRateLimiter(perIPConnectionRate, perIPConnectionBurst, perIPConnectionLockout)
	sessions := NewSessionRegistry(metrics)
	sessions.SetActivityLog(db.Activity())
	db.Activity().Add("Server started", "system")
	api := NewApi(config, db, auth, tunMan, sessions, metrics)
	api.SetAdmission(admission)

	webUiHandler := NewWebUiHandler(config, db, api, auth)

	httpListener := NewPassthroughListener()
	httpTLSConfig := &tls.Config{
		GetCertificate: certConfig.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1", "acme-tls/1"},
		MinVersion:     tls.VersionTLS12,
	}

	p := &Server{
		config:          config,
		db:              db,
		tunMan:          tunMan,
		sessions:        sessions,
		metrics:         metrics,
		logs:            api.logs,
		behindProxy:     *behindProxy,
		certConfig:      certConfig,
		auth:            auth,
		api:             api,
		webUi:           webUiHandler,
		httpListener:    httpListener,
		autoCerts:       autoCerts,
		admission:       admission,
		httpRateLimiter: httpRateLimiter,
		connRateLimiter: connRateLimiter,
		httpTLSConfig:   httpTLSConfig,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", p.handleHTTPRequest)

	quietSlog := slog.New(slog.NewTextHandler(io.Discard, nil))
	http3Server := &http3.Server{
		Handler:           mux,
		MaxHeaderBytes:    maxHTTPHeaderBytes,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		IdleTimeout:       httpIdleTimeout,
		Logger:            quietSlog,
	}

	shareHTTP3Listener := *tunnelPort == *httpsPort
	tunnelNextProtos := []string{tunnelALPN}
	if shareHTTP3Listener {
		tunnelNextProtos = append(tunnelNextProtos, http3.NextProtoH3)
	}
	tunnelTLSConfig := &tls.Config{
		GetCertificate: certConfig.GetCertificate,
		NextProtos:     tunnelNextProtos,
		MinVersion:     tls.VersionTLS13,
	}
	quicProt := quicProtection{
		admission:   admission,
		connLimiter: connRateLimiter,
		metrics:     metrics,
	}
	tunnelQUICConfig := defaultQUICConfig()
	if shareHTTP3Listener {
		// When HTTP/3 and connector sessions share one UDP listener, a single
		// QUIC config applies to both. Keep the stream limit high enough for
		// multiplexed tunnel traffic but far below the connector-only ceiling.
		tunnelQUICConfig.MaxIncomingStreams = maxSharedQUICStreams
	}
	quicTransport, err := NewQUICTransport(fmt.Sprintf(":%d", *tunnelPort), tunnelTLSConfig, tunnelQUICConfig, quicProt)
	if err != nil {
		log.Fatal(formatListenError("udp", fmt.Sprintf(":%d", *tunnelPort), err))
	}
	p.sessionTransport = quicTransport
	http3Enabled := shareHTTP3Listener
	if shareHTTP3Listener {
		quicTransport.SetHTTP3Server(http3Server)
	} else {
		h3TLSConfig := &tls.Config{
			GetCertificate: certConfig.GetCertificate,
			NextProtos:     []string{http3.NextProtoH3},
			MinVersion:     tls.VersionTLS13,
		}
		if _, err := StartHTTP3Listener(context.Background(), fmt.Sprintf(":%d", *httpsPort), h3TLSConfig, publicHTTP3QUICConfig(), http3Server, quicProt); err != nil {
			log.Printf("WARNING: %v", formatListenError("udp", fmt.Sprintf(":%d", *httpsPort), err))
		} else {
			http3Enabled = true
		}
	}
	if http3Enabled {
		p.altSvc = fmt.Sprintf(`h3=":%d"; ma=86400`, *httpsPort)
		log.Printf("HTTP/3 edge listener ready on UDP :%d", *httpsPort)
	}
	go p.serveTunnelSessions(context.Background(), quicTransport)
	log.Printf("Tunnel session listener ready on UDP :%d", *tunnelPort)
	log.Printf("TCP/TLS tunnel transport ready on TCP :%d (ALPN %s)", *httpsPort, tunnelALPN)

	quietLog := log.New(io.Discard, "", 0)

	go func() {
		if *allowHttp {
			plainServer := newHardenedHTTPServer(mux, quietLog)
			plainServer.Addr = fmt.Sprintf(":%d", *httpPort)
			if err := plainServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatal(formatListenError("tcp", fmt.Sprintf(":%d", *httpPort), err))
			}
		} else {
			redirectTLS := func(w http.ResponseWriter, r *http.Request) {
				url := fmt.Sprintf("https://%s:%d%s", r.Host, *httpsPort, r.RequestURI)
				http.Redirect(w, r, url, http.StatusMovedPermanently)
			}

			redirectServer := newHardenedHTTPServer(http.HandlerFunc(redirectTLS), quietLog)
			redirectServer.Addr = fmt.Sprintf(":%d", *httpPort)
			if err := redirectServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatal(formatListenError("tcp", fmt.Sprintf(":%d", *httpPort), err))
			}
		}
	}()

	tlsHttpServer := newHardenedHTTPServer(mux, quietLog)
	go func() {
		if err := tlsHttpServer.Serve(httpListener); err != nil && err != http.ErrServerClosed {
			log.Printf("HTTPS server error: %v", err)
		}
	}()

	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", *httpsPort))
	if err != nil {
		log.Fatal(formatListenError("tcp", fmt.Sprintf(":%d", *httpsPort), err))
	}

	log.Println("Ready")

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Print(err)
			continue
		}

		ip := limitIPKey(conn.RemoteAddr().String())
		if connRateLimiter != nil {
			if allowed, _ := connRateLimiter.Allow(ip); !allowed {
				metrics.RejectedConnections.Add(1)
				_ = conn.Close()
				continue
			}
		}
		if !admission.AcquireConn(ip) {
			metrics.RejectedConnections.Add(1)
			_ = conn.Close()
			continue
		}

		admitted := &admittedConn{
			Conn: conn,
			release: func(ip string) func() {
				return func() { admission.ReleaseConn(ip) }
			}(ip),
		}
		go p.handleConnection(admitted, certConfig)
	}
}

func setAdminDomain(certConfig *certmagic.Config, db *Database, autoCerts bool) error {
	for {
		adminDomain := strings.ToLower(prompt("\nEnter admin domain (e.g. bp.example.com):\n"))
		if err := validateDomain(adminDomain); err != nil {
			fmt.Println("Invalid domain. Please enter a valid hostname such as bp.example.com.")
			continue
		}

		if autoCerts {
			err := certConfig.ManageSync(context.Background(), []string{adminDomain})
			if err != nil {
				return fmt.Errorf("failed to acquire certificate for admin domain %s: %w", adminDomain, err)
			}
		}

		db.SetAdminDomain(adminDomain)
		return nil
	}
}

func formatListenError(network, addr string, err error) error {
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("failed to listen on %s %s: permission denied. Ports below 1024 require root or the net_bind_service capability; run \"sudo setcap cap_net_bind_service=+ep %s\" (after rebuilding), or choose ports above 1024 with -http-port, -https-port, and -tunnel-port: %w", network, addr, os.Args[0], err)
	}
	return fmt.Errorf("failed to listen on %s %s: %w", network, addr, err)
}

func prompt(promptText string) string {
	reader := bufio.NewReader(os.Stdin)
	fmt.Print(promptText)
	text, _ := reader.ReadString('\n')
	return strings.TrimSpace(text)
}

func printLoginInfo(token, adminDomain string, httpsPort int, auth *Auth) {
	code, err := auth.CreateLoginCode(token)
	if err != nil {
		log.Printf("Failed to create login code: %v", err)
		return
	}
	adminURL := fmt.Sprintf("https://%s", adminDomain)
	if httpsPort != 443 {
		adminURL = fmt.Sprintf("https://%s:%d", adminDomain, httpsPort)
	}
	loginURL := fmt.Sprintf("%s/login?code=%s", adminURL, code)
	log.Printf("Admin URL: %s", adminURL)
	log.Printf("Admin token: %s", token)
	log.Printf("Admin login link: %s", loginURL)
	qrterminal.GenerateHalfBlock(loginURL, qrterminal.L, os.Stdout)
}
