package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
)

const usage = `Usage: %s [command] [flags]

Commands:
    version      Prints version information.
    server       Start a new server.
    client       Connect to a server.
    tuntls       Tunnel a raw TLS connection.

Use "%[1]s command -h" for a list of flags for the command.
`

var Version string

func fail(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}
func main() {
	// quic-go logs a scary warning when the kernel's UDP socket buffer limits
	// are lower than its 7 MiB target. This is non-fatal; allow opt-in via env.
	if _, ok := os.LookupEnv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING"); !ok {
		_ = os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	}

	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, os.Args[0]+": Need a command")
		fmt.Printf(usage, os.Args[0])
		os.Exit(1)
	}

	command := os.Args[1]

	switch command {
	case "version":
		fmt.Println(Version)
	case "help", "-h", "--help", "-help":
		fmt.Printf(usage, os.Args[0])
	case "tuntls":
		// This command is a direct port of https://github.com/anderspitman/tuntls
		flagSet := flag.NewFlagSet(os.Args[0], flag.ExitOnError)
		server := flagSet.String("server", "", "boringproxy server")
		port := flagSet.Int("port", 0, "Local port to bind to")
		err := flagSet.Parse(os.Args[2:])
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: parsing flags: %s\n", os.Args[0], err)
			os.Exit(1)
		}

		if *server == "" {
			fmt.Fprintf(os.Stderr, "server argument is required\n")
			os.Exit(1)
		}

		if *port == 0 {
			// one-time tunnel over stdin/stdout
			doTlsTunnel(*server, os.Stdin, os.Stdout)
		} else {
			// listen on a port and create tunnels for each connection
			fmt.Fprintf(os.Stderr, "Listening on port %d\n", *port)
			listener, err := net.Listen("tcp", fmt.Sprintf(":%d", *port))
			if err != nil {
				fmt.Fprintln(os.Stderr, err.Error())
				os.Exit(1)
			}

			for {
				conn, err := listener.Accept()
				if err != nil {
					fmt.Fprintln(os.Stderr, err.Error())
					os.Exit(1)
				}

				go doTlsTunnel(*server, conn, conn)
			}
		}
	case "server":
		Listen()
	case "client":
		if err := runClientCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(1)
		}

	default:
		fail(os.Args[0] + ": Invalid command " + command)
	}
}

func runClientCommand(args []string) error {
	flagSet := flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	server := flagSet.String("server", "", "boringproxy server")
	token := flagSet.String("token", "", "Access token")
	name := flagSet.String("client-name", "", "Client name")
	user := flagSet.String("user", "", "user")
	tunnelPort := flagSet.Int("tunnel-port", defaultTunnelPort, "QUIC tunnel UDP port on the server (QUIC transport only)")
	connections := flagSet.Int("connections", defaultTunnelConnections, "Number of parallel tunnel connections")
	transport := flagSet.String("transport", "auto", "Tunnel transport: auto (TCP when -tor or -socks5 is set, otherwise QUIC), quic, or tcp")
	socks5 := flagSet.String("socks5", "", "Route API and tunnel connections through a SOCKS5 proxy (e.g. Tor 127.0.0.1:9050); implies TCP transport")
	torMode := flagSet.Bool("tor", false, "Route API and tunnel traffic through an embedded private Tor process (no system Tor needed; implies TCP transport)")
	connectAddr := flagSet.String("connect-addr", "", "Override target host[:port] to dial (e.g. an .onion address), keeping -server for TLS and HTTP Host")
	dnsServer := flagSet.String("dns-server", "", "Custom DNS server")
	behindProxy := flagSet.Bool("behind-proxy", false, "Whether we're running behind another reverse proxy")
	pollInterval := flagSet.Int("poll-interval-ms", 2000, "Interval in milliseconds to poll for tunnel changes")

	if err := flagSet.Parse(args); err != nil {
		return fmt.Errorf("parsing flags: %w", err)
	}

	if *server == "" {
		return errors.New("-server is required")
	}

	if *token == "" {
		return errors.New("-token is required")
	}

	minPollInterval := 100
	if *pollInterval != 0 && *pollInterval < minPollInterval {
		return fmt.Errorf("-poll-interval-ms must be at least %d, or 0 to disable polling", minPollInterval)
	}

	if *torMode && strings.TrimSpace(*socks5) != "" {
		return errors.New("-tor and -socks5 cannot be used together")
	}
	switch strings.ToLower(strings.TrimSpace(*transport)) {
	case "", "auto", "tcp":
	case "quic":
		if *torMode {
			return errors.New("-tor requires TCP transport; QUIC/UDP cannot be carried over Tor")
		}
	default:
		return fmt.Errorf("invalid transport %q (expected auto, quic, or tcp)", *transport)
	}

	config := &ClientConfig{
		ServerAddr:   *server,
		Token:        *token,
		ClientName:   *name,
		User:         *user,
		TunnelPort:   *tunnelPort,
		Connections:  *connections,
		DnsServer:    *dnsServer,
		BehindProxy:  *behindProxy,
		PollInterval: *pollInterval,
		Transport:    *transport,
		Socks5Proxy:  *socks5,
		ConnectAddr:  *connectAddr,
	}

	signalList := append([]os.Signal{os.Interrupt}, terminationSignals()...)
	ctx, stop := signal.NotifyContext(context.Background(), signalList...)
	defer stop()

	var torProc *TorProcess
	if *torMode {
		proc, err := StartTor(ctx, TorOptions{})
		if err != nil {
			return err
		}
		torProc = proc
		defer func() { _ = torProc.Close() }()
		config.Socks5Proxy = torProc.SocksAddr
	}

	runCtx := ctx
	var torErrCh chan error
	if torProc != nil {
		var cancelRun context.CancelFunc
		runCtx, cancelRun = context.WithCancel(ctx)
		defer cancelRun()
		torErrCh = make(chan error, 1)
		go func() {
			<-torProc.Done()
			if torProc.isClosing() || ctx.Err() != nil {
				return
			}
			var err error
			if waitErr := torProc.Err(); waitErr != nil {
				err = fmt.Errorf("embedded Tor exited unexpectedly: %w", waitErr)
			} else {
				err = errors.New("embedded Tor exited unexpectedly")
			}
			torErrCh <- err
			cancelRun()
		}()
	}

	client, err := NewClient(config)
	if err != nil {
		return err
	}

	runErr := client.Run(runCtx)
	if runErr == nil && torErrCh != nil {
		select {
		case err := <-torErrCh:
			runErr = err
		default:
		}
	}
	if runErr != nil && errors.Is(runErr, context.Canceled) && ctx.Err() != nil {
		return nil
	}
	return runErr
}

func doTlsTunnel(server string, in io.Reader, out io.Writer) {
	fmt.Fprintf(os.Stderr, "tuntls connecting to server: %s\n", server)

	conn, err := tls.Dial("tcp", fmt.Sprintf("%s:443", server), &tls.Config{
		//RootCAs: roots,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to connect: "+err.Error())
		os.Exit(1)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		io.Copy(conn, in)
		wg.Done()
	}()

	go func() {
		io.Copy(out, conn)
		wg.Done()
	}()

	wg.Wait()

	conn.Close()
}
