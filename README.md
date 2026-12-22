# Getting Help

If you run into problems running boringproxy, the best place to ask for help is
over at the [IndieBits][0] community, where we have a [dedicated section][1]
for boringproxy support. If you think you've found a bug, or want to discuss
development, please [open an issue][2].

# What is boringproxy?

boringproxy exposes services running on private machines (a development laptop,
a home server, a container, a NAS, ...) through public HTTPS domains. It is a
self-hosted alternative to tools like Cloudflare Tunnel and ngrok.

boringproxy has evolved from the original SSH/sshd port-forwarding design into
an outbound, **cloudflared-style tunnel**:

- A **server** runs on a machine with a public IP. It terminates TLS, serves the
  web UI/API, and accepts outbound **connector** sessions over QUIC (UDP) or
  TLS/TCP.
- A **client/connector** runs next to your service and dials out to the server.
  It does not need an SSH server, an `.ssh` directory, or any inbound ports.
- Each connector opens one or more multiplexed sessions to the server. Every
  public request, WebSocket, SSE stream, or raw TCP/TLS connection is carried as
  an independent multiplexed stream over those sessions.
- The server routes each request to a connected client session and the
  connector dials the configured local backend address/port.

```
Public clients
  │  HTTPS (TCP: HTTP/1.1, HTTP/2)
  │  HTTPS (UDP: HTTP/3)
  │  Raw TLS / passthrough (TCP)
  ▼
boringproxy server  ── QUIC/UDP (multiplexed streams) ──▶  connector  ──▶  local backend
(public edge,         initialized outbound by connector
 certs, UI/API)
```

## Features

- **Outbound QUIC or TLS/TCP tunnels** with a transport-agnostic multiplexed
  session layer (QUIC over UDP, or TLS/TCP with yamux).
- **No SSH or inbound firewall rules on the connector**; it only needs outbound
  UDP access to the server's tunnel port (QUIC) or TCP access to the server's
  HTTPS port (TLS/TCP).
- **Tor/SOCKS5 support** for anonymous connectors: route both API and tunnel
  traffic through a SOCKS5 proxy, optionally targeting a `.onion` hidden
  service so the server never sees the connector's IP address. On linux/amd64
  builds, `-tor` runs a private Tor client from an embedded official Tor
  runtime, so no system Tor installation or service is needed.
- **Public edge protocols**: HTTP/2 over TCP and HTTP/3 over UDP on the HTTPS
  port. The server proxies HTTP tunnels with Go's `httputil.ReverseProxy`,
  including WebSocket upgrades and server-sent events (SSE).
- **TLS termination modes** per tunnel: server HTTPS, server raw TLS, and TLS
  passthrough. Legacy `client` / `client-tls` values in existing databases or
  API calls are normalized to `server` / `server-tls`.
- **Automatic certificates** via certmagic (Let's Encrypt or a custom ACME CA),
  including HTTP-01 and TLS-ALPN challenges.
- **Per-user DNS TXT ownership verification** for non-admin users; admin users
  bypass ownership verification.
- **Multi-connection and multi-replica connectors**: `-connections` opens
  parallel sessions per client process, and multiple processes using the same
  client name are pooled with round-robin stream selection.
- **Web UI and HTTP API** for users, tokens, clients, and tunnels, with
  per-tunnel basic auth and CSRF protection for cookie-authenticated requests.
- **Prometheus metrics** at `/api/metrics` and a bundled HTTP load generator.

**NOTE:** For information on downloading and running boringproxy, it's best to
start on the website, [boringproxy.io](https://boringproxy.io/). The information
in this README is for building from source and running the current QUIC tunnel
version.

# Building

```bash
git clone https://github.com/boringproxy/boringproxy
```

```bash
cd boringproxy
```

boringproxy requires Go 1.26 or newer (the QUIC transport uses
`github.com/quic-go/quic-go`). If you don't already have a suitable Go
installation:

```bash
./scripts/install_go.sh
source $HOME/.bashrc
```

Make the logo image file. It gets baked into the executable so it needs to be
available at build time. Note that you don't have to use the official logo for
the build. Any PNG will do. It's currently just used for the favicon.

```bash
./scripts/generate_logo.sh
```

```bash
go build
```

To build with version information:

```bash
go build -ldflags "-X main.Version=$(git describe --tags)"
```

Give the executable permission to bind low ports (ie 80/443):

```bash
sudo setcap cap_net_bind_service=+ep boringproxy
```

# Running

boringproxy has two primary commands: `server` and `client`.

## Server

Start the public server:

```bash
./boringproxy server \
  -admin-domain bp.example.com \
  -acme-email you@example.com \
  -accept-ca-terms
```

On first setup, the server prompts directly for the admin domain, creates the
admin user, and prints the admin URL, admin token, and a one-time login
link/QR code. Later starts only print login information when `-print-login` is
passed.

Binding TCP 80/443 and UDP 443 requires root or the `cap_net_bind_service`
capability. After building, grant it to the binary and run as a normal user:

```bash
sudo setcap cap_net_bind_service=+ep ./boringproxy
```

Reapply the capability after replacing the binary, or use ports above 1024 with
`-http-port`, `-https-port`, and `-tunnel-port` (automatic ACME issuance
requires ports 80/443).

The server listens for connector sessions over **QUIC on UDP 443** by default
(`-tunnel-port`). Connectors using the TCP/TLS transport connect to the
**HTTPS TCP port** and negotiate the `boringproxy-tunnel/1` ALPN; no extra port
is needed. The public edge listens on TCP 80/443 (`-http-port` /
`-https-port`): HTTPS supports HTTP/2 over TCP and HTTP/3 over UDP on the HTTPS
port. When `-tunnel-port` matches `-https-port` (the default), HTTP/3 shares
the connector QUIC listener; otherwise HTTP/3 uses a separate QUIC listener on
UDP `-https-port`. Make sure the relevant UDP port(s) and TCP HTTPS port are
open in your firewall.

HTTP/3 is available for the admin UI and `server` mode HTTP tunnels. Tunnels
using raw forwarding modes (`server-tls` and `passthrough`) operate over TCP
and reject HTTP/3 requests.

On Linux, high-throughput QUIC works best with larger UDP socket buffers. You
can raise `net.core.rmem_max` / `net.core.wmem_max` (quic-go targets 7 MiB).
boringproxy suppresses quic-go's low-buffer warning by default; set
`QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING=false` to re-enable it.

### Server flags

| Flag | Default | Description |
| --- | --- | --- |
| `-admin-domain` | | Override/configure the admin domain |
| `-acme-email` | | Email for ACME (Let's Encrypt) registration |
| `-accept-ca-terms` | `false` | Agree to the ACME CA terms automatically |
| `-acme-use-staging` | `false` | Use Let's Encrypt staging servers |
| `-acme-certificate-authority` | | Custom ACME CA URI |
| `-http-port` | `80` | Insecure HTTP port (redirects to HTTPS by default) |
| `-https-port` | `443` | Public HTTPS port; also HTTP/3 UDP port and TCP/TLS tunnel transport |
| `-allow-http` | `false` | Serve plain HTTP instead of redirecting to HTTPS |
| `-tunnel-port` | `443` | QUIC UDP port for connector sessions (QUIC transport only) |
| `-db-dir` | | Directory for the JSON database |
| `-cert-dir` | | Directory for certmagic certificate storage |
| `-behind-proxy` | `false` | Trust incoming `X-Forwarded-For` from an upstream proxy |
| `-print-login` | `false` | Print the admin URL, token, and login link/QR code on every start |

Automatic certificate issuance is enabled only when `-http-port` is 80 and
`-https-port` is 443. With other ports, ACME management is disabled; use
`-cert-dir` to persist certificate data and arrange certificates/certificate
provisioning accordingly.

## Client / connector

Run the connector on the machine hosting your service:

```bash
./boringproxy client \
  -server bp.example.com \
  -token fKFIjefKDFLEFijKDFJKELJF \
  -client-name demo-client \
  -user demo-user
```

The connector connects outbound over QUIC (or TLS/TCP when selected or when
using `-socks5`), registers with the server, polls for tunnel changes, and
accepts multiplexed streams. For each stream it dials the tunnel's configured
`client_address`/`client_port` (default address `127.0.0.1`). No SSH server,
SSH keys, certificate management, or inbound ports are required on the
connector.

Use `-connections` (default 2) to open multiple parallel tunnel sessions from
one connector process. You can also run multiple connector processes/replicas
with the same `-client-name`; the server keeps all their sessions in a registry
and distributes new streams across them. Sessions reconnect automatically with
exponential backoff.

### Client flags

| Flag | Default | Description |
| --- | --- | --- |
| `-server` | required | Server address (host or host:port for the API) |
| `-token` | required | Access token from the server |
| `-client-name` | | Client name registered with the server |
| `-user` | | User that owns the client/domain (admin tokens may target a user) |
| `-tunnel-port` | `443` | Server QUIC UDP port (QUIC transport only) |
| `-connections` | `2` | Parallel tunnel sessions per client process |
| `-transport` | `auto` | Tunnel transport: `auto` (TCP when `-tor` or `-socks5` is set, otherwise QUIC), `quic`, or `tcp` |
| `-tor` | `false` | Route API and tunnel traffic through an embedded private Tor process (linux/amd64 builds; no system Tor needed; implies TCP) |
| `-socks5` | | SOCKS5 proxy address (for example Tor `127.0.0.1:9050`); implies TCP transport |
| `-connect-addr` | | Target `host[:port]` to dial instead of `-server` (for example an `.onion` address) |
| `-poll-interval-ms` | `2000` | Tunnel polling interval (minimum 100; 0 disables polling) |
| `-dns-server` | | Custom DNS server for resolving the server/backends |
| `-behind-proxy` | `false` | Whether the client is behind a proxy |

### Anonymous connectors with Tor

To hide the connector machine's IP from the server, route the connector through
Tor. Both API traffic (registration and tunnel polling) and tunnel sessions are
sent through the SOCKS5 proxy. Tor cannot carry QUIC/UDP, so Tor modes select
the TCP/TLS transport automatically and connect to the server's HTTPS TCP port
instead of UDP.

#### Built-in Tor (`-tor`)

On linux/amd64 builds, `-tor` starts a private, boringproxy-managed Tor client
from the embedded official Tor runtime (Tor 0.4.9.18 from the Tor Browser 16.0.4
Expert Bundle). No system Tor installation or running Tor service is required:

```bash
./boringproxy client \
  -server bp.example.com \
  -token fKFIjefKDFLEFijKDFJKELJF \
  -client-name demo-client \
  -tor
```

boringproxy extracts the runtime (tor plus libevent/OpenSSL) into a private
temporary directory, starts Tor with an isolated configuration (it does not read
`/etc/tor/torrc`), waits for `Bootstrapped 100%`, and points its SOCKS5 dialer
at Tor's loopback listener. Tor's consensus cache is kept in your user cache
directory (`~/.cache/boringproxy/tor/data` on Linux) to speed up later starts,
and the Tor process is stopped when the client exits or receives
SIGINT/SIGTERM. Bootstrap progress is printed, Tor warnings are forwarded, and
an internet connection to the Tor network is required. See
`internal/torbin/THIRD_PARTY_NOTICES.md` for embedded component attribution and
licenses.

For the strongest privacy, run a Tor onion service for the server so the server
sees only the local Tor daemon instead of any exit IP. On the server, add to
`torrc` (mapping the onion port to the server's HTTPS port):

```
HiddenServiceDir /var/lib/tor/boringproxy/
HiddenServicePort 443 127.0.0.1:443
```

After restarting Tor, read the onion address from
`/var/lib/tor/boringproxy/hostname`. Keep `-server` as the server's normal
admin domain so TLS certificate validation and HTTP `Host` routing work, and
use `-connect-addr` for the address actually dialed:

```bash
./boringproxy client \
  -server bp.example.com \
  -token fKFIjefKDFLEFijKDFJKELJF \
  -client-name demo-client \
  -tor \
  -connect-addr abcdef1234567890.onion
```

If `-connect-addr` omits a port, the connector uses the port from `-server`
(or 443). If the server uses a non-default `-https-port`, either map the same
virtual port in `HiddenServicePort` or include the onion port explicitly in
`-connect-addr`. Local backend connections are dialed by the connector as
usual; only server-bound traffic goes through Tor.

#### External SOCKS5 proxy (`-socks5`)

`-tor` and `-socks5` are mutually exclusive. On other platforms, or when you
already run Tor (or another SOCKS5 proxy), use `-socks5`:

```bash
./boringproxy client \
  -server bp.example.com \
  -token fKFIjefKDFLEFijKDFJKELJF \
  -client-name demo-client \
  -socks5 127.0.0.1:9050
```

The same `-connect-addr` option works with `-socks5` for `.onion` servers.

## Tunnels and TLS termination

Create tunnels in the server UI or API by specifying a public domain, the client
name, the backend address/port, and a TLS termination mode:

| Mode | UI label | Behavior |
| --- | --- | --- |
| `server` | Server HTTPS | TLS is terminated at the server. HTTP requests are reverse-proxied through a multiplexed stream. The public edge can use HTTP/2 over TCP or HTTP/3 over UDP, and the proxy supports WebSocket upgrades, SSE/streaming, and standard forwarded headers. |
| `server-tls` | Server raw TLS | TLS is terminated at the server and the decrypted byte stream is forwarded raw over the tunnel. Useful for protocols that need TLS terminated at the edge but not HTTP-aware proxying. |
| `passthrough` | Passthrough | The server forwards the raw TCP/TLS connection without terminating it. The backend must serve the certificate for the domain. HTTP/3 is not available in this mode. |

Non-admin users must verify domain ownership with a DNS TXT record before
creating tunnels. Tunnels can optionally be protected with HTTP basic auth from
the UI; credentials are checked at the public edge and not forwarded upstream.

## Observability and load testing

Admin tokens can read Prometheus-formatted counters from
`https://<admin-domain>/api/metrics`:

```bash
curl -H "Authorization: bearer <admin-token>" https://bpdemo.brng.pro/api/metrics
```

Metrics include connector session counts, active/total streams, HTTP requests,
HTTP proxy errors, stream-open errors, TLS handshake errors, backend dial
errors, reconnects, bytes up/down, goroutines, and memory allocation. These
atomic counters replace per-request logging on the hot path.

A small HTTP load generator is included:

```bash
go run ./scripts/loadtest -url https://app.example.com/ -concurrency 256 -duration 30s
```

Load test flags: `-url`, `-method`, `-duration`, `-concurrency`,
`-timeout`, and `-insecure`.

## Deployment

- **Docker:** See [docker/server/docker-compose.yml](docker/server/docker-compose.yml)
  and [docker/client/docker-compose.yml](docker/client/docker-compose.yml).
  The server container exposes TCP 80/443 and UDP 443 for connector sessions and
  HTTP/3. Client examples are under `docker/client/examples/`.
- **systemd:** See [systemd/README.md](systemd/README.md) and the
  [systemd/boringproxy-client.service](systemd/boringproxy-client.service)
  unit. No `.ssh` directory or SSH daemon is required.
- **Reverse proxy in front of boringproxy:** Use `-behind-proxy` when an
  upstream proxy sets `X-Forwarded-For`, and keep `-tunnel-port` reachable on
  UDP independently of TCP HTTP/HTTPS fronting. The TCP/TLS tunnel transport
  uses the HTTPS TCP port with `boringproxy-tunnel/1` ALPN, so a fronting HTTP
  proxy that terminates TLS may not pass those connections; expose the HTTPS
  port directly (or use an L4 proxy/onion service) when using TCP/TLS
  connectors.

## Development

```bash
go test ./...
go test -race ./...
go vet ./...
```

The integration tests start real QUIC and TLS/TCP listeners on loopback with
self-signed certificates and cover HTTP proxying/headers, SSE streaming,
WebSocket upgrades, raw passthrough, registration authentication,
multi-session round-robin, TCP/TLS yamux sessions, SOCKS5 dialing and
`.onion` connect overrides, embedded Tor extraction, managed Tor process
startup/cleanup and `-tor` flag validation, database route snapshots/legacy
tunnel normalization, metrics output, and shared HTTP/3 + tunnel ALPN
dispatch.

Other commands: `boringproxy version`, `boringproxy help`, and `boringproxy
tuntls` (a small raw TLS tunneling helper).

[0]: https://forum.indiebits.io
[1]: https://forum.indiebits.io/c/boringproxy-support/9
[2]: https://github.com/boringproxy/boringproxy/issues
