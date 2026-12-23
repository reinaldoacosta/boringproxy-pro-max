package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLiveLogHubSubscribeLiveOnly(t *testing.T) {
	hub := NewLiveLogHub()
	longPath := strings.Repeat("a", liveLogMaxPathLen+20)
	for i := 1; i <= 5; i++ {
		ev := hub.Add(TrafficLogEvent{
			Kind:   logKindHTTP,
			Domain: fmt.Sprintf("app%d.example.com", i),
			Path:   longPath,
		})
		if ev.ID != uint64(i) {
			t.Fatalf("event ID = %d, want %d", ev.ID, i)
		}
		if ev.Time.IsZero() {
			t.Fatal("event time not set")
		}
		if !strings.HasSuffix(ev.Path, "…") || len(ev.Path) > liveLogMaxPathLen+4 {
			t.Fatalf("path not truncated correctly: len=%d", len(ev.Path))
		}
	}

	// The hub keeps no history: a subscriber only sees events published after
	// it subscribed.
	ch, cancel := hub.Subscribe(4)
	select {
	case got := <-ch:
		t.Fatalf("subscriber received historical event: %+v", got)
	default:
	}
	added := hub.Add(TrafficLogEvent{Kind: logKindWS, Domain: "live.example.com"})
	select {
	case got := <-ch:
		if got.ID != added.ID || got.Domain != "live.example.com" {
			t.Fatalf("subscriber got %+v, want ID %d", got, added.ID)
		}
	case <-time.After(time.Second):
		t.Fatal("subscriber did not receive live event")
	}
	cancel()
	hub.Add(TrafficLogEvent{Kind: logKindHTTP, Domain: "after-cancel.example.com"})
	select {
	case got := <-ch:
		t.Fatalf("received event after cancel: %+v", got)
	default:
	}

	// A subscriber that connects later must not receive older events either.
	ch2, cancel2 := hub.Subscribe(4)
	defer cancel2()
	select {
	case got := <-ch2:
		t.Fatalf("new subscriber received historical event: %+v", got)
	default:
	}

	// A slow subscriber must never block publishing.
	slowCh, slowCancel := hub.Subscribe(1)
	defer slowCancel()
	done := make(chan struct{})
	go func() {
		hub.Add(TrafficLogEvent{Kind: logKindHTTP, Domain: "slow1"})
		hub.Add(TrafficLogEvent{Kind: logKindHTTP, Domain: "slow2"})
		hub.Add(TrafficLogEvent{Kind: logKindHTTP, Domain: "slow3"})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("publishing blocked on slow subscriber")
	}
	select {
	case got := <-slowCh:
		if got.Domain != "slow1" {
			t.Fatalf("slow subscriber first event = %q, want slow1", got.Domain)
		}
	default:
		t.Fatal("slow subscriber channel unexpectedly empty")
	}
}

func encodeWSFrame(fin bool, opcode byte, payload []byte, masked bool) []byte {
	var b bytes.Buffer
	b0 := opcode
	if fin {
		b0 |= 0x80
	}
	b.WriteByte(b0)
	maskBit := byte(0)
	if masked {
		maskBit = 0x80
	}
	switch n := len(payload); {
	case n <= 125:
		b.WriteByte(maskBit | byte(n))
	case n <= 65535:
		b.WriteByte(maskBit | 126)
		var size [2]byte
		binary.BigEndian.PutUint16(size[:], uint16(n))
		b.Write(size[:])
	default:
		b.WriteByte(maskBit | 127)
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(n))
		b.Write(size[:])
	}
	if masked {
		mask := [4]byte{0x12, 0x34, 0x56, 0x78}
		b.Write(mask[:])
		for i, p := range payload {
			b.WriteByte(p ^ mask[i%4])
		}
	} else {
		b.Write(payload)
	}
	return b.Bytes()
}

func TestWSFrameParser(t *testing.T) {
	var got []wsMessage
	parser := newWSFrameParser(func(msg wsMessage) {
		got = append(got, msg)
	})

	frame := encodeWSFrame(true, 1, []byte("hello"), true)
	original := append([]byte(nil), frame...)
	// Feed byte-by-byte to exercise incremental header and payload parsing.
	for i := range frame {
		parser.feed(frame[i : i+1])
	}
	if !bytes.Equal(frame, original) {
		t.Fatal("parser modified input frame bytes")
	}
	if len(got) != 1 {
		t.Fatalf("parser emitted %d messages, want 1", len(got))
	}
	if got[0].Opcode != 1 || got[0].Size != 5 || string(got[0].Preview) != "hello" || got[0].Truncated {
		t.Fatalf("unexpected parsed message: %+v", got[0])
	}

	// Fragmented text message with an interleaved ping, binary message larger
	// than the preview limit, and a close frame.
	frag1 := encodeWSFrame(false, 1, []byte("hel"), false)
	ping := encodeWSFrame(true, 9, []byte("p"), false)
	frag2 := encodeWSFrame(true, 0, []byte("lo"), false)
	largeBinary := encodeWSFrame(true, 2, bytes.Repeat([]byte{0xab}, 600), false)
	closePayload := append([]byte{0x03, 0xe8}, []byte("bye")...)
	closeFrame := encodeWSFrame(true, 8, closePayload, false)

	var all []byte
	all = append(all, frag1...)
	all = append(all, ping...)
	all = append(all, frag2...)
	all = append(all, largeBinary...)
	all = append(all, closeFrame...)

	var got2 []wsMessage
	parser2 := newWSFrameParser(func(msg wsMessage) {
		got2 = append(got2, msg)
	})
	for i := 0; i < len(all); i += 7 {
		end := i + 7
		if end > len(all) {
			end = len(all)
		}
		parser2.feed(all[i:end])
	}
	if len(got2) != 3 {
		t.Fatalf("parser emitted %d messages, want 3 (text, binary, close): %+v", len(got2), got2)
	}
	if got2[0].Opcode != 1 || string(got2[0].Preview) != "hello" || got2[0].Size != 5 {
		t.Fatalf("fragmented message = %+v", got2[0])
	}
	if got2[1].Opcode != 2 || got2[1].Size != 600 || !got2[1].Truncated || len(got2[1].Preview) != maxWSMessagePreview {
		t.Fatalf("binary message = opcode:%d size:%d truncated:%v previewLen:%d", got2[1].Opcode, got2[1].Size, got2[1].Truncated, len(got2[1].Preview))
	}
	if got2[2].Opcode != 8 {
		t.Fatalf("close frame opcode = %d", got2[2].Opcode)
	}
	if got := formatWSMessage(got2[0]); got != "text: hello" {
		t.Fatalf("formatWSMessage(text) = %q", got)
	}
	if got := formatWSMessage(got2[1]); !strings.HasPrefix(got, "binary (600 B): 0x") {
		t.Fatalf("formatWSMessage(binary) = %q", got)
	}
	if got := formatWSMessage(got2[2]); got != "close (1000) bye" {
		t.Fatalf("formatWSMessage(close) = %q", got)
	}
}

type logEventCollector struct {
	mu     sync.Mutex
	events []TrafficLogEvent
}

func newLogEventCollector(t *testing.T, hub *LiveLogHub) *logEventCollector {
	t.Helper()
	ch, cancel := hub.Subscribe(1024)
	c := &logEventCollector{}
	done := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		close(done)
	})
	go func() {
		for {
			select {
			case ev := <-ch:
				c.mu.Lock()
				c.events = append(c.events, ev)
				c.mu.Unlock()
			case <-done:
				return
			}
		}
	}()
	return c
}

func (c *logEventCollector) snapshot() []TrafficLogEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]TrafficLogEvent(nil), c.events...)
}

func waitForLogEvent(t *testing.T, c *logEventCollector, desc string, match func(TrafficLogEvent) bool) TrafficLogEvent {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		for _, ev := range c.snapshot() {
			if match(ev) {
				return ev
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for log event: %s (collected=%+v)", desc, c.snapshot())
	return TrafficLogEvent{}
}

func TestLiveTrafficLogsHTTPWebSocketRaw(t *testing.T) {
	stack := newTestStack(t)
	events := newLogEventCollector(t, stack.server.logs)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hello":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, "hello-log")
		case "/ws":
			if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				http.Error(w, "upgrade required", http.StatusBadRequest)
				return
			}
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijacker", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hijacker.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = io.WriteString(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			_ = rw.Flush()
			_, _ = io.Copy(conn, rw)
		default:
			http.NotFound(w, r)
		}
	}))
	defer backend.Close()

	echoListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoListener.Close()
	go func() {
		for {
			conn, err := echoListener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	backendURL, _ := url.Parse(backend.URL)
	backendPort := 0
	fmt.Sscanf(backendURL.Port(), "%d", &backendPort)
	echoPort := echoListener.Addr().(*net.TCPAddr).Port

	httpTunnel := Tunnel{
		Domain:         "logs.example.com",
		Owner:          "admin",
		ClientName:     "test-client",
		ClientAddress:  "127.0.0.1",
		ClientPort:     backendPort,
		TlsTermination: "server",
	}
	rawTunnel := Tunnel{
		Domain:         "raw-logs.example.com",
		Owner:          "admin",
		ClientName:     "test-client",
		ClientAddress:  "127.0.0.1",
		ClientPort:     echoPort,
		TlsTermination: "passthrough",
	}
	stack.startConnector(t, map[string]Tunnel{
		httpTunnel.Domain: httpTunnel,
		rawTunnel.Domain:  rawTunnel,
	}, 1)

	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stack.server.serveHTTPProxy(w, r, httpTunnel)
	}))
	defer front.Close()

	// HTTP route event.
	resp, err := http.Get(front.URL + "/hello?x=1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || string(body) != "hello-log" {
		t.Fatalf("unexpected HTTP response: %d %q", resp.StatusCode, string(body))
	}
	httpEv := waitForLogEvent(t, events, "HTTP request", func(ev TrafficLogEvent) bool {
		return ev.Kind == logKindHTTP && ev.Domain == httpTunnel.Domain && ev.Path == "/hello?x=1"
	})
	if httpEv.Event != "complete" || httpEv.Method != "GET" || httpEv.Status != http.StatusCreated {
		t.Fatalf("unexpected HTTP log event: %+v", httpEv)
	}
	if httpEv.BytesOut != int64(len("hello-log")) {
		t.Fatalf("HTTP bytes_out = %d, want %d", httpEv.BytesOut, len("hello-log"))
	}
	if httpEv.Owner != "admin" || httpEv.Client != "test-client" || httpEv.Target != fmt.Sprintf("127.0.0.1:%d", backendPort) {
		t.Fatalf("HTTP route metadata = %+v", httpEv)
	}
	if httpEv.ClientIP == "" || httpEv.Proto == "" {
		t.Fatalf("HTTP event missing client IP or proto: %+v", httpEv)
	}

	// WebSocket open, both message directions, and close events.
	frontURL, _ := url.Parse(front.URL)
	wsConn, err := net.DialTimeout("tcp", frontURL.Host, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer wsConn.Close()
	_ = wsConn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(wsConn, "GET /ws HTTP/1.1\r\nHost: "+httpTunnel.Domain+"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	wsReader := bufio.NewReader(wsConn)
	statusLine, err := wsReader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(statusLine, "101") {
		t.Fatalf("unexpected websocket status line: %q", statusLine)
	}
	for {
		line, err := wsReader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}

	frame := encodeWSFrame(true, 1, []byte("hello ws"), true)
	if _, err := wsConn.Write(frame); err != nil {
		t.Fatal(err)
	}
	echoed := make([]byte, len(frame))
	if _, err := io.ReadFull(wsReader, echoed); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(echoed, frame) {
		t.Fatal("websocket echo bytes differ from sent frame")
	}

	openEv := waitForLogEvent(t, events, "WS open", func(ev TrafficLogEvent) bool {
		return ev.Kind == logKindWS && ev.Event == "open" && ev.Path == "/ws"
	})
	if openEv.Status != http.StatusSwitchingProtocols || openEv.Domain != httpTunnel.Domain {
		t.Fatalf("unexpected WS open event: %+v", openEv)
	}
	inEv := waitForLogEvent(t, events, "WS inbound message", func(ev TrafficLogEvent) bool {
		return ev.Kind == logKindWS && ev.Event == "message" && ev.Direction == "in"
	})
	if inEv.BytesIn != int64(len("hello ws")) || inEv.Message != "text: hello ws" {
		t.Fatalf("unexpected WS inbound event: %+v", inEv)
	}
	outEv := waitForLogEvent(t, events, "WS outbound message", func(ev TrafficLogEvent) bool {
		return ev.Kind == logKindWS && ev.Event == "message" && ev.Direction == "out"
	})
	if outEv.BytesOut != int64(len("hello ws")) || outEv.Message != "text: hello ws" {
		t.Fatalf("unexpected WS outbound event: %+v", outEv)
	}
	_ = wsConn.Close()
	closeEv := waitForLogEvent(t, events, "WS close", func(ev TrafficLogEvent) bool {
		return ev.Kind == logKindWS && ev.Event == "close"
	})
	if closeEv.Status != http.StatusSwitchingProtocols || closeEv.BytesIn < int64(len(frame)) || closeEv.BytesOut < int64(len(frame)) {
		t.Fatalf("unexpected WS close event: %+v", closeEv)
	}

	// Raw stream open/close events with byte counts.
	serverConn, clientConn := net.Pipe()
	go stack.server.serveRawStream(serverConn, rawTunnel)
	_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(clientConn, "hello raw"); err != nil {
		t.Fatal(err)
	}
	rawReply := make([]byte, len("hello raw"))
	if _, err := io.ReadFull(clientConn, rawReply); err != nil {
		t.Fatal(err)
	}
	if string(rawReply) != "hello raw" {
		t.Fatalf("raw stream reply = %q", string(rawReply))
	}
	_ = clientConn.Close()

	rawOpen := waitForLogEvent(t, events, "raw stream open", func(ev TrafficLogEvent) bool {
		return ev.Kind == logKindStream && ev.Domain == rawTunnel.Domain && ev.Event == "open"
	})
	if rawOpen.Target != fmt.Sprintf("127.0.0.1:%d", echoPort) {
		t.Fatalf("raw open target = %q", rawOpen.Target)
	}
	rawClose := waitForLogEvent(t, events, "raw stream close", func(ev TrafficLogEvent) bool {
		return ev.Kind == logKindStream && ev.Domain == rawTunnel.Domain && ev.Event == "close"
	})
	if rawClose.BytesIn < int64(len("hello raw")) || rawClose.BytesOut < int64(len("hello raw")) {
		t.Fatalf("raw close bytes = %+v", rawClose)
	}
}

func readSSEData(t *testing.T, scanner *bufio.Scanner, timeout time.Duration) string {
	t.Helper()
	lineCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data: ") {
				lineCh <- strings.TrimPrefix(line, "data: ")
				return
			}
		}
		errCh <- scanner.Err()
	}()
	select {
	case data := <-lineCh:
		return data
	case err := <-errCh:
		t.Fatalf("SSE stream ended before data: %v", err)
	case <-time.After(timeout):
		t.Fatal("timed out waiting for SSE data")
	}
	return ""
}

func TestLiveLogsStreamEndpoint(t *testing.T) {
	dir := t.TempDir() + string(os.PathSeparator)
	db, err := NewDatabase(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if err := db.AddUser("admin", true); err != nil {
		t.Fatal(err)
	}
	adminToken, err := db.AddToken("admin", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AddUser("regular", false); err != nil {
		t.Fatal(err)
	}
	regularToken, err := db.AddToken("regular", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetClient("admin", "client-a"); err != nil {
		t.Fatal(err)
	}
	clientToken, err := db.AddToken("admin", "client-a")
	if err != nil {
		t.Fatal(err)
	}

	hub := NewLiveLogHub()
	api := &Api{db: db, logs: hub}
	ts := httptest.NewServer(http.HandlerFunc(api.handleLogsStream))
	defer ts.Close()

	checkStatus := func(token string, want int) {
		t.Helper()
		req, err := http.NewRequest("GET", ts.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("token %q: status = %d, want %d", token, resp.StatusCode, want)
		}
	}
	checkStatus("", http.StatusUnauthorized)
	checkStatus("bogus-token", http.StatusForbidden)
	checkStatus(regularToken, http.StatusForbidden)
	checkStatus(clientToken, http.StatusForbidden)

	// An event published before the client connects must not be replayed.
	previous := hub.Add(TrafficLogEvent{
		Kind:     logKindHTTP,
		Domain:   "previous.example.com",
		Method:   "GET",
		Path:     "/previous",
		Status:   http.StatusOK,
		BytesOut: 42,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", ts.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "bearer "+adminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q", ct)
	}

	scanner := bufio.NewScanner(resp.Body)

	live := hub.Add(TrafficLogEvent{
		Kind:      logKindWS,
		Event:     "message",
		Domain:    "live.example.com",
		Direction: "in",
		BytesIn:   7,
		Message:   "text: hi",
	})
	rawLive := readSSEData(t, scanner, 3*time.Second)
	var liveEv TrafficLogEvent
	if err := json.Unmarshal([]byte(rawLive), &liveEv); err != nil {
		t.Fatalf("unmarshal live event: %v (%s)", err, rawLive)
	}
	if liveEv.ID != live.ID || liveEv.Kind != logKindWS || liveEv.Message != "text: hi" {
		t.Fatalf("unexpected live SSE event (historical replay?): %+v (previous ID %d)", liveEv, previous.ID)
	}
	if liveEv.Domain == "previous.example.com" {
		t.Fatal("SSE stream replayed a historical event")
	}
	cancel()
}

func TestLogsTemplateRendersLightTheme(t *testing.T) {
	handler := NewWebUiHandler(nil, nil, nil, nil)
	var buf bytes.Buffer
	data := struct {
		Head      template.HTML
		PageTitle string
		User      User
		Metrics   metricsView
	}{
		PageTitle: "Logs",
		User:      User{IsAdmin: true},
		Metrics: metricsView{
			Sessions:      2,
			ActiveStreams: 1,
			HTTPRequests:  7,
			BytesUp:       "2.0 KB",
			BytesDown:     "4.0 KB",
			Memory:        "12 MB",
			Goroutines:    42,
			Raw:           "boringproxy_http_requests_total 7\n",
		},
	}
	if err := handler.tmpl.ExecuteTemplate(&buf, "logs.tmpl", data); err != nil {
		t.Fatalf("execute logs.tmpl: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"Live Logs",
		`id="logs-live"`,
		`id="logs-body"`,
		`/api/logs/stream`,
		`Start live logs`,
		`M8 5v14l11-7z`,
		`addEventListener("log", handleEvent)`,
		`source.onmessage = handleEvent`,
		`data-nav="logs"`,
		`href="/logs"`,
		"<title>Logs | Boringproxy Pro Max</title>",
		`href="/favicon.ico"`,
		`id="metrics"`,
		"Active Sessions",
		"Prometheus output",
		"boringproxy_http_requests_total 7",
		"--bg: #f4f6fb",
		"color-scheme: light",
		"log-filter",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("logs page missing %q", want)
		}
	}
	if strings.Contains(out, "#0a0c17") {
		t.Error("logs page still contains dark theme color")
	}

	// The shared layout should render the light theme on other pages too.
	buf.Reset()
	dash := struct {
		Head        template.HTML
		PageTitle   string
		User        User
		TunnelViews []tunnelView
		ClientViews []clientView
		Activity    []activityView
		Stats       dashboardStats
	}{
		PageTitle: "Dashboard",
		User:      User{IsAdmin: true},
	}
	if err := handler.tmpl.ExecuteTemplate(&buf, "dashboard.tmpl", dash); err != nil {
		t.Fatalf("execute dashboard.tmpl: %v", err)
	}
	if !strings.Contains(buf.String(), "color-scheme: light") {
		t.Error("dashboard template is not using the light theme")
	}
	if !strings.Contains(buf.String(), "<title>Dashboard | Boringproxy Pro Max</title>") {
		t.Error("dashboard template has an unexpected title")
	}
}

func TestBrandIconAssetServed(t *testing.T) {
	handler := NewWebUiHandler(nil, nil, nil, nil)
	req := httptest.NewRequest("GET", "/icon.webp", nil)
	rr := httptest.NewRecorder()
	handler.handleWebUiRequest(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /icon.webp status = %d", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); ct != "image/webp" {
		t.Fatalf("Content-Type = %q, want image/webp", ct)
	}
	if rr.Body.Len() == 0 {
		t.Fatal("icon.webp response body is empty")
	}

	favReq := httptest.NewRequest("GET", "/favicon.ico", nil)
	favRR := httptest.NewRecorder()
	handler.handleWebUiRequest(favRR, favReq)
	if favRR.Code != http.StatusOK {
		t.Fatalf("GET /favicon.ico status = %d", favRR.Code)
	}
	if ct := favRR.Header().Get("Content-Type"); ct != "image/x-icon" {
		t.Fatalf("favicon Content-Type = %q, want image/x-icon", ct)
	}
	if favRR.Body.Len() == 0 {
		t.Fatal("favicon.ico response body is empty")
	}

	var buf bytes.Buffer
	if err := handler.tmpl.ExecuteTemplate(&buf, "login.tmpl", LoginData{}); err != nil {
		t.Fatalf("execute login.tmpl: %v", err)
	}
	loginHTML := buf.String()
	if !strings.Contains(loginHTML, `src="/icon.webp"`) {
		t.Fatal("login page does not use /icon.webp brand icon")
	}
	if !strings.Contains(loginHTML, "<title>Login | Boringproxy Pro Max</title>") {
		t.Fatal("login page does not use the expected title")
	}
	if !strings.Contains(loginHTML, `href="/favicon.ico"`) {
		t.Fatal("login page does not use /favicon.ico")
	}
}

func TestBuildMetricsView(t *testing.T) {
	m := newMetrics()
	m.HTTPRequests.Add(7)
	m.HTTPProxyErrors.Add(2)
	m.BackendDialErrors.Add(1)
	m.StreamsActive.Store(3)
	m.StreamsTotal.Add(9)
	m.ClientSessionsTotal.Add(4)
	m.BytesUp.Add(2048)
	m.BytesDown.Add(1024 * 1024)
	sessions := NewSessionRegistry(m)
	v := buildMetricsView(m, sessions)
	if v.Sessions != 0 || v.SessionsTotal != 4 || v.ActiveStreams != 3 || v.StreamsTotal != 9 {
		t.Fatalf("unexpected session/stream metrics: %+v", v)
	}
	if v.HTTPRequests != 7 || v.Errors != 3 {
		t.Fatalf("unexpected request/error metrics: %+v", v)
	}
	if v.BytesUp != "2.0 KB" || v.BytesDown != "1.0 MB" {
		t.Fatalf("unexpected byte formatting: up=%q down=%q", v.BytesUp, v.BytesDown)
	}
	if !strings.Contains(v.Raw, "boringproxy_http_requests_total 7") {
		t.Fatalf("raw metrics missing request counter: %q", v.Raw)
	}
}
