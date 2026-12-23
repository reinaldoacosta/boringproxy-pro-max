package main

import (
	"fmt"
	"html/template"
	"io"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"time"
)

type tunnelView struct {
	Domain         string
	DisplayName    string
	ClientName     string
	Destination    string
	TlsTermination string
	TlsLabel       string
	AuthRequired   bool
	AuthLabel      string
	Active         bool
	StatusLabel    string
	Tunnel         Tunnel
}

type clientView struct {
	Name     string
	Owner    string
	Host     string
	LastSeen string
	Online   bool
}

type activityView struct {
	Relative string
	Message  string
	Kind     string
}

type tokenView struct {
	Token     string
	Owner     string
	Client    string
	LoginLink string
	QRCode    template.URL
}

type dashboardStats struct {
	Tunnels int
	Clients int
	Tokens  int
	Users   int
}

type metricsView struct {
	Sessions      int
	SessionsTotal uint64
	ActiveStreams int64
	StreamsTotal  uint64
	HTTPRequests  uint64
	Reconnects    uint64
	BytesUp       string
	BytesDown     string
	Errors        uint64
	Goroutines    int
	Memory        string
	Raw           string
}

func formatMetricBytes(n uint64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KB", "MB", "GB", "TB", "PB"}
	value := float64(n)
	i := -1
	for value >= 1024 && i < len(units)-1 {
		value /= 1024
		i++
	}
	if value >= 10 {
		return fmt.Sprintf("%.0f %s", value, units[i])
	}
	return fmt.Sprintf("%.1f %s", value, units[i])
}

func buildMetricsView(m *Metrics, sessions *SessionRegistry) metricsView {
	var v metricsView
	if sessions != nil {
		v.Sessions = sessions.Count()
	}
	v.Goroutines = runtime.NumGoroutine()
	if m == nil {
		return v
	}
	v.SessionsTotal = m.ClientSessionsTotal.Load()
	v.ActiveStreams = m.StreamsActive.Load()
	v.StreamsTotal = m.StreamsTotal.Load()
	v.HTTPRequests = m.HTTPRequests.Load()
	v.Reconnects = m.Reconnects.Load()
	v.BytesUp = formatMetricBytes(m.BytesUp.Load())
	v.BytesDown = formatMetricBytes(m.BytesDown.Load())
	v.Errors = m.HTTPProxyErrors.Load() + m.StreamOpenErrors.Load() + m.TLSHandshakeErrors.Load() + m.BackendDialErrors.Load()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	v.Memory = formatMetricBytes(mem.Alloc)
	var b strings.Builder
	m.WritePrometheus(&b, sessions)
	v.Raw = b.String()
	return v
}

func versionString() string {
	if Version == "" {
		return "dev"
	}
	return Version
}

func relativeTimeString(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	d := time.Since(t)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return "just now"
	case d < 2*time.Minute:
		return "1 min ago"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 2*time.Hour:
		return "1 hour ago"
	case d < 24*time.Hour:
		return fmt.Sprintf("%d hours ago", int(d.Hours()))
	case d < 48*time.Hour:
		return "1 day ago"
	default:
		return fmt.Sprintf("%d days ago", int(d.Hours()/24))
	}
}

func tunnelTLSDisplay(mode string) string {
	switch mode {
	case "server":
		return "HTTPS"
	case "server-tls":
		return "Raw TLS"
	case "passthrough":
		return "Passthrough"
	case "":
		return "HTTPS"
	default:
		return mode
	}
}

func tunnelDisplayName(domain string) string {
	label := strings.Split(domain, ".")[0]
	if label == "" {
		return "Tunnel"
	}
	parts := strings.FieldsFunc(label, func(r rune) bool {
		return r == '-' || r == '_'
	})
	if len(parts) == 0 {
		return "Tunnel"
	}
	for i, part := range parts {
		if len(part) == 0 {
			continue
		}
		parts[i] = strings.ToUpper(part[:1]) + part[1:]
	}
	return strings.Join(parts, " ")
}

func sessionsByClient(sessions *SessionRegistry) map[string]*ActiveSession {
	out := make(map[string]*ActiveSession)
	if sessions == nil {
		return out
	}
	for _, active := range sessions.Sessions() {
		key := sessionKey(active.Identity.Owner, active.Identity.ClientName)
		if existing, ok := out[key]; !ok || active.ConnectedAt.After(existing.ConnectedAt) {
			out[key] = active
		}
	}
	return out
}

func buildTunnelViews(tunnels map[string]Tunnel, sessions *SessionRegistry) []tunnelView {
	byClient := sessionsByClient(sessions)
	domains := make([]string, 0, len(tunnels))
	for domain := range tunnels {
		domains = append(domains, domain)
	}
	sort.Strings(domains)

	views := make([]tunnelView, 0, len(domains))
	for _, domain := range domains {
		tun := tunnels[domain]
		_, active := byClient[sessionKey(tun.Owner, tun.ClientName)]
		authRequired := tun.AuthUsername != "" || tun.AuthPassword != ""
		authLabel := "None"
		if authRequired {
			authLabel = "Required"
		}
		statusLabel := "Offline"
		if active {
			statusLabel = "Active"
		}
		views = append(views, tunnelView{
			Domain:         domain,
			DisplayName:    tunnelDisplayName(domain),
			ClientName:     tun.ClientName,
			Destination:    fmt.Sprintf("%s:%d", tun.ClientAddress, tun.ClientPort),
			TlsTermination: tun.TlsTermination,
			TlsLabel:       tunnelTLSDisplay(tun.TlsTermination),
			AuthRequired:   authRequired,
			AuthLabel:      authLabel,
			Active:         active,
			StatusLabel:    statusLabel,
			Tunnel:         tun,
		})
	}
	return views
}

func buildClientViews(users map[string]User, sessions *SessionRegistry) []clientView {
	byClient := sessionsByClient(sessions)
	owners := make([]string, 0, len(users))
	for owner := range users {
		owners = append(owners, owner)
	}
	sort.Strings(owners)

	views := make([]clientView, 0)
	for _, owner := range owners {
		user := users[owner]
		names := make([]string, 0, len(user.Clients))
		for name := range user.Clients {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			view := clientView{
				Name:     name,
				Owner:    owner,
				Host:     "—",
				LastSeen: "Offline",
				Online:   false,
			}
			if active, ok := byClient[sessionKey(owner, name)]; ok {
				view.Online = true
				view.LastSeen = relativeTimeString(active.ConnectedAt)
				if addr := active.Session.RemoteAddr(); addr != nil {
					view.Host = remoteHostOnly(addr.String())
				} else {
					view.Host = "Connected"
				}
			}
			views = append(views, view)
		}
	}
	return views
}

func buildActivityViews(log *ActivityLog, limit int) []activityView {
	events := log.Recent(limit)
	views := make([]activityView, 0, len(events))
	for _, event := range events {
		views = append(views, activityView{
			Relative: relativeTimeString(event.Time),
			Message:  event.Message,
			Kind:     event.Kind,
		})
	}
	return views
}

func buildTokenViews(tokens map[string]TokenData, qrCodes map[string]template.URL, loginLinks map[string]string) []tokenView {
	views := make([]tokenView, 0, len(tokens))
	for token, tokenData := range tokens {
		views = append(views, tokenView{
			Token:     token,
			Owner:     tokenData.Owner,
			Client:    tokenData.Client,
			LoginLink: loginLinks[token],
			QRCode:    qrCodes[token],
		})
	}
	sort.Slice(views, func(i, j int) bool {
		if views[i].Owner != views[j].Owner {
			return views[i].Owner < views[j].Owner
		}
		if views[i].Client != views[j].Client {
			return views[i].Client < views[j].Client
		}
		return views[i].Token < views[j].Token
	})
	return views
}

func onlineClientCount(views []clientView) int {
	count := 0
	for _, view := range views {
		if view.Online {
			count++
		}
	}
	return count
}

func (h *WebUiHandler) handleDashboard(w http.ResponseWriter, r *http.Request, tokenData TokenData, user User) {
	tunnels := h.api.GetTunnels(tokenData)
	tokens := h.api.GetTokens(tokenData, nil)
	users := h.api.GetUsers(tokenData, nil)

	var sessions *SessionRegistry
	if h.api != nil {
		sessions = h.api.sessions
	}
	tunnelViews := buildTunnelViews(tunnels, sessions)
	clientViews := buildClientViews(users, sessions)
	activity := buildActivityViews(h.db.Activity(), 7)

	data := struct {
		Head        template.HTML
		PageTitle   string
		User        User
		TunnelViews []tunnelView
		ClientViews []clientView
		Activity    []activityView
		Stats       dashboardStats
	}{
		Head:        h.headHtml,
		PageTitle:   "Dashboard",
		User:        user,
		TunnelViews: tunnelViews,
		ClientViews: clientViews,
		Activity:    activity,
		Stats: dashboardStats{
			Tunnels: len(tunnelViews),
			Clients: onlineClientCount(clientViews),
			Tokens:  len(tokens),
			Users:   len(users),
		},
	}

	if err := h.tmpl.ExecuteTemplate(w, "dashboard.tmpl", data); err != nil {
		w.WriteHeader(500)
		io.WriteString(w, err.Error())
	}
}
