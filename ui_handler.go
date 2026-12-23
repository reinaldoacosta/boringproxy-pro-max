package main

import (
	"embed"
	"encoding/base64"
	//"encoding/json"
	"fmt"
	qrcode "github.com/skip2/go-qrcode"
	"html/template"
	"io"
	"net/http"
	"net/url"
	//"os"
	"strings"
	"sync"
	"time"
)

//go:embed logo.png templates icon.webp favicon.ico
var fs embed.FS

type WebUiHandler struct {
	config          *Config
	db              *Database
	api             *Api
	auth            *Auth
	headHtml        template.HTML
	tmpl            *template.Template
	pendingRequests map[string]chan ReqResult
	mutex           *sync.Mutex
}

type ReqResult struct {
	err         error
	redirectUrl string
}

type ConfirmData struct {
	Head       template.HTML
	PageTitle  string
	Message    string
	ConfirmUrl string
	CancelUrl  string
}

type LoadingData struct {
	Head      template.HTML
	TargetUrl string
}

type AlertData struct {
	Head        template.HTML
	Message     string
	RedirectUrl string
}

type LoginData struct {
	Head template.HTML
}

func NewWebUiHandler(config *Config, db *Database, api *Api, auth *Auth) *WebUiHandler {
	funcMap := template.FuncMap{
		"version":      versionString,
		"tlsLabel":     tunnelTLSDisplay,
		"relativeTime": relativeTimeString,
		"tunnelName":   tunnelDisplayName,
	}
	tmpl := template.Must(template.New("").Funcs(funcMap).ParseFS(fs, "templates/*.tmpl"))
	return &WebUiHandler{
		config:          config,
		db:              db,
		api:             api,
		auth:            auth,
		tmpl:            tmpl,
		pendingRequests: make(map[string]chan ReqResult),
		mutex:           &sync.Mutex{},
	}
}

func (h *WebUiHandler) handleWebUiRequest(w http.ResponseWriter, r *http.Request) {

	var err error

	// Login and branding assets must be reachable before authentication.
	if r.URL.Path == "/login" {
		h.handleLogin(w, r)
		return
	}
	if r.URL.Path == "/icon.webp" {
		icon, err := fs.ReadFile("icon.webp")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/webp")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(icon)
		return
	}
	if r.URL.Path == "/favicon.ico" {
		favicon, err := fs.ReadFile("favicon.ico")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/x-icon")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(favicon)
		return
	}

	token, err := extractToken("access_token", r)
	if err != nil {
		h.sendLoginPage(w, r, 401)
		return
	}

	tokenData, exists := h.db.GetTokenData(token)
	if !exists {
		h.sendLoginPage(w, r, 403)
		return
	}

	if tokenData.Client != "" {
		w.WriteHeader(403)
		h.alertDialog(w, r, "This token is limited to a specific client and cannot be used for the web UI", "/")
		return
	}

	if r.Method != "GET" && r.Method != "HEAD" {
		if !isSameOriginRequest(r, h.db.GetAdminDomain()) {
			w.WriteHeader(403)
			h.alertDialog(w, r, "Cross-site request rejected", "/tunnels")
			return
		}
	}

	user, _ := h.db.GetUser(tokenData.Owner)

	switch r.URL.Path {
	case "/users":
		h.handleUsers(w, r, tokenData, user)

	case "/confirm-delete-user":
		h.confirmDeleteUser(w, r)
	case "/delete-user":
		if r.Method != "POST" {
			w.WriteHeader(405)
			h.alertDialog(w, r, "Invalid method for delete-user", "/users")
			return
		}
		h.deleteUser(w, r, tokenData)
	case "/logo.png":

		logoPngBytes, err := fs.ReadFile("logo.png")
		if err != nil {
			w.WriteHeader(500)
			h.alertDialog(w, r, err.Error(), "/")
			return
		}

		w.Header()["Content-Type"] = []string{"image/png"}
		w.Header()["Cache-Control"] = []string{"max-age=86400"}

		w.Write(logoPngBytes)

	case "/":
		h.handleDashboard(w, r, tokenData, user)
	case "/logs":
		h.handleLogs(w, r, tokenData, user)
	case "/tunnels":
		h.handleTunnels(w, r, tokenData, user)
	case "/confirm-delete-tunnel":

		r.ParseForm()

		if len(r.Form["domain"]) != 1 {
			w.WriteHeader(400)
			w.Write([]byte("Invalid domain parameter"))
			return
		}
		domain := r.Form["domain"][0]

		data := &ConfirmData{
			Head:       h.headHtml,
			PageTitle:  "Confirm Delete Tunnel",
			Message:    fmt.Sprintf("Are you sure you want to delete %s?", domain),
			ConfirmUrl: fmt.Sprintf("/delete-tunnel?domain=%s", domain),
			CancelUrl:  "/tunnels",
		}

		h.tmpl.ExecuteTemplate(w, "confirm.tmpl", data)

	case "/edit-tunnel":
		switch r.Method {
		case "GET", "HEAD":
			h.handleEditTunnel(w, r, tokenData, user)
		case "POST":
			h.handleUpdateTunnel(w, r, tokenData)
		default:
			w.WriteHeader(405)
			h.alertDialog(w, r, "Invalid method for edit-tunnel", "/tunnels")
		}

	case "/delete-tunnel":
		if r.Method != "POST" {
			w.WriteHeader(405)
			h.alertDialog(w, r, "Invalid method for delete-tunnel", "/tunnels")
			return
		}

		r.ParseForm()

		err := h.api.DeleteTunnel(tokenData, r.Form)
		if err != nil {
			w.WriteHeader(400)
			h.alertDialog(w, r, err.Error(), "/tunnels")
			return
		}

		http.Redirect(w, r, "/tunnels", 303)

	case "/add-token-client":
		r.ParseForm()

		owner := r.Form.Get("owner")
		if owner != tokenData.Owner && !user.IsAdmin {
			w.WriteHeader(403)
			h.alertDialog(w, r, "Unauthorized", "/tokens")
			return
		}

		addTokenUser, exists := h.db.GetUser(owner)
		if !exists {
			w.WriteHeader(404)
			h.alertDialog(w, r, "User doesn't exist", "/tokens")
			return
		}

		templateData := struct {
			PageTitle string
			Owner     string
			User      User
		}{
			PageTitle: "Add Token",
			Owner:     owner,
			User:      addTokenUser,
		}

		err := h.tmpl.ExecuteTemplate(w, "add_token_client.tmpl", templateData)
		if err != nil {
			w.WriteHeader(500)
			io.WriteString(w, err.Error())
			return
		}
	case "/tokens":
		h.handleTokens(w, r, user, tokenData)
	case "/clients":
		h.handleClients(w, r, user, tokenData)
	case "/confirm-delete-token":
		h.confirmDeleteToken(w, r)
	case "/delete-token":
		if r.Method != "POST" {
			w.WriteHeader(405)
			h.alertDialog(w, r, "Invalid method for delete-token", "/tokens")
			return
		}
		h.deleteToken(w, r, tokenData)
	case "/confirm-delete-client":
		h.confirmDeleteClient(w, r)
	case "/delete-client":
		if r.Method != "POST" {
			w.WriteHeader(405)
			h.alertDialog(w, r, "Invalid method for delete-client", "/clients")
			return
		}
		h.deleteClient(w, r, tokenData)
	case "/confirm-logout":

		data := &ConfirmData{
			Head:       h.headHtml,
			PageTitle:  "Confirm Logout",
			Message:    "Are you sure you want to log out?",
			ConfirmUrl: "/logout",
			CancelUrl:  "/",
		}

		err := h.tmpl.ExecuteTemplate(w, "confirm.tmpl", data)
		if err != nil {
			w.WriteHeader(500)
			h.alertDialog(w, r, err.Error(), "/")
			return
		}

	case "/logout":
		if r.Method != "POST" {
			w.WriteHeader(405)
			h.alertDialog(w, r, "Invalid method for logout", "/")
			return
		}
		cookie := &http.Cookie{
			Name:     "access_token",
			Value:    "",
			Path:     "/",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   -1,
		}
		http.SetCookie(w, cookie)
		http.Redirect(w, r, "/", 303)
	case "/loading":
		h.handleLoading(w, r)
	case "/alert":

		r.ParseForm()

		message := r.Form.Get("message")

		h.alertDialog(w, r, message, "/")
	default:
		if strings.HasPrefix(r.URL.Path, "/tunnels/") {

			r.ParseForm()

			parts := strings.Split(r.URL.Path, "/")

			if len(parts) != 3 {
				w.WriteHeader(400)
				h.alertDialog(w, r, "Invalid path", "/tunnels")
				return
			}

			domain := parts[2]

			r.Form.Set("domain", domain)

			tunnel, err := h.api.GetTunnel(tokenData, r.Form)
			if err != nil {
				w.WriteHeader(400)
				h.alertDialog(w, r, err.Error(), "/tunnels")
				return
			}

			templateData := struct {
				PageTitle string
				User      User
				Tunnel    Tunnel
			}{
				PageTitle: "Tunnel Details",
				User:      user,
				Tunnel:    tunnel,
			}

			err = h.tmpl.ExecuteTemplate(w, "tunnel.tmpl", templateData)
			if err != nil {
				w.WriteHeader(500)
				io.WriteString(w, err.Error())
				return
			}
		} else {
			w.WriteHeader(404)
			h.alertDialog(w, r, "Unknown page "+r.URL.Path, "/tunnels")
			return
		}
	}
}

func (h *WebUiHandler) handleTokens(w http.ResponseWriter, r *http.Request, user User, tokenData TokenData) {

	r.ParseForm()

	switch r.Method {
	case "GET":
		var tokens map[string]TokenData
		var users map[string]User

		// TODO: handle security checks in api
		if user.IsAdmin {
			tokens = h.db.GetTokens()
			users = h.db.GetUsers()
		} else {
			tokens = make(map[string]TokenData)

			for token, td := range h.db.GetTokens() {
				if tokenData.Owner == td.Owner {
					tokens[token] = td
				}

			}

			users = make(map[string]User)
			users[tokenData.Owner] = user
		}

		qrCodes := make(map[string]template.URL)
		loginLinks := make(map[string]string)
		for token := range tokens {
			adminDomain := h.db.GetAdminDomain()
			code, err := h.auth.CreateLoginCode(token)
			if err != nil {
				w.WriteHeader(500)
				h.alertDialog(w, r, err.Error(), "/tokens")
				return
			}
			loginLink := fmt.Sprintf("/login?code=%s", code)
			loginLinks[token] = loginLink
			loginUrl := fmt.Sprintf("https://%s%s", adminDomain, loginLink)

			var png []byte
			png, err = qrcode.Encode(loginUrl, qrcode.Medium, 256)
			if err != nil {
				w.WriteHeader(500)
				h.alertDialog(w, r, err.Error(), "/tokens")
				return
			}

			data := base64.StdEncoding.EncodeToString(png)
			qrCodes[token] = template.URL("data:image/png;base64," + data)
		}

		templateData := struct {
			PageTitle  string
			Tokens     map[string]TokenData
			TokenViews []tokenView
			User       User
			Users      map[string]User
			QrCodes    map[string]template.URL
			LoginLinks map[string]string
		}{
			PageTitle:  "Tokens",
			Tokens:     tokens,
			TokenViews: buildTokenViews(tokens, qrCodes, loginLinks),
			User:       user,
			Users:      users,
			QrCodes:    qrCodes,
			LoginLinks: loginLinks,
		}

		err := h.tmpl.ExecuteTemplate(w, "tokens.tmpl", templateData)
		if err != nil {
			w.WriteHeader(500)
			io.WriteString(w, err.Error())
			return
		}
	case "POST":
		_, err := h.api.CreateToken(tokenData, r.Form)
		if err != nil {
			w.WriteHeader(500)
			h.alertDialog(w, r, err.Error(), "/tokens")
			return
		}

		http.Redirect(w, r, "/tokens", 303)
	default:
		w.WriteHeader(405)
		h.alertDialog(w, r, "Invalid method for tokens", "/tokens")
		return
	}
}

func (h *WebUiHandler) handleClients(w http.ResponseWriter, r *http.Request, user User, tokenData TokenData) {

	r.ParseForm()

	switch r.Method {
	case "GET":
		var users map[string]User

		// TODO: handle security checks in api
		if user.IsAdmin {
			users = h.db.GetUsers()
		} else {
			user, _ := h.db.GetUser(tokenData.Owner)
			users = make(map[string]User)
			users[tokenData.Owner] = user
		}

		clients := make(map[string]DbClient)

		for _, user := range users {
			for clientName, client := range user.Clients {
				clients[clientName] = client
			}
		}

		var sessions *SessionRegistry
		if h.api != nil {
			sessions = h.api.sessions
		}
		templateData := struct {
			PageTitle   string
			User        User
			Users       map[string]User
			Clients     map[string]DbClient
			ClientViews []clientView
		}{
			PageTitle:   "Clients",
			User:        user,
			Users:       users,
			Clients:     clients,
			ClientViews: buildClientViews(users, sessions),
		}

		err := h.tmpl.ExecuteTemplate(w, "clients.tmpl", templateData)
		if err != nil {
			w.WriteHeader(500)
			io.WriteString(w, err.Error())
			return
		}
	case "POST":

		owner := r.Form.Get("owner")
		clientName := r.Form.Get("client-name")

		err := h.api.SetClient(tokenData, r.Form, owner, clientName)
		if err != nil {
			w.WriteHeader(500)
			h.alertDialog(w, r, err.Error(), "/clients")
			return
		}

		http.Redirect(w, r, "/clients", 303)
	default:
		w.WriteHeader(405)
		h.alertDialog(w, r, "Invalid method for tokens", "/tokens")
		return
	}
}
func (h *WebUiHandler) setLoginCookie(w http.ResponseWriter, token string) {
	cookie := &http.Cookie{
		Name:     "access_token",
		Value:    token,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		MaxAge:   86400 * 365,
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
}

func (h *WebUiHandler) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIPForLimit(r)
	if basicAuthBlocked(ip) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, "Too many failed login attempts")
		return
	}

	if r.Method == "POST" {
		if !isSameOriginRequest(r, h.db.GetAdminDomain()) {
			w.WriteHeader(403)
			_, _ = io.WriteString(w, "Cross-site request rejected")
			return
		}
		if err := parseFormLimited(w, r, maxLoginRequestBodyBytes); err != nil {
			if isMaxBytesFormError(err) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_, _ = io.WriteString(w, "Request body too large")
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "Invalid form submission")
			return
		}

		token := r.Form.Get("access_token")
		if token == "" {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, "Token required for login")
			return
		}

		if !h.auth.Authorized(token) {
			recordBasicAuthFailure(ip)
			h.sendLoginPage(w, r, 403)
			return
		}
		clearBasicAuthFailures(ip)

		h.setLoginCookie(w, token)
		http.Redirect(w, r, "/", 303)
		return
	}

	if r.Method != "GET" {
		w.WriteHeader(405)
		_, _ = io.WriteString(w, "Invalid method for login")
		return
	}

	if err := parseFormLimited(w, r, maxLoginRequestBodyBytes); err != nil {
		if isMaxBytesFormError(err) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = io.WriteString(w, "Request body too large")
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, "Invalid form submission")
		return
	}

	code := r.Form.Get("code")
	if code == "" {
		h.sendLoginPage(w, r, 400)
		return
	}

	token, ok := h.auth.ConsumeLoginCode(code)
	if !ok {
		recordBasicAuthFailure(ip)
		h.sendLoginPage(w, r, 403)
		return
	}
	clearBasicAuthFailures(ip)

	h.setLoginCookie(w, token)
	http.Redirect(w, r, "/", 303)
}

func (h *WebUiHandler) handleLogs(w http.ResponseWriter, r *http.Request, tokenData TokenData, user User) {
	if r.Method != "GET" && r.Method != "HEAD" {
		w.WriteHeader(405)
		h.alertDialog(w, r, "Invalid method for logs", "/logs")
		return
	}
	if !user.IsAdmin {
		w.WriteHeader(403)
		h.alertDialog(w, r, "Admin access required", "/")
		return
	}
	var logsMetrics metricsView
	if h.api != nil {
		logsMetrics = buildMetricsView(h.api.metrics, h.api.sessions)
	}
	data := struct {
		Head      template.HTML
		PageTitle string
		User      User
		Metrics   metricsView
	}{
		Head:      h.headHtml,
		PageTitle: "Logs",
		User:      user,
		Metrics:   logsMetrics,
	}
	if err := h.tmpl.ExecuteTemplate(w, "logs.tmpl", data); err != nil {
		w.WriteHeader(500)
		io.WriteString(w, err.Error())
	}
}

func (h *WebUiHandler) handleTunnels(w http.ResponseWriter, r *http.Request, tokenData TokenData, user User) {

	switch r.Method {
	case "POST":
		h.handleCreateTunnel(w, r, tokenData)
	case "GET":
		tunnels := h.api.GetTunnels(tokenData)
		var sessions *SessionRegistry
		if h.api != nil {
			sessions = h.api.sessions
		}

		templateData := struct {
			PageTitle   string
			User        User
			Tunnels     map[string]Tunnel
			TunnelViews []tunnelView
		}{
			PageTitle:   "Tunnels",
			User:        user,
			Tunnels:     tunnels,
			TunnelViews: buildTunnelViews(tunnels, sessions),
		}

		err := h.tmpl.ExecuteTemplate(w, "tunnels.tmpl", templateData)
		if err != nil {
			w.WriteHeader(500)
			io.WriteString(w, err.Error())
			return
		}
	default:
		w.WriteHeader(405)
		w.Write([]byte("Invalid method for /tunnels"))
		return
	}
}

func (h *WebUiHandler) handleCreateTunnel(w http.ResponseWriter, r *http.Request, tokenData TokenData) {

	r.ParseForm()
	form := make(url.Values, len(r.Form))
	for k, v := range r.Form {
		form[k] = append([]string(nil), v...)
	}

	pendingId, err := genRandomCode(16)
	if err != nil {
		w.WriteHeader(400)
		h.alertDialog(w, r, err.Error(), "/tunnels")
		return
	}

	doneSignal := make(chan ReqResult, 1)
	h.mutex.Lock()
	if len(h.pendingRequests) >= maxPendingTunnelRequests {
		h.mutex.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		h.alertDialog(w, r, "Server busy: too many pending tunnel requests", "/tunnels")
		return
	}
	h.pendingRequests[pendingId] = doneSignal
	h.mutex.Unlock()

	go func() {
		_, err := h.api.CreateTunnel(tokenData, form)
		doneSignal <- ReqResult{err, "/tunnels"}
	}()

	// Clean up entries if the browser never fetches /loading.
	time.AfterFunc(10*time.Minute, func() {
		h.mutex.Lock()
		if h.pendingRequests[pendingId] == doneSignal {
			delete(h.pendingRequests, pendingId)
		}
		h.mutex.Unlock()
	})

	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()

	select {
	case <-timer.C:
		url := fmt.Sprintf("/loading?id=%s", pendingId)

		data := &LoadingData{
			Head:      h.headHtml,
			TargetUrl: url,
		}

		if err := h.tmpl.ExecuteTemplate(w, "loading.tmpl", data); err != nil {
			w.WriteHeader(500)
			h.alertDialog(w, r, err.Error(), "/tunnels")
			return
		}

	case result := <-doneSignal:
		h.mutex.Lock()
		if h.pendingRequests[pendingId] == doneSignal {
			delete(h.pendingRequests, pendingId)
		}
		h.mutex.Unlock()

		if result.err != nil {
			w.WriteHeader(400)
			h.alertDialog(w, r, result.err.Error(), result.redirectUrl)
			return
		}

		http.Redirect(w, r, result.redirectUrl, 303)
	}
}

func (h *WebUiHandler) handleEditTunnel(w http.ResponseWriter, r *http.Request, tokenData TokenData, user User) {
	r.ParseForm()
	domain := strings.TrimSpace(r.Form.Get("domain"))

	edit := false
	var tunnel Tunnel
	ownerId := tokenData.Owner
	if domain != "" {
		tun, err := h.api.GetTunnel(tokenData, url.Values{"domain": {domain}})
		if err != nil {
			w.WriteHeader(404)
			h.alertDialog(w, r, err.Error(), "/tunnels")
			return
		}
		edit = true
		tunnel = tun
		ownerId = tun.Owner
		domain = tun.Domain
	}

	var users map[string]User
	if user.IsAdmin {
		users = h.db.GetUsers()
	} else {
		users = make(map[string]User)
		users[tokenData.Owner] = user
	}
	if _, ok := users[ownerId]; !ok {
		if ownerUser, ok := h.db.GetUser(ownerId); ok {
			users[ownerId] = ownerUser
		}
	}

	verificationToken, err := h.db.EnsureVerificationToken(tokenData.Owner)
	if err != nil {
		w.WriteHeader(500)
		h.alertDialog(w, r, err.Error(), "/tunnels")
		return
	}

	verificationRecordName := domainVerificationRecordPrefix + "<your-domain>"
	if domain != "" {
		verificationRecordName = domainVerificationRecordName(domain)
	}

	pageTitle := "Create Tunnel"
	if edit {
		pageTitle = "Edit Tunnel"
	}
	templateData := struct {
		PageTitle              string
		Domain                 string
		UserId                 string
		User                   User
		Users                  map[string]User
		Edit                   bool
		Tunnel                 Tunnel
		VerificationToken      string
		VerificationRecordName string
		VerificationValue      string
	}{
		PageTitle:              pageTitle,
		Domain:                 domain,
		UserId:                 ownerId,
		User:                   user,
		Users:                  users,
		Edit:                   edit,
		Tunnel:                 tunnel,
		VerificationToken:      verificationToken,
		VerificationRecordName: verificationRecordName,
		VerificationValue:      domainVerificationValue(verificationToken),
	}

	if err := h.tmpl.ExecuteTemplate(w, "edit_tunnel.tmpl", templateData); err != nil {
		w.WriteHeader(500)
		io.WriteString(w, err.Error())
	}
}

func (h *WebUiHandler) handleUpdateTunnel(w http.ResponseWriter, r *http.Request, tokenData TokenData) {
	r.ParseForm()
	form := make(url.Values, len(r.Form))
	for k, v := range r.Form {
		form[k] = append([]string(nil), v...)
	}

	tunnel, err := h.api.UpdateTunnel(tokenData, form)
	if err != nil {
		target := "/tunnels"
		if original := form.Get("original-domain"); original != "" {
			target = "/edit-tunnel?domain=" + url.QueryEscape(original)
		}
		w.WriteHeader(400)
		h.alertDialog(w, r, err.Error(), target)
		return
	}

	http.Redirect(w, r, "/tunnels/"+url.PathEscape(tunnel.Domain), 303)
}

func (h *WebUiHandler) sendLoginPage(w http.ResponseWriter, r *http.Request, code int) {

	loginData := LoginData{
		Head: h.headHtml,
	}

	w.WriteHeader(code)
	err := h.tmpl.ExecuteTemplate(w, "login.tmpl", loginData)
	if err != nil {
		w.WriteHeader(500)
		io.WriteString(w, err.Error())
		return
	}
}

func (h *WebUiHandler) handleUsers(w http.ResponseWriter, r *http.Request, tokenData TokenData, user User) {

	r.ParseForm()

	switch r.Method {
	case "GET":
		var users map[string]User

		// TODO: handle security checks in api
		if user.IsAdmin {
			users = h.db.GetUsers()
		} else {
			users = make(map[string]User)
			users[tokenData.Owner] = user
		}

		templateData := struct {
			PageTitle string
			User      User
			Users     map[string]User
		}{
			PageTitle: "Users",
			User:      user,
			Users:     users,
		}

		err := h.tmpl.ExecuteTemplate(w, "users.tmpl", templateData)
		if err != nil {
			w.WriteHeader(500)
			io.WriteString(w, err.Error())
			return
		}
	case "POST":
		err := h.api.CreateUser(tokenData, r.Form)
		if err != nil {
			w.WriteHeader(500)
			h.alertDialog(w, r, err.Error(), "/users")
			return
		}

		http.Redirect(w, r, "/users", 303)
	default:
		w.WriteHeader(405)
		h.alertDialog(w, r, "Invalid method for users", "/users")
	}
}

func (h *WebUiHandler) confirmDeleteUser(w http.ResponseWriter, r *http.Request) {

	r.ParseForm()

	if len(r.Form["username"]) != 1 {
		w.WriteHeader(400)
		w.Write([]byte("Invalid username parameter"))
		return
	}
	username := r.Form["username"][0]

	data := &ConfirmData{
		Head:       h.headHtml,
		PageTitle:  "Confirm Delete User",
		Message:    fmt.Sprintf("Are you sure you want to delete user %s?", username),
		ConfirmUrl: fmt.Sprintf("/delete-user?username=%s", username),
		CancelUrl:  "/users",
	}

	err := h.tmpl.ExecuteTemplate(w, "confirm.tmpl", data)
	if err != nil {
		w.WriteHeader(500)
		io.WriteString(w, err.Error())
		return
	}
}

func (h *WebUiHandler) deleteUser(w http.ResponseWriter, r *http.Request, tokenData TokenData) {

	r.ParseForm()

	err := h.api.DeleteUser(tokenData, r.Form)
	if err != nil {
		w.WriteHeader(500)
		h.alertDialog(w, r, err.Error(), "/users")
		return
	}

	http.Redirect(w, r, "/users", 303)
}

func (h *WebUiHandler) confirmDeleteToken(w http.ResponseWriter, r *http.Request) {

	r.ParseForm()

	if len(r.Form["token"]) != 1 {
		w.WriteHeader(400)
		w.Write([]byte("Invalid token parameter"))
		return
	}
	token := r.Form["token"][0]

	data := &ConfirmData{
		Head:       h.headHtml,
		PageTitle:  "Confirm Delete Token",
		Message:    fmt.Sprintf("Are you sure you want to delete token %s?", token),
		ConfirmUrl: fmt.Sprintf("/delete-token?token=%s", token),
		CancelUrl:  "/tokens",
	}

	err := h.tmpl.ExecuteTemplate(w, "confirm.tmpl", data)
	if err != nil {
		w.WriteHeader(500)
		io.WriteString(w, err.Error())
		return
	}
}
func (h *WebUiHandler) deleteToken(w http.ResponseWriter, r *http.Request, tokenData TokenData) {

	r.ParseForm()
	err := h.api.DeleteToken(tokenData, r.Form)
	if err != nil {
		w.WriteHeader(500)
		h.alertDialog(w, r, err.Error(), "/tokens")
		return
	}

	http.Redirect(w, r, "/tokens", 303)
}

func (h *WebUiHandler) confirmDeleteClient(w http.ResponseWriter, r *http.Request) {

	r.ParseForm()

	owner := r.Form.Get("owner")
	clientName := r.Form.Get("client-name")

	data := &ConfirmData{
		Head:       h.headHtml,
		PageTitle:  "Confirm Delete Client",
		Message:    fmt.Sprintf("Are you sure you want to delete client %s for user %s?", clientName, owner),
		ConfirmUrl: fmt.Sprintf("/delete-client?owner=%s&client-name=%s", owner, clientName),
		CancelUrl:  "/clients",
	}

	err := h.tmpl.ExecuteTemplate(w, "confirm.tmpl", data)
	if err != nil {
		w.WriteHeader(500)
		h.alertDialog(w, r, err.Error(), "/clients")
		return
	}
}
func (h *WebUiHandler) deleteClient(w http.ResponseWriter, r *http.Request, tokenData TokenData) {

	r.ParseForm()

	owner := r.Form.Get("owner")
	clientName := r.Form.Get("client-name")

	err := h.api.DeleteClient(tokenData, owner, clientName)
	if err != nil {
		w.WriteHeader(500)
		h.alertDialog(w, r, err.Error(), "/clients")
		return
	}

	http.Redirect(w, r, "/clients", 303)
}

func (h *WebUiHandler) alertDialog(w http.ResponseWriter, r *http.Request, message, redirectUrl string) error {
	err := h.tmpl.ExecuteTemplate(w, "alert.tmpl", &AlertData{
		Head:        h.headHtml,
		Message:     message,
		RedirectUrl: redirectUrl,
	})

	if err != nil {
		return err
	}

	return nil
}

func (h *WebUiHandler) handleLoading(w http.ResponseWriter, r *http.Request) {

	if r.Method != "GET" {
		w.WriteHeader(405)
		h.alertDialog(w, r, "Invalid method for loading", "/tunnels")
		return
	}

	r.ParseForm()

	pendingId := r.Form.Get("id")

	h.mutex.Lock()
	doneSignal, exists := h.pendingRequests[pendingId]
	delete(h.pendingRequests, pendingId)
	h.mutex.Unlock()

	if !exists || doneSignal == nil {
		w.WriteHeader(404)
		h.alertDialog(w, r, "Pending tunnel request not found", "/tunnels")
		return
	}

	select {
	case result := <-doneSignal:
		if result.err != nil {
			w.WriteHeader(400)
			h.alertDialog(w, r, result.err.Error(), result.redirectUrl)
			return
		}

		http.Redirect(w, r, result.redirectUrl, 303)
	case <-r.Context().Done():
		return
	}
}
