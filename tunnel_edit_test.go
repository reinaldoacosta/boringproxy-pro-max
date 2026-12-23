package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func newTunnelEditTestEnv(t *testing.T) (*Api, *Database, *WebUiHandler, string, string) {
	t.Helper()
	dir := t.TempDir() + string(os.PathSeparator)
	db, err := NewDatabase(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)

	db.SetAdminDomain("admin.example.com")
	if err := db.AddUser("admin", true); err != nil {
		t.Fatal(err)
	}
	if err := db.AddUser("regular", false); err != nil {
		t.Fatal(err)
	}
	if err := db.SetClient("admin", "client-a"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetClient("regular", "regular-client"); err != nil {
		t.Fatal(err)
	}
	adminToken, err := db.AddToken("admin", "")
	if err != nil {
		t.Fatal(err)
	}
	regularToken, err := db.AddToken("regular", "")
	if err != nil {
		t.Fatal(err)
	}

	config := &Config{}
	tunMan := NewTunnelManager(config, db, nil)
	api := &Api{db: db, config: config, tunMan: tunMan}
	handler := NewWebUiHandler(config, db, api, NewAuth(db))
	return api, db, handler, adminToken, regularToken
}

func TestUpdateTunnelAdminAndAuthPreservation(t *testing.T) {
	api, db, _, adminToken, _ := newTunnelEditTestEnv(t)
	db.SetTunnel("app.example.com", Tunnel{
		Domain:         "app.example.com",
		Owner:          "admin",
		ClientName:     "client-a",
		ClientAddress:  "127.0.0.1",
		ClientPort:     3000,
		TlsTermination: "server",
		AuthUsername:   "olduser",
		AuthPassword:   "secret",
	})
	admin := TokenData{Owner: "admin"}

	updated, err := api.UpdateTunnel(admin, url.Values{
		"original-domain":  {"app.example.com"},
		"domain":           {"app.example.com"},
		"owner":            {"regular"},
		"client-name":      {"none"},
		"client-port":      {"8080"},
		"client-addr":      {"10.0.0.5"},
		"tls-termination":  {"passthrough"},
		"password-protect": {"on"},
		"username":         {"newuser"},
		"password":         {""},
	})
	if err != nil {
		t.Fatalf("UpdateTunnel: %v", err)
	}
	if updated.Owner != "admin" {
		t.Fatalf("owner changed to %q, want admin", updated.Owner)
	}
	if updated.ClientName != "" {
		t.Fatalf("client-name = %q, want empty for none", updated.ClientName)
	}
	if updated.ClientPort != 8080 || updated.ClientAddress != "10.0.0.5" || updated.TlsTermination != "passthrough" {
		t.Fatalf("unexpected updated tunnel: %+v", updated)
	}
	if updated.AuthUsername != "newuser" || updated.AuthPassword != "secret" {
		t.Fatalf("auth = %q/%q, want newuser/secret", updated.AuthUsername, updated.AuthPassword)
	}
	stored, exists := db.GetTunnel("app.example.com")
	if !exists || stored.ClientPort != 8080 || stored.AuthPassword != "secret" {
		t.Fatalf("stored tunnel = %+v, exists=%v", stored, exists)
	}

	// Unchecking password protection clears credentials.
	updated, err = api.UpdateTunnel(admin, url.Values{
		"original-domain": {"app.example.com"},
		"domain":          {"app.example.com"},
		"client-name":     {"client-a"},
		"client-port":     {"8080"},
		"client-addr":     {"127.0.0.1"},
		"tls-termination": {"server"},
	})
	if err != nil {
		t.Fatalf("UpdateTunnel disable auth: %v", err)
	}
	if updated.AuthUsername != "" || updated.AuthPassword != "" {
		t.Fatalf("auth not cleared: %+v", updated)
	}
	if adminToken == "" {
		t.Fatal("expected admin token")
	}
}

func TestUpdateTunnelPermissionsAndRename(t *testing.T) {
	api, db, _, _, _ := newTunnelEditTestEnv(t)
	db.SetTunnel("admin.example.com", Tunnel{
		Domain:         "admin.example.com",
		Owner:          "admin",
		ClientName:     "client-a",
		ClientAddress:  "127.0.0.1",
		ClientPort:     3000,
		TlsTermination: "server",
	})
	db.SetTunnel("taken.example.com", Tunnel{
		Domain:         "taken.example.com",
		Owner:          "admin",
		ClientName:     "client-a",
		ClientAddress:  "127.0.0.1",
		ClientPort:     3001,
		TlsTermination: "server",
	})
	db.SetTunnel("mine.example.com", Tunnel{
		Domain:         "mine.example.com",
		Owner:          "regular",
		ClientName:     "regular-client",
		ClientAddress:  "127.0.0.1",
		ClientPort:     4000,
		TlsTermination: "server",
	})

	regular := TokenData{Owner: "regular"}
	admin := TokenData{Owner: "admin"}

	// Non-owner cannot modify another user's tunnel.
	if _, err := api.UpdateTunnel(regular, url.Values{
		"original-domain": {"admin.example.com"},
		"domain":          {"admin.example.com"},
		"client-port":     {"9999"},
		"client-addr":     {"127.0.0.1"},
		"tls-termination": {"server"},
	}); err == nil {
		t.Fatal("expected unauthorized update error")
	}

	// Non-admin cannot use a non-loopback client address.
	if _, err := api.UpdateTunnel(regular, url.Values{
		"original-domain": {"mine.example.com"},
		"domain":          {"mine.example.com"},
		"client-port":     {"4001"},
		"client-addr":     {"10.0.0.1"},
		"tls-termination": {"server"},
	}); err == nil {
		t.Fatal("expected loopback restriction error")
	}

	// Owner can update their own tunnel.
	updated, err := api.UpdateTunnel(regular, url.Values{
		"original-domain": {"mine.example.com"},
		"domain":          {"mine.example.com"},
		"client-port":     {"4001"},
		"client-addr":     {"127.0.0.1"},
		"tls-termination": {"server"},
	})
	if err != nil {
		t.Fatalf("owner UpdateTunnel: %v", err)
	}
	if updated.Owner != "regular" || updated.ClientPort != 4001 {
		t.Fatalf("unexpected owner update: %+v", updated)
	}

	// Admin can update any tunnel, including renaming the domain.
	renamed, err := api.UpdateTunnel(admin, url.Values{
		"original-domain": {"mine.example.com"},
		"domain":          {"renamed.example.com"},
		"client-name":     {"regular-client"},
		"client-port":     {"4002"},
		"client-addr":     {"127.0.0.1"},
		"tls-termination": {"server"},
	})
	if err != nil {
		t.Fatalf("admin rename: %v", err)
	}
	if renamed.Domain != "renamed.example.com" || renamed.Owner != "regular" || renamed.ClientPort != 4002 {
		t.Fatalf("unexpected renamed tunnel: %+v", renamed)
	}
	if _, exists := db.GetTunnel("mine.example.com"); exists {
		t.Fatal("old domain still exists after rename")
	}

	// Renaming to an existing domain is rejected without modifying data.
	if _, err := api.UpdateTunnel(admin, url.Values{
		"original-domain": {"admin.example.com"},
		"domain":          {"taken.example.com"},
		"client-port":     {"3000"},
		"client-addr":     {"127.0.0.1"},
		"tls-termination": {"server"},
	}); err == nil {
		t.Fatal("expected domain conflict error")
	}
	stored, exists := db.GetTunnel("admin.example.com")
	if !exists || stored.Domain != "admin.example.com" {
		t.Fatalf("conflicting update altered tunnel: %+v exists=%v", stored, exists)
	}
}

func TestAdminUIEditTunnelPages(t *testing.T) {
	_, db, handler, adminToken, _ := newTunnelEditTestEnv(t)
	db.SetTunnel("app.example.com", Tunnel{
		Domain:         "app.example.com",
		Owner:          "admin",
		ClientName:     "client-a",
		ClientAddress:  "127.0.0.1",
		ClientPort:     3000,
		TlsTermination: "server",
		AuthUsername:   "user",
		AuthPassword:   "pass",
	})

	request := func(method, path string, body url.Values) *httptest.ResponseRecorder {
		t.Helper()
		var reader *strings.Reader
		if body != nil {
			reader = strings.NewReader(body.Encode())
		} else {
			reader = strings.NewReader("")
		}
		req := httptest.NewRequest(method, path, reader)
		req.Header.Set("Authorization", "bearer "+adminToken)
		if body != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if method != "GET" {
			req.Header.Set("Origin", "https://admin.example.com")
		}
		rr := httptest.NewRecorder()
		handler.handleWebUiRequest(rr, req)
		return rr
	}

	// Tunnels list has an edit action.
	rr := request("GET", "/tunnels", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /tunnels status = %d: %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "/edit-tunnel?domain=app.example.com") {
		t.Fatal("tunnels page missing edit link")
	}

	// Tunnel detail page has an edit button.
	rr = request("GET", "/tunnels/app.example.com", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /tunnels/app.example.com status = %d: %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "/edit-tunnel?domain=app.example.com") {
		t.Fatal("tunnel detail page missing edit link")
	}

	// Edit form is prefilled with existing tunnel values.
	rr = request("GET", "/edit-tunnel?domain=app.example.com", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET edit form status = %d: %s", rr.Code, rr.Body.String())
	}
	form := rr.Body.String()
	for _, want := range []string{
		"Edit Tunnel",
		"Save Changes",
		`name="original-domain" value="app.example.com"`,
		`value="app.example.com"`,
		`value="3000"`,
		`value="client-a" selected`,
		`value="server" selected`,
		"checked",
	} {
		if !strings.Contains(form, want) {
			t.Errorf("edit form missing %q", want)
		}
	}

	// Submitting the edit form updates the tunnel and redirects to its page.
	rr = request("POST", "/edit-tunnel", url.Values{
		"original-domain":  {"app.example.com"},
		"domain":           {"app.example.com"},
		"client-name":      {"client-a"},
		"client-port":      {"9090"},
		"client-addr":      {"127.0.0.1"},
		"tls-termination":  {"server-tls"},
		"password-protect": {"on"},
		"username":         {"user"},
		"password":         {""},
	})
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("POST edit form status = %d: %s", rr.Code, rr.Body.String())
	}
	if loc := rr.Header().Get("Location"); loc != "/tunnels/app.example.com" {
		t.Fatalf("redirect Location = %q", loc)
	}
	updated, exists := db.GetTunnel("app.example.com")
	if !exists || updated.ClientPort != 9090 || updated.TlsTermination != "server-tls" || updated.AuthPassword != "pass" {
		t.Fatalf("updated tunnel = %+v, exists=%v", updated, exists)
	}
}
