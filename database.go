package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/ioutil"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/takingnames/namedrop-go"
)

type Database struct {
	AdminDomain string               `json:"admin_domain"`
	Tokens      map[string]TokenData `json:"tokens"`
	Tunnels     map[string]Tunnel    `json:"tunnels"`
	Users       map[string]User      `json:"users"`
	dnsRequests map[string]namedrop.DNSRequest
	mutex       *sync.RWMutex
	folderPath  string
	persistCh   chan struct{}
	persistDone chan struct{}
	closeCh     chan struct{}
	closeOnce   sync.Once
	routeSnap   atomic.Value // *routeSnapshot
	activity    *ActivityLog
}

type TokenData struct {
	Owner  string `json:"owner"`
	Client string `json:"client,omitempty"`
}

type User struct {
	IsAdmin           bool                `json:"is_admin"`
	VerificationToken string              `json:"verification_token,omitempty"`
	Clients           map[string]DbClient `json:"clients"`
}

type DbClient struct {
}

type DNSRecord struct {
	Type     string `json:"type"`
	Value    string `json:"value"`
	TTL      int    `json:"ttl"`
	Priority int    `json:"priority"`
}

type Tunnel struct {
	Domain         string `json:"domain"`
	ClientAddress  string `json:"client_address"`
	ClientPort     int    `json:"client_port"`
	TlsTermination string `json:"tls_termination"`

	Owner        string `json:"owner"`
	ClientName   string `json:"client_name"`
	AuthUsername string `json:"auth_username"`
	AuthPassword string `json:"auth_password"`
}

// canonicalTLSTermination maps the retired client-side TLS termination modes to
// their server-side equivalents. Only server and passthrough modes remain.
func canonicalTLSTermination(mode string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "server", "client":
		return "server", true
	case "server-tls", "client-tls":
		return "server-tls", true
	case "passthrough":
		return "passthrough", true
	default:
		return "", false
	}
}

func normalizeTunnel(tun Tunnel) Tunnel {
	if mode, ok := canonicalTLSTermination(tun.TlsTermination); ok {
		tun.TlsTermination = mode
	} else {
		tun.TlsTermination = "server"
	}
	if tun.ClientAddress == "" {
		tun.ClientAddress = "127.0.0.1"
	}
	return tun
}

type routeSnapshot struct {
	AdminDomain string
	Tunnels     map[string]Tunnel
}

func (d *Database) publishRouteSnapshotLocked() {
	tunnels := make(map[string]Tunnel, len(d.Tunnels))
	for domain, tun := range d.Tunnels {
		tunnels[domain] = normalizeTunnel(tun)
	}
	d.routeSnap.Store(&routeSnapshot{
		AdminDomain: d.AdminDomain,
		Tunnels:     tunnels,
	})
}

func (d *Database) Activity() *ActivityLog {
	if d == nil {
		return nil
	}
	return d.activity
}

func (d *Database) recordActivity(message, kind string) {
	if d != nil && d.activity != nil {
		d.activity.Add(message, kind)
	}
}

// RouteSnapshot returns an immutable routing table suitable for hot-path reads
// without taking a lock.
func (d *Database) RouteSnapshot() *routeSnapshot {
	if snap, ok := d.routeSnap.Load().(*routeSnapshot); ok && snap != nil {
		return snap
	}
	if d.mutex == nil {
		return &routeSnapshot{AdminDomain: d.AdminDomain}
	}
	d.mutex.RLock()
	defer d.mutex.RUnlock()
	tunnels := make(map[string]Tunnel, len(d.Tunnels))
	for domain, tun := range d.Tunnels {
		tunnels[domain] = normalizeTunnel(tun)
	}
	return &routeSnapshot{AdminDomain: d.AdminDomain, Tunnels: tunnels}
}

func NewDatabase(path string) (*Database, error) {
	dbFilePath := filepath.Join(path, "boringproxy_db.json")

	dbJson, err := ioutil.ReadFile(dbFilePath)
	if err != nil {
		log.Printf("failed reading %s\n", dbFilePath)
		dbJson = []byte("{}")
	}

	var db *Database

	err = json.Unmarshal(dbJson, &db)
	if err != nil {
		log.Println(err)
		db = &Database{}
	}
	if db == nil {
		db = &Database{}
	}

	if db.Tokens == nil {
		db.Tokens = make(map[string]TokenData)
	}

	if db.Tunnels == nil {
		db.Tunnels = make(map[string]Tunnel)
	}

	if db.Users == nil {
		db.Users = make(map[string]User)
	}

	if db.dnsRequests == nil {
		db.dnsRequests = make(map[string]namedrop.DNSRequest)
	}

	for domain, tun := range db.Tunnels {
		db.Tunnels[domain] = normalizeTunnel(tun)
	}

	db.folderPath = path
	db.mutex = &sync.RWMutex{}
	db.persistCh = make(chan struct{}, 1)
	db.persistDone = make(chan struct{})
	db.closeCh = make(chan struct{})
	db.activity = NewActivityLog(50)
	db.publishRouteSnapshotLocked()
	go db.persistLoop()
	db.persist()

	return db, nil
}

// Close stops the background persistence goroutine after flushing any pending
// changes. Callers must not use the database after Close.
func (d *Database) Close() {
	d.closeOnce.Do(func() {
		close(d.closeCh)
		<-d.persistDone
	})
}

func (d *Database) writeSnapshot() {
	d.mutex.RLock()
	jsonBytes, err := json.MarshalIndent(d, "", "  ")
	d.mutex.RUnlock()

	if err != nil {
		log.Printf("Failed to serialize database: %v", err)
		return
	}
	dbFilePath := filepath.Join(d.folderPath, "boringproxy_db.json")
	if err := writeJsonFile(jsonBytes, dbFilePath); err != nil {
		log.Printf("Failed to persist database: %v", err)
	}
}

func (d *Database) persistLoop() {
	defer close(d.persistDone)
	for {
		select {
		case <-d.persistCh:
			d.writeSnapshot()
		case <-d.closeCh:
			// Flush one coalesced snapshot in case a change was queued just
			// before Close was called.
			select {
			case <-d.persistCh:
				d.writeSnapshot()
			default:
			}
			return
		}
	}
}

func (d *Database) SetAdminDomain(adminDomain string) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	d.AdminDomain = adminDomain
	d.publishRouteSnapshotLocked()
	d.recordActivity(fmt.Sprintf("Admin domain configured: %s", adminDomain), "system")

	d.persist()
}
func (d *Database) GetAdminDomain() string {
	return d.RouteSnapshot().AdminDomain
}

func (d *Database) SetDNSRequest(requestId string, request namedrop.DNSRequest) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	d.dnsRequests[requestId] = request

	// Not currently persisting because dnsRequests is only stored in
	// memory. May change in the future.
	//d.persist()
}
func (d *Database) GetDNSRequest(requestId string) (namedrop.DNSRequest, error) {
	d.mutex.RLock()
	defer d.mutex.RUnlock()

	if req, ok := d.dnsRequests[requestId]; ok {
		return req, nil
	}

	return namedrop.DNSRequest{}, errors.New("No such DNS Request")
}
func (d *Database) DeleteDNSRequest(requestId string) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	delete(d.dnsRequests, requestId)
}

func (d *Database) AddToken(owner, client string) (string, error) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	_, exists := d.Users[owner]
	if !exists {
		return "", errors.New("Owner doesn't exist")
	}

	token, err := genRandomCode(32)
	if err != nil {
		return "", errors.New("Could not generat token")
	}

	d.Tokens[token] = TokenData{
		Owner:  owner,
		Client: client,
	}
	if client != "" {
		d.recordActivity(fmt.Sprintf("Token created for %s (%s)", client, owner), "token")
	} else {
		d.recordActivity(fmt.Sprintf("Token created for %s", owner), "token")
	}

	d.persist()

	return token, nil
}

func (d *Database) GetTokens() map[string]TokenData {
	d.mutex.RLock()
	defer d.mutex.RUnlock()

	tokens := make(map[string]TokenData)

	for k, v := range d.Tokens {
		tokens[k] = v
	}

	return tokens
}

func (d *Database) GetTokenData(token string) (TokenData, bool) {
	d.mutex.RLock()
	defer d.mutex.RUnlock()

	tokenData, exists := d.Tokens[token]

	if !exists {
		return TokenData{}, false
	}

	return tokenData, true
}

func (d *Database) SetTokenData(token string, tokenData TokenData) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	d.Tokens[token] = tokenData
	d.recordActivity(fmt.Sprintf("Token updated for %s", tokenData.Owner), "token")
	d.persist()
}

func (d *Database) DeleteTokenData(token string) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	if tokenData, exists := d.Tokens[token]; exists {
		d.recordActivity(fmt.Sprintf("Token revoked for %s", tokenData.Owner), "token")
	}
	delete(d.Tokens, token)

	d.persist()
}

func (d *Database) GetTunnels() map[string]Tunnel {
	snap := d.RouteSnapshot()
	tunnels := make(map[string]Tunnel, len(snap.Tunnels))
	for k, v := range snap.Tunnels {
		tunnels[k] = v
	}
	return tunnels
}

func (d *Database) GetTunnel(domain string) (Tunnel, bool) {
	snap := d.RouteSnapshot()
	tun, exists := snap.Tunnels[domain]
	return tun, exists
}

func (d *Database) SetTunnel(domain string, tun Tunnel) {
	tun = normalizeTunnel(tun)
	d.mutex.Lock()
	defer d.mutex.Unlock()

	action := "Tunnel created"
	if _, exists := d.Tunnels[domain]; exists {
		action = "Tunnel updated"
	}
	d.Tunnels[domain] = tun
	d.publishRouteSnapshotLocked()
	d.recordActivity(fmt.Sprintf("%s: %s", action, domain), "tunnel")
	d.persist()
}

func (d *Database) DeleteTunnel(domain string) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	if _, exists := d.Tunnels[domain]; exists {
		d.recordActivity(fmt.Sprintf("Tunnel deleted: %s", domain), "tunnel")
	}
	delete(d.Tunnels, domain)
	d.publishRouteSnapshotLocked()
	d.persist()
}

func cloneUser(user User) User {
	cloned := User{
		IsAdmin:           user.IsAdmin,
		VerificationToken: user.VerificationToken,
		Clients:           make(map[string]DbClient, len(user.Clients)),
	}
	for k, v := range user.Clients {
		cloned.Clients[k] = v
	}
	return cloned
}

func (d *Database) GetUsers() map[string]User {
	d.mutex.RLock()
	defer d.mutex.RUnlock()

	users := make(map[string]User)

	for k, v := range d.Users {
		users[k] = cloneUser(v)
	}

	return users
}

func (d *Database) GetUser(username string) (User, bool) {
	d.mutex.RLock()
	defer d.mutex.RUnlock()

	user, exists := d.Users[username]

	if !exists {
		return User{}, false
	}

	return cloneUser(user), true
}

func (d *Database) SetUser(username string, user User) error {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	d.Users[username] = cloneUser(user)
	d.persist()

	return nil
}

func (d *Database) SetClient(ownerId, clientId string) error {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	user, exists := d.Users[ownerId]
	if !exists {
		return errors.New("User doesn't exist")
	}
	if user.Clients == nil {
		user.Clients = make(map[string]DbClient)
	}
	_, existed := user.Clients[clientId]
	user.Clients[clientId] = DbClient{}
	d.Users[ownerId] = user
	if !existed {
		d.recordActivity(fmt.Sprintf("Client registered: %s (%s)", clientId, ownerId), "client")
	}
	d.persist()

	return nil
}

func (d *Database) DeleteClient(ownerId, clientId string) error {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	user, exists := d.Users[ownerId]
	if !exists {
		return errors.New("User doesn't exist")
	}
	if _, hadClient := user.Clients[clientId]; hadClient {
		d.recordActivity(fmt.Sprintf("Client removed: %s (%s)", clientId, ownerId), "client")
	}
	delete(user.Clients, clientId)
	d.Users[ownerId] = user
	d.persist()

	return nil
}

func (d *Database) EnsureVerificationToken(username string) (string, error) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	user, exists := d.Users[username]
	if !exists {
		return "", errors.New("User doesn't exist")
	}

	if user.VerificationToken == "" {
		token, err := genRandomCode(32)
		if err != nil {
			return "", errors.New("Could not generate verification token")
		}
		user.VerificationToken = token
		d.Users[username] = user
		d.persist()
	}

	return user.VerificationToken, nil
}

func (d *Database) AddUser(username string, isAdmin bool) error {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	_, exists := d.Users[username]

	if exists {
		return errors.New("User exists")
	}

	verificationToken, err := genRandomCode(32)
	if err != nil {
		return errors.New("Could not generate verification token")
	}

	d.Users[username] = User{
		IsAdmin:           isAdmin,
		VerificationToken: verificationToken,
		Clients:           make(map[string]DbClient),
	}
	d.recordActivity(fmt.Sprintf("User created: %s", username), "user")

	d.persist()

	return nil
}

func (d *Database) DeleteUser(username string) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	if _, exists := d.Users[username]; exists {
		d.recordActivity(fmt.Sprintf("User deleted: %s", username), "user")
	}
	delete(d.Users, username)

	d.persist()
}

func (d *Database) persist() {
	select {
	case <-d.closeCh:
		return
	default:
	}
	select {
	case d.persistCh <- struct{}{}:
	default:
	}
}
