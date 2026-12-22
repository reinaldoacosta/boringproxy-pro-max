package boringproxy

import (
	"encoding/json"
	"errors"
	"io/ioutil"
	"log"
	"sync"

	"github.com/takingnames/namedrop-go"
)

var DBFolderPath string

type Database struct {
	AdminDomain string                         `json:"admin_domain"`
	Tokens      map[string]TokenData           `json:"tokens"`
	Tunnels     map[string]Tunnel              `json:"tunnels"`
	Users       map[string]User                `json:"users"`
	dnsRequests map[string]namedrop.DNSRequest `json:"dns_requests"`
	mutex       *sync.RWMutex
	persistCh   chan struct{}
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
	Domain           string `json:"domain"`
	ServerAddress    string `json:"server_address"`
	ServerPort       int    `json:"server_port"`
	ServerPublicKey  string `json:"server_public_key"`
	Username         string `json:"username"`
	TunnelPort       int    `json:"tunnel_port"`
	TunnelPrivateKey string `json:"tunnel_private_key"`
	ClientAddress    string `json:"client_address"`
	ClientPort       int    `json:"client_port"`
	AllowExternalTcp bool   `json:"allow_external_tcp"`
	TlsTermination   string `json:"tls_termination"`

	// TODO: These are not used by clients and possibly shouldn't be
	// returned in API calls.
	Owner        string `json:"owner"`
	ClientName   string `json:"client_name"`
	AuthUsername string `json:"auth_username"`
	AuthPassword string `json:"auth_password"`
}

func NewDatabase(path string) (*Database, error) {

	DBFolderPath = path

	dbJson, err := ioutil.ReadFile(DBFolderPath + "boringproxy_db.json")
	if err != nil {
		log.Printf("failed reading %sboringproxy_db.json\n", DBFolderPath)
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

	db.mutex = &sync.RWMutex{}
	db.persistCh = make(chan struct{}, 1)
	go db.persistLoop()
	db.persist()

	return db, nil
}

func (d *Database) persistLoop() {
	for range d.persistCh {
		d.mutex.RLock()
		jsonBytes, err := json.MarshalIndent(d, "", "  ")
		d.mutex.RUnlock()

		if err != nil {
			log.Printf("Failed to serialize database: %v", err)
			continue
		}
		if err := writeJsonFile(jsonBytes, DBFolderPath+"boringproxy_db.json"); err != nil {
			log.Printf("Failed to persist database: %v", err)
		}
	}
}

func (d *Database) SetAdminDomain(adminDomain string) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	d.AdminDomain = adminDomain

	d.persist()
}
func (d *Database) GetAdminDomain() string {
	d.mutex.RLock()
	defer d.mutex.RUnlock()

	return d.AdminDomain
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
	d.persist()
}

func (d *Database) DeleteTokenData(token string) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	delete(d.Tokens, token)

	d.persist()
}

func (d *Database) GetTunnels() map[string]Tunnel {
	d.mutex.RLock()
	defer d.mutex.RUnlock()

	tunnels := make(map[string]Tunnel)

	for k, v := range d.Tunnels {
		tunnels[k] = v
	}

	return tunnels
}

func (d *Database) GetTunnel(domain string) (Tunnel, bool) {
	d.mutex.RLock()
	defer d.mutex.RUnlock()

	tun, exists := d.Tunnels[domain]

	if !exists {
		return Tunnel{}, false
	}

	return tun, true
}

func (d *Database) SetTunnel(domain string, tun Tunnel) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	d.Tunnels[domain] = tun
	d.persist()
}

func (d *Database) DeleteTunnel(domain string) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	delete(d.Tunnels, domain)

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
	user.Clients[clientId] = DbClient{}
	d.Users[ownerId] = user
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

	d.persist()

	return nil
}

func (d *Database) DeleteUser(username string) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	delete(d.Users, username)

	d.persist()
}

func (d *Database) persist() {
	select {
	case d.persistCh <- struct{}{}:
	default:
	}
}
