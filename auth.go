package main

import (
	"errors"
	"sync"
	"time"
)

const loginCodeLifetime = 15 * time.Minute

type Auth struct {
	db              *Database
	pendingRequests map[string]*LoginRequest
	mutex           *sync.Mutex
	loginCodes      map[string]loginCode
	loginMutex      sync.Mutex
}

type LoginRequest struct {
	Email string
}

type loginCode struct {
	token   string
	expires time.Time
}

func NewAuth(db *Database) *Auth {

	pendingRequests := make(map[string]*LoginRequest)
	mutex := &sync.Mutex{}

	return &Auth{
		db:              db,
		pendingRequests: pendingRequests,
		mutex:           mutex,
		loginCodes:      make(map[string]loginCode),
	}
}

func (a *Auth) Authorized(token string) bool {
	_, exists := a.db.GetTokenData(token)

	if exists {
		return true
	}

	return false
}

// CreateLoginCode creates a short-lived, single-use code that can be exchanged
// for a login cookie. This avoids putting long-lived access tokens in URLs,
// QR codes, browser history, and referrer headers.
func (a *Auth) CreateLoginCode(token string) (string, error) {
	code, err := genRandomCode(32)
	if err != nil {
		return "", err
	}

	a.loginMutex.Lock()
	defer a.loginMutex.Unlock()

	now := time.Now()
	for key, entry := range a.loginCodes {
		if now.After(entry.expires) {
			delete(a.loginCodes, key)
		}
	}

	if len(a.loginCodes) >= maxPendingLoginCodes {
		return "", errors.New("too many pending login codes")
	}

	a.loginCodes[code] = loginCode{
		token:   token,
		expires: now.Add(loginCodeLifetime),
	}

	return code, nil
}

func (a *Auth) ConsumeLoginCode(code string) (string, bool) {
	a.loginMutex.Lock()
	defer a.loginMutex.Unlock()

	entry, ok := a.loginCodes[code]
	if !ok {
		return "", false
	}
	delete(a.loginCodes, code)

	if time.Now().After(entry.expires) {
		return "", false
	}
	if _, exists := a.db.GetTokenData(entry.token); !exists {
		return "", false
	}

	return entry.token, true
}
