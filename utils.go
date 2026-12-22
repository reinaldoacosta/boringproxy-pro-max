package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

func saveJson(data interface{}, filePath string) error {
	jsonBytes, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return errors.New("Error serializing JSON")
	}
	return writeJsonFile(jsonBytes, filePath)
}

func writeJsonFile(jsonBytes []byte, filePath string) error {
	dir := filepath.Dir(filePath)
	tmpFile, err := os.CreateTemp(dir, ".boringproxy-db-*.tmp")
	if err != nil {
		return fmt.Errorf("Error creating temporary database file: %w", err)
	}
	tmpName := tmpFile.Name()
	defer os.Remove(tmpName)

	if err := tmpFile.Chmod(0600); err != nil {
		tmpFile.Close()
		return fmt.Errorf("Error setting database file permissions: %w", err)
	}

	if _, err := tmpFile.Write(jsonBytes); err != nil {
		tmpFile.Close()
		return fmt.Errorf("Error writing database file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		return fmt.Errorf("Error syncing database file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("Error closing database file: %w", err)
	}

	if err := os.Rename(tmpName, filePath); err != nil {
		return fmt.Errorf("Error replacing database file: %w", err)
	}

	return nil
}

type tokenSource int

const (
	tokenSourceNone tokenSource = iota
	tokenSourceHeader
	tokenSourceAuthorization
	tokenSourceCookie
)

func extractTokenWithSource(tokenName string, r *http.Request) (string, tokenSource, error) {
	tokenHeader := r.Header.Get(tokenName)
	if tokenHeader != "" {
		return tokenHeader, tokenSourceHeader, nil
	}

	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHeader != "" {
		fields := strings.Fields(authHeader)
		if len(fields) == 2 && strings.EqualFold(fields[0], "bearer") {
			return fields[1], tokenSourceAuthorization, nil
		}
		return "", tokenSourceNone, errors.New("Invalid Authorization header")
	}

	tokenCookie, err := r.Cookie(tokenName)
	if err == nil && tokenCookie.Value != "" {
		return tokenCookie.Value, tokenSourceCookie, nil
	}

	return "", tokenSourceNone, errors.New("No token found")
}

// Looks for auth token in headers, then cookies. Query-string tokens are not
// accepted because they leak via browser history, referrers and logs.
func extractToken(tokenName string, r *http.Request) (string, error) {
	token, _, err := extractTokenWithSource(tokenName, r)
	return token, err
}

// isSameOriginRequest verifies that a state-changing browser request
// originated from the admin domain. It is used together with SameSite=Strict
// cookies to protect against CSRF.
func isSameOriginRequest(r *http.Request, adminDomain string) bool {
	expectedHost := adminDomain
	if h, _, err := net.SplitHostPort(adminDomain); err == nil {
		expectedHost = h
	}
	expectedHost = strings.ToLower(strings.TrimSuffix(expectedHost, "."))

	check := func(raw string) (bool, bool) {
		if raw == "" {
			return false, false
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return false, true
		}
		return strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), expectedHost), true
	}

	if ok, present := check(r.Header.Get("Origin")); present {
		return ok
	}
	if ok, present := check(r.Header.Get("Referer")); present {
		return ok
	}

	return false
}

const chars string = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

func genRandomCode(length int) (string, error) {
	id := ""
	for i := 0; i < length; i++ {
		randIndex, err := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		if err != nil {
			return "", err
		}
		id += string(chars[randIndex.Int64()])
	}
	return id, nil
}

var domainRegexp = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

// validateDomain only allows valid DNS hostnames.
func validateDomain(domain string) error {
	if len(domain) == 0 || len(domain) > 253 {
		return errors.New("Invalid domain")
	}
	if !domainRegexp.MatchString(domain) {
		return errors.New("Invalid domain")
	}
	return nil
}

func isLoopbackHost(addr string) bool {
	host := strings.TrimSpace(addr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
