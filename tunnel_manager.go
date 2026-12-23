package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
)

const (
	certRequestCooldown       = 30 * time.Second
	maxConcurrentCertRequests = 4
)

type TunnelManager struct {
	config          *Config
	db              *Database
	mutex           sync.Mutex
	certConfig      *certmagic.Config
	certMutex       sync.Mutex
	lastCertAttempt map[string]time.Time
	certSem         chan struct{}
}

func NewTunnelManager(config *Config, db *Database, certConfig *certmagic.Config) *TunnelManager {

	manager := &TunnelManager{
		config:          config,
		db:              db,
		certConfig:      certConfig,
		lastCertAttempt: make(map[string]time.Time),
		certSem:         make(chan struct{}, maxConcurrentCertRequests),
	}

	if config.autoCerts {
		var wg sync.WaitGroup
		for domainName, tun := range db.GetTunnels() {
			if tun.TlsTermination == "server" || tun.TlsTermination == "server-tls" {
				wg.Add(1)
				go func(domainName string) {
					defer wg.Done()
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
					defer cancel()
					if err := manager.manageCertWithLimit(ctx, domainName); err != nil {
						log.Printf("CertMagic error at startup for %s: %v", domainName, err)
					}
				}(domainName)
			}
		}
		wg.Wait()
	}

	return manager
}

// manageCertWithLimit validates that certificate issuance for a domain is
// rate-limited and concurrency-limited, mitigating ACME quota abuse.
func (m *TunnelManager) manageCertWithLimit(ctx context.Context, domain string) error {
	now := time.Now()

	m.certMutex.Lock()
	if last, ok := m.lastCertAttempt[domain]; ok && now.Sub(last) < certRequestCooldown {
		m.certMutex.Unlock()
		return errors.New("Certificate request rate limited")
	}
	if len(m.lastCertAttempt) > 1024 {
		for d, t := range m.lastCertAttempt {
			if now.Sub(t) > time.Hour {
				delete(m.lastCertAttempt, d)
			}
		}
	}
	m.lastCertAttempt[domain] = now
	m.certMutex.Unlock()

	select {
	case m.certSem <- struct{}{}:
		defer func() { <-m.certSem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	return m.certConfig.ManageSync(ctx, []string{domain})
}

func (m *TunnelManager) GetTunnels() map[string]Tunnel {
	return m.db.GetTunnels()
}

func (m *TunnelManager) checkTunnelConflict(tunReq Tunnel) error {
	for _, tun := range m.db.GetTunnels() {
		if tunReq.Domain == tun.Domain {
			return errors.New("Tunnel domain already in use")
		}
	}
	return nil
}

func (m *TunnelManager) RequestCreateTunnel(tunReq Tunnel, bypassVerification bool) (Tunnel, error) {

	if tunReq.Domain == "" {
		return Tunnel{}, errors.New("Domain required")
	}
	if err := validateDomain(tunReq.Domain); err != nil {
		return Tunnel{}, err
	}

	if tunReq.Owner == "" {
		return Tunnel{}, errors.New("Owner required")
	}

	tlsTerm := tunReq.TlsTermination
	if tlsTerm == "" {
		tlsTerm = "server"
	}
	canonical, ok := canonicalTLSTermination(tlsTerm)
	if !ok {
		return Tunnel{}, errors.New("Invalid tls-termination parameter")
	}
	tunReq.TlsTermination = canonical

	if tunReq.ClientPort < 0 || tunReq.ClientPort > 65535 {
		return Tunnel{}, errors.New("Invalid client-port parameter")
	}

	if bypassVerification {
		if _, exists := m.db.GetUser(tunReq.Owner); !exists {
			return Tunnel{}, errors.New("Invalid owner")
		}
	} else {
		verificationToken, err := m.db.EnsureVerificationToken(tunReq.Owner)
		if err != nil {
			return Tunnel{}, errors.New("Invalid owner")
		}
		verifyCtx, cancelVerify := context.WithTimeout(context.Background(), 10*time.Second)
		err = verifyDomainOwnership(verifyCtx, tunReq.Domain, verificationToken)
		cancelVerify()
		if err != nil {
			return Tunnel{}, err
		}
	}

	if err := m.checkTunnelConflict(tunReq); err != nil {
		return Tunnel{}, err
	}

	if tunReq.TlsTermination == "server" || tunReq.TlsTermination == "server-tls" {
		if m.config.autoCerts {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			err := m.manageCertWithLimit(ctx, tunReq.Domain)
			cancel()
			if err != nil {
				return Tunnel{}, fmt.Errorf("Failed to get cert: %v", err)
			}
		}
	}

	m.mutex.Lock()
	defer m.mutex.Unlock()

	if err := m.checkTunnelConflict(tunReq); err != nil {
		return Tunnel{}, err
	}

	m.db.SetTunnel(tunReq.Domain, tunReq)

	return tunReq, nil
}

// RequestUpdateTunnel validates and applies changes to an existing tunnel. The
// tunnel's owner is preserved. When the domain changes the old route is removed
// after validation and certificate setup succeed.
func (m *TunnelManager) RequestUpdateTunnel(originalDomain string, tunReq Tunnel, bypassVerification bool) (Tunnel, error) {
	if originalDomain == "" {
		return Tunnel{}, errors.New("Invalid domain parameter")
	}
	existing, exists := m.db.GetTunnel(originalDomain)
	if !exists {
		return Tunnel{}, errors.New("Tunnel doesn't exist")
	}

	if tunReq.Domain == "" {
		return Tunnel{}, errors.New("Domain required")
	}
	if err := validateDomain(tunReq.Domain); err != nil {
		return Tunnel{}, err
	}
	if tunReq.Owner == "" {
		return Tunnel{}, errors.New("Owner required")
	}

	tlsTerm := tunReq.TlsTermination
	if tlsTerm == "" {
		tlsTerm = "server"
	}
	canonical, ok := canonicalTLSTermination(tlsTerm)
	if !ok {
		return Tunnel{}, errors.New("Invalid tls-termination parameter")
	}
	tunReq.TlsTermination = canonical

	if tunReq.ClientPort < 0 || tunReq.ClientPort > 65535 {
		return Tunnel{}, errors.New("Invalid client-port parameter")
	}
	if tunReq.ClientAddress == "" {
		tunReq.ClientAddress = "127.0.0.1"
	}

	if bypassVerification {
		if _, exists := m.db.GetUser(tunReq.Owner); !exists {
			return Tunnel{}, errors.New("Invalid owner")
		}
	} else if tunReq.Domain != originalDomain {
		verificationToken, err := m.db.EnsureVerificationToken(tunReq.Owner)
		if err != nil {
			return Tunnel{}, errors.New("Invalid owner")
		}
		verifyCtx, cancelVerify := context.WithTimeout(context.Background(), 10*time.Second)
		err = verifyDomainOwnership(verifyCtx, tunReq.Domain, verificationToken)
		cancelVerify()
		if err != nil {
			return Tunnel{}, err
		}
	}

	if tunReq.Domain != originalDomain {
		if _, exists := m.db.GetTunnel(tunReq.Domain); exists {
			return Tunnel{}, errors.New("Tunnel domain already in use")
		}
	}

	needsCert := tunReq.TlsTermination == "server" || tunReq.TlsTermination == "server-tls"
	if needsCert && m.config.autoCerts {
		oldMode := existing.TlsTermination
		if canonicalOld, ok := canonicalTLSTermination(oldMode); ok {
			oldMode = canonicalOld
		}
		oldNeedsCert := oldMode == "server" || oldMode == "server-tls"
		if tunReq.Domain != originalDomain || !oldNeedsCert {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			err := m.manageCertWithLimit(ctx, tunReq.Domain)
			cancel()
			if err != nil {
				return Tunnel{}, fmt.Errorf("Failed to get cert: %v", err)
			}
		}
	}

	m.mutex.Lock()
	defer m.mutex.Unlock()

	if _, exists := m.db.GetTunnel(originalDomain); !exists {
		return Tunnel{}, errors.New("Tunnel doesn't exist")
	}
	if tunReq.Domain != originalDomain {
		if _, exists := m.db.GetTunnel(tunReq.Domain); exists {
			return Tunnel{}, errors.New("Tunnel domain already in use")
		}
		m.db.DeleteTunnel(originalDomain)
	}
	m.db.SetTunnel(tunReq.Domain, tunReq)

	return tunReq, nil
}

func (m *TunnelManager) DeleteTunnel(domain string) error {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if _, exists := m.db.GetTunnel(domain); !exists {
		return errors.New("Tunnel doesn't exist")
	}

	m.db.DeleteTunnel(domain)

	return nil
}
