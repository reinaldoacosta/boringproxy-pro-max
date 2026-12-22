package boringproxy

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/ioutil"
	"log"
	"os"
	"os/user"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"golang.org/x/crypto/ssh"
)

const (
	certRequestCooldown       = 30 * time.Second
	maxConcurrentCertRequests = 4
)

type TunnelManager struct {
	config          *Config
	db              *Database
	mutex           *sync.Mutex
	certConfig      *certmagic.Config
	user            *user.User
	certMutex       sync.Mutex
	lastCertAttempt map[string]time.Time
	certSem         chan struct{}
}

func NewTunnelManager(config *Config, db *Database, certConfig *certmagic.Config) *TunnelManager {

	user, err := user.Current()
	if err != nil {
		log.Fatalf("Unable to get current user: %v", err)
	}

	mutex := &sync.Mutex{}
	manager := &TunnelManager{
		config:          config,
		db:              db,
		mutex:           mutex,
		certConfig:      certConfig,
		user:            user,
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

		if tunReq.TunnelPort != 0 && tunReq.TunnelPort == tun.TunnelPort {
			return errors.New("Tunnel port already in use")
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

	if tunReq.TunnelPort != 0 && (tunReq.TunnelPort < 1 || tunReq.TunnelPort > 65535) {
		return Tunnel{}, errors.New("Invalid tunnel port")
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

	if tunReq.TunnelPort == 0 {
		var err error
		tunReq.TunnelPort, err = randomOpenPort()
		if err != nil {
			return Tunnel{}, err
		}
	}

	if err := m.checkTunnelConflict(tunReq); err != nil {
		return Tunnel{}, err
	}

	privKey, err := m.addToAuthorizedKeys(tunReq.Domain, tunReq.TunnelPort, tunReq.AllowExternalTcp)
	if err != nil {
		return Tunnel{}, err
	}

	tunReq.ServerPublicKey = ""
	tunReq.Username = m.user.Username
	tunReq.TunnelPrivateKey = privKey

	m.db.SetTunnel(tunReq.Domain, tunReq)

	return tunReq, nil
}

func (m *TunnelManager) DeleteTunnel(domain string) error {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	tunnel, exists := m.db.GetTunnel(domain)
	if !exists {
		return errors.New("Tunnel doesn't exist")
	}

	m.db.DeleteTunnel(domain)

	authKeysPath := fmt.Sprintf("%s/.ssh/authorized_keys", m.user.HomeDir)

	akBytes, err := ioutil.ReadFile(authKeysPath)
	if err != nil {
		return err
	}

	akStr := string(akBytes)

	lines := strings.Split(akStr, "\n")

	tunnelId := fmt.Sprintf("boringproxy-%s-%d", domain, tunnel.TunnelPort)

	outLines := []string{}

	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[len(fields)-1] == tunnelId {
			continue
		}

		outLines = append(outLines, line)
	}

	outStr := strings.Join(outLines, "\n")

	err = ioutil.WriteFile(authKeysPath, []byte(outStr), 0600)
	if err != nil {
		return err
	}

	// Free the tunnel port if an sshd session is still holding it.
	killed, cleanupErr := KillOrphanedTunnelListener(tunnel.TunnelPort)
	if cleanupErr != nil {
		log.Printf("Failed to clean up listener for deleted tunnel %s: %v", domain, cleanupErr)
	} else if len(killed) > 0 {
		log.Printf("Cleaned up listener(s) %v for deleted tunnel %s", killed, domain)
	}

	return nil
}

func (m *TunnelManager) GetPort(domain string) (int, error) {
	tunnel, exists := m.db.GetTunnel(domain)

	if !exists {
		return 0, errors.New("Doesn't exist")
	}

	return tunnel.TunnelPort, nil
}

func (m *TunnelManager) addToAuthorizedKeys(domain string, port int, allowExternalTcp bool) (string, error) {

	authKeysPath := fmt.Sprintf("%s/.ssh/authorized_keys", m.user.HomeDir)

	akFile, err := os.OpenFile(authKeysPath, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return "", err
	}
	defer akFile.Close()

	akBytes, err := ioutil.ReadAll(akFile)
	if err != nil {
		return "", err
	}

	akStr := string(akBytes)

	var privKey string
	var pubKey string

	pubKey, privKey, err = MakeSSHKeyPair()
	if err != nil {
		return "", err
	}

	pubKey = strings.TrimSpace(pubKey)

	bindAddr := "127.0.0.1"
	if allowExternalTcp {
		bindAddr = "0.0.0.0"
	}

	options := fmt.Sprintf(`no-pty,no-agent-forwarding,no-X11-forwarding,no-user-rc,command="echo This key permits tunnels only",permitopen="fakehost:1",permitlisten="%s:%d"`, bindAddr, port)

	tunnelId := fmt.Sprintf("boringproxy-%s-%d", domain, port)

	newAk := fmt.Sprintf("%s%s %s %s\n", akStr, options, pubKey, tunnelId)

	// Clear the file
	err = akFile.Truncate(0)
	if err != nil {
		return "", err
	}
	_, err = akFile.Seek(0, 0)
	if err != nil {
		return "", err
	}

	_, err = akFile.Write([]byte(newAk))
	if err != nil {
		return "", err
	}

	return privKey, nil
}

// Adapted from https://stackoverflow.com/a/34347463/943814
// MakeSSHKeyPair make a pair of public and private keys for SSH access.
// Public key is encoded in the format for inclusion in an OpenSSH authorized_keys file.
// Private Key generated is PEM encoded
func MakeSSHKeyPair() (string, string, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return "", "", err
	}

	// generate and write private key as PEM
	var privKeyBuf strings.Builder

	privateKeyPEM := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)}
	if err := pem.Encode(&privKeyBuf, privateKeyPEM); err != nil {
		return "", "", err
	}

	// generate and write public key
	pub, err := ssh.NewPublicKey(&privateKey.PublicKey)
	if err != nil {
		return "", "", err
	}

	pubKey := string(ssh.MarshalAuthorizedKey(pub))

	return pubKey, privKeyBuf.String(), nil
}
