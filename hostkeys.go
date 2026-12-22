package boringproxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

func defaultKnownHostsPath(certDir string) string {
	if certDir != "" {
		return filepath.Join(certDir, "known_hosts.json")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".boringproxy_known_hosts.json")
	}
	return "boringproxy_known_hosts.json"
}

func loadKnownHosts(path string) map[string]string {
	hosts := make(map[string]string)
	data, err := os.ReadFile(path)
	if err != nil {
		return hosts
	}
	if err := json.Unmarshal(data, &hosts); err != nil {
		log.Printf("Failed to parse known hosts file %s: %v", path, err)
		return make(map[string]string)
	}
	if hosts == nil {
		hosts = make(map[string]string)
	}
	return hosts
}

func saveKnownHosts(path string, hosts map[string]string) error {
	data, err := json.MarshalIndent(hosts, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, ".known-hosts-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	defer os.Remove(tmpName)

	if err := tmpFile.Chmod(0600); err != nil {
		tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func (c *Client) hostKeyCallbackFor(tunnel Tunnel) (ssh.HostKeyCallback, error) {
	if strings.TrimSpace(tunnel.ServerPublicKey) != "" {
		hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(tunnel.ServerPublicKey))
		if err != nil {
			return nil, fmt.Errorf("Invalid server public key for %s: %v", tunnel.Domain, err)
		}
		return ssh.FixedHostKey(hostKey), nil
	}

	path := c.knownHostsPath
	if path == "" {
		path = defaultKnownHostsPath("")
	}

	// Trust-on-first-use host key verification: pin the server's SSH host key
	// on first connection and reject any later mismatch.
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		c.hostKeysMutex.Lock()
		defer c.hostKeysMutex.Unlock()

		hosts := loadKnownHosts(path)
		stored, ok := hosts[hostname]
		if ok {
			pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(stored))
			if err != nil {
				return errors.New("Invalid stored SSH host key for " + hostname)
			}
			if !bytes.Equal(pubKey.Marshal(), key.Marshal()) {
				return fmt.Errorf("SSH host key mismatch for %s; refusing to connect", hostname)
			}
			return nil
		}

		hosts[hostname] = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
		if err := saveKnownHosts(path, hosts); err != nil {
			return fmt.Errorf("Failed to store SSH host key for %s: %v", hostname, err)
		}
		log.Printf("Pinned new SSH host key for %s", hostname)
		return nil
	}, nil
}
