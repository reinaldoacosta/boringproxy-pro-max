package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type SessionIdentity struct {
	Owner      string
	ClientName string
	User       string
	Token      string
}

type ActiveSession struct {
	ID            string
	Identity      SessionIdentity
	Session       MultiplexedSession
	ConnectedAt   time.Time
	activeStreams atomic.Int64
	totalStreams  atomic.Uint64
	removed       atomic.Bool
}

// SessionRegistry tracks all outbound connector sessions. It supports multiple
// sessions per client name, which provides multi-connection multiplexing and
// multiple connector replicas/processes. Lookups use an immutable atomic
// snapshot so request routing is lock-free.
type SessionRegistry struct {
	mu       sync.Mutex
	byKey    map[string][]*ActiveSession
	snapshot atomic.Value // map[string][]*ActiveSession
	nextID   atomic.Uint64
	rr       atomic.Uint64
	metrics  *Metrics
	activity *ActivityLog
}

func NewSessionRegistry(metrics *Metrics) *SessionRegistry {
	r := &SessionRegistry{
		byKey:   make(map[string][]*ActiveSession),
		metrics: metrics,
	}
	r.snapshot.Store(map[string][]*ActiveSession{})
	return r
}

func (r *SessionRegistry) SetActivityLog(activity *ActivityLog) {
	r.activity = activity
}

func sessionKey(owner, clientName string) string {
	return owner + "\x00" + clientName
}

func (r *SessionRegistry) rebuildLocked() {
	next := make(map[string][]*ActiveSession, len(r.byKey))
	for key, list := range r.byKey {
		cp := make([]*ActiveSession, len(list))
		copy(cp, list)
		next[key] = cp
	}
	r.snapshot.Store(next)
}

func (r *SessionRegistry) Add(identity SessionIdentity, session MultiplexedSession) *ActiveSession {
	return r.add(identity, session, 0)
}

// TryAdd adds a connector session subject to a per-client session cap.
// It returns nil when the client already has the maximum allowed sessions.
func (r *SessionRegistry) TryAdd(identity SessionIdentity, session MultiplexedSession) *ActiveSession {
	return r.add(identity, session, maxSessionsPerClient)
}

func (r *SessionRegistry) add(identity SessionIdentity, session MultiplexedSession, maxPerClient int) *ActiveSession {
	active := &ActiveSession{
		ID:          fmt.Sprintf("session-%d", r.nextID.Add(1)),
		Identity:    identity,
		Session:     session,
		ConnectedAt: time.Now(),
	}

	key := sessionKey(identity.Owner, identity.ClientName)
	r.mu.Lock()
	if maxPerClient > 0 && len(r.byKey[key]) >= maxPerClient {
		r.mu.Unlock()
		return nil
	}
	r.byKey[key] = append(r.byKey[key], active)
	r.rebuildLocked()
	r.mu.Unlock()

	if r.metrics != nil {
		r.metrics.ClientSessionsConnected.Add(1)
		r.metrics.ClientSessionsTotal.Add(1)
	}
	if r.activity != nil {
		r.activity.Add(fmt.Sprintf("Client connected: %s (%s)", identity.ClientName, identity.Owner), "connected")
	}

	go func() {
		<-session.Context().Done()
		r.Remove(active)
	}()

	return active
}

func (r *SessionRegistry) Remove(active *ActiveSession) {
	if active == nil || !active.removed.CompareAndSwap(false, true) {
		return
	}

	key := sessionKey(active.Identity.Owner, active.Identity.ClientName)
	r.mu.Lock()
	list := r.byKey[key]
	filtered := list[:0]
	for _, candidate := range list {
		if candidate != active {
			filtered = append(filtered, candidate)
		}
	}
	if len(filtered) == 0 {
		delete(r.byKey, key)
	} else {
		r.byKey[key] = filtered
	}
	r.rebuildLocked()
	r.mu.Unlock()

	_ = active.Session.Close()
	if r.metrics != nil {
		r.metrics.ClientSessionsConnected.Add(-1)
	}
	if r.activity != nil {
		r.activity.Add(fmt.Sprintf("Client disconnected: %s (%s)", active.Identity.ClientName, active.Identity.Owner), "disconnected")
	}
}

func (r *SessionRegistry) Pick(owner, clientName string) *ActiveSession {
	snap, _ := r.snapshot.Load().(map[string][]*ActiveSession)
	list := snap[sessionKey(owner, clientName)]
	if len(list) == 0 {
		return nil
	}
	if len(list) == 1 {
		return list[0]
	}
	idx := int(r.rr.Add(1) % uint64(len(list)))
	return list[idx]
}

// OpenStream opens a stream to any active connector session for owner/client.
// If a session fails to open a stream, it is evicted and another session is
// tried.
func (r *SessionRegistry) OpenStream(ctx context.Context, owner, clientName string, header StreamHeader) (net.Conn, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		active := r.Pick(owner, clientName)
		if active == nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errNoConnectorSession
		}
		conn, err := active.Session.OpenStream(ctx, header)
		if err != nil {
			lastErr = err
			if r.metrics != nil {
				r.metrics.StreamOpenErrors.Add(1)
			}
			r.Remove(active)
			continue
		}
		active.activeStreams.Add(1)
		active.totalStreams.Add(1)
		if r.metrics != nil {
			r.metrics.StreamsActive.Add(1)
			r.metrics.StreamsTotal.Add(1)
		}
		return &trackedStreamConn{Conn: conn, active: active, metrics: r.metrics}, nil
	}
	if lastErr == nil {
		lastErr = errNoConnectorSession
	}
	return nil, lastErr
}

type trackedStreamConn struct {
	net.Conn
	active    *ActiveSession
	metrics   *Metrics
	closeOnce sync.Once
	closeErr  error
}

func (c *trackedStreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.Conn.Close()
		c.active.activeStreams.Add(-1)
		if c.metrics != nil {
			c.metrics.StreamsActive.Add(-1)
		}
	})
	return c.closeErr
}

func (c *trackedStreamConn) CloseWrite() error {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (r *SessionRegistry) Count() int {
	snap, _ := r.snapshot.Load().(map[string][]*ActiveSession)
	total := 0
	for _, list := range snap {
		total += len(list)
	}
	return total
}

func (r *SessionRegistry) Sessions() []*ActiveSession {
	snap, _ := r.snapshot.Load().(map[string][]*ActiveSession)
	sessions := []*ActiveSession{}
	for _, list := range snap {
		sessions = append(sessions, list...)
	}
	return sessions
}

func (r *SessionRegistry) closeMatching(match func(SessionIdentity) bool) {
	for _, active := range r.Sessions() {
		if match(active.Identity) {
			r.Remove(active)
		}
	}
}

func (r *SessionRegistry) CloseByToken(token string) {
	r.closeMatching(func(id SessionIdentity) bool { return id.Token == token })
}

func (r *SessionRegistry) CloseByOwner(owner string) {
	r.closeMatching(func(id SessionIdentity) bool { return id.Owner == owner })
}

func (r *SessionRegistry) CloseByClient(owner, clientName string) {
	r.closeMatching(func(id SessionIdentity) bool {
		return id.Owner == owner && id.ClientName == clientName
	})
}

// authorizeConnector validates the registration preamble against the database
// and existing token permissions.
func authorizeConnector(db *Database, header StreamHeader) (SessionIdentity, error) {
	if header.Kind != streamKindRegister {
		return SessionIdentity{}, errors.New("first stream must be a registration stream")
	}
	if header.Version != streamProtocolVersion {
		return SessionIdentity{}, fmt.Errorf("unsupported tunnel protocol version %d", header.Version)
	}

	token := strings.TrimSpace(header.Token)
	if token == "" {
		return SessionIdentity{}, errors.New("missing token")
	}
	tokenData, exists := db.GetTokenData(token)
	if !exists {
		return SessionIdentity{}, errors.New("invalid token")
	}

	clientName := strings.TrimSpace(header.ClientName)
	if clientName == "" {
		clientName = tokenData.Client
	}
	if clientName == "" {
		return SessionIdentity{}, errors.New("missing client name")
	}
	if tokenData.Client != "" && tokenData.Client != clientName {
		return SessionIdentity{}, errors.New("token is not valid for this client")
	}

	owner := strings.TrimSpace(header.User)
	if owner == "" {
		owner = tokenData.Owner
	}
	if owner != tokenData.Owner {
		user, ok := db.GetUser(tokenData.Owner)
		if !ok || !user.IsAdmin {
			return SessionIdentity{}, errors.New("unauthorized user")
		}
	}

	ownerUser, exists := db.GetUser(owner)
	if !exists {
		return SessionIdentity{}, errors.New("user does not exist")
	}
	if _, clientExists := ownerUser.Clients[clientName]; !clientExists {
		if err := db.SetClient(owner, clientName); err != nil {
			return SessionIdentity{}, err
		}
	}

	return SessionIdentity{
		Owner:      owner,
		ClientName: clientName,
		User:       owner,
		Token:      token,
	}, nil
}
