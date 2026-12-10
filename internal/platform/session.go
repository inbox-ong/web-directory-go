package platform

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"net/http"
	"sync"
	"time"
)

// ErrNoSession means the request has no valid session.
var ErrNoSession = errors.New("no session")

// SessionConfig configures Sessions.
type SessionConfig struct {
	CookieName  string
	Secure      bool
	AbsoluteTTL time.Duration // lifetime from sign-in
	IdleTTL     time.Duration // lifetime without use
}

type sessionEntry struct {
	data        map[string]string
	expires     time.Time
	idleExpires time.Time
}

// Sessions keeps server-side sessions in memory, keyed by the SHA-256 hash of
// a random cookie value. Restarting the process signs everyone out.
type Sessions struct {
	cfg       SessionConfig
	mu        sync.Mutex
	entries   map[string]*sessionEntry
	lastSweep time.Time
	now       func() time.Time
}

// NewSessions returns an empty in-memory session store.
func NewSessions(cfg SessionConfig) *Sessions {
	return &Sessions{cfg: cfg, entries: map[string]*sessionEntry{}, now: time.Now, lastSweep: time.Now()}
}

func hashID(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// Load returns the session data and extends its idle lifetime.
func (s *Sessions) Load(r *http.Request) (map[string]string, error) {
	c, err := r.Cookie(s.cfg.CookieName)
	if err != nil || c.Value == "" {
		return nil, ErrNoSession
	}
	id := hashID(c.Value)
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[id]
	if !ok {
		return nil, ErrNoSession
	}
	if now.After(e.expires) || now.After(e.idleExpires) {
		delete(s.entries, id)
		return nil, ErrNoSession
	}
	e.idleExpires = earliest(now.Add(s.cfg.IdleTTL), e.expires)
	return maps.Clone(e.data), nil
}

// Rotate discards the current session (if any) and starts a new one with a
// fresh identifier, which prevents session fixation.
func (s *Sessions) Rotate(w http.ResponseWriter, r *http.Request, data map[string]string) {
	raw := rand.Text()
	now := s.now()
	s.mu.Lock()
	if c, err := r.Cookie(s.cfg.CookieName); err == nil {
		delete(s.entries, hashID(c.Value))
	}
	if now.Sub(s.lastSweep) > time.Minute {
		for k, e := range s.entries {
			if now.After(e.expires) || now.After(e.idleExpires) {
				delete(s.entries, k)
			}
		}
		s.lastSweep = now
	}
	expires := now.Add(s.cfg.AbsoluteTTL)
	s.entries[hashID(raw)] = &sessionEntry{data: maps.Clone(data), expires: expires, idleExpires: earliest(now.Add(s.cfg.IdleTTL), expires)}
	s.mu.Unlock()
	http.SetCookie(w, s.cookie(raw, int(s.cfg.AbsoluteTTL.Seconds())))
}

// Destroy ends the current session and clears the cookie.
func (s *Sessions) Destroy(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(s.cfg.CookieName); err == nil {
		s.mu.Lock()
		delete(s.entries, hashID(c.Value))
		s.mu.Unlock()
	}
	http.SetCookie(w, s.cookie("", -1))
}

func (s *Sessions) cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: s.cfg.CookieName, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: s.cfg.Secure, SameSite: http.SameSiteLaxMode} //nolint:gosec // G124: Secure is off only on local HTTP
}

func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
