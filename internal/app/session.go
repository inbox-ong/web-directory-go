package app

import (
	"crypto/rand"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// session is who is signed in. The API token never leaves the server.
type session struct{ token, kind, organisation string }

func (s *server) load(r *http.Request) session {
	data, err := s.sessions.Load(r)
	if err != nil {
		return session{}
	}
	return session{token: data["token"], kind: data["kind"], organisation: data["organisation"]}
}

// signIn starts (or replaces) the session with a fresh identifier.
func (s *server) signIn(w http.ResponseWriter, r *http.Request, v session) error {
	s.sessions.Rotate(w, r, map[string]string{"token": v.token, "kind": v.kind, "organisation": v.organisation})
	return nil
}

func (s *server) signOut(w http.ResponseWriter, r *http.Request) {
	s.sessions.Destroy(w, r)
}

// flash is what a redirect carries to the next page. It stays in memory, never in the cookie, because it can hold
// private keys and secrets that are shown only once.
type flash struct {
	expires       time.Time
	errors        map[string]string
	old           url.Values
	extra         map[string]any
	status, error string
}

const (
	flashCookie = "web_directory_flash"
	flashTTL    = 5 * time.Minute
	flashLimit  = 2000
)

type flashStore struct {
	entries map[string]flash
	mu      sync.Mutex
	secure  bool
}

func newFlashStore(secure bool) *flashStore {
	return &flashStore{entries: map[string]flash{}, secure: secure}
}

func (f *flashStore) cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: flashCookie, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: f.secure, SameSite: http.SameSiteLaxMode} //nolint:gosec // G124: Secure is off only on local HTTP
}

func (f *flashStore) set(w http.ResponseWriter, v flash) {
	id := rand.Text()
	now := time.Now()
	v.expires = now.Add(flashTTL)
	f.mu.Lock()
	for key, entry := range f.entries {
		if now.After(entry.expires) || len(f.entries) >= flashLimit {
			delete(f.entries, key)
		}
	}
	f.entries[id] = v
	f.mu.Unlock()
	http.SetCookie(w, f.cookie(id, int(flashTTL.Seconds())))
}

func (f *flashStore) pop(w http.ResponseWriter, r *http.Request) flash {
	c, err := r.Cookie(flashCookie)
	if err != nil {
		return flash{}
	}
	f.mu.Lock()
	v := f.entries[c.Value]
	delete(f.entries, c.Value)
	f.mu.Unlock()
	http.SetCookie(w, f.cookie("", -1))
	if time.Now().After(v.expires) {
		return flash{}
	}
	return v
}
