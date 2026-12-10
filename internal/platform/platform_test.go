package platform

import (
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestSessionsRotateLoadDestroy(t *testing.T) {
	s := NewSessions(SessionConfig{CookieName: "sid", AbsoluteTTL: time.Hour, IdleTTL: 10 * time.Minute})
	now := time.Now()
	s.now = func() time.Time { return now }

	rec := httptest.NewRecorder()
	s.Rotate(rec, httptest.NewRequestWithContext(t.Context(), "POST", "/", nil), map[string]string{"token": "t1"})
	first := rec.Result().Cookies()[0]
	if !first.HttpOnly || first.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie flags: %+v", first)
	}
	req := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
	req.AddCookie(first)
	if data, err := s.Load(req); err != nil || data["token"] != "t1" {
		t.Fatalf("load = %v, %v", data, err)
	}

	// Rotating replaces the identifier and invalidates the old one.
	rec = httptest.NewRecorder()
	s.Rotate(rec, req, map[string]string{"token": "t2"})
	second := rec.Result().Cookies()[0]
	if second.Value == first.Value {
		t.Fatal("rotate kept the same identifier")
	}
	if _, err := s.Load(req); !errors.Is(err, ErrNoSession) {
		t.Fatalf("old session still valid: %v", err)
	}

	req2 := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
	req2.AddCookie(second)
	s.Destroy(httptest.NewRecorder(), req2)
	if _, err := s.Load(req2); !errors.Is(err, ErrNoSession) {
		t.Fatalf("destroyed session still valid: %v", err)
	}
}

func TestSessionsExpire(t *testing.T) {
	s := NewSessions(SessionConfig{CookieName: "sid", AbsoluteTTL: time.Hour, IdleTTL: 10 * time.Minute})
	now := time.Now()
	s.now = func() time.Time { return now }
	rec := httptest.NewRecorder()
	s.Rotate(rec, httptest.NewRequestWithContext(t.Context(), "POST", "/", nil), map[string]string{"k": "v"})
	req := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
	req.AddCookie(rec.Result().Cookies()[0])

	// Use every 9 minutes keeps it alive, but never past the absolute limit.
	for range 6 {
		now = now.Add(9 * time.Minute)
		if _, err := s.Load(req); err != nil {
			t.Fatalf("session ended early at %v", now)
		}
	}
	now = now.Add(9 * time.Minute) // 63 minutes after sign-in
	if _, err := s.Load(req); !errors.Is(err, ErrNoSession) {
		t.Fatal("session outlived its absolute lifetime")
	}

	rec = httptest.NewRecorder()
	s.Rotate(rec, httptest.NewRequestWithContext(t.Context(), "POST", "/", nil), map[string]string{"k": "v"})
	req = httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
	req.AddCookie(rec.Result().Cookies()[0])
	now = now.Add(11 * time.Minute)
	if _, err := s.Load(req); !errors.Is(err, ErrNoSession) {
		t.Fatal("idle session did not expire")
	}
}

func TestRateLimiter(t *testing.T) {
	rl := NewRateLimiter(2, time.Minute)
	now := time.Now()
	rl.now = func() time.Time { return now }
	for i, want := range []bool{true, true, false} {
		if got := rl.Allow("a"); got != want {
			t.Fatalf("attempt %d = %v, want %v", i+1, got, want)
		}
	}
	if !rl.Allow("b") {
		t.Fatal("keys must be independent")
	}
	now = now.Add(30 * time.Second)
	if first, second := rl.Allow("a"), rl.Allow("a"); !first || second {
		t.Fatal("expected one token back after half the window")
	}
}

func TestRealIP(t *testing.T) {
	proxy := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	cases := []struct{ remote, xff, want string }{
		{"203.0.113.9:1234", "1.2.3.4", "203.0.113.9"}, // untrusted peer: header ignored
		{"10.0.0.2:1234", "1.2.3.4", "1.2.3.4"},
		{"10.0.0.2:1234", "1.2.3.4, 10.0.0.3", "1.2.3.4"}, // skips trusted hops
		{"10.0.0.2:1234", "", "10.0.0.2"},
	}
	for _, c := range cases {
		var got string
		h := RealIP(proxy)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = RealIPFromContext(r.Context()) }))
		req := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
		req.RemoteAddr = c.remote
		if c.xff != "" {
			req.Header.Set("X-Forwarded-For", c.xff)
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
		if got != c.want {
			t.Errorf("%s / %q = %s, want %s", c.remote, c.xff, got, c.want)
		}
	}
}

func TestValidEmail(t *testing.T) {
	for s, want := range map[string]bool{
		"ana@example.com": true, " ana@example.com ": true, "a@b.co": true,
		"": false, "ana": false, "ana@example": false, "Ana <ana@example.com>": false,
		"ana@example.com\r\nBcc: x@y.com": false, "ana@.example.com": false, "ana@example..com": false,
	} {
		if got := ValidEmail(s); got != want {
			t.Errorf("ValidEmail(%q) = %v", s, got)
		}
	}
}

func TestHeadersNonce(t *testing.T) {
	var nonce string
	h := Headers("script-src 'nonce-{nonce}'", true)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		nonce = NonceFromContext(r.Context())
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/", nil))
	if nonce == "" || rec.Header().Get("Content-Security-Policy") != "script-src 'nonce-"+nonce+"'" {
		t.Fatalf("csp = %q, nonce = %q", rec.Header().Get("Content-Security-Policy"), nonce)
	}
	for _, k := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Strict-Transport-Security"} {
		if rec.Header().Get(k) == "" {
			t.Errorf("missing %s", k)
		}
	}
}

func TestGzip(t *testing.T) {
	body := strings.Repeat("<p>directory</p>", 200)
	h := Gzip(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, body)
	}))
	req := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatal("response not compressed")
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(zr)
	if string(got) != body {
		t.Fatal("decompressed body differs")
	}
}

func TestLoadConfig(t *testing.T) {
	env := map[string]string{"APP_ENV": "production", "APP_PORT": "9262", "APP_TRUSTED_PROXIES": "127.0.0.1, 10.0.0.0/8"}
	cfg, err := LoadConfigFrom("APP", func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if err != nil || !cfg.IsProduction() || cfg.Addr() != "127.0.0.1:9262" || len(cfg.TrustedProxies) != 2 {
		t.Fatalf("cfg = %+v, err = %v", cfg, err)
	}
	env["APP_ENV"] = "prod"
	if _, err := LoadConfigFrom("APP", func(k string) (string, bool) { v, ok := env[k]; return v, ok }); err == nil {
		t.Fatal("unknown env accepted")
	}
}

func TestStaticWithGzip(t *testing.T) {
	files := fstest.MapFS{"assets/app.js": {Data: []byte(strings.Repeat("console.log(1);", 100))}}
	h := Chain(http.NotFoundHandler(), Gzip, Static(files, []string{"/assets/"}, nil))

	get := func(method string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), method, "/assets/app.js", nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := get("GET", map[string]string{"Accept-Encoding": "gzip"}); rec.Code != 200 || rec.Header().Get("Content-Encoding") != "gzip" || rec.Header().Get("Content-Length") != "" {
		t.Fatalf("gzip GET: %d %v", rec.Code, rec.Header())
	}
	if rec := get("GET", map[string]string{"Accept-Encoding": "gzip", "Range": "bytes=0-9"}); rec.Code != 206 || rec.Header().Get("Content-Encoding") != "" || rec.Body.Len() != 10 {
		t.Fatalf("range GET must not be compressed: %d %v %d", rec.Code, rec.Header(), rec.Body.Len())
	}
	if rec := get("HEAD", nil); rec.Code != 200 || rec.Body.Len() != 0 {
		t.Fatalf("HEAD: %d %d", rec.Code, rec.Body.Len())
	}
	if rec := get("POST", nil); rec.Code != 404 {
		t.Fatalf("POST to static should fall through: %d", rec.Code)
	}
}
