// Package app is the web console of the Directory: a server-side client of the directory-go API.
// It keeps no data of its own; the API session token stays on the server.
package app

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/inbox-ong/web-directory-go/internal/directory"
	"github.com/inbox-ong/web-directory-go/internal/platform"
	"github.com/inbox-ong/web-directory-go/web"
)

var locales = []string{"pt", "en", "es"}

type server struct {
	texts    map[string]map[string]any
	logger   *slog.Logger
	api      *directory.Client
	tmpls    *platform.Templates
	sessions *platform.Sessions
	flashes  *flashStore
	limiter  *platform.RateLimiter
	// signups limits new institutions per visitor.
	signups *platform.RateLimiter
	css, js string
	apiURL  string
	apiHost string
	secure  bool
}

// New builds the console handler; apiURL is the base address of the directory-go API.
func New(cfg platform.Config, apiURL string, logger *slog.Logger) (http.Handler, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("app.New: %w", err)
	}
	if logger == nil {
		return nil, fmt.Errorf("app.New: logger is required")
	}
	api, err := directory.New(apiURL)
	if err != nil {
		return nil, fmt.Errorf("app.New: %w", err)
	}
	parsed, err := url.Parse(apiURL)
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("app.New: invalid API URL %q", apiURL)
	}
	s := &server{
		apiURL: strings.TrimRight(apiURL, "/"), apiHost: parsed.Host,
		logger: logger, api: api, secure: cfg.IsProduction(), texts: map[string]map[string]any{},
		sessions: platform.NewSessions(platform.SessionConfig{
			CookieName: "web_directory_session", Secure: cfg.IsProduction(), AbsoluteTTL: 24 * time.Hour, IdleTTL: 2 * time.Hour,
		}),
		flashes: newFlashStore(cfg.IsProduction()),
		limiter: platform.NewRateLimiter(20, time.Minute),
		signups: platform.NewRateLimiter(10, time.Hour),
	}
	for _, locale := range locales {
		data, readErr := fs.ReadFile(web.FS, "lang/"+locale+".json")
		if readErr != nil {
			return nil, fmt.Errorf("app.New: %w", readErr)
		}
		var texts map[string]any
		if err = json.Unmarshal(data, &texts); err != nil {
			return nil, fmt.Errorf("app.New: %s: %w", locale, err)
		}
		s.texts[locale] = texts
	}
	templates, err := fs.Sub(web.FS, "templates")
	if err != nil {
		return nil, fmt.Errorf("app.New: %w", err)
	}
	static, err := fs.Sub(web.FS, "static")
	if err != nil {
		return nil, fmt.Errorf("app.New: %w", err)
	}
	if s.css, err = platform.VersionedURL(static, "assets/site.css"); err != nil {
		return nil, fmt.Errorf("app.New: %w", err)
	}
	if s.js, err = platform.VersionedURL(static, "assets/console.js"); err != nil {
		return nil, fmt.Errorf("app.New: %w", err)
	}
	files := map[string]string{}
	for _, name := range pageNames {
		files[name] = name + ".html"
	}
	if s.tmpls, err = platform.NewTemplates(templates, []string{"layout.html"}, files, funcs); err != nil {
		return nil, fmt.Errorf("app.New: %w", err)
	}

	rt := http.NewServeMux()
	handler := platform.Chain(rt,
		platform.RequestID,
		platform.RealIP(cfg.TrustedProxies),
		platform.Recover(logger),
		platform.AccessLog(logger),
		platform.Headers(csp, cfg.IsProduction()),
		platform.CrossOrigin,
		platform.Gzip,
		platform.Static(static, []string{"/assets/"}, []string{"/favicon.ico"}),
		platform.TrimTrailingSlash,
		platform.MaxBodySize(64<<10),
		formMethod,
	)
	ok := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_ = platform.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"}) // the client is gone if this fails
	}
	for _, p := range []string{"GET /healthz", "GET /up", "GET /readyz"} {
		rt.HandleFunc(p, ok)
	}

	// Só produção é indexável: cópias paralelas e homologação não podem aparecer nas buscas.
	robots := "User-agent: *\nDisallow: /\n"
	if cfg.IsProduction() {
		robots = "User-agent: *\nDisallow:\n"
	}
	rt.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = io.WriteString(w, robots) // the client is gone if this fails
	})
	rt.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Vary", "Accept-Language")
		http.Redirect(w, r, "/"+preferred(r.Header.Get("Accept-Language")), http.StatusFound)
	})
	for _, locale := range locales {
		s.routes(rt, locale)
	}
	rt.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.fail(w, s.request(r, localeOf(r.URL.Path)), http.StatusNotFound)
	})
	return handler, nil
}

// csp allows the console's own files, a nonce for inline scripts and Google Fonts.
const csp = "default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
	"img-src 'self' data:; font-src 'self' data: https://fonts.gstatic.com; connect-src 'self'; " +
	"object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"

// formMethod lets HTML forms ask for PUT and DELETE through the _method field.
func formMethod(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			if err := r.ParseForm(); err != nil {
				http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
				return
			}
			if method := r.PostForm.Get("_method"); method == http.MethodPut || method == http.MethodDelete {
				r.Method = method
			}
		}
		next.ServeHTTP(w, r)
	})
}

func localeOf(path string) string {
	first, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	for _, locale := range locales {
		if first == locale {
			return locale
		}
	}
	return "en"
}

// segment escapes a path value before it is placed in an API path.
func segment(value string) string {
	if value == "." || value == ".." {
		return "invalid"
	}
	return url.PathEscape(value)
}
