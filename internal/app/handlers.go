package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/inbox-ong/web-directory-go/internal/platform"

	"github.com/inbox-ong/web-directory-go/internal/directory"
)

// access is who may use a route.
type access int

const (
	public      access = iota
	signedIn           // institution or superadmin
	institution        // institution, or a superadmin that entered one
	superadmin
)

type request struct {
	r       *http.Request
	locale  string
	session session
}

func (s *server) request(r *http.Request, locale string) *request {
	return &request{r: r, locale: locale, session: s.load(r)}
}

func (q *request) allowed(level access) bool {
	switch level {
	case public:
		return true
	case signedIn:
		return q.session.kind == "institution" || q.session.kind == "superadmin"
	case institution:
		return q.session.organisation != "" && (q.session.kind == "institution" || q.session.kind == "superadmin")
	case superadmin:
		return q.session.kind == "superadmin"
	}
	return false
}

func (q *request) path(path string) string { return "/" + q.locale + path }

// org is the institution being managed, ready to be placed in an API path.
func (q *request) org() string { return segment(q.session.organisation) }

// id is a path parameter, ready to be placed in an API path.
func (q *request) id() string { return segment(q.r.PathValue("id")) }

func (s *server) language(q *request) string {
	if q.locale == "pt" {
		return "pt-BR"
	}
	return "en" // the API has no Spanish catalogue
}

func (s *server) send(ctx context.Context, q *request, method, path string, query url.Values, body []byte) (any, error) {
	return s.api.Do(ctx, directory.Call{Method: method, Path: path, Query: query, Body: body, Token: q.session.token, Language: s.language(q)})
}

func (s *server) get(q *request, path string, query url.Values) (any, error) {
	return s.send(q.r.Context(), q, http.MethodGet, path, query, nil)
}

func (s *server) change(q *request, method, path string, payload any) (any, error) {
	var body []byte
	if payload != nil {
		var err error
		if body, err = json.Marshal(payload); err != nil {
			return nil, err
		}
	}
	return s.send(q.r.Context(), q, method, path, nil, body)
}

func object(value any) map[string]any {
	m, _ := value.(map[string]any)
	if m == nil {
		m = map[string]any{}
	}
	return m
}

func array(value any) []any {
	a, _ := value.([]any)
	return a
}

// expire drops a session the API no longer accepts.
func (s *server) expire(w http.ResponseWriter, q *request) {
	s.signOut(w, q.r)
	s.redirect(w, q, q.path("/login"), flash{error: translate(s.texts[q.locale], "console.session_expired")})
}

func (s *server) redirect(w http.ResponseWriter, q *request, target string, f flash) {
	if f.status != "" || f.error != "" || f.errors != nil || f.extra != nil || f.old != nil {
		s.flashes.set(w, f)
	}
	http.Redirect(w, q.r, target, http.StatusSeeOther) //nolint:gosec // G710: every target is built from a fixed language prefix
}

// back is the page that submitted the form, when it is one of ours.
func back(q *request, fallback string) string {
	u, err := url.Parse(q.r.Referer())
	if err == nil && u.Host == q.r.Host && strings.HasPrefix(u.Path, "/"+q.locale+"/") && !strings.Contains(u.Path, "\\") {
		return (&url.URL{Path: u.Path, RawQuery: u.RawQuery}).String()
	}
	return q.path(fallback)
}

// page registers a screen.
func (s *server) page(rt *http.ServeMux, locale, path string, level access, render func(http.ResponseWriter, *request) error) {
	rt.HandleFunc("GET /"+locale+path, func(w http.ResponseWriter, r *http.Request) {
		q := s.request(r, locale)
		if !q.allowed(level) {
			http.Redirect(w, r, q.path("/login"), http.StatusFound) //nolint:gosec // G710: fixed path under a fixed language
			return
		}
		err := render(w, q)
		var apiErr *directory.Error
		switch {
		case err == nil:
		case directory.Unauthorized(err) && level != public:
			s.expire(w, q)
		case errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound:
			s.fail(w, q, http.StatusNotFound)
		default:
			s.logger.Error("page failed", "path", r.URL.Path, "error", err)
			s.fail(w, q, http.StatusBadGateway)
		}
	})
}

// outcome is where a successful action leads and what it says there.
type outcome struct {
	extra          map[string]any
	target, status string
}

// action describes a form submission.
type action struct {
	run     func(w http.ResponseWriter, q *request, values map[string]any) (outcome, error)
	pattern string // "METHOD /path"
	back    string // where to return when the Referer is unusable
	rules   []rule
	level   access
	limited bool
}

func (s *server) action(rt *http.ServeMux, locale string, a action) {
	method, path, _ := strings.Cut(a.pattern, " ")
	rt.HandleFunc(method+" /"+locale+path, func(w http.ResponseWriter, r *http.Request) {
		q := s.request(r, locale)
		if !q.allowed(a.level) {
			http.Redirect(w, r, q.path("/login"), http.StatusSeeOther) //nolint:gosec // G710: fixed path under a fixed language
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
			return
		}
		form := r.PostForm
		// Honeypot: people never see this field; whatever fills it is a bot and the API is not called.
		if form.Get(honeypot) != "" {
			http.Error(w, http.StatusText(http.StatusUnprocessableEntity), http.StatusUnprocessableEntity)
			return
		}
		if (a.limited && !s.allow(r)) || (a.pattern == "POST /register" && !s.signups.Allow(platform.RealIPFromContext(r.Context()))) {
			s.redirect(w, q, back(q, a.back), flash{error: tooMany[locale], old: keep(form)})
			return
		}
		// Bots put advertising links in name fields, which then travel inside e-mails.
		if linkInName(form) {
			s.redirect(w, q, back(q, a.back), flash{error: noLinks[locale], old: keep(form)})
			return
		}
		values, problems := check(locale, form, a.rules)
		if len(problems) > 0 {
			s.redirect(w, q, back(q, a.back), flash{errors: problems, old: keep(form)})
			return
		}
		result, err := a.run(w, q, values)
		var apiErr *directory.Error
		var field *invalid
		switch {
		case err == nil:
		case errors.As(err, &field):
			s.redirect(w, q, back(q, a.back), flash{errors: map[string]string{field.field: field.message}, old: keep(form)})
			return
		case directory.Unauthorized(err) && a.level != public:
			s.expire(w, q)
			return
		case errors.As(err, &apiErr):
			s.redirect(w, q, back(q, a.back), flash{error: apiErr.Message(), old: keep(form)})
			return
		default:
			s.logger.Error("action failed", "path", r.URL.Path, "error", err)
			s.redirect(w, q, back(q, a.back), flash{error: unavailable[locale], old: keep(form)})
			return
		}
		target := result.target
		if target == "" {
			target = back(q, a.back)
		} else {
			target = q.path(target)
		}
		f := flash{extra: result.extra}
		if result.status != "" {
			f.status = translate(s.texts[locale], result.status)
		}
		s.redirect(w, q, target, f)
	})
}

// honeypot is the name of the hidden field of the public forms.
const honeypot = "website_url"

var webAddress = regexp.MustCompile(`(?i)(://|www\.)`)

// linkInName reports a web address in the organisation name of the public sign-up.
func linkInName(form url.Values) bool {
	return webAddress.MatchString(form.Get("organisationName"))
}

var (
	noLinks     = map[string]string{"pt": "O nome não pode conter endereço de site.", "en": "The name cannot contain a web address.", "es": "El nombre no puede contener una dirección web."}
	tooMany     = map[string]string{"pt": "Muitas tentativas. Aguarde um minuto.", "en": "Too many attempts. Please wait a minute.", "es": "Demasiados intentos. Espera un minuto."}
	unavailable = map[string]string{"pt": "A API do Directory não respondeu. Tente de novo.", "en": "The Directory API did not answer. Please try again.", "es": "La API del Directory no respondió. Inténtalo de nuevo."}
)

// allow limits sign-in, registration and password reset attempts per visitor.
func (s *server) allow(r *http.Request) bool {
	ok := s.limiter.Allow(platform.RealIPFromContext(r.Context()))
	return ok
}

// number reads a positive page number.
func number(value string) int {
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 {
		return 1
	}
	return n
}
