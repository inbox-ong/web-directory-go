package app

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

var pageNames = []string{
	"login", "register", "forgot-password", "reset-password", "verify-email", "profile", "dashboard",
	"authorisation-servers", "authorisation-server", "software-statements", "certificates", "domain-claims",
	"authority-claims", "contacts", "webhooks", "users", "institutions", "institution", "conglomerates", "audit-log", "error",
}

const favicon = `data:image/svg+xml,%3Csvg%20xmlns%3D%27http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%27%20viewBox%3D%270%200%2032%2032%27%3E%3Crect%20width%3D%2732%27%20height%3D%2732%27%20rx%3D%276%27%20fill%3D%27%230a0b0d%27%2F%3E%3Ctext%20x%3D%2716%27%20y%3D%2722%27%20font-family%3D%27monospace%27%20font-size%3D%2718%27%20fill%3D%27%2345e6ff%27%20text-anchor%3D%27middle%27%3ED%3C%2Ftext%3E%3C%2Fsvg%3E`

type link struct {
	Href, Label string
	Active      bool
}

type flag struct{ Field, Source, Label string }

type event struct{ Value, Label string }

var eventTypeList = []event{
	{Value: "institution.activated", Label: "console.webhooks.event_institution_activated"},
	{Value: "certificate.issued", Label: "console.webhooks.event_certificate_issued"},
	{Value: "certificate.revoked", Label: "console.webhooks.event_certificate_revoked"},
}

// field reads a value of an API object as text; missing and null are empty.
func field(object any, key string) string {
	m, _ := object.(map[string]any)
	return text(m[key])
}

func text(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case json.Number:
		return v.String()
	case bool, int, int64, float64:
		return fmt.Sprint(v)
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(raw)
}

func list(object any, key string) []any {
	m, _ := object.(map[string]any)
	l, _ := m[key].([]any)
	return l
}

func truthy(object any, key string) bool {
	m, _ := object.(map[string]any)
	v, _ := m[key].(bool)
	return v
}

func join(values []any, separator string) string {
	parts := make([]string, 0, len(values))
	for _, v := range values {
		parts = append(parts, text(v))
	}
	return strings.Join(parts, separator)
}

// certificationStatuses are the only values the API accepts.
var certificationStatuses = []string{"Self-Certified", "Awaiting Certification", "Certified", "Deprecated", "Rejected"}

var funcs = template.FuncMap{
	"v": field, "list": list, "truthy": truthy, "join": join,
	"options":               func(values ...string) []string { return values },
	"eventTypes":            func() []event { return eventTypeList },
	"certificationStatuses": func() []string { return certificationStatuses },
	"serverFlags": func() []flag {
		return []flag{
			{Field: "autoRegistrationSupported", Source: "AutoRegistrationSupported", Label: "console.authorisation_servers.auto_registration_supported"},
			{Field: "supportsRedirect", Source: "SupportsRedirect", Label: "console.authorisation_servers.supports_redirect"},
			{Field: "supportsDcr", Source: "SupportsDCR", Label: "console.authorisation_servers.supports_dcr"},
			{Field: "supportsCiba", Source: "SupportsCiba", Label: "console.authorisation_servers.supports_ciba"},
		}
	},
	// details lists the "key: value" pairs of an audit entry in a stable order.
	"details": func(entry any) []string {
		m, _ := entry.(map[string]any)
		values, _ := m["details"].(map[string]any)
		out := make([]string, 0, len(values))
		for key, value := range values {
			out = append(out, key+": "+text(value))
		}
		slices.Sort(out)
		return out
	},
}

// view is what every template receives.
type view struct {
	texts                                    map[string]any
	query                                    url.Values
	flash                                    flash
	D                                        map[string]any
	Icon                                     template.URL
	Locale, Title, Home, CSS, JS, Kind       string
	APIURL, APIHost                          string
	Status, Error                            string
	Languages, InstitutionNav, SuperadminNav []link
	ProfileLink                              link
	Superadmin, Acting                       bool
}

func translate(texts map[string]any, key string, replacements ...any) string {
	var node any = texts
	for _, part := range strings.Split(key, ".") {
		m, _ := node.(map[string]any)
		node = m[part]
	}
	s, ok := node.(string)
	if !ok {
		return key
	}
	for i := 0; i+1 < len(replacements); i += 2 {
		s = strings.ReplaceAll(s, ":"+text(replacements[i]), text(replacements[i+1]))
	}
	return s
}

// T translates key, replacing :name placeholders given as name, value pairs.
func (v view) T(key string, replacements ...any) string {
	return translate(v.texts, key, replacements...)
}

// P builds a path under the current language; the pieces are concatenated.
func (v view) P(parts ...string) string {
	path := "/" + v.Locale
	for i, part := range parts {
		if i == 1 {
			part = segment(part)
		}
		path += part
	}
	return path
}

// Old is the value typed before a failed submission, or fallback.
func (v view) Old(name, fallback string) string {
	if v.flash.old.Has(name) {
		return v.flash.old.Get(name)
	}
	return fallback
}

// OldHas reports whether value was among those submitted for name.
func (v view) OldHas(name, value string) bool { return slices.Contains(v.flash.old[name], value) }

// Checked is the state of a checkbox, preferring what was just submitted.
func (v view) Checked(name string, fallback bool) bool {
	if v.flash.old != nil {
		return v.flash.old.Has(name)
	}
	return fallback
}

// Err is the validation message of a field.
func (v view) Err(name string) string { return v.flash.errors[name] }

// Query reads a parameter of the current address.
func (v view) Query(name string) string { return v.query.Get(name) }

// Extra is a one-time value left by the previous action.
func (v view) Extra(name string) any { return v.flash.extra[name] }

var institutionSections = []string{"dashboard", "authorisation-servers", "software-statements", "certificates", "domain-claims", "authority-claims", "contacts", "webhooks", "users"}

func (s *server) view(w http.ResponseWriter, q *request) view {
	v := view{
		texts: s.texts[q.locale], query: q.r.URL.Query(), flash: s.flashes.pop(w, q.r), Locale: q.locale,
		Icon: favicon, CSS: s.css, JS: s.js, Kind: q.session.kind, D: map[string]any{},
		APIURL: s.apiURL, APIHost: s.apiHost,
	}
	v.Status, v.Error = v.flash.status, v.flash.error
	v.Superadmin = q.session.kind == "superadmin"
	v.Acting = v.Superadmin && q.session.organisation != ""
	v.Home = v.P("/dashboard")
	if v.Superadmin {
		v.Home = v.P("/institutions")
	}
	_, rest, _ := strings.Cut(strings.TrimPrefix(q.r.URL.Path, "/"), "/")
	section, _, _ := strings.Cut(rest, "/")
	for _, locale := range locales {
		href := "/" + locale
		if rest != "" {
			href += "/" + (&url.URL{Path: rest}).EscapedPath()
		}
		v.Languages = append(v.Languages, link{Href: href, Label: strings.ToUpper(locale), Active: locale == q.locale})
	}
	nav := func(path, label string) link {
		return link{Href: v.P("/" + path), Label: v.T(label), Active: section == path}
	}
	for _, name := range institutionSections {
		v.InstitutionNav = append(v.InstitutionNav, nav(name, "console.nav."+strings.ReplaceAll(name, "-", "_")))
	}
	v.SuperadminNav = []link{
		nav("institutions", "console.superadmin.nav.institutions"),
		nav("conglomerates", "console.superadmin.nav.conglomerates"),
		nav("audit-log", "console.superadmin.nav.audit_log"),
	}
	v.ProfileLink = nav("profile", "console.nav.profile")
	return v
}

// render writes page; title is a translation key or, when raw is set, a name coming from the API.
func (s *server) render(w http.ResponseWriter, q *request, status int, page, title string, data map[string]any) {
	v := s.view(w, q)
	if data != nil {
		v.D = data
	}
	v.Title = v.T("console.nav.brand")
	if title != "" {
		name := title
		if strings.HasPrefix(title, "console.") {
			name = v.T(title)
		}
		v.Title = name + " — " + v.Title
	}
	w.Header().Set("Cache-Control", "no-store")
	if err := s.tmpls.Render(w, status, page, v); err != nil {
		s.logger.Error("render failed", "page", page, "error", err)
	}
}

func (s *server) fail(w http.ResponseWriter, q *request, status int) {
	messages := map[string]map[int]string{
		"pt": {http.StatusNotFound: "Página não encontrada", http.StatusBadGateway: "A API do Directory não respondeu. Tente de novo."},
		"en": {http.StatusNotFound: "Page not found", http.StatusBadGateway: "The Directory API did not answer. Please try again."},
		"es": {http.StatusNotFound: "Página no encontrada", http.StatusBadGateway: "La API del Directory no respondió. Inténtalo de nuevo."},
	}
	message := messages[q.locale][status]
	if message == "" {
		message = http.StatusText(status)
	}
	s.render(w, q, status, "error", "", map[string]any{"code": status, "message": message})
}
