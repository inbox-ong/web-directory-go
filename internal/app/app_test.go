package app

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/inbox-ong/web-directory-go/internal/platform"
)

// fakeAPI answers like directory-go and records what the console sent.
type fakeAPI struct {
	bodies map[string]string
	fail   map[string]int
	calls  []string
	mu     sync.Mutex
}

var fakeAnswers = map[string]string{
	"POST /login":                     `{"sessionToken":"inst-token"}`,
	"POST /superadmin/login":          `{"sessionToken":"super-token"}`,
	"POST /register":                  `{"sessionToken":"inst-token","organisationId":"org-1"}`,
	"GET /admin/me":                   `{"OrganisationId":"org-1"}`,
	"GET /me":                         `{"email":"ana@example.test","kind":"institution","role":"admin"}`,
	"GET /admin/webauthn/credentials": `[{"id":"cred-1","name":null,"createdAt":"2026-01-02"}]`,
	"GET /admin/institutions/org-1": `{"OrganisationId":"org-1","OrganisationName":"Banco <Teste>","Status":"Pending","JwksUri":"https://a.test/jwks",
		"Roles":["ASPSP","TPP"],"RedirectUris":["https://a.test/cb"],"ConglomerateId":"cg-1","Ispb":"12345678","City":"Recife","LegalEntityName":null}`,
	"GET /organisations/org-1/authorisationservers": `[{"AuthorisationServerId":"as-1","CustomerFriendlyName":"Servidor Um","Status":"Active","SupportsDCR":true,
		"ApiResources":[{"ApiResourceId":"res-1","ApiFamilyType":"accounts","ApiVersion":"2.0.0","CertificationStatus":"Certified","ApiCertificationUri":"https://a.test/cert","CertificationStartDate":"2026-01-01","Status":"Active","FamilyComplete":true,
		"ApiDiscoveryEndpoints":[{"ApiDiscoveryId":"ep-1","ApiEndpoint":"https://a.test/accounts"}]}]}]`,
	"GET /conglomerates":                                  `[{"conglomerateId":"cg-1","name":"Grupo Um"}]`,
	"GET /organisations/org-1/certificates":               `[{"SerialNumber":"abc123","SubjectDN":"CN=x","Status":"ACTIVE","Origin":"uploaded","Purpose":"signing","IssuedAt":"2026-01-02"}]`,
	"GET /organisations/org-1/softwarestatements":         `[{"Id":7,"Jti":"jti-7","IssuedAt":"2026-01-02","ExpiresAt":"2027-01-02","Expired":false}]`,
	"GET /admin/institutions/org-1/users":                 `[{"id":"u-1","email":"bia@example.test","role":"viewer"}]`,
	"GET /admin/institutions/org-1/domain-claims":         `[{"id":3,"domain":"a.test","status":"ACTIVE","createdAt":"2026-01-02"}]`,
	"GET /admin/institutions/org-1/authority-claims":      `[{"id":9,"function":"PSP","status":"ACTIVE","softwareStatementId":7,"domainClaimId":null}]`,
	"GET /admin/institutions/org-1/notification-contacts": `[{"id":"c-1","name":"Caio","email":"caio@example.test"}]`,
	"GET /admin/institutions/org-1/webhooks":              `[{"webhookId":"w-1","targetUrl":"https://a.test/hook","eventTypes":["certificate.issued"],"status":"ACTIVE"}]`,
	"GET /admin/institutions":                             `{"items":[{"OrganisationId":"org-1","OrganisationName":"Banco <Teste>","Status":"Active"}],"total":60,"page":2,"perPage":25}`,
	"GET /admin/conglomerates":                            `[{"conglomerateId":"cg-1","name":"Grupo Um"}]`,
	"GET /admin/audit-log":                                `[{"id":41,"createdAt":"2026-01-02","actor":"ana","action":"certificate.issued","organisationId":"org-1","details":{"serial":"abc","count":2}}]`,
	"POST /admin/institutions/org-1/certificates":         `{"serialNumber":"s-9","certPem":"CERT-PEM","keyPem":"KEY-PEM","purpose":"signing"}`,
	"POST /admin/institutions/org-1/software-statements":  `{"jti":"jti-8","statement":"SIGNED-STATEMENT"}`,
	"POST /admin/institutions/org-1/webhooks":             `{"secret":"HOOK-SECRET"}`,
	"POST /admin/institutions/org-1/service-credential":   `{"credential":"SERVICE-CREDENTIAL"}`,
	"POST /admin/institutions/org-1/activate":             `{"status":"Pending","results":[{"key":"dcr","passed":false,"detail":"sem resposta"}]}`,
	"POST /webauthn/login/finish":                         `{"sessionToken":"inst-token","kind":"institution"}`,
	"POST /webauthn/login/begin":                          `{"ceremonyToken":"t","publicKey":{}}`,
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	key := r.Method + " " + r.URL.EscapedPath()
	f.mu.Lock()
	f.calls = append(f.calls, key+" "+r.Header.Get("Authorization"))
	f.bodies[key] = string(body)
	status := f.fail[key]
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if status != 0 {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"errors":[{"code":"x","title":"Título","detail":"Recusado pela API"}]}`)
		return
	}
	if answer, ok := fakeAnswers[key]; ok {
		_, _ = io.WriteString(w, answer)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeAPI) body(t *testing.T, key string) map[string]any {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var out map[string]any
	if err := json.Unmarshal([]byte(f.bodies[key]), &out); err != nil {
		t.Fatalf("%s: body %q: %v", key, f.bodies[key], err)
	}
	return out
}

func (f *fakeAPI) refuse(key string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail[key] = status
}

func (f *fakeAPI) called(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

type browser struct {
	t      *testing.T
	client *http.Client
	api    *fakeAPI
	base   string
}

func start(t *testing.T) *browser {
	t.Helper()
	api := &fakeAPI{bodies: map[string]string{}, fail: map[string]int{}}
	backend := httptest.NewServer(api)
	t.Cleanup(backend.Close)
	handler, err := New(platform.Config{AppName: "web-directory", Env: platform.EnvDevelopment, LogLevel: "info", Host: "127.0.0.1", Port: 9262,
		ShutdownTimeout: 1e9}, backend.URL, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	console := httptest.NewServer(handler)
	t.Cleanup(console.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &browser{t: t, api: api, base: console.URL, client: &http.Client{Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (b *browser) do(method, path string, headers map[string]string, body string) (*http.Response, string) {
	b.t.Helper()
	req, err := http.NewRequestWithContext(b.t.Context(), method, b.base+path, strings.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := b.client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return res, string(data)
}

func (b *browser) get(path string) (*http.Response, string) {
	return b.do(http.MethodGet, path, nil, "")
}

// submit posts a form as a same-origin browser would and returns where it was sent.
func (b *browser) submit(path string, form url.Values) string {
	b.t.Helper()
	res, body := b.do(http.MethodPost, path, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin", "Referer": b.base + path,
	}, form.Encode())
	if res.StatusCode != http.StatusSeeOther {
		b.t.Fatalf("POST %s: status %d: %s", path, res.StatusCode, body)
	}
	return res.Header.Get("Location")
}

func (b *browser) page(path string, wants ...string) string {
	b.t.Helper()
	res, body := b.get(path)
	if res.StatusCode != http.StatusOK {
		b.t.Fatalf("GET %s: status %d (Location %q)", path, res.StatusCode, res.Header.Get("Location"))
	}
	for _, want := range wants {
		if !strings.Contains(body, want) {
			b.t.Errorf("GET %s: missing %q", path, want)
		}
	}
	for _, bad := range []string{"console.", "<no value>", "{{", "ZgotmplZ", "onsubmit", "onclick"} {
		check := body
		if bad == "console." {
			check = strings.ReplaceAll(body, "console.js", "")
		}
		if i := strings.Index(check, bad); i >= 0 {
			b.t.Errorf("GET %s: leftover %q near %q", path, bad, check[max(0, i-80):min(len(check), i+80)])
		}
	}
	return body
}

func (b *browser) loginInstitution() {
	b.t.Helper()
	if to := b.submit("/pt/login", url.Values{"email": {"ana@example.test"}, "password": {"secret"}}); to != "/pt/dashboard" {
		b.t.Fatalf("login went to %s", to)
	}
}

func (b *browser) loginSuperadmin() {
	b.t.Helper()
	b.api.refuse("POST /login", http.StatusUnauthorized)
	if to := b.submit("/pt/login", url.Values{"email": {"root@example.test"}, "password": {"secret"}}); to != "/pt/institutions" {
		b.t.Fatalf("login went to %s", to)
	}
}

func TestPublicPagesAndRedirects(t *testing.T) {
	b := start(t)
	for _, locale := range locales {
		for _, path := range []string{"/login", "/register", "/forgot-password", "/reset-password?token=abc", "/verify-email?token=abc"} {
			b.page("/"+locale+path, `lang="`+locale+`"`)
		}
		res, _ := b.get("/" + locale)
		if res.Header.Get("Location") != "/"+locale+"/login" {
			t.Errorf("/%s went to %q", locale, res.Header.Get("Location"))
		}
		for _, path := range []string{"/dashboard", "/profile", "/institutions", "/audit-log", "/webhooks"} {
			res, _ = b.get("/" + locale + path)
			if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/"+locale+"/login" {
				t.Errorf("/%s%s without session: %d %q", locale, path, res.StatusCode, res.Header.Get("Location"))
			}
		}
	}
	res, _ := b.do(http.MethodGet, "/", map[string]string{"Accept-Language": "fr, pt-BR;q=0.8"}, "")
	if res.Header.Get("Location") != "/pt" {
		t.Errorf("/ went to %q", res.Header.Get("Location"))
	}
	if res, _ = b.get("/pt/nada"); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown page: %d", res.StatusCode)
	}
	for _, path := range []string{"/healthz", "/readyz", "/up", "/favicon.ico", "/assets/site.css", "/assets/console.js"} {
		if res, _ = b.get(path); res.StatusCode != http.StatusOK {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
	}
	body := b.page("/pt/login")
	for _, asset := range regexp.MustCompile(`(?:href|src)="(/assets/[^"]+)"`).FindAllStringSubmatch(body, -1) {
		if res, _ = b.get(asset[1]); res.StatusCode != http.StatusOK {
			t.Errorf("%s: %d", asset[1], res.StatusCode)
		}
	}
}

func TestInstitutionPages(t *testing.T) {
	b := start(t)
	b.loginInstitution()
	if res, _ := b.get("/pt/institutions"); res.StatusCode != http.StatusFound {
		t.Errorf("institution reached superadmin page: %d", res.StatusCode)
	}
	for _, locale := range locales {
		l := "/" + locale
		b.page(l+"/dashboard", "Banco &lt;Teste&gt;", "https://a.test/cb", "ASPSP, TPP", `value="cg-1" selected`, "Servidor Um")
		b.page(l+"/certificates", "abc123", `action="`+l+`/certificates/abc123/revoke"`, "data-confirm=")
		b.page(l+"/users", "bia@example.test", `action="`+l+`/users/u-1"`, `value="DELETE"`)
		b.page(l+"/authorisation-servers", "Servidor Um", `href="`+l+`/authorisation-servers/as-1"`)
		b.page(l+"/authorisation-servers/as-1", "<title>Servidor Um — ", "https://a.test/accounts", `action="`+l+`/api-resources/res-1"`,
			`action="`+l+`/discovery-endpoints/ep-1"`, `action="`+l+`/api-resources/res-1/discovery-endpoints"`)
		b.page(l+"/software-statements", "jti-7")
		b.page(l+"/domain-claims", "a.test", `action="`+l+`/domain-claims/3/revoke"`)
		b.page(l+"/authority-claims", "PSP", `value="7"`, `value="3"`)
		b.page(l+"/contacts", "caio@example.test", `action="`+l+`/contacts/c-1"`)
		b.page(l+"/webhooks", "https://a.test/hook", "certificate.issued")
		b.page(l+"/profile", "ana@example.test", `action="`+l+`/webauthn/credentials/cred-1"`, `data-begin="`+l+`/webauthn/register/begin"`)
	}
	if res, _ := b.get("/pt/authorisation-servers/other"); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown server: %d", res.StatusCode)
	}
}

// Every internal link and form target on every page must exist.
func TestInternalLinksResolve(t *testing.T) {
	b := start(t)
	b.loginSuperadmin()
	b.submit("/pt/institutions/org-1/enter", nil)
	pages := []string{"/pt/institutions", "/pt/conglomerates", "/pt/audit-log", "/pt/dashboard", "/pt/certificates", "/pt/authorisation-servers/as-1", "/pt/profile", "/pt/webhooks"}
	seen := map[string]bool{}
	for _, path := range pages {
		body := b.page(path)
		for _, m := range regexp.MustCompile(`href="(/(?:pt|en|es)[^"]*)"`).FindAllStringSubmatch(body, -1) {
			if seen[m[1]] {
				continue
			}
			seen[m[1]] = true
			if res, _ := b.get(strings.ReplaceAll(m[1], "&amp;", "&")); res.StatusCode == http.StatusNotFound {
				t.Errorf("%s links to missing %s", path, m[1])
			}
		}
	}
}

func TestSuperadmin(t *testing.T) {
	b := start(t)
	b.loginSuperadmin()
	for _, locale := range locales {
		l := "/" + locale
		b.page(l+"/institutions?page=2&q=banco", "Banco &lt;Teste&gt;", "page=1&amp;q=banco", "page=3&amp;q=banco")
		b.page(l+"/institutions/org-1", "https://a.test/jwks", "ASPSP, TPP")
		b.page(l+"/conglomerates", "Grupo Um", `action="`+l+`/conglomerates/cg-1"`)
		b.page(l+"/audit-log", "count: 2", "serial: abc")
	}
	if res, _ := b.get("/pt/dashboard"); res.StatusCode != http.StatusFound {
		t.Errorf("superadmin without institution reached dashboard: %d", res.StatusCode)
	}
	if to := b.submit("/pt/institutions/org-1/enter", nil); to != "/pt/dashboard" {
		t.Fatalf("enter went to %s", to)
	}
	b.page("/pt/dashboard", `action="/pt/leave-institution"`)
	b.submit("/pt/institutions/org-1/status", url.Values{"status": {"Active"}})
	sent := b.api.body(t, "PUT /admin/institutions/org-1")
	if sent["status"] != "Active" || sent["ispb"] != "12345678" || sent["city"] != "Recife" || sent["organisationName"] != "Banco <Teste>" {
		t.Errorf("status change lost data: %v", sent)
	}
	if _, ok := sent["conglomerateId"]; ok {
		t.Errorf("status change must not touch the conglomerate: %v", sent)
	}
	b.submit("/pt/leave-institution", nil)
	if res, _ := b.get("/pt/dashboard"); res.StatusCode != http.StatusFound {
		t.Errorf("still inside the institution after leaving: %d", res.StatusCode)
	}
}

func TestWhatIsSentToTheAPI(t *testing.T) {
	b := start(t)
	b.loginInstitution()
	b.submit("/pt/dashboard", url.Values{"_method": {"PUT"}, "organisationName": {" Novo "}, "jwksUri": {""},
		"redirectUris": {"https://a.test/1\r\n\r\nhttps://a.test/2"}, "roles": {"ASPSP, TPP,"}, "conglomerateId": {""}})
	sent := b.api.body(t, "PUT /admin/institutions/org-1")
	got, err := json.Marshal([]any{sent["organisationName"], sent["jwksUri"], sent["redirectUris"], sent["roles"], sent["conglomerateId"], sent["ispb"]})
	if err != nil {
		t.Fatal(err)
	}
	if want := `["Novo",null,["https://a.test/1","https://a.test/2"],["ASPSP","TPP"],"","12345678"]`; string(got) != want {
		t.Errorf("dashboard update sent %s, want %s", got, want)
	}

	b.submit("/pt/authority-claims", url.Values{"function": {"PSP"}, "domainClaimId": {"3"}, "softwareStatementId": {""}})
	sent = b.api.body(t, "POST /admin/institutions/org-1/authority-claims")
	if sent["domainClaimId"] != float64(3) || sent["softwareStatementId"] != nil {
		t.Errorf("authority claim sent %v", sent)
	}

	b.submit("/pt/authorisation-servers/as-1", url.Values{"_method": {"PUT"}, "customerFriendlyName": {"Um"}, "status": {"Inactive"}, "supportsDcr": {"1"}})
	sent = b.api.body(t, "PUT /admin/authorisation-servers/as-1")
	if sent["supportsDcr"] != true || sent["supportsCiba"] != false || sent["status"] != "Inactive" {
		t.Errorf("server update sent %v", sent)
	}

	b.submit("/pt/api-resources/res-1", url.Values{"_method": {"PUT"}, "apiFamilyType": {"accounts"}, "apiVersion": {"2.1.0"}, "certificationStatus": {""}, "status": {"Active"}})
	sent = b.api.body(t, "PUT /admin/api-resources/res-1")
	if sent["certificationStatus"] != "Certified" || sent["apiCertificationUri"] != "https://a.test/cert" || sent["certificationStartDate"] != "2026-01-01" {
		t.Errorf("resource update lost certification data: %v", sent)
	}

	b.submit("/pt/users/u-1", url.Values{"_method": {"DELETE"}})
	if !b.api.called("DELETE /admin/institutions/org-1/users/u-1 Bearer inst-token") {
		t.Errorf("user not deleted: %v", b.api.calls)
	}
	b.submit("/pt/webhooks", url.Values{"targetUrl": {"https://a.test/h"}, "eventTypes[]": {"certificate.issued", "certificate.revoked"}})
	if events, _ := b.api.body(t, "POST /admin/institutions/org-1/webhooks")["eventTypes"].([]any); len(events) != 2 {
		t.Errorf("webhook events %v", events)
	}
}

func TestSecretsAreShownOnceAndStayOutOfCookies(t *testing.T) {
	b := start(t)
	b.loginInstitution()
	for _, c := range []struct {
		path, page, secret string
		form               url.Values
	}{
		{"/pt/certificates/issue", "/pt/certificates", "KEY-PEM", url.Values{"purpose": {"signing"}}},
		{"/pt/software-statements/issue", "/pt/software-statements", "SIGNED-STATEMENT", nil},
		{"/pt/dashboard/service-credential", "/pt/dashboard", "SERVICE-CREDENTIAL", nil},
		{"/pt/webhooks", "/pt/webhooks", "HOOK-SECRET", url.Values{"targetUrl": {"https://a.test/h"}, "eventTypes[]": {"certificate.issued"}}},
	} {
		b.submit(c.path, c.form)
		u, err := url.Parse(b.base)
		if err != nil {
			t.Fatal(err)
		}
		for _, cookie := range b.client.Jar.Cookies(u) {
			if strings.Contains(cookie.Value, c.secret) || strings.Contains(cookie.Value, "inst-token") {
				t.Errorf("cookie %s leaks a secret", cookie.Name)
			}
		}
		b.page(c.page, c.secret)
		if body := b.page(c.page); strings.Contains(body, c.secret) {
			t.Errorf("%s: secret shown twice", c.page)
		}
	}
	b.submit("/pt/dashboard/activate", nil)
	b.page("/pt/dashboard", "sem resposta")
}

func TestErrorsAndExpiry(t *testing.T) {
	b := start(t)
	// Validation keeps what was typed, never the password, and does not call the API.
	to := b.submit("/pt/register", url.Values{"organisationName": {"Banco Novo"}, "adminEmail": {"x@example.test"}, "adminPassword": {"curta-123"}})
	if to != "/pt/register" {
		t.Fatalf("went to %s", to)
	}
	body := b.page("/pt/register", `value="Banco Novo"`, "pelo menos 12")
	if strings.Contains(body, "curta-123") || b.api.called("POST /register") {
		t.Error("password echoed or API called with invalid data")
	}
	b.api.refuse("POST /login", http.StatusUnauthorized)
	b.api.refuse("POST /superadmin/login", http.StatusUnauthorized)
	b.submit("/pt/login", url.Values{"email": {"x@example.test"}, "password": {"errada"}})
	b.page("/pt/login", "Recusado pela API", `value="x@example.test"`)

	b.api.refuse("POST /login", 0)
	b.loginInstitution()
	b.api.refuse("POST /admin/institutions/org-1/users", http.StatusConflict)
	b.submit("/pt/users", url.Values{"email": {"y@example.test"}, "password": {"uma-senha-bem-longa"}, "role": {"viewer"}})
	b.page("/pt/users", "Recusado pela API", `value="y@example.test"`)

	b.api.refuse("GET /admin/institutions/org-1/users", http.StatusUnauthorized)
	res, _ := b.get("/pt/users")
	if res.Header.Get("Location") != "/pt/login" {
		t.Fatalf("expired token: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ = b.get("/pt/dashboard"); res.StatusCode != http.StatusFound {
		t.Error("session survived an expired token")
	}
}

func TestCrossSiteAndRateLimit(t *testing.T) {
	b := start(t)
	res, _ := b.do(http.MethodPost, "/pt/login", map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "cross-site"}, "email=a%40b.co&password=x")
	if res.StatusCode != http.StatusForbidden || b.api.called("POST /login") {
		t.Errorf("cross-site post: %d", res.StatusCode)
	}
	b.api.refuse("POST /password-reset", http.StatusBadRequest)
	for range 25 {
		b.submit("/pt/forgot-password", url.Values{"email": {"a@example.test"}})
	}
	b.page("/pt/forgot-password", "Muitas tentativas")
}

func TestPasskeys(t *testing.T) {
	b := start(t)
	headers := map[string]string{"Content-Type": "application/json", "Sec-Fetch-Site": "same-origin"}
	res, body := b.do(http.MethodPost, "/pt/webauthn/login/begin", headers, `{"email":"ana@example.test"}`)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "ceremonyToken") {
		t.Fatalf("begin: %d %s", res.StatusCode, body)
	}
	res, body = b.do(http.MethodPost, "/pt/webauthn/login/finish?ceremonyToken=t&x=1", headers, `{"id":"abc"}`)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"/pt/dashboard"`) || strings.Contains(body, "inst-token") {
		t.Fatalf("finish: %d %s", res.StatusCode, body)
	}
	b.page("/pt/dashboard")
	b.api.refuse("POST /webauthn/login/begin", http.StatusNotFound)
	res, body = b.do(http.MethodPost, "/pt/webauthn/login/begin", headers, `{"email":"no@example.test"}`)
	if res.StatusCode != http.StatusNotFound || !strings.Contains(body, "Recusado pela API") {
		t.Errorf("refused begin: %d %s", res.StatusCode, body)
	}
}

func TestHoneypotStopsBots(t *testing.T) {
	b := start(t)
	res, _ := b.do(http.MethodPost, "/pt/register", map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		"organisationName=Bot&adminEmail=a%40b.co&adminPassword=uma-senha-bem-longa&website_url=spam")
	if res.StatusCode != http.StatusUnprocessableEntity || b.api.called("POST /register") {
		t.Errorf("honeypot: %d", res.StatusCode)
	}
	b.page("/pt/register", `name="website_url"`)
}

func TestLinkInOrganisationName(t *testing.T) {
	b := start(t)
	b.submit("/pt/register", url.Values{"organisationName": {"Ganhe https://x.test"}, "adminEmail": {"a@b.co"}, "adminPassword": {"uma-senha-bem-longa"}})
	if b.api.called("POST /register") {
		t.Error("link in name reached the API")
	}
}
