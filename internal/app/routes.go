package app

import (
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/inbox-ong/web-directory-go/internal/platform"

	"github.com/inbox-ong/web-directory-go/internal/directory"
)

func (s *server) routes(rt *http.ServeMux, locale string) {
	rt.HandleFunc("GET /"+locale, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/"+locale+"/login", http.StatusFound)
	})
	s.accountRoutes(rt, locale)
	s.institutionRoutes(rt, locale)
	s.superadminRoutes(rt, locale)
	s.webauthnRoutes(rt, locale)
}

// simple is a screen with a fixed title and no API data.
func (s *server) simple(page, title string) func(http.ResponseWriter, *request) error {
	return func(w http.ResponseWriter, q *request) error {
		s.render(w, q, http.StatusOK, page, title, nil)
		return nil
	}
}

func (s *server) accountRoutes(rt *http.ServeMux, locale string) {
	s.page(rt, locale, "/login", public, s.simple("login", "console.auth.login.title"))
	s.page(rt, locale, "/register", public, s.simple("register", "console.auth.register.title"))
	s.page(rt, locale, "/forgot-password", public, s.simple("forgot-password", "console.auth.forgot_password.title"))
	s.page(rt, locale, "/reset-password", public, s.simple("reset-password", "console.auth.reset_password.title"))
	s.page(rt, locale, "/verify-email", public, func(w http.ResponseWriter, q *request) error {
		success := false
		if token := q.r.URL.Query().Get("token"); token != "" {
			_, err := s.get(q, "/verify-email", url.Values{"token": {token}})
			success = err == nil
		}
		title := "console.auth.verify_email.fail_title"
		if success {
			title = "console.auth.verify_email.success_title"
		}
		s.render(w, q, http.StatusOK, "verify-email", title, map[string]any{"success": success})
		return nil
	})
	s.page(rt, locale, "/profile", signedIn, func(w http.ResponseWriter, q *request) error {
		profile, err := s.get(q, "/me", nil)
		if err != nil {
			return err
		}
		passkeys, err := s.get(q, "/admin/webauthn/credentials", nil)
		if err != nil {
			return err
		}
		s.render(w, q, http.StatusOK, "profile", "console.profile.title", map[string]any{"profile": object(profile), "passkeys": array(passkeys)})
		return nil
	})

	s.action(rt, locale, action{pattern: "POST /register", back: "/register", limited: true, rules: []rule{
		{name: "organisationName", required: true, max: 255},
		{name: "adminEmail", required: true, email: true},
		{name: "adminPassword", required: true, secret: true, min: 12},
	}, run: func(w http.ResponseWriter, q *request, values map[string]any) (outcome, error) {
		q.session = session{}
		result, err := s.change(q, http.MethodPost, "/register", values)
		if err != nil {
			return outcome{}, err
		}
		v := session{token: field(result, "sessionToken"), kind: "institution", organisation: field(result, "organisationId")}
		if err = s.signIn(w, q.r, v); err != nil {
			return outcome{}, err
		}
		return outcome{target: "/dashboard", status: "console.auth.register_success"}, nil
	}})

	// One sign-in for the whole console: institution first, superadmin only if those credentials are refused.
	s.action(rt, locale, action{pattern: "POST /login", back: "/login", limited: true, rules: []rule{
		{name: "email", required: true, email: true},
		{name: "password", required: true, secret: true},
	}, run: func(w http.ResponseWriter, q *request, values map[string]any) (outcome, error) {
		q.session = session{}
		result, err := s.change(q, http.MethodPost, "/login", values)
		if err == nil {
			v := session{token: field(result, "sessionToken"), kind: "institution"}
			q.session = v
			me, meErr := s.get(q, "/admin/me", nil)
			q.session = session{}
			if meErr != nil {
				return outcome{}, meErr
			}
			v.organisation = field(me, "OrganisationId")
			if err = s.signIn(w, q.r, v); err != nil {
				return outcome{}, err
			}
			return outcome{target: "/dashboard"}, nil
		}
		if !unauthorized(err) {
			return outcome{}, err
		}
		if result, err = s.change(q, http.MethodPost, "/superadmin/login", values); err != nil {
			return outcome{}, err
		}
		if err = s.signIn(w, q.r, session{token: field(result, "sessionToken"), kind: "superadmin"}); err != nil {
			return outcome{}, err
		}
		return outcome{target: "/institutions"}, nil
	}})

	s.action(rt, locale, action{pattern: "POST /logout", back: "/login", run: func(w http.ResponseWriter, q *request, _ map[string]any) (outcome, error) {
		if q.session.token != "" {
			endpoint := "/admin/logout"
			if q.session.kind == "superadmin" {
				endpoint = "/superadmin/logout"
			}
			// An orphan token expires by itself; signing out here must not depend on the API.
			if _, err := s.change(q, http.MethodPost, endpoint, nil); err != nil {
				s.logger.Warn("API logout failed", "error", err)
			}
		}
		s.signOut(w, q.r)
		return outcome{target: "/login"}, nil
	}})

	// The same answer whether or not the address exists.
	s.action(rt, locale, action{pattern: "POST /forgot-password", back: "/forgot-password", limited: true,
		rules: []rule{{name: "email", required: true, email: true}},
		run: func(_ http.ResponseWriter, q *request, values map[string]any) (outcome, error) {
			q.session = session{}
			if _, err := s.change(q, http.MethodPost, "/password-reset", values); err != nil {
				return outcome{}, err
			}
			return outcome{target: "/login", status: "console.auth.forgot_password.sent"}, nil
		}})

	s.action(rt, locale, action{pattern: "POST /reset-password", back: "/reset-password", limited: true, rules: []rule{
		{name: "token", required: true},
		{name: "password", required: true, secret: true, min: 12},
	}, run: func(_ http.ResponseWriter, q *request, values map[string]any) (outcome, error) {
		q.session = session{}
		payload := map[string]any{"token": values["token"], "newPassword": values["password"]}
		if _, err := s.change(q, http.MethodPost, "/password-reset/confirm", payload); err != nil {
			return outcome{}, err
		}
		return outcome{target: "/login", status: "console.auth.reset_password.success"}, nil
	}})

	// A wrong current password comes back as 401: the level is public so it does not end the session.
	s.action(rt, locale, action{pattern: "POST /profile/password", back: "/profile", limited: true, rules: []rule{
		{name: "current_password", required: true, secret: true},
		{name: "password", required: true, secret: true, min: 12},
	}, run: func(w http.ResponseWriter, q *request, values map[string]any) (outcome, error) {
		if !q.allowed(signedIn) {
			return outcome{target: "/login"}, nil
		}
		payload := map[string]any{"currentPassword": values["current_password"], "newPassword": values["password"]}
		if _, err := s.change(q, http.MethodPost, "/me/password", payload); err != nil {
			return outcome{}, err
		}
		s.signOut(w, q.r) // the API ends every session of the account
		return outcome{target: "/login", status: "console.profile.password_changed"}, nil
	}})
}

// profileFields are the registration data this console does not edit and must send back untouched: the API
// replaces the whole record.
var profileFields = map[string]string{
	"ispb": "Ispb", "legalEntityName": "LegalEntityName", "countryOfRegistration": "CountryOfRegistration",
	"companyRegister": "CompanyRegister", "registrationNumber": "RegistrationNumber", "registrationId": "RegistrationId",
	"registeredName": "RegisteredName", "addressLine1": "AddressLine1", "addressLine2": "AddressLine2", "city": "City",
	"postcode": "Postcode", "country": "Country", "parentOrganisationReference": "ParentOrganisationReference",
}

func preserved(current map[string]any) map[string]any {
	payload := map[string]any{}
	for key, source := range profileFields {
		payload[key] = current[source]
	}
	return payload
}

func split(value any, separator string) []string {
	out := []string{}
	s, _ := value.(string)
	for _, part := range strings.Split(s, separator) {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// lists renders a screen whose data are collections of the managed institution.
func (s *server) lists(page, title string, paths map[string]string) func(http.ResponseWriter, *request) error {
	return func(w http.ResponseWriter, q *request) error {
		data := map[string]any{}
		for name, pattern := range paths {
			value, err := s.get(q, strings.ReplaceAll(pattern, "{org}", q.org()), nil)
			if err != nil {
				return err
			}
			data[name] = array(value)
		}
		s.render(w, q, http.StatusOK, page, title, data)
		return nil
	}
}

// post registers an institution action that sends the validated values (or nothing) to one API path.
func (s *server) post(rt *http.ServeMux, locale, pattern, fallback, method, apiPath, status string, rules []rule, flags []string) {
	s.action(rt, locale, action{pattern: pattern, back: fallback, level: institution, rules: rules,
		run: func(_ http.ResponseWriter, q *request, values map[string]any) (outcome, error) {
			for _, name := range flags {
				values[name] = formBool(q.r.PostForm.Get(name))
			}
			path := strings.NewReplacer("{org}", q.org(), "{id}", q.id()).Replace(apiPath)
			var payload any
			if len(rules) > 0 || len(flags) > 0 {
				payload = values
			}
			if _, err := s.change(q, method, path, payload); err != nil {
				return outcome{}, err
			}
			return outcome{status: status}, nil
		}})
}

func formBool(value string) bool {
	switch value {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// once registers an action whose answer carries a secret shown a single time.
func (s *server) once(rt *http.ServeMux, locale, path, fallback, apiPath, key string, rules []rule, pick func(any) any) {
	s.action(rt, locale, action{pattern: "POST " + path, back: fallback, level: institution, rules: rules,
		run: func(_ http.ResponseWriter, q *request, values map[string]any) (outcome, error) {
			var payload any
			if len(rules) > 0 {
				payload = values
			}
			result, err := s.change(q, http.MethodPost, strings.ReplaceAll(apiPath, "{org}", q.org()), payload)
			if err != nil {
				return outcome{}, err
			}
			if pick != nil {
				result = pick(result)
			}
			return outcome{extra: map[string]any{key: result}}, nil
		}})
}

func (s *server) institutionRoutes(rt *http.ServeMux, locale string) {
	s.page(rt, locale, "/dashboard", institution, func(w http.ResponseWriter, q *request) error {
		current, err := s.get(q, "/admin/institutions/"+q.org(), nil)
		if err != nil {
			return err
		}
		servers, err := s.get(q, "/organisations/"+q.org()+"/authorisationservers", nil)
		if err != nil {
			return err
		}
		conglomerates, err := s.get(q, "/conglomerates", nil)
		if err != nil {
			return err
		}
		s.render(w, q, http.StatusOK, "dashboard", "console.dashboard.title",
			map[string]any{"institution": object(current), "authorisationServers": array(servers), "conglomerates": array(conglomerates)})
		return nil
	})

	s.action(rt, locale, action{pattern: "PUT /dashboard", back: "/dashboard", level: institution, rules: []rule{
		{name: "organisationName", required: true, max: 255},
		{name: "jwksUri", uri: true},
		{name: "redirectUris"},
		{name: "roles"},
		{name: "conglomerateId"},
	}, run: func(_ http.ResponseWriter, q *request, values map[string]any) (outcome, error) {
		current, err := s.get(q, "/admin/institutions/"+q.org(), nil)
		if err != nil {
			return outcome{}, err
		}
		payload := preserved(object(current))
		payload["organisationName"] = values["organisationName"]
		payload["jwksUri"] = values["jwksUri"]
		payload["redirectUris"] = split(values["redirectUris"], "\n")
		payload["roles"] = split(values["roles"], ",")
		conglomerate, _ := values["conglomerateId"].(string)
		payload["conglomerateId"] = conglomerate
		if _, err = s.change(q, http.MethodPut, "/admin/institutions/"+q.org(), payload); err != nil {
			return outcome{}, err
		}
		return outcome{status: "console.dashboard.updated"}, nil
	}})

	s.action(rt, locale, action{pattern: "POST /dashboard/authorisation-server", back: "/dashboard", level: institution, rules: []rule{
		{name: "customerFriendlyName", required: true, max: 255},
		{name: "dcrRegistrationUri", required: true, uri: true},
	}, run: func(_ http.ResponseWriter, q *request, values map[string]any) (outcome, error) {
		values["status"] = "Active"
		if _, err := s.change(q, http.MethodPost, "/admin/institutions/"+q.org()+"/authorisation-servers", values); err != nil {
			return outcome{}, err
		}
		return outcome{status: "console.dashboard.authorisation_server_added"}, nil
	}})

	// Activation always answers 200; success or failure is in the status field.
	s.action(rt, locale, action{pattern: "POST /dashboard/activate", back: "/dashboard", level: institution,
		run: func(_ http.ResponseWriter, q *request, _ map[string]any) (outcome, error) {
			result, err := s.change(q, http.MethodPost, "/admin/institutions/"+q.org()+"/activate", nil)
			if err != nil {
				return outcome{}, err
			}
			if field(result, "status") == "Active" {
				return outcome{status: "console.dashboard.activated"}, nil
			}
			return outcome{extra: map[string]any{"activation_results": list(result, "results")}}, nil
		}})

	s.once(rt, locale, "/dashboard/service-credential", "/dashboard", "/admin/institutions/{org}/service-credential",
		"issued_service_credential", nil, func(result any) any { return field(result, "credential") })

	s.page(rt, locale, "/certificates", institution, s.lists("certificates", "console.certificates.title", map[string]string{"certificates": "/organisations/{org}/certificates"}))
	purpose := rule{name: "purpose", required: true, oneOf: []string{"transport", "signing"}}
	s.once(rt, locale, "/certificates/issue", "/certificates", "/admin/institutions/{org}/certificates", "issued_certificate", []rule{purpose}, nil)
	s.post(rt, locale, "POST /certificates/upload", "/certificates", http.MethodPost, "/admin/institutions/{org}/certificates/upload",
		"console.certificates.uploaded", []rule{{name: "certPem", required: true}, purpose}, nil)
	s.post(rt, locale, "POST /certificates/{id}/revoke", "/certificates", http.MethodPost, "/admin/institutions/{org}/certificates/{id}/revoke",
		"console.certificates.revoked", nil, nil)

	s.page(rt, locale, "/users", institution, s.lists("users", "console.users.title", map[string]string{"users": "/admin/institutions/{org}/users"}))
	s.post(rt, locale, "POST /users", "/users", http.MethodPost, "/admin/institutions/{org}/users", "console.users.created", []rule{
		{name: "email", required: true, email: true},
		{name: "password", required: true, secret: true, min: 12},
		{name: "role", required: true, oneOf: []string{"admin", "viewer", "technical_primary", "technical_secondary"}},
	}, nil)
	s.post(rt, locale, "DELETE /users/{id}", "/users", http.MethodDelete, "/admin/institutions/{org}/users/{id}", "console.users.deleted", nil, nil)

	s.authorisationServerRoutes(rt, locale)

	s.page(rt, locale, "/software-statements", institution, s.lists("software-statements", "console.software_statements.title", map[string]string{"statements": "/organisations/{org}/softwarestatements"}))
	s.once(rt, locale, "/software-statements/issue", "/software-statements", "/admin/institutions/{org}/software-statements", "issued_statement", nil, nil)

	s.page(rt, locale, "/domain-claims", institution, s.lists("domain-claims", "console.domain_claims.title", map[string]string{"claims": "/admin/institutions/{org}/domain-claims"}))
	s.post(rt, locale, "POST /domain-claims", "/domain-claims", http.MethodPost, "/admin/institutions/{org}/domain-claims",
		"console.domain_claims.created", []rule{{name: "domain", required: true, max: 255}}, nil)
	s.post(rt, locale, "POST /domain-claims/{id}/revoke", "/domain-claims", http.MethodPost, "/admin/institutions/{org}/domain-claims/{id}/revoke",
		"console.domain_claims.revoked", nil, nil)

	s.page(rt, locale, "/authority-claims", institution, s.lists("authority-claims", "console.authority_claims.title", map[string]string{
		"claims":             "/admin/institutions/{org}/authority-claims",
		"domainClaims":       "/admin/institutions/{org}/domain-claims",
		"softwareStatements": "/organisations/{org}/softwarestatements",
	}))
	s.post(rt, locale, "POST /authority-claims", "/authority-claims", http.MethodPost, "/admin/institutions/{org}/authority-claims",
		"console.authority_claims.created", []rule{{name: "function", required: true, max: 255}, {name: "domainClaimId", digit: true}, {name: "softwareStatementId", digit: true}}, nil)
	s.post(rt, locale, "POST /authority-claims/{id}/revoke", "/authority-claims", http.MethodPost, "/admin/institutions/{org}/authority-claims/{id}/revoke",
		"console.authority_claims.revoked", nil, nil)

	s.page(rt, locale, "/contacts", institution, s.lists("contacts", "console.contacts.title", map[string]string{"contacts": "/admin/institutions/{org}/notification-contacts"}))
	s.post(rt, locale, "POST /contacts", "/contacts", http.MethodPost, "/admin/institutions/{org}/notification-contacts",
		"console.contacts.created", []rule{{name: "name", required: true, max: 255}, {name: "email", required: true, email: true}}, nil)
	s.post(rt, locale, "DELETE /contacts/{id}", "/contacts", http.MethodDelete, "/admin/institutions/{org}/notification-contacts/{id}",
		"console.contacts.deleted", nil, nil)

	s.webhookRoutes(rt, locale)
}

func (s *server) webhookRoutes(rt *http.ServeMux, locale string) {
	s.page(rt, locale, "/webhooks", institution, s.lists("webhooks", "console.webhooks.title", map[string]string{"webhooks": "/admin/institutions/{org}/webhooks"}))
	s.action(rt, locale, action{pattern: "POST /webhooks", back: "/webhooks", level: institution, rules: []rule{{name: "targetUrl", required: true, uri: true}},
		run: func(_ http.ResponseWriter, q *request, values map[string]any) (outcome, error) {
			events := q.r.PostForm["eventTypes[]"]
			valid := len(events) > 0
			for _, e := range events {
				known := false
				for _, option := range eventTypeList {
					known = known || option.Value == e
				}
				valid = valid && known
			}
			if !valid {
				return outcome{}, &invalid{field: "eventTypes", message: validationMessages[q.locale]["required"]}
			}
			values["eventTypes"] = events
			result, err := s.change(q, http.MethodPost, "/admin/institutions/"+q.org()+"/webhooks", values)
			if err != nil {
				return outcome{}, err
			}
			return outcome{extra: map[string]any{"created_webhook": result}}, nil
		}})
	s.post(rt, locale, "DELETE /webhooks/{id}", "/webhooks", http.MethodDelete, "/admin/institutions/{org}/webhooks/{id}", "console.webhooks.deleted", nil, nil)
}

func (s *server) authorisationServerRoutes(rt *http.ServeMux, locale string) {
	const list = "/authorisation-servers"
	s.page(rt, locale, list, institution, s.lists("authorisation-servers", "console.authorisation_servers.title", map[string]string{"servers": "/organisations/{org}/authorisationservers"}))
	s.page(rt, locale, list+"/{id}", institution, func(w http.ResponseWriter, q *request) error {
		servers, err := s.get(q, "/organisations/"+q.org()+"/authorisationservers", nil)
		if err != nil {
			return err
		}
		for _, candidate := range array(servers) {
			if field(candidate, "AuthorisationServerId") == q.r.PathValue("id") {
				s.render(w, q, http.StatusOK, "authorisation-server", field(candidate, "CustomerFriendlyName"), map[string]any{"server": object(candidate)})
				return nil
			}
		}
		s.fail(w, q, http.StatusNotFound)
		return nil
	})

	active := rule{name: "status", required: true, oneOf: []string{"Active", "Inactive"}}
	optional := func(name string) rule { return rule{name: name, uri: true} }
	s.post(rt, locale, "PUT "+list+"/{id}", list, http.MethodPut, "/admin/authorisation-servers/{id}", "console.authorisation_servers.updated", []rule{
		{name: "customerFriendlyName", required: true, max: 255},
		{name: "customerFriendlyDescription", max: 1000},
		optional("customerFriendlyLogoUri"), optional("developerPortalUri"), optional("termsOfServiceUri"), optional("issuer"),
		optional("openIdDiscoveryDocument"), optional("payloadSigningCertLocationUri"), optional("dcrRegistrationUri"),
		active,
	}, []string{"autoRegistrationSupported", "supportsRedirect", "supportsDcr", "supportsCiba"})
	s.action(rt, locale, action{pattern: "DELETE " + list + "/{id}", back: list, level: institution,
		run: func(_ http.ResponseWriter, q *request, _ map[string]any) (outcome, error) {
			if _, err := s.change(q, http.MethodDelete, "/admin/authorisation-servers/"+q.id(), nil); err != nil {
				return outcome{}, err
			}
			return outcome{target: list, status: "console.authorisation_servers.deleted"}, nil
		}})

	family := rule{name: "apiFamilyType", required: true, max: 255}
	version := rule{name: "apiVersion", required: true, max: 50}
	certification := rule{name: "certificationStatus", oneOf: certificationStatuses}
	s.post(rt, locale, "POST "+list+"/{id}/api-resources", list, http.MethodPost, "/admin/authorisation-servers/{id}/api-resources",
		"console.authorisation_servers.api_resource_added", []rule{family, version, certification}, []string{"familyComplete"})
	s.action(rt, locale, action{pattern: "PUT /api-resources/{id}", back: list, level: institution, rules: []rule{family, version, certification, active},
		run: func(_ http.ResponseWriter, q *request, values map[string]any) (outcome, error) {
			// The API replaces the whole record: send back the certification data this screen does not edit.
			current, err := s.apiResource(q, q.r.PathValue("id"))
			if err != nil {
				return outcome{}, err
			}
			values["familyComplete"] = formBool(q.r.PostForm.Get("familyComplete"))
			values["apiCertificationUri"] = current["ApiCertificationUri"]
			values["certificationStartDate"] = current["CertificationStartDate"]
			values["certificationExpirationDate"] = current["CertificationExpirationDate"]
			if values["certificationStatus"] == nil {
				values["certificationStatus"] = current["CertificationStatus"]
			}
			if _, err = s.change(q, http.MethodPut, "/admin/api-resources/"+q.id(), values); err != nil {
				return outcome{}, err
			}
			return outcome{status: "console.authorisation_servers.api_resource_updated"}, nil
		}})
	s.post(rt, locale, "DELETE /api-resources/{id}", list, http.MethodDelete, "/admin/api-resources/{id}",
		"console.authorisation_servers.api_resource_deleted", nil, nil)

	endpoint := []rule{{name: "apiEndpoint", required: true, uri: true}}
	s.post(rt, locale, "POST /api-resources/{id}/discovery-endpoints", list, http.MethodPost, "/admin/api-resources/{id}/discovery-endpoints",
		"console.authorisation_servers.endpoint_added", endpoint, nil)
	s.post(rt, locale, "PUT /discovery-endpoints/{id}", list, http.MethodPut, "/admin/discovery-endpoints/{id}",
		"console.authorisation_servers.endpoint_updated", endpoint, nil)
	s.post(rt, locale, "DELETE /discovery-endpoints/{id}", list, http.MethodDelete, "/admin/discovery-endpoints/{id}",
		"console.authorisation_servers.endpoint_deleted", nil, nil)
}

// apiResource finds a resource among the servers of the managed institution.
func (s *server) apiResource(q *request, id string) (map[string]any, error) {
	servers, err := s.get(q, "/organisations/"+q.org()+"/authorisationservers", nil)
	if err != nil {
		return nil, err
	}
	for _, candidate := range array(servers) {
		for _, resource := range list(candidate, "ApiResources") {
			if field(resource, "ApiResourceId") == id {
				return object(resource), nil
			}
		}
	}
	return nil, &directory.Error{Status: http.StatusNotFound, Detail: validationMessages[q.locale]["gone"]}
}

func (s *server) superadminRoutes(rt *http.ServeMux, locale string) {
	s.page(rt, locale, "/institutions", superadmin, func(w http.ResponseWriter, q *request) error {
		search := q.r.URL.Query().Get("q")
		query := url.Values{"page": {strconv.Itoa(number(q.r.URL.Query().Get("page")))}}
		if search != "" {
			query.Set("q", search)
		}
		result, err := s.get(q, "/admin/institutions", query)
		if err != nil {
			return err
		}
		total, page, perPage := atoi(field(result, "total"), 0), atoi(field(result, "page"), 1), atoi(field(result, "perPage"), 25)
		last := 1
		if perPage > 0 {
			last = (total + perPage - 1) / perPage
		}
		address := func(n int) string {
			values := url.Values{"page": {strconv.Itoa(n)}}
			if search != "" {
				values.Set("q", search)
			}
			return q.path("/institutions?" + values.Encode())
		}
		data := map[string]any{"institutions": list(result, "items"), "total": total, "page": page, "lastPage": last}
		if page > 1 {
			data["prevURL"] = address(page - 1)
		}
		if page < last {
			data["nextURL"] = address(page + 1)
		}
		s.render(w, q, http.StatusOK, "institutions", "console.superadmin.institutions.title", data)
		return nil
	})
	s.page(rt, locale, "/institutions/{id}", superadmin, func(w http.ResponseWriter, q *request) error {
		result, err := s.get(q, "/admin/institutions/"+q.id(), nil)
		if err != nil {
			if unauthorized(err) {
				return err
			}
			if message := apiMessage(err); message != "" {
				s.redirect(w, q, q.path("/institutions"), flash{error: message})
				return nil
			}
			return err
		}
		s.render(w, q, http.StatusOK, "institution", field(result, "OrganisationName"), map[string]any{"institution": object(result)})
		return nil
	})

	s.action(rt, locale, action{pattern: "POST /institutions/{id}/status", back: "/institutions", level: superadmin,
		rules: []rule{{name: "status", required: true, oneOf: []string{"Pending", "Active", "Inactive", "Withdrawn"}}},
		run: func(_ http.ResponseWriter, q *request, values map[string]any) (outcome, error) {
			result, err := s.get(q, "/admin/institutions/"+q.id(), nil)
			if err != nil {
				return outcome{}, err
			}
			current := object(result)
			payload := preserved(current)
			payload["organisationName"] = current["OrganisationName"]
			payload["status"] = values["status"]
			payload["jwksUri"] = current["JwksUri"]
			payload["redirectUris"] = append([]any{}, list(current, "RedirectUris")...)
			payload["roles"] = append([]any{}, list(current, "Roles")...)
			if _, err = s.change(q, http.MethodPut, "/admin/institutions/"+q.id(), payload); err != nil {
				return outcome{}, err
			}
			return outcome{status: "console.superadmin.institutions.status_updated"}, nil
		}})
	s.action(rt, locale, action{pattern: "DELETE /institutions/{id}", back: "/institutions", level: superadmin,
		run: func(_ http.ResponseWriter, q *request, _ map[string]any) (outcome, error) {
			if _, err := s.change(q, http.MethodDelete, "/admin/institutions/"+q.id(), nil); err != nil {
				return outcome{}, err
			}
			return outcome{target: "/institutions", status: "console.superadmin.institutions.deleted"}, nil
		}})

	// A superadmin "enters" an institution and uses its own screens.
	s.action(rt, locale, action{pattern: "POST /institutions/{id}/enter", back: "/institutions", level: superadmin,
		run: func(w http.ResponseWriter, q *request, _ map[string]any) (outcome, error) {
			v := q.session
			v.organisation = q.r.PathValue("id")
			return outcome{target: "/dashboard"}, s.signIn(w, q.r, v)
		}})
	s.action(rt, locale, action{pattern: "POST /leave-institution", back: "/institutions", level: superadmin,
		run: func(w http.ResponseWriter, q *request, _ map[string]any) (outcome, error) {
			v := q.session
			v.organisation = ""
			return outcome{target: "/institutions"}, s.signIn(w, q.r, v)
		}})

	s.page(rt, locale, "/conglomerates", superadmin, s.lists("conglomerates", "console.superadmin.conglomerates.title", map[string]string{"conglomerates": "/admin/conglomerates"}))
	name := []rule{{name: "name", required: true, max: 255}}
	conglomerate := func(pattern, method, status string, rules []rule) {
		s.action(rt, locale, action{pattern: pattern, back: "/conglomerates", level: superadmin, rules: rules,
			run: func(_ http.ResponseWriter, q *request, values map[string]any) (outcome, error) {
				path := "/admin/conglomerates"
				if q.r.PathValue("id") != "" {
					path += "/" + q.id()
				}
				var payload any
				if len(rules) > 0 {
					payload = values
				}
				if _, err := s.change(q, method, path, payload); err != nil {
					return outcome{}, err
				}
				return outcome{status: status}, nil
			}})
	}
	conglomerate("POST /conglomerates", http.MethodPost, "console.superadmin.conglomerates.created", name)
	conglomerate("PUT /conglomerates/{id}", http.MethodPut, "console.superadmin.conglomerates.updated", name)
	conglomerate("DELETE /conglomerates/{id}", http.MethodDelete, "console.superadmin.conglomerates.deleted", nil)

	s.page(rt, locale, "/audit-log", superadmin, func(w http.ResponseWriter, q *request) error {
		query := url.Values{}
		for _, key := range []string{"before", "institutionId", "actor", "action"} {
			if value := q.r.URL.Query().Get(key); value != "" {
				query.Set(key, value)
			}
		}
		result, err := s.get(q, "/admin/audit-log", query)
		if err != nil {
			return err
		}
		entries := array(result)
		data := map[string]any{"entries": entries}
		if len(entries) >= 50 {
			if next := field(entries[len(entries)-1], "id"); next != "" {
				query.Set("before", next)
				data["nextURL"] = q.path("/audit-log?" + query.Encode())
			}
		}
		s.render(w, q, http.StatusOK, "audit-log", "console.superadmin.audit_log.title", data)
		return nil
	})
}

// webauthnRoutes proxy the passkey ceremonies, which run in this page's JavaScript.
func (s *server) webauthnRoutes(rt *http.ServeMux, locale string) {
	// The API reads the browser's JSON exactly as produced, so it is forwarded without re-encoding.
	proxy := func(path string, level access, limited bool, apiPath string, status int, keys []string, done func(http.ResponseWriter, *request, any) (any, error)) {
		rt.HandleFunc("POST /"+locale+path, func(w http.ResponseWriter, r *http.Request) {
			q := s.request(r, locale)
			if !q.allowed(level) {
				writeError(w, http.StatusUnauthorized, translate(s.texts[locale], "console.session_expired"))
				return
			}
			if limited && !s.allow(r) {
				writeError(w, http.StatusTooManyRequests, tooMany[locale])
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				writeError(w, http.StatusRequestEntityTooLarge, http.StatusText(http.StatusRequestEntityTooLarge))
				return
			}
			if len(body) == 0 || string(body) == "{}" {
				body = nil
			}
			query := url.Values{}
			for _, key := range keys {
				if value := r.URL.Query().Get(key); value != "" {
					query.Set(key, value)
				}
			}
			result, err := s.send(r.Context(), q, http.MethodPost, apiPath, query, body)
			if err == nil && done != nil {
				result, err = done(w, q, result)
			}
			if err != nil {
				code := http.StatusBadGateway
				message := apiMessage(err)
				if message == "" {
					s.logger.Error("passkey request failed", "path", r.URL.Path, "error", err)
					message = unavailable[locale]
				} else {
					code = apiStatus(err)
				}
				writeError(w, code, message)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			if err := platform.WriteJSON(w, status, result); err != nil {
				s.logger.Warn("write failed", "error", err)
			}
		})
	}
	proxy("/webauthn/register/begin", signedIn, false, "/admin/webauthn/register/begin", http.StatusOK, nil, nil)
	proxy("/webauthn/register/finish", signedIn, false, "/admin/webauthn/register/finish", http.StatusCreated, []string{"ceremonyToken", "name"}, nil)
	proxy("/webauthn/login/begin", public, true, "/webauthn/login/begin", http.StatusOK, nil, nil)
	proxy("/webauthn/login/finish", public, true, "/webauthn/login/finish", http.StatusOK, []string{"ceremonyToken"},
		func(w http.ResponseWriter, q *request, result any) (any, error) {
			v := session{token: field(result, "sessionToken"), kind: field(result, "kind")}
			target := q.path("/institutions")
			if v.kind == "institution" {
				q.session = v
				me, err := s.get(q, "/admin/me", nil)
				if err != nil {
					return nil, err
				}
				v.organisation = field(me, "OrganisationId")
				target = q.path("/dashboard")
			}
			if err := s.signIn(w, q.r, v); err != nil {
				return nil, err
			}
			return map[string]string{"redirect": target}, nil
		})
	s.action(rt, locale, action{pattern: "DELETE /webauthn/credentials/{id}", back: "/profile", level: signedIn,
		run: func(_ http.ResponseWriter, q *request, _ map[string]any) (outcome, error) {
			if _, err := s.change(q, http.MethodDelete, "/admin/webauthn/credentials/"+q.id(), nil); err != nil {
				return outcome{}, err
			}
			return outcome{status: "console.profile.passkey_deleted"}, nil
		}})
}

func atoi(value string, fallback int) int {
	n, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return n
}
