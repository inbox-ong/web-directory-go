package app

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/inbox-ong/web-directory-go/internal/platform"
)

// rule describes one accepted form field.
type rule struct {
	name              string
	oneOf             []string
	min, max          int
	required, secret  bool
	email, uri, digit bool
}

var validationMessages = map[string]map[string]string{
	"pt": {"required": "Preencha este campo.", "email": "Informe um e-mail válido.", "url": "Informe um endereço (URL) válido.", "min": "Use pelo menos %d caracteres.", "max": "Use no máximo %d caracteres.", "in": "Escolha uma das opções.", "integer": "Escolha uma das opções.", "gone": "Este item não existe mais."},
	"en": {"required": "This field is required.", "email": "Enter a valid e-mail address.", "url": "Enter a valid URL.", "min": "Use at least %d characters.", "max": "Use at most %d characters.", "in": "Choose one of the options.", "integer": "Choose one of the options.", "gone": "This item no longer exists."},
	"es": {"required": "Completa este campo.", "email": "Ingresa un correo válido.", "url": "Ingresa una URL válida.", "min": "Usa al menos %d caracteres.", "max": "Usa como máximo %d caracteres.", "in": "Elige una de las opciones.", "integer": "Elige una de las opciones.", "gone": "Este elemento ya no existe."},
}

// check validates the submitted form. Values are trimmed (except secrets) and empty optional ones become nil,
// matching what the previous console sent to the API.
func check(locale string, form url.Values, rules []rule) (map[string]any, map[string]string) {
	values, problems := map[string]any{}, map[string]string{}
	messages := validationMessages[locale]
	for _, r := range rules {
		value := form.Get(r.name)
		if !r.secret {
			value = strings.TrimSpace(value)
		}
		if value == "" {
			if r.required {
				problems[r.name] = messages["required"]
			} else if form.Has(r.name) {
				values[r.name] = nil
			}
			continue
		}
		length := utf8.RuneCountInString(value)
		switch {
		case r.min > 0 && length < r.min:
			problems[r.name] = fmt.Sprintf(messages["min"], r.min)
		case r.max > 0 && length > r.max:
			problems[r.name] = fmt.Sprintf(messages["max"], r.max)
		case r.email && !platform.ValidEmail(value):
			problems[r.name] = messages["email"]
		case r.uri && !webURL(value):
			problems[r.name] = messages["url"]
		case len(r.oneOf) > 0 && !slices.Contains(r.oneOf, value):
			problems[r.name] = messages["in"]
		case r.digit:
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				problems[r.name] = messages["integer"]
				continue
			}
			values[r.name] = n
			continue
		}
		values[r.name] = value
	}
	return values, problems
}

func webURL(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme != "" && u.Host != "" && !strings.ContainsAny(value, " \t\r\n")
}

// keep returns what can be shown again after a failure: everything but passwords and the method override.
func keep(form url.Values) url.Values {
	old := url.Values{}
	for key, values := range form {
		if !strings.Contains(strings.ToLower(key), "password") && key != "_method" {
			old[key] = values
		}
	}
	return old
}
