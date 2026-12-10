package app

import (
	"slices"
	"strconv"
	"strings"
)

// preferred picks the first supported language by quality, falling back to English.
func preferred(header string) string {
	type choice struct {
		code string
		q    float64
	}
	var choices []choice
	for _, entry := range strings.Split(header, ",") {
		tag, params, _ := strings.Cut(strings.TrimSpace(entry), ";")
		q := 1.0
		if value, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			if parsed, err := strconv.ParseFloat(value, 64); err == nil {
				q = parsed
			}
		}
		if len(tag) >= 2 {
			choices = append(choices, choice{code: strings.ToLower(tag[:2]), q: q})
		}
	}
	slices.SortStableFunc(choices, func(a, b choice) int {
		switch {
		case a.q > b.q:
			return -1
		case a.q < b.q:
			return 1
		}
		return 0
	})
	for _, c := range choices {
		if slices.Contains(locales, c.code) {
			return c.code
		}
	}
	return "en"
}
