// Package web embeds the templates, translations and static files.
package web

import "embed"

// FS holds templates, lang and static.
//
//go:embed templates lang static
var FS embed.FS
