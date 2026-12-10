package platform

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"net/mail"
	"slices"
	"strings"
)

// Templates holds pages parsed together with shared files (the layout) and
// renders them into a buffer, so a template error never sends half a page.
type Templates struct {
	pages map[string]*template.Template
}

// NewTemplates parses each page file with the shared files. Every page must
// define a "layout" template, which is what Render executes.
func NewTemplates(fsys fs.FS, shared []string, pages map[string]string, funcs template.FuncMap) (*Templates, error) {
	t := &Templates{pages: make(map[string]*template.Template, len(pages))}
	for name, file := range pages {
		tmpl, err := template.New("layout").Funcs(funcs).ParseFS(fsys, append(slices.Clone(shared), file)...)
		if err != nil {
			return nil, fmt.Errorf("platform.NewTemplates: %s: %w", name, err)
		}
		t.pages[name] = tmpl
	}
	return t, nil
}

// Render writes page name with status. Errors are returned, never shown.
func (t *Templates) Render(w http.ResponseWriter, status int, name string, data any) error {
	tmpl, ok := t.pages[name]
	if !ok {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return fmt.Errorf("platform.Render: unknown page %q", name)
	}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "layout", data); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return fmt.Errorf("platform.Render: %s: %w", name, err)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, err := w.Write(buf.Bytes())
	return err
}

// VersionedURL returns "/"+file+"?v=<content hash>" so browsers refetch the
// file whenever it changes.
func VersionedURL(fsys fs.FS, file string) (string, error) {
	f, err := fsys.Open(file)
	if err != nil {
		return "", fmt.Errorf("platform.VersionedURL: %w", err)
	}
	defer func() { _ = f.Close() }() // read-only file
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("platform.VersionedURL: %w", err)
	}
	return "/" + file + "?v=" + hex.EncodeToString(h.Sum(nil))[:12], nil
}

// ValidEmail reports whether s is a single plain email address (no display
// name, no header injection, domain with a dot).
func ValidEmail(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 254 || strings.ContainsAny(s, "\r\n") {
		return false
	}
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address != s {
		return false
	}
	local, domain, _ := strings.Cut(s, "@")
	if local == "" || len(local) > 64 || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return false
	}
	dot := strings.LastIndexByte(domain, '.')
	return dot > 0 && len(domain)-dot-1 >= 2
}
