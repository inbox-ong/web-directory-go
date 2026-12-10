package app

import (
	"errors"
	"net/http"

	"github.com/inbox-ong/web-directory-go/internal/platform"

	"github.com/inbox-ong/web-directory-go/internal/directory"
)

// invalid is a validation failure found while running an action.
type invalid struct{ field, message string }

func (e *invalid) Error() string { return e.field + ": " + e.message }

func unauthorized(err error) bool { return directory.Unauthorized(err) }

func apiMessage(err error) string {
	var apiErr *directory.Error
	if errors.As(err, &apiErr) {
		return apiErr.Message()
	}
	return ""
}

func apiStatus(err error) int {
	var apiErr *directory.Error
	if errors.As(err, &apiErr) {
		return apiErr.Status
	}
	return http.StatusBadGateway
}

func writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Cache-Control", "no-store")
	_ = platform.WriteJSON(w, status, map[string]string{"error": message}) // the connection is gone if this fails
}
