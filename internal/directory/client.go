// Package directory is the only point of contact with the directory-go API.
package directory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// maxResponse bounds how much of an API answer is read.
const maxResponse = 4 << 20

// Error is a non-2xx answer; Detail comes already translated by the API.
type Error struct {
	Code, Detail string
	Status       int
}

func (e *Error) Error() string { return fmt.Sprintf("directory API: HTTP %d %s", e.Status, e.Code) }

// Message is what can be shown to the person.
func (e *Error) Message() string {
	if e.Detail != "" {
		return e.Detail
	}
	return fmt.Sprintf("Directory API error (HTTP %d)", e.Status)
}

// Unauthorized reports whether err means the API no longer accepts the token (or the credentials).
func Unauthorized(err error) bool {
	var apiErr *Error
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusUnauthorized
}

// Client calls the API at Base.
type Client struct {
	http *http.Client
	base string
}

// New creates a client for the API at base.
func New(base string) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("directory.New: invalid API URL %q", base)
	}
	return &Client{base: strings.TrimRight(base, "/"), http: &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Call is one request to the API.
type Call struct {
	Method, Path, Token, Language string
	Query                         url.Values
	Body                          []byte
}

// Do performs the call and decodes the JSON answer; numbers keep their original text.
func (c *Client) Do(ctx context.Context, call Call) (any, error) {
	target := c.base + call.Path
	if len(call.Query) > 0 {
		target += "?" + call.Query.Encode()
	}
	var body io.Reader
	if call.Body != nil {
		body = bytes.NewReader(call.Body)
	}
	req, err := http.NewRequestWithContext(ctx, call.Method, target, body)
	if err != nil {
		return nil, fmt.Errorf("directory.Do: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", call.Language)
	if call.Body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if call.Token != "" {
		req.Header.Set("Authorization", "Bearer "+call.Token)
	}
	res, err := c.http.Do(req) //nolint:gosec // G704: the host is fixed by configuration; only escaped path segments vary
	if err != nil {
		return nil, fmt.Errorf("directory.Do: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponse))
	if err != nil {
		return nil, fmt.Errorf("directory.Do: %w", err)
	}
	var data any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	decodeErr := decoder.Decode(&data)
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		if decodeErr != nil && len(bytes.TrimSpace(raw)) > 0 {
			return nil, fmt.Errorf("directory.Do: invalid answer: %w", decodeErr)
		}
		return data, nil
	}
	apiErr := &Error{Status: res.StatusCode}
	var envelope struct {
		Errors []struct{ Code, Title, Detail string } `json:"errors"`
	}
	if json.Unmarshal(raw, &envelope) == nil && len(envelope.Errors) > 0 {
		apiErr.Code, apiErr.Detail = envelope.Errors[0].Code, envelope.Errors[0].Detail
		if apiErr.Detail == "" {
			apiErr.Detail = envelope.Errors[0].Title
		}
	}
	return nil, apiErr
}
