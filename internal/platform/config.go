// Package platform holds the small amount of HTTP plumbing the console needs
// (configuration, logging, middleware, sessions, rate limiting, templates),
// built only on the Go standard library.
package platform

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Env is the deployment environment.
type Env string

// Supported environments.
const (
	EnvDevelopment Env = "development"
	EnvStaging     Env = "staging"
	EnvProduction  Env = "production"
)

// ErrInvalidConfig marks a configuration value that cannot be used.
var ErrInvalidConfig = errors.New("invalid configuration")

// Config is the process configuration read from environment variables.
type Config struct {
	AppName         string
	Env             Env
	Host            string
	Port            int
	LogLevel        string
	ShutdownTimeout time.Duration
	// TrustedProxies are the reverse proxies allowed to set X-Forwarded-For.
	TrustedProxies []netip.Prefix
}

// IsProduction reports whether the console runs in production.
func (c Config) IsProduction() bool { return c.Env == EnvProduction }

// Addr is the listen address in host:port form.
func (c Config) Addr() string { return fmt.Sprintf("%s:%d", c.Host, c.Port) }

// Validate checks that the configuration is usable.
func (c Config) Validate() error {
	if strings.TrimSpace(c.AppName) == "" {
		return fmt.Errorf("platform.Config: app name is required: %w", ErrInvalidConfig)
	}
	switch c.Env {
	case EnvDevelopment, EnvStaging, EnvProduction:
	default:
		return fmt.Errorf("platform.Config: unknown env %q: %w", c.Env, ErrInvalidConfig)
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("platform.Config: invalid port %d: %w", c.Port, ErrInvalidConfig)
	}
	if c.ShutdownTimeout <= 0 {
		return fmt.Errorf("platform.Config: shutdown timeout must be positive: %w", ErrInvalidConfig)
	}
	return nil
}

// LoadConfig reads PREFIX_NAME, PREFIX_ENV, PREFIX_HOST, PREFIX_PORT,
// PREFIX_LOG_LEVEL, PREFIX_SHUTDOWN_TIMEOUT and PREFIX_TRUSTED_PROXIES and
// fails fast on invalid values.
func LoadConfig(prefix string) (Config, error) {
	return LoadConfigFrom(prefix, os.LookupEnv)
}

// LoadConfigFrom is LoadConfig with an explicit lookup function (for tests).
func LoadConfigFrom(prefix string, lookup func(string) (string, bool)) (Config, error) {
	get := func(key, fallback string) string {
		if prefix != "" {
			key = strings.TrimSuffix(prefix, "_") + "_" + key
		}
		if v, ok := lookup(key); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return fallback
	}
	cfg := Config{
		AppName:         get("NAME", "web-directory-go"),
		Env:             Env(strings.ToLower(get("ENV", string(EnvDevelopment)))),
		Host:            get("HOST", "127.0.0.1"),
		Port:            8080,
		LogLevel:        strings.ToLower(get("LOG_LEVEL", "info")),
		ShutdownTimeout: 15 * time.Second,
	}
	if raw := get("PORT", ""); raw != "" {
		p, err := strconv.Atoi(raw)
		if err != nil {
			return Config{}, fmt.Errorf("platform.LoadConfig: invalid PORT %q: %w", raw, ErrInvalidConfig)
		}
		cfg.Port = p
	}
	if raw := get("SHUTDOWN_TIMEOUT", ""); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return Config{}, fmt.Errorf("platform.LoadConfig: invalid SHUTDOWN_TIMEOUT %q: %w", raw, ErrInvalidConfig)
		}
		cfg.ShutdownTimeout = d
	}
	if raw := get("TRUSTED_PROXIES", ""); raw != "" {
		prefixes, err := ParseTrustedProxies(raw)
		if err != nil {
			return Config{}, fmt.Errorf("platform.LoadConfig: %w", err)
		}
		cfg.TrustedProxies = prefixes
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// ParseTrustedProxies parses a comma-separated list of IPs and CIDRs.
func ParseTrustedProxies(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for part := range strings.SplitSeq(raw, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", s, ErrInvalidConfig)
			}
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid IP %q: %w", s, ErrInvalidConfig)
		}
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}
