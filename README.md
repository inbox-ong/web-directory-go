# web-directory-go

**English** · [Português](README.pt-BR.md) · [Español](README.es.md)

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Web console for [directory-go](https://github.com/inbox-ong/directory-go), an
Open Finance/OpenX Directory of Participants. It has no database of its own:
every screen is a call to the directory-go API, made by the server.

- Written in Go with the standard library only (no third-party modules).
- Server-rendered `html/template` pages, Tailwind CSS (generated file
  committed), a small `console.js`, all embedded in a single binary.
- Interface in Portuguese, English and Spanish (`/pt`, `/en`, `/es`).

## What it does

- **Institutions**: self-registration, email verification, sign-in, password
  reset, passkeys (WebAuthn), profile, users (admin/viewer), certificates,
  software statements, authorisation servers and API resources, webhooks,
  notification contacts, and functional validation (activation).
- **Superadmins**: institutions, conglomerates, domain and authority claims,
  and the audit log.

## How sessions work

The console is a backend-for-frontend: the API token stays on the server and
the browser only gets a random cookie (`HttpOnly`, `SameSite=Lax`, `Secure` in
production). Sessions live in memory (2 h idle, 24 h maximum), so **restarting
or redeploying signs everyone out**. Secrets shown only once (private keys,
service credentials, webhook secrets) also pass through memory only, never
through cookies.

## Security

- Content-Security-Policy with a per-request nonce, `X-Frame-Options: DENY`,
  `nosniff`, `Referrer-Policy`, HSTS in production.
- Cross-site form posts are rejected (`http.CrossOriginProtection`).
- 20 attempts per minute per visitor on sign-in, registration, password reset
  and passkey endpoints. The client IP comes from `X-Forwarded-For` only when
  the peer is listed in `APP_TRUSTED_PROXIES`.
- Request bodies are limited to 64 KiB.

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Configuration

Environment variables (see [.env.example](.env.example)):

| Variable | Default | Meaning |
| --- | --- | --- |
| `DIRECTORY_API_URL` | `http://localhost:8090` | Base URL of the directory-go API |
| `APP_ENV` | `development` | `development`, `staging` or `production` |
| `APP_HOST` / `APP_PORT` | `127.0.0.1` / `8080` | Listen address |
| `APP_TRUSTED_PROXIES` | empty | IPs/CIDRs of reverse proxies (and CDN ranges) |
| `APP_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `APP_SHUTDOWN_TIMEOUT` | `15s` | Graceful shutdown limit |

Passkeys need the API's `DIRECTORY_WEBAUTHN_RP_ID` and
`DIRECTORY_WEBAUTHN_RP_ORIGIN` set to this console's domain and origin.

## Running locally

Start directory-go (it listens on `http://localhost:8090`), then:

```bash
cp .env.example .env
set -a; . ./.env; set +a
make run          # http://127.0.0.1:9262
```

Or with Docker: `docker compose up --build`.

| Command | What it does |
| --- | --- |
| `make test` | `go test -race` |
| `make check` | gofmt, vet, tests, golangci-lint and govulncheck |
| `make build` | static binary in `bin/server` |
| `make css` | regenerates `web/static/assets/site.css` (needs Node) |

## Production

`docker-compose.prod.yml` is an example: it reads `.env`, publishes the port on
`127.0.0.1` only and runs the container read-only, without capabilities. Put a
reverse proxy with TLS in front of it and list that proxy (and your CDN, if
any) in `APP_TRUSTED_PROXIES`. Health checks: `/healthz`, `/readyz`, `/up`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE).
