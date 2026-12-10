# web-directory-go

[English](README.md) · [Português](README.pt-BR.md) · **Español**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Consola web de [directory-go](https://github.com/inbox-ong/directory-go), un
Directorio de Participantes de Open Finance/OpenX. No tiene base de datos
propia: cada pantalla es una llamada a la API de directory-go, hecha por el
servidor.

- Escrita en Go solo con la biblioteca estándar (ningún módulo de terceros).
- Páginas renderizadas en el servidor con `html/template`, Tailwind CSS (el
  archivo generado está en el repositorio) y un `console.js` pequeño, todo
  embebido en un único binario.
- Interfaz en portugués, inglés y español (`/pt`, `/en`, `/es`).

## Qué hace

- **Instituciones**: autorregistro, verificación de correo, inicio de sesión,
  recuperación de contraseña, passkeys (WebAuthn), perfil, usuarios
  (admin/viewer), certificados, software statements, authorisation servers y
  API resources, webhooks, contactos de notificación y validación funcional
  (activación).
- **Superadministradores**: instituciones, conglomerados, domain y authority
  claims y el registro de auditoría.

## Cómo funciona la sesión

La consola es un backend-for-frontend: el token de la API queda en el servidor
y el navegador solo recibe una cookie aleatoria (`HttpOnly`, `SameSite=Lax`,
`Secure` en producción). Las sesiones viven en memoria (2 h sin uso, 24 h como
máximo), así que **reiniciar o publicar obliga a todos a iniciar sesión de
nuevo**. Los secretos que se muestran una sola vez (claves privadas,
credenciales de servicio, secretos de webhook) también pasan solo por memoria,
nunca por cookies.

## Seguridad

- Content-Security-Policy con nonce por solicitud, `X-Frame-Options: DENY`,
  `nosniff`, `Referrer-Policy` y HSTS en producción.
- Se rechazan formularios enviados desde otro sitio
  (`http.CrossOriginProtection`).
- 20 intentos por minuto por visitante en inicio de sesión, registro,
  recuperación de contraseña y passkeys. La IP del cliente solo se toma de
  `X-Forwarded-For` cuando la conexión llega desde una dirección listada en
  `APP_TRUSTED_PROXIES`.
- Cuerpo de las solicitudes limitado a 64 KiB.

Para reportar una vulnerabilidad, vea [SECURITY.md](SECURITY.md).

## Configuración

Variables de entorno (ver [.env.example](.env.example)):

| Variable | Valor por defecto | Significado |
| --- | --- | --- |
| `DIRECTORY_API_URL` | `http://localhost:8090` | Dirección de la API de directory-go |
| `APP_ENV` | `development` | `development`, `staging` o `production` |
| `APP_HOST` / `APP_PORT` | `127.0.0.1` / `8080` | Dirección de escucha |
| `APP_TRUSTED_PROXIES` | vacío | IPs/CIDRs de los proxies inversos (y rangos de la CDN) |
| `APP_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `APP_SHUTDOWN_TIMEOUT` | `15s` | Límite del apagado ordenado |

Las passkeys requieren que la API tenga `DIRECTORY_WEBAUTHN_RP_ID` y
`DIRECTORY_WEBAUTHN_RP_ORIGIN` con el dominio y el origen de esta consola.

## Ejecutar en local

Inicie directory-go (escucha en `http://localhost:8090`) y luego:

```bash
cp .env.example .env
set -a; . ./.env; set +a
make run          # http://127.0.0.1:9262
```

O con Docker: `docker compose up --build`.

| Comando | Qué hace |
| --- | --- |
| `make test` | `go test -race` |
| `make check` | gofmt, vet, pruebas, golangci-lint y govulncheck |
| `make build` | binario estático en `bin/server` |
| `make css` | regenera `web/static/assets/site.css` (requiere Node) |

## Producción

`docker-compose.prod.yml` es un ejemplo: lee `.env`, publica el puerto solo en
`127.0.0.1` y ejecuta el contenedor en solo lectura, sin capabilities. Ponga un
proxy inverso con TLS delante y liste ese proxy (y su CDN, si la hay) en
`APP_TRUSTED_PROXIES`. Chequeos de salud: `/healthz`, `/readyz`, `/up`.

## Contribuir

Vea [CONTRIBUTING.md](CONTRIBUTING.md) (en inglés; issues y PRs en español son bienvenidos).

## Licencia

[MIT](LICENSE).
