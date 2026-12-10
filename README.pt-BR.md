# web-directory-go

[English](README.md) · **Português** · [Español](README.es.md)

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Console web do [directory-go](https://github.com/inbox-ong/directory-go), um
Diretório de Participantes de Open Finance/OpenX. Não tem banco próprio: cada
tela é uma chamada à API do directory-go, feita pelo servidor.

- Escrito em Go só com a biblioteca padrão (nenhum módulo de terceiros).
- Páginas renderizadas no servidor com `html/template`, Tailwind CSS (arquivo
  gerado vai no repositório) e um `console.js` pequeno, tudo embutido num
  único binário.
- Interface em português, inglês e espanhol (`/pt`, `/en`, `/es`).

## O que faz

- **Instituições**: auto-cadastro, verificação de e-mail, login, recuperação de
  senha, passkeys (WebAuthn), perfil, usuários (admin/viewer), certificados,
  software statements, authorisation servers e API resources, webhooks,
  contatos de notificação e validação funcional (ativação).
- **Superadmins**: instituições, conglomerados, domain e authority claims e o
  log de auditoria.

## Como funciona a sessão

O console é um backend-for-frontend: o token da API fica no servidor e o
navegador recebe só um cookie aleatório (`HttpOnly`, `SameSite=Lax`, `Secure`
em produção). As sessões ficam em memória (2 h sem uso, 24 h no máximo), então
**reiniciar ou publicar pede novo login a todos**. Segredos mostrados uma única
vez (chaves privadas, credenciais de serviço, segredos de webhook) também passam
só pela memória, nunca por cookie.

## Segurança

- Content-Security-Policy com nonce por requisição, `X-Frame-Options: DENY`,
  `nosniff`, `Referrer-Policy` e HSTS em produção.
- Formulários enviados de outro site são recusados (`http.CrossOriginProtection`).
- 20 tentativas por minuto por visitante em login, cadastro, recuperação de
  senha e passkeys. O IP do cliente só vem do `X-Forwarded-For` quando a conexão
  chega de um endereço listado em `APP_TRUSTED_PROXIES`.
- Corpo das requisições limitado a 64 KiB.

Para reportar uma vulnerabilidade, veja o [SECURITY.md](SECURITY.md).

## Configuração

Variáveis de ambiente (ver [.env.example](.env.example)):

| Variável | Padrão | Significado |
| --- | --- | --- |
| `DIRECTORY_API_URL` | `http://localhost:8090` | Endereço da API do directory-go |
| `APP_ENV` | `development` | `development`, `staging` ou `production` |
| `APP_HOST` / `APP_PORT` | `127.0.0.1` / `8080` | Endereço em que escuta |
| `APP_TRUSTED_PROXIES` | vazio | IPs/CIDRs dos proxies reversos (e faixas da CDN) |
| `APP_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `APP_SHUTDOWN_TIMEOUT` | `15s` | Limite do desligamento gracioso |

As passkeys exigem que a API tenha `DIRECTORY_WEBAUTHN_RP_ID` e
`DIRECTORY_WEBAUTHN_RP_ORIGIN` com o domínio e a origem deste console.

## Rodando localmente

Suba o directory-go (ele responde em `http://localhost:8090`) e depois:

```bash
cp .env.example .env
set -a; . ./.env; set +a
make run          # http://127.0.0.1:9262
```

Ou com Docker: `docker compose up --build`.

| Comando | O que faz |
| --- | --- |
| `make test` | `go test -race` |
| `make check` | gofmt, vet, testes, golangci-lint e govulncheck |
| `make build` | binário estático em `bin/server` |
| `make css` | gera de novo `web/static/assets/site.css` (precisa de Node) |

## Produção

`docker-compose.prod.yml` é um exemplo: lê o `.env`, publica a porta só em
`127.0.0.1` e roda o container somente leitura, sem capabilities. Coloque um
proxy reverso com TLS na frente e liste esse proxy (e a CDN, se houver) em
`APP_TRUSTED_PROXIES`. Verificação de saúde: `/healthz`, `/readyz`, `/up`.

## Contribuindo

Ver [CONTRIBUTING.md](CONTRIBUTING.md) (em inglês; issues e PRs em português são bem-vindos).

## Licença

[MIT](LICENSE).
