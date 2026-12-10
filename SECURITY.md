# Security policy

**English** · Português e español abaixo / abajo.

This console handles API tokens, passkeys and one-time secrets for a
Directory of Participants, so please treat any finding with care.

## Reporting a vulnerability

**Do not open a public issue.** Report privately through
[GitHub Security Advisories](https://github.com/inbox-ong/web-directory-go/security/advisories/new)
or by email to **code@open.dev.br**.

If possible, include the affected version or commit, steps to reproduce
and the impact (what an attacker could do).

## Scope

The console keeps API tokens and one-time secrets on the server. The following
are treated as vulnerabilities:

- Any way to read another visitor's session, API token or one-time secret.
- Bypassing the cross-site request protection or the Content-Security-Policy.
- Bypassing the per-visitor rate limit (for example by spoofing
  `X-Forwarded-For` from an untrusted address).
- Cross-site scripting or open redirects.

---

**Português:** não abra issue pública. Reporte em particular pelo
GitHub Security Advisories (link acima) ou pelo e-mail
**code@open.dev.br**, com versão, passos para reproduzir e impacto.

**Español:** no abra un issue público. Repórtelo en privado por GitHub
Security Advisories (enlace arriba) o al correo **code@open.dev.br**,
con versión, pasos para reproducir e impacto.
