# Contributing to web-directory-go

Thanks for your interest. Issues and pull requests are welcome in English,
Portuguese or Spanish.

## Before a PR

```
make check   # gofmt, go vet, go test -race, golangci-lint, govulncheck
```

CI runs the same checks on every push and PR to `main`.

## Guidelines

- Standard library only. Adding a third-party module needs a good reason in
  the PR description.
- Every screen talks to the [directory-go](https://github.com/inbox-ong/directory-go)
  API from the server; API tokens and one-time secrets never reach the browser.
- Texts live in `web/lang/{pt,en,es}.json`; add every new key in all three.
- No inline scripts or event handlers (`onclick`, `onsubmit`): JavaScript goes
  in `web/static/assets/console.js`, which the Content-Security-Policy allows.
- The CSS in `web/static/assets/site.css` is generated: change `ui/app.css` or
  the templates and run `make css` (needs Node).

## Security issues

Do not open public issues for vulnerabilities; see [SECURITY.md](SECURITY.md).
