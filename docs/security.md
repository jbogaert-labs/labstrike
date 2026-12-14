# Security

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting
("Security" tab → "Report a vulnerability"). Mention the version (*About & updates*),
steps to reproduce and impact. Leave out real hostnames, IP addresses, tokens and customer
data. You get an acknowledgement within 7 days. Only the latest release receives fixes.

The app also serves `/.well-known/security.txt` (RFC 9116) without login. Set
`SECURITY_CONTACT` (an `https://` URL or `mailto:`) to point it to your own contact;
empty means the GitHub reporting page of `BRONCODE_URL`.

## Hardening checklist

- **Login**: create a local account with MFA before you expose the dashboard
  (`docker compose exec orchestrator python -m backend.lokale_accounts aanmaken <name>`).
  Authentik/OIDC is optional and comes on top; it never replaces the local login.
  Without any login the dashboard is locked (read-only), but it still shows your
  targets and findings: never put it on the internet in that state.
- **API docs**: `/docs`, `/redoc` and `/openapi.json` are off by default (`API_DOCS=false`).
- **Scope**: `SCOPE_ALLOWED_SUBNETS` and `SCOPE_NEVER_TOUCH` are enforced in code before
  every action; production targets are scan-only.
- **Secrets** live in files with mode 600 next to `config.env`, never in git or logs.
- **Reverse proxy**: TLS, HSTS and generic headers belong in your reverse proxy. The app
  itself sends CSP, `X-Frame-Options: DENY`, `nosniff` and `Referrer-Policy: same-origin`, and
  adds HSTS when `AUTH_COOKIE_SECURE=true`.
- **Docker socket**: the orchestrator mounts it to drive the attacker container. That
  equals root on the host, so run the stack on a dedicated machine.
