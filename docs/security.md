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
  Without any login the dashboard is locked: it shows only a set-up page and the STOP
  button, no targets, findings, reports or logs.
- **API docs**: `/docs`, `/redoc` and `/openapi.json` are off by default (`API_DOCS=false`).
- **Scope**: `SCOPE_ALLOWED_SUBNETS` and `SCOPE_NEVER_TOUCH` are enforced in code before
  every action; production targets are scan-only.
- **Secrets** live in files with mode 600 next to `config.env`, never in git or logs. The keys
  the app makes itself (vault and session) are kept apart from the results: `keys/` in the
  source stack (`KEY_DIR` in `.env`), a separate volume in the plugin, `.env` in the one-line
  install. Do not store them in the same backup as the data, see [Backup](backup.md).
- **Action log**: every new line gets an HMAC with a key outside the database, on top of the
  hash chain. Contact details from engagement forms are kept next to the log and can be erased
  on the *Action log* page. User names and client addresses are part of the log itself.
- **Limits**: every container has a maximum of memory, processes and open files. The values
  are in `.env.example` (source stack) and can be changed in `.env`.
- **Reverse proxy**: TLS, HSTS and generic headers belong in your reverse proxy. The app
  itself sends CSP, `X-Frame-Options: DENY`, `nosniff` and `Referrer-Policy: same-origin`, and
  adds HSTS when `AUTH_COOKIE_SECURE=true`.
- **Docker socket**: the one-line install and the plugin do not use it. In the source stack
  only the small `docker-proxy` container mounts it. It lets the app run commands in its own
  tool containers and refuses everything else: other containers, starting or creating
  containers, and privileged commands. The attacker container still uses the network of the
  host, so run the source stack on a dedicated machine. Do you only need the read-only
  modules? Then use the [one-line install](install.md).
