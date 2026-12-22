# Configuration

All settings are environment variables in `config/config.env`. Secrets are never put
there: only the path to a `600` file (keys ending in `_FILE`).

The full, generated reference (every key, default and explanation) is in
[`docs/configuratie.md`](https://github.com/jbogaert-labs/pentest/blob/main/docs/configuratie.md)
(Dutch, generated from the code).

| Key | Meaning |
|---|---|
| `APP_TAAL` | Default language (`en`, `nl`); every user can pick their own. |
| `SCOPE_ALLOWED_SUBNETS` | Only these subnets can ever be a target. |
| `SCOPE_HOST_ADDRESSES` | LAN addresses of the host the orchestrator runs on; never a target for any module. The dashboard warns while none is inside the scope. |
| `SCOPE_NEVER_TOUCH` | Never attack these IPs/CIDRs. |
| `AUTH_ENABLED` | `auto` (default), `true`, `false`. Local accounts always work. |
| `UPDATE_BEHEER` | `auto`, `zelf` (one-click update) or `clusterforge`. |
| `UPDATE_RELEASES_URL` | Where to look for new releases (GitHub Releases API). |
| `DOCS_URL`, `KOFFIE_URL` | Documentation and "Buy me a coffee" links (also settable in the UI). |
