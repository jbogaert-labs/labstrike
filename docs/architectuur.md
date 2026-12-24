# Architecture and trust boundaries

This document describes how the orchestrator is built, which path data takes, where
secrets live and which gate stops what. It is meant for people reviewing the code, for a
client asking "how do you know nothing goes wrong", and for yourself in six months.

The file references (between backticks) are checked in CI
(`tests/test_architectuur_doc.py`). If a file disappears or moves, that test fails and you
know this document needs an update.

Dutch terms in backticks (`wegwerp`, `productie`, `bezig`, ...) are literal values from the
code and the database.

## 1. Components

Everything runs on the AI host as three containers from `docker-compose.yml`.

| Component | What | Network | Trust |
|---|---|---|---|
| `db` (PostgreSQL 16) | Targets, catalogue, runs, findings, engagements, action log | Only the compose network, no port exposed | Holds the last line of defence (triggers) |
| `orchestrator` (FastAPI) | Web UI, API, all gates, background threads | Port 8090 on the LAN (`WEB_PORT` in compose) | Decides whether something is allowed. Starts tools through `docker-proxy`, does not have the Docker socket |
| `attacker` (Kali) | Only executes the commands the orchestrator gives it | `network_mode: host`, `NET_RAW`/`NET_ADMIN` | Not trusted with decisions. Knows no secrets |

Outside the box:

| System | Direction | Purpose | Code |
|---|---|---|---|
| Proxmox | out | Create, roll back and clean up snapshots | `backend/proxmox.py` |
| ClusterForge | out | Read the inventory, report findings and runs back | `backend/clusterforge.py` |
| Ollama (same box) | out | Advice per finding (verdict + score) | `backend/ai.py` |
| Authentik | out + browser | OIDC login or forward auth | `backend/auth.py` |
| NVD / FIRST (EPSS) | out (HTTPS) | Enrich CVE data | `backend/cve.py` |
| ntfy | out | Notifications to the operator | `backend/ntfy.py` |
| Prometheus (optional) | in | `/metrics` with a bearer token | `backend/metrics.py` |

### Background threads in the orchestrator

Every thread is listed in `/health` (alive, dead or not started), so a stalled thread
stands out. That includes the report PDF thread (`backend/rapportjob.py`), which only
starts with the first PDF.

- Scheduler (`backend/scheduler.py`): autonomous cycle, only in the window :45 to :00.
- Watchdog (`backend/watchdog.py`): aborts runs that have been silent for too long.
- AI sweep (`backend/ai.py`): assesses open findings, with backoff and pause.
- ClusterForge sync (`backend/clusterforge.py`): fetches the inventory.
- CVE enrichment (`backend/cve.py`), risk reopening (`backend/risico.py`, which on the same
  hourly rhythm also warns when the active engagement is about to expire:
  `backend/opdrachtwacht.py`), cleanup of raw output (`backend/opruimen.py`), weekly
  overview (`backend/weekoverzicht.py`).

## 2. Data flow of one run

```
UI button / scheduler / retest
        |
        v
backend/runner.py  execute_run()
   1  scope gate ......... backend/scope.py + targets.in_scope
   1b engagement gate .... backend/engagements.py  check_run()
   1c target type gate ... only 'wegwerp' (disposable) may be attacked destructively
   1d permission gate .... pentest_allowed must be on
   1e rollback gate ...... no open failed rollback on the target (#263)
   2  snapshot gate ...... backend/proxmox.py  create_snapshot()
        |
        v  INSERT attack_runs (status 'bezig')  -> DB triggers check again
        |
        v
backend/engine.py  docker exec in the attacker container
        |
        v  raw output -> results/ (kept RESULTS_BEWAAR_DAGEN)
        |
backend/findings.py  parse + redact (type + path, never body or dump)
        |
        +--> findings table --> AI advice (backend/ai.py), CVE enrichment
        +--> report back to ClusterForge (backend/clusterforge.py)
        +--> rollback if ROLLBACK_POLICY and rollback_allowed
```

Read-only scans (nmap recon, http-enum) skip gates 1c, 1d and 2. They still have to pass
the scope gate and the engagement gate.

## 3. Who may do what: the gates

Every gate is fail-safe: on doubt, missing data or an error the run is **blocked** and the
reason is recorded in the run itself and in the action log.

| # | Gate | Stops | Where in the code | Safety net in the DB |
|---|---|---|---|---|
| 1 | Scope | IP outside `SCOPE_ALLOWED_SUBNETS`, on `SCOPE_NEVER_TOUCH`, public IP, target not `in_scope` | `backend/scope.py` | no |
| 1b | Engagement | No active engagement, outside the time or daily window, target does not belong to the engagement or falls outside its scope, more destructive than allowed | `backend/engagements.py` | `trg_runs_engagement` |
| 1c | Target type | A destructive run on anything that is not explicitly `wegwerp`. After the snapshot the target type, scope and permission are read from the DB again; if anything changed in the meantime, there is no attack and the snapshot is removed (`runner._poorten_na_snapshot`, #221) | `backend/runner.py` | `trg_snapshot_required` |
| 1d | Permission | A destructive run without `pentest_allowed` | `backend/runner.py` | `trg_snapshot_required` |
| 1e | Rollback | A destructive run on a target whose previous rollback failed (`targets.rollback_fout`), until someone clicks "Reviewed" on the target page. Also set when the watchdog aborts a destructive run before its rollback. Also re-read after the snapshot. The snapshot cleanup keeps the rollback point (`rollback_fout_snap`) until then (#263) | `backend/runner.py` | no (the scheduler skips such a target as well) |
| 2 | Snapshot | A destructive run without a successful Proxmox snapshot | `backend/runner.py` | `trg_snapshot_required` |
| A | Autonomous | The scheduler only runs destructive attacks when `SCHEDULER_INCLUDE_DESTRUCTIVE` is on **and** the target is disposable + `pentest_allowed` + in the disposable VLAN (10.0.250.0/24). Otherwise read-only at most. The window is computed in UTC; a nonsensical window setting keeps the window closed (`scheduler._venster`, #225) | `backend/scheduler.py` | through 1c to 2 |
| S | Lock | A second cycle while one is already running (double click, or a click during the autonomous cycle), and a second destructive run on the same target (retest button during a cycle). Refuse, do not wait (#266). The lock lives in PostgreSQL as well (`backend/clusterslot.py`), so it also holds for the command line and for a second node on the same database; after a database failover the cycle checks before every run that it still has it | `backend/scheduler.py`, `backend/runner.py`, `backend/clusterslot.py` | no |
| K | Kill switch | Every new cycle as long as `config/SCHEDULER_STOP` exists or STOP has been pressed in the UI | `backend/scheduler.py` | no |
| W | Web pentest | Web pentest module (your own web apps by URL): host not on `WEBPENTEST_ALLOWLIST` and not one of your own VIPs from `WEBPENTEST_LAN_VIPS`, a (resolved) address on the AI host or on `SCOPE_NEVER_TOUCH`, a DNS answer pointing to a foreign LAN address, a redirect outside the scope (not followed), no target confirmation per run (checkbox + retyping the host), heavy profile without extra confirmation, a second web pentest at the same time. STOP/kill switch stops a running run at the next request. Every HTTP hop goes through the gate again | `backend/webscope.py`, `backend/webpentest.py` | CHECK on `webpentest_runs` (heavy requires `zwaar_bevestigd`) |
| D | DB pentest | Database pentest module (your own PostgreSQL/MariaDB clusters): host not an IP, not a private address, not in `DBPENTEST_ALLOWLIST`, on the AI host or on `SCOPE_NEVER_TOUCH`; no target confirmation per run (checkbox + retyping the cluster name), heavy profile without extra confirmation, a second DB pentest at the same time, more than `DBPENTEST_MAX_VERBINDINGEN` connections. Every connection (TCP, TLS, HTTP, SQL) goes through the gate again; STOP/kill switch stops at the next connection. Never write requests or writing SQL (READ ONLY session) | `backend/dbscope.py`, `backend/dbpentest.py` | CHECK on `dbpentest_runs` (heavy requires `zwaar_bevestigd`) |
| I | Infra pentest | Infra modules (segmentation, Docker, SSH, Proxmox, Authentik, NPM): address not a private IP or not on the module's allowlist (empty by default), on the AI host or on `SCOPE_NEVER_TOUCH`; no target confirmation per run, heavy without extra confirmation, a second infra run at the same time, more than `INFRA_MAX_VERBINDINGEN` connections. Every connection goes through the gate again; STOP/kill switch stops at the next connection. Read-only requests only | `backend/infrakern.py` | CHECK on `infra_runs` (heavy requires `zwaar_bevestigd`) |
| C | Code scan | Code-scan module (own repositories and images): a repository that is not `https://github.com/<owner>/<name>` with an owner in `CODESCAN_EIGENAARS`, an image outside `CODESCAN_IMAGE_PREFIXEN`, a second code scan at the same time, an active kill switch. Every command is logged before it runs (strict), bounded by `timeout` and stopped by STOP/kill switch. Never connects to an own server; the GitHub token only travels in the exec environment; secret values and code snippets are not stored | `backend/codescan.py` | no (no server is touched) |

Why the triggers in `db/schema.sql` duplicate the code: a bug in the Python code or a
direct insert (for example by another tool writing to the same database) must never be
enough to start a destructive run on production. The database refuses by itself.

### What the AI can not do

The AI (Ollama) only receives redacted findings and only writes advice back
(`ai_oordeel`, `ai_score`, `ai_toelichting`). It does not choose targets, does not start
runs and does not touch any gate. If Ollama goes away, everything keeps working without
advice.

### What ClusterForge can do

The ClusterForge sync may add targets and update `doeltype`, `pentest_allowed` and
`rollback_allowed`, but fail-safe: only a node with `node_type = template-clone` becomes
`wegwerp`, everything else becomes `productie` with permission off. A new target never
becomes `in_scope` automatically. ClusterForge therefore cannot open the scope gate or the
engagement gate.

## 4. Who may do what: the web UI

The layers, from outside to inside (see the `add_middleware` order in `backend/main.py`):

1. `backend/webbeveiliging.py`: refuse cross-site POSTs (Origin/Referer), CSP
   `script-src 'self'`, `X-Frame-Options`, `nosniff`.
2. Session cookie (`HttpOnly`, `SameSite=Lax`, signed with `config/session_secret`).
   `Secure` follows `AUTH_COOKIE_SECURE`; empty = automatically on when `AUTH_REDIRECT_URL`
   starts with `https://`. An expired, revoked, forged or oddly filled session means
   logging in again, never a 500 (#245).
3. `backend/auth.py`: login through Authentik. `AUTH_ENABLED=auto` (default) means: without
   a complete Authentik configuration and without a local account the dashboard is locked:
   it serves only a set-up page (how to create the first account), `/health`, static
   files and STOP. No targets, findings, reports or logs are shown until someone can sign
   in. A visitor without a session is never treated as an administrator. Admin actions require a group from `AUTH_BEHEER_GROUPS`.
   Sessions can be revoked all at once (table `auth_status`).
   Besides Authentik there are **local accounts** (table `lokale_gebruikers`, managed with
   `backend/lokale_accounts.py` inside the container): password only as a scrypt hash, a
   mandatory TOTP secret per account, no default account. Design principle: SSO is an
   addition, local login with MFA always keeps working; linking to Authentik never
   happens automatically by name or email (#272).
   Signing in is possible at `/auth/lokaal` (open path): password and six-digit code
   together, every code works only once, after `LOKAAL_SLOT_POGINGEN` failures the account
   is locked for `LOKAAL_SLOT_MIN` minutes; a failure always gives the same message. The
   account's role (`beheer`/`lezen`, admin/read) determines whether changes are allowed,
   and disabling the account ends a running session within 2 s (#273). So does a new
   password or a new MFA secret: every local session carries the session version of its
   account, and those changes raise it.
   With at least one active local account there is always a way to log in: the dashboard
   is then never locked or closed (503) because of a missing Authentik configuration, and
   a browser that is not logged in lands on the choice page `/auth/aanmelden` (Authentik
   button if configured, plus the local form). Authentik being down gives a 502 with the
   local login as a way out. Without a local account everything stays as before (#274).
   An SSO login never creates or links a local account by itself: local and SSO are
   separate identities (actor `ui:lokaal:<naam>` versus `ui:<naam>`). Linking is only
   possible on "Who am I" from an Authentik session, with the password and a fresh MFA
   code of the local account; the link is stored on the Authentik `sub` (never on name or
   email) and grants no extra rights (#275).
   Extensions and API clients use an **API token per local account**
   (`Authorization: Bearer orl_...`, table `lokale_api_tokens`): only the sha256 is
   stored, the token gets the account's role, stops working when the account is disabled
   or the token is revoked, and only applies to that request (no cookie). A false token is
   always 401. Creating one in "Who am I" asks for password + MFA again; a token cannot
   create a token itself (#276).
   Logging out with a local account goes back to `/auth/aanmelden`, without Authentik's
   end-session or even contacting Authentik (#277).
   Administration and emergency access: `docs/runbook.md` §4a (#278).
4. `backend/actielog.py`: every request that changes something is recorded in
   `action_log`. The log page verifies the full hash chain every 10 minutes and only the
   new rows in between (#242). If any check finds a break (including
   `/logboek/verifieer`, the report or the archive), the page immediately forgets its
   cached state and shows the break on the next load (#257).

Open paths without login: `/auth/login`, `/auth/callback`, `/auth/logout`, `/health` and
`/metrics` (the latter asks for a bearer token itself and returns 404 without a token
file). `/health` and `/metrics` only return fixed keys, fixed words, numbers and the
version as one word of `[A-Za-z0-9._-]`; an error appears as an error type at most, never
with text, path or IP (#253).

## 5. Where secrets live

Secrets are **never** in git, in `config.env`, in the database or in logs. Each one lives in
its own mode 600 file in `config/` on the box, which is mounted read-only into the
orchestrator. The code only reads them when they are used.

| Secret | File (config key) |
|---|---|
| Proxmox API token | `PROXMOX_TOKEN_SECRET_FILE` |
| ClusterForge import key (`cfi_`) | `CLUSTERFORGE_TOKEN_FILE` |
| ClusterForge read token (`cfa_`) | `CLUSTERFORGE_INVENTORY_TOKEN_FILE` |
| Authentik client secret | `AUTH_OIDC_CLIENT_SECRET_FILE` |
| Session key | `AUTH_SESSION_SECRET_FILE` |
| ntfy token | `NTFY_TOKEN_FILE` (mode 600 file) or env `NTFY_TOKEN` (set by ClusterForge) |
| NVD API key | `NVD_API_KEY_FILE` |
| Metrics token | `METRICS_TOKEN_FILE` |
| GitHub read token for the code-scan module (Scorecard, private repositories) | `CODESCAN_GITHUB_TOKEN_FILE` (passed only in the environment of the one command that needs it, never in argv or the action log) |
| Key for the encrypted audit secrets (infra/db modules) | `GEHEIM_SLEUTEL_FILE` (32 bytes hex/base64; without a file: automatic key in `SLEUTEL_DIR`, or in `RESULTS_DIR/sleutel/` + a warning when that is empty). The HMAC key of the action log is derived from it |

Exception: the database password (`POSTGRES_PASSWORD`) lives in `config.env`, because the
official postgres image only reads it that way. `config.env` is not in git.

Extra lock: `backend/actielog.py` strips anything that looks like a token or password from
a log line before it lands in the append-only table, and `backend/findings.py` only keeps
type and path of web findings.

## 6. Trust boundaries in short

| Boundary | What may cross it | What guards it |
|---|---|---|
| LAN -> dashboard | HTTP requests | Login, roles, CSRF check, action log |
| Orchestrator -> attacker | A filled-in command from the catalogue | The gates beforehand; the attacker knows no secrets |
| Attacker -> target network | Scans and attacks | Scope + engagement + target type + permission + snapshot |
| Orchestrator -> Proxmox | Snapshot, rollback, snapshot delete | Only after gates 1 to 1d, so only for disposable targets with permission |
| ClusterForge -> orchestrator | Inventory and permissions | Fail-safe translation, never `in_scope` |
| Orchestrator -> Ollama | Redacted findings | The AI is advice only |
| Orchestrator -> internet | NVD/FIRST queries (CVE ids) | No target data, only CVE numbers |

### Input from outside and where it is checked

Whatever comes from the URL, a form, an upload, the database or another system is checked
before it ends up in a path, an SQL query or a command. Values from the database are
listed too: they once came in from outside (ClusterForge sync, a form, an earlier
ClusterForge answer).

| Input | From where | Goes to | Check (file) |
|---|---|---|---|
| DB pentest target + audit account | form on `/dbpentest` | TCP/TLS/HTTP connections and SQL audit session of the database pentest module | `dbscope.controleer_hosts`: IPs only (no DNS), private, allowlist, never the AI host; name/user/database with a strict regex (`dbpentest.bewaar_doel`). The password goes straight to a mode 600 file under `RESULTS_DIR/dbpentest/geheimen/`, never into the DB, logs or page (only the last 4 characters). Queries are fixed texts without input; hashes, `wsrep_sst_auth` and `archive_command` text are never stored |
| Infra target + secret | form on `/infra/{module}` | connections of the infra modules | `infrakern.controleer_ip` (IPs only, private, allowlist per module, never the AI host) through the module's `valideer`; again at every start. Secret straight to a mode 600 file under `RESULTS_DIR/infra/geheimen/`. An external segmentation result is only accepted for hosts and ports from the plan (`infra_segmentatie.verwerk_extern`) |
| Web pentest URL | form on `/webpentest` | HTTP requests of the web pentest module | `webscope.controleer_url`: http/https only, no user name in the URL, strict host name, allowlist/LAN VIP and every resolved address checked. Responses are only inspected in memory (max 64 KB); only type + path are stored, never content or cookie values (`backend/webpentest.py`) |
| Target IP | form, ClusterForge inventory, CSV import | attack command | IP format + scope networks (`backend/scope.py`), the template only knows `{ip}` (`tests/test_catalogus.py`). IPv4-in-IPv6 (`::ffff:…`) counts as the IPv4 address; a broken never-touch rule blocks everything (#187) |
| Proxmox node, vm_id, snapshot name | DB (ClusterForge sync, target page), URL at `/proxmox/test` | Proxmox API path | `_controleer_pad` in `backend/proxmox.py` (#125) |
| ClusterForge run id | earlier ClusterForge answer, stored in the DB | ClusterForge run status URL | fixed format in `backend/clusterforge.py` (#128) |
| Path of raw output | DB (`attack_runs.raw_output_path`) | file read for the run page | only `.log`/`.xml` directly in `RESULTS_DIR` (`backend/main.py`, #119) |
| Authorisation document | upload | disk under `RESULTS_DIR/opdrachten/` | extension + content (magic bytes), fixed file name, mode 600 (`backend/engagements.py`) |
| `terug` parameter | form | redirect | only `/targets/<number>`, never another site (`backend/main.py`) |
| Filters (status, target, page, limit) | URL | SQL | fixed list or number, always as a parameter, never in the SQL text |
| Tool output (nmap, nikto, sqlmap) | attacker | finding, report | redaction: only type + path, never body or password (`backend/findings.py`, `tests/test_redactie.py`) |
| Host IP in the tool output | the target (XML, `Target IP:`, redirect, link) | finding under a target | never used for nikto/sqlmap: the target's IP is used (#152); a finding for another IP is not stored under the target (`runner._enkel_doel`, #154) |
| Text that a tool calls "confirmed" | the target (answers to sqlmap/nikto) | severity of a finding | only sqlmap's own summary, no suspicion that sqlmap rejected; nikto references are not a path (#155). Every rule is tested against real output (`docs/detectieregels.md`) |
| Title, host name, service, evidence | the target (banners, paths), ClusterForge, CSV import | HTML (dashboard, report), CSV, ntfy | Jinja autoescape without `\|safe` (`tests/test_xss_scaninhoud.py`, #157); CSV cells never as a formula (`export._cel`, #158); ntfy only severity/title/port and the engagement number (#159) |
| Finding (title, evidence) | the target, through the tool output | prompt for Ollama | fenced block, markers in the text neutralised (`ai._onvertrouwd`, #163); the answer must be a JSON object, odd numbers become empty (`ai._normaliseer`, #164). The AI stays advice only |
| nmap XML | the target, through the attacker | parser | no DOCTYPE or ENTITY: no entity bomb or external file (`findings.veilig_xml`, #174) |
| Text in the container log | every log line, also from libraries | `docker logs` | redaction filter on the stdout handler (`logging_setup.RedactieFilter`, #165) |
| Proxmox error message | Proxmox or a proxy in front of it (can echo the `Authorization` header) | `/proxmox/test`, Proxmox status on the dashboard, reason of a blocked run | the `ProxmoxError` already redacts its text when it is created; the list of own secrets re-reads a token file as soon as it changes, so also after a rotation without a restart (#264) |
| Request body (upload, form) | LAN | memory, disk | at most `WEB_MAX_BODY_BYTES`, otherwise 413 before the route (`backend/webbeveiliging.py`, #181) |
| File name of a download | engagement name (form) | `Content-Disposition` header | ASCII name plus escaped Unicode name, no `"`, line break or `/` (`webbeveiliging.bijlage`, #177) |
| Proxmox answer (task id, JSON) | Proxmox or a proxy in front of it | next API path, rollback step | task id must be `UPID:` + safe characters (#185); not a JSON object = Proxmox error, no crash (`proxmox._data`, #186) |
| Snapshot list during cleanup | Proxmox | snapshot delete | only a name with our prefix (an empty or too generic `SNAPSHOT_PREFIX` = clean up nothing); a snaptime that is not a finite, positive number = protected; at least 1 hour old (`cleanup._snaptime`, #232) |
| ClusterForge run status | ClusterForge | target page, retest | must be an object (#191); a status with a negation (`unfixed`, `not_patched`) never counts as fixed (`clusterforge._status_gefixt`, #191) |
| Text in the client report and in ntfy | the target, forms | HTML/PDF for the client, notifications | autoescape plus no control characters, ANSI colour codes or bidi overrides (`stuurtekens.zonder_stuurtekens`, #192, #199). ntfy title and text are truncated on bytes, never in the middle of a character (`ntfy._knip_bytes`, #220) |
| Target id in the URL | URL (`/targets/<id>/…`) | DB, action log | unknown, 0, negative or too large = 404 or a message, no phantom log line (`main._doel_bestaat`, #196) |
| CSV import of targets | upload | DB | BOM, `;` or `,`, duplicate IPs, empty lines and NUL characters; maximum number of lines (#198) |
| Login callback | Authentik through the browser (`state`, `code`, `error`) | session | missing, duplicated or too long = refuse without a raw error (`backend/auth.py`, #203) |
| Log filter | URL | SQL | unknown action, date, page and limit are bounded (#204) |
| Names in the archive zip | engagement name (form) | file names in the zip | fixed names, no `../` or server path (#201) |
| Branding (colour, label, author, logo) | form, upload | report CSS, HTML/PDF, disk | colour only `#rrggbb`; label and engagement name safely inside a CSS string (`huisstijl.css_tekst`, #207); logo only PNG/JPEG by magic bytes, mode 600; a replaced logo is deleted (`huisstijl.ruim_oude_logos`, #226) |
| CVSS and EPSS | NVD and FIRST (internet) | score, report, export | only a finite number within range, otherwise empty (`cve._getal_in`, #211); JSON export never with `NaN` (`jsonveilig.dumps`, #218) |
| Details in the action log | every action (also odd types, NUL, recursion) | `action_log` | always a writable text, never an exception that blocks a strict action (`actielog._details_tekst`, #219) |
| Labels on `/metrics` | DB, version, thread names | Prometheus scrape | one line, `\` and `"` escaped (`metrics._esc`, #223); a broken DB part does not break the scrape |
| Regular expressions on untrusted text | tool output, forms | redaction, parsers | linear in the length of the input, tested with 40,000 characters (`tests/test_regex_lineair.py`, #219) |

Every dashboard response carries the security headers, even an unexpected 500 (#178).
When the database is gone, `/health` returns a 503 within `DB_CONNECT_TIMEOUT` seconds
with only the kind of error, never a DSN or password (#214).

Concurrency: two runs that write the same finding produce one (lock per finding); an older
run does not overwrite the severity or evidence of a newer one, and a retest does not mark
anything as resolved if a newer run or a person saw something different in the meantime
(#222). Deduplication never hides an open finding under a closed main finding (#209). The
watchdog ignores timestamps in the future instead of never firing (#210). An expired risk
acceptance only reopens together with its audit line (one transaction), and never if a
person changed the status in the meantime (#237). A failure in the ntfy notification never
breaks a retest or cycle (#189).

Client data that leaves the box is recorded in the action log, even for a GET (which the
middleware does not log): viewing or downloading the report, the findings export, the
archive, the authorisation document and the export of the log itself.

Tool output is **untrusted input**: the target decides what it contains. An error while
processing it (parsing, storing, retest comparison) never breaks the run before the
rollback of the disposable target, and never leads to "resolved" based on an incomplete
list (`runner.execute_run`, #153).

### Known residual risks

- Whoever takes over the orchestrator can run commands in the tool containers through
  `docker-proxy`, also outside the gates. The proxy (`backend/dockerproxy.py`) refuses other
  containers, new containers and privileged commands, so this does not give root on the host.
- The attacker runs with `network_mode: host` and can therefore reach everything the box
  can reach. Only the gates in the orchestrator keep it within scope.
- `AUTH_ENABLED=false` disables the login completely. Only use it as an emergency valve.
