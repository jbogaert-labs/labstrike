<!--
WHAT:  Operations runbook for the pentest orchestrator: what to do when something goes
       wrong, and how to carry out the recurring admin tasks.
WHY:   during an incident at 23:00 you want one page with the steps in the right order,
       not knowledge spread over pull requests and notes.
RULES: deploying (git pull + rebuild) is done by the deploy timer (deploy/README.md), not by
       this runbook. The commands here are operations (stop, restart, back up) and run on
       the host in the stack directory. Secrets never go into a command, a chat or a log:
       only into files with mode 600.
-->
# Operations runbook

All paths are relative to the stack directory on the host that runs the orchestrator (in
the examples: `/root/orchestrator-stack` on the AI host, CT 100, `10.0.0.5`). The dashboard
listens on `:8090`. The AI host itself is **never** a target.

Messages are quoted as the English interface shows them. Container log lines are written
in Dutch by the code; where you need to search the log, the exact text is given in a code
block.

| Situation | Go to |
|---|---|
| Everything has to stop now | [1. Emergency stop](#1-emergency-stop) |
| Something is broken after a run | [2. Incident after an attack](#2-incident-after-an-attack) |
| A run stays on "running" | [3. Hanging run](#3-hanging-run) |
| Nobody can sign in to the dashboard any more | [4. Sign-in broken or locked out](#4-sign-in-broken-or-locked-out) |
| A token or password leaked or has to be replaced | [5. Rotating secrets](#5-rotating-secrets) |
| `/logboek/verifieer` reports a break | [6. Action log chain broken](#6-action-log-chain-broken) |
| Make or restore a backup | [7. Database backup](#7-database-backup) |
| AI verdicts stop coming in | [8. AI sweep paused](#8-ai-sweep-paused) |
| Start or close a customer engagement | [9. Engagement from start to finish](#9-engagement-from-start-to-finish) |
| Is the host running at all? (monitoring) | [10. Health check](#10-health-check) |
| Add a new attack or scan to the catalogue | [11. Adding a new exploit](#11-adding-a-new-exploit) |
| Every target shows "no runs" with "bad line in SCOPE_NEVER_TOUCH" | [12. Scope gate blocks everything](#12-scope-gate-blocks-everything) |
| The PDF report does not arrive, or the waiting page shows "Failed" | [13. Report fails](#13-report-fails) |
| The host or the orchestrator restarted while a run was going | [14. Restart in the middle of a run](#14-restart-in-the-middle-of-a-run) |
| `No space left on device`, or the host disk is (almost) full | [15. Disk full](#15-disk-full) |
| The CF panel turns red, or the targets no longer match ClusterForge | [16. ClusterForge unreachable or odd inventory](#16-clusterforge-unreachable-or-odd-inventory) |
| Proxmox is red on the dashboard, runs are blocked with "snapshot failed", or a target shows "Rollback failed" | [17. Proxmox unreachable or snapshot failed](#17-proxmox-unreachable-or-snapshot-failed) |

---

## 1. Emergency stop

Use the first one that works. They complement each other.

1. **Dashboard:** the big red **STOP** at the top. Anyone may press it, also without signing
   in or with a read-only account. Nothing new starts (scheduler, manual runs, retests and
   the web, database and infra modules), and a catalogue attack that is already running is
   stopped inside the attack container within about a second; its run is marked as aborted
   and the rollback runs as usual. The button also writes `results/SCHEDULER_STOP`, so the
   stop survives a database outage. If the database cannot be read, STOP counts as active.
   To stop a single run instead, use **Abort run** on its run page (administrators).
2. **Without the dashboard:** `touch config/SCHEDULER_STOP`. This is the same lock as the
   button, as a file.
3. **Last resort:** `docker compose stop attacker`. The attack container stops; the
   orchestrator sees the run fail and the watchdog marks it as aborted.
4. **No more automatic deploys:** `touch deploy/DEPLOY_PAUSE`. The deploy timer then skips
   every round.

Switch things back on only once the cause is known: release STOP in the dashboard (admins
only), or `rm config/SCHEDULER_STOP`, `docker compose start attacker` and
`rm deploy/DEPLOY_PAUSE`. Releasing in the dashboard also removes `results/SCHEDULER_STOP`.
In locked mode (no account yet) nobody can release STOP from the dashboard: create the
first account (section 4) and release it after signing in.

## 2. Incident after an attack

Goal: limit the damage and keep the evidence. Do not clean anything up before it has been
looked at.

1. **Emergency stop** as in step 1 (STOP + `config/SCHEDULER_STOP`).
2. **Which run?** Open `/` → recent runs, or `/logboek` and search for the target. Note the
   run id, target, exploit and time. The run page also shows the snapshot taken before the
   attack.
3. **Keep the evidence:** download `/logboek/export.jsonl` and, if the run belongs to an
   engagement, `/opdrachten` → **archive (zip)**. Both contain hashes, so you can show
   later that nothing was changed.
4. **Recover:** roll a disposable clone back to that run's snapshot in Proxmox (node `pve1`
   in the examples). A production target should never have been attacked: in that case a
   gate leaked, and that has to be investigated before anything is switched back on.
5. **Do not clean up snapshots or hanging runs by hand** while the investigation is going
   on. They are the evidence.

## 3. Hanging run

- The **watchdog** aborts a run that shows no progress for `RUN_WATCHDOG_MIN` minutes
  (default 30). The run then gets the status *aborted* with a reason, and a
  `watchdog.afgebroken` entry is written to the action log.
- The watchdog **only changes the status**. Snapshots, containers and targets stay
  untouched.
- To keep a particular run as it is (for example for an investigation), set
  `RUN_WATCHDOG_MIN=0` before the restart and set it back afterwards.

## 4. Sign-in broken or locked out

Sign-in has three modes (`AUTH_ENABLED` in `config/config.env`):

| Mode | Behaviour |
|---|---|
| `auto` (default) | Sign-in required. As long as Authentik is not configured **and** no local account exists: **locked**: only a set-up page that explains how to create the first account, plus STOP. No targets, findings, reports or logs are shown. With a local account: sign in at `/auth/aanmelden`. |
| `true` | Sign-in required. Authentik incomplete and no local account = everything closed (503); STOP still works. |
| `false` | No sign-in. Only as an emergency valve: everyone on the LAN may do everything (red bar). |

**STOP works in every mode without signing in** (`POST /scheduler/stop`, the button on the
dashboard and on the error pages). Releasing it does require a sign-in.

There are three ways to sign in, and they can be combined. **Single sign-on is an
addition, not a replacement**: the local sign-in always keeps working, also when Authentik
or the reverse proxy is down.

0. **Local account** (user name + password + MFA), see
   [4a](#4a-local-accounts-and-emergency-access). Works directly on
   `http://10.0.0.5:8090/auth/aanmelden`, without Authentik.
1. **OIDC** (in the app itself): a provider and application in Authentik plus the
   `AUTH_OIDC_*` settings, see [configuration](configuration.md).
2. **Forward auth through Nginx Proxy Manager** (NPM):
   - Authentik: create a *Proxy Provider* in *Forward auth (single application)* mode,
     with the URL you use to open the dashboard as external host, attach an application
     to it and add that application to the embedded outpost.
   - NPM: a proxy host to `http://10.0.0.5:8090`, with the nginx snippet that Authentik shows
     for the provider under *Advanced* (`auth_request /outpost.goauthentik.io/auth/nginx;`
     plus the `auth_request_set`/`proxy_set_header` lines for `X-authentik-username` and
     `X-authentik-groups`).
   - Orchestrator: `AUTH_PROXY_IPS=<IP of NPM>`. Only requests that come straight from that
     IP may pass on a user name. Directly on `:8090` the local sign-in
     (`/auth/aanmelden`) keeps working, also when Authentik or NPM is down.
   - **Never** put a Docker address (172.16.0.0/12) in `AUTH_PROXY_IPS`: if Docker does not
     pass on the source IP, every client seems to come from there. The orchestrator then
     logs an error at start-up. The container log (`uvicorn` lines) shows which source IP
     arrives; it must be the LAN IP of NPM.
   - Check: through the NPM URL your name is shown at the top right; through
     `http://10.0.0.5:8090` you see the amber bar.

| What you see | Cause | Fix |
|---|---|---|
| Page "Locked" instead of the dashboard | Mode `auto`, Authentik not configured and no local account | Create a local account (`python -m backend.lokale_accounts create <name>` in the container) or set up OIDC/forward auth (above) |
| 503 "Sign-in not configured" | `AUTH_ENABLED=true` but the issuer, client id, redirect URL or `config/authentik_client_secret` is missing, and there is no local account | Add the missing value and restart the orchestrator, or create a local account |
| "No access" after signing in | You are not in `AUTH_ALLOWED_GROUPS`, or the Authentik application has no group binding for you | Add the group in Authentik |
| Signed in but "read-only" | Single sign-on users only get admin rights through a group in `AUTH_BEHEER_GROUPS`; when it is empty, every SSO user is read-only (local accounts keep their own role) | Set `AUTH_BEHEER_GROUPS` and add the group in Authentik, sign out and in again |
| Signed out after every restart | `config/session_secret` is missing and `keys/` is not writable | Make `keys/` writable or create the file, see [5](#5-rotating-secrets) |
| "Authentik unreachable", or Authentik is down | Authentik server down or unreachable from the container | STOP still works. Need the buttons: sign in with a **local account** at `http://10.0.0.5:8090/auth/aanmelden` (the 502 page links to it too). Only if there is no local account: emergency valve `AUTH_ENABLED=false` and restart; the dashboard is then open to everyone on the LAN, so go straight back to `auto` and create a local account first. |
| NPM/nginx is down | Proxy down; forward auth does not work | Go directly to `:8090` and sign in locally. |
| Local sign-in says "incorrect" even with the right details | Your phone clock is more than 30 s off, or the account is locked and its remaining checks are used up | Set the phone clock to automatic; `unlock <name>` lifts the lock, `password <name>` also resets the password |
| "Too many attempts" for everyone behind the reverse proxy, or the action log shows the proxy as address | The proxy address is not in `WEB_PROXY_IPS`, so everyone shares one address | Set `WEB_PROXY_IPS` to the address the container sees (action log, `client_ip`) and let the proxy send `X-Forwarded-For`. With Docker's own address (172.16.0.0/12) direct visitors could choose their address: then bind the port to the proxy only |
| "Sign-in is busy" (HTTP 503) on the sign-in page | More sign-ins at once than `LOKAAL_MAX_HASHES` allows | Try again after a few seconds |
| "Too many attempts" (HTTP 429) on the sign-in page | More than `LOKAAL_IP_POGINGEN` failed attempts from your address within `LOKAAL_SLOT_MIN` minutes | Wait `LOKAAL_SLOT_MIN` minutes, or restart the orchestrator (the counter lives in memory) |
| Local sign-in says "database unreachable?" and the log mentions the secret store | The key in `GEHEIM_SLEUTEL_FILE` is not the one the MFA secrets were stored with (for example after a restore) | Put the old key back, or run `mfa-reset <name>` per account |
| Lost the phone with the authenticator | MFA secret gone | Run `mfa-reset <name>` and add the new secret to the app; also review your API tokens |

STOP always keeps working through `config/SCHEDULER_STOP`, also without signing in.

## 4a. Local accounts and emergency access

Managed inside the orchestrator container, by an administrator on the host. Every change is
written to the action log, never the password or the secret:

```
python -m backend.lokale_accounts create <name> [--role admin|read]   # create
python -m backend.lokale_accounts list                                   # list
python -m backend.lokale_accounts password <name>       # new password, also lifts a lock
python -m backend.lokale_accounts unlock <name>     # lift a lock, password unchanged
python -m backend.lokale_accounts mfa-reset <name>      # new MFA secret
python -m backend.lokale_accounts disable|enable <name>        # disable / enable
python -m backend.lokale_accounts unlink <name>      # remove the link with Authentik
python -m backend.lokale_accounts token-create <name> [--label x] | tokens <name> | token-revoke <name> <id>
```

- **No default account.** Create at least one `beheer` (admin) account on the first
  install: that is your emergency access when Authentik or NPM is down. As long as no
  local account exists, sign-in behaves as described above for mode `auto`.
- **Password** at least 12 characters, stored as a scrypt hash. **MFA is mandatory**: on
  `create` and `mfa-reset` a secret and an `otpauth://` link for your authenticator app
  (Aegis, Google Authenticator, 1Password, ...) are shown once. Each code works only once.
- **Lock**: after `LOKAAL_SLOT_POGINGEN` (default 5) failed attempts the account is locked
  for `LOKAAL_SLOT_MIN` (default 15) minutes. During the lock only a few more attempts are
  checked (2 per address, 4 x `LOKAAL_SLOT_POGINGEN` in total); the right password and code
  together lift the lock. After that nothing is checked until the lock ends or an
  administrator runs `unlock <name>`.
- **MFA secret** is stored encrypted with the key in `GEHEIM_SLEUTEL_FILE` (see
  [configuration](configuration.md)). Back that key up together with the database.
- **Role** comes from the account (`beheer` = admin or `lezen` = read-only), not from
  Authentik groups.
- **Running sessions** of an account end within 2 s after `password`, `mfa-reset` or
  `disable`, and do not come back after `enable`: sign in again. API tokens are separate:
  they stay valid until `token-revoke` (and do not work while the account is disabled).
- **Linking with Authentik** never happens by itself, not even when the names match. To link:
  sign in through Authentik, then enter the password and a fresh code of the local account
  on "Who am I". Linking grants no extra rights; the action log keeps `ui:<name>`
  (Authentik) and `ui:lokaal:<name>` (local) apart.
- **API tokens** for extensions and scripts: `Authorization: Bearer orl_...`. Create them on
  "Who am I" (signed in locally, with password + code) or with `token-create`. The token is
  shown once, has the role of the account and appears in the action log as
  `api:lokaal:<name>`. Leaked: run `token-revoke` at once (or use the button on
  "Who am I").
- **Signing out** of a local account does not go through Authentik.

## 5. Rotating secrets

All secrets are one-line files in `config/`, owned by root, mode 600. They are never in
`config.env`, git, a chat or a log.

| File | What | Where to create a new one |
|---|---|---|
| `config/proxmox_token` | Proxmox API token (`PROXMOX_TOKEN_ID` in config.env) | Proxmox → Datacenter → Permissions → API Tokens |
| `config/clusterforge_token` | `cfi_…` import key | ClusterForge → Vulnerabilities → Scans → Import report |
| `config/clusterforge_inventory_token` | `cfa_…` read token for the inventory | ClusterForge → API tokens |
| `config/authentik_client_secret` | client secret of the OAuth2 provider | Authentik → Providers → pentest-orchestrator |
| `config/session_secret` or `keys/session_secret` | signs the sign-in cookie | create it yourself (see below) |
| `config/ntfy_token` | optional `tk_…` | ntfy → Account → Tokens |
| `config/nvd_api_key` | optional NVD key | nvd.nist.gov → API key |
| `config/metrics_token` | optional bearer token for `/metrics` | create it yourself: `(umask 077; head -c 32 /dev/urandom \| base64 > config/metrics_token)` |

The procedure is always the same:

1. Create the new secret at the source (table above). Do **not** revoke the old one yet.
2. Write it on the host without it ending up in the shell history:
   `install -m 600 /dev/null config/<file>` and then paste the secret into the file with an
   editor. A new `session_secret`:
   `(umask 077; head -c 48 /dev/urandom | base64 > config/session_secret)` (`config/` goes before
   `keys/session_secret`, which the app makes itself; with the umask
   the file is 600 from the start, not readable for even a second). Everyone has to sign in
   again afterwards.
3. Restart the orchestrator: `docker compose restart orchestrator`.
4. Check that it works: Proxmox health on the dashboard, `/proxmox/test`, a CF sync or a
   sign-in, depending on the secret.
5. Only then revoke the old secret at the source.

## 6. Action log chain broken

`/logboek/verifieer` recomputes the whole hash chain. On a break it shows the first row
that does not match.

A line can also have a wrong **seal**: every new line has an HMAC with a key outside the database.
A wrong seal counts as a break. Orange notes on the page (lines without a seal, or sealed with
another key) are not a break; they say what usually causes them, such as a restored backup.

1. **Do not repair and do not delete anything.** The database refuses UPDATE and DELETE on
   `action_log`; a break therefore means that someone with database rights bypassed the
   protection, or that a backup was restored.
2. Download `/logboek/export.jsonl` at once as evidence of the current state.
3. Switch STOP on. With `ACTIELOG_STRENG=true` (default) no attacks run when logging fails;
   a break itself stops nothing, so do it by hand.
4. Compare with the latest backup (see [7](#7-database-backup)): if the row is correct
   there, it was changed afterwards.
5. An engagement with a break in its period: mention it in the report. The report shows the
   action log anchor and whether the chain was intact.

## 7. Database backup

**Make a backup** (read-only, always safe):

```
mkdir -p backup && chmod 700 backup
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > backup/orchestrator-$(date +%F).dump
chmod 600 backup/orchestrator-*.dump
```

**Automatically every night** (03:30, kept for 14 days): `deploy/db-backup.sh` through
`deploy/orchestrator-backup.timer`. The script makes the dump, checks it with
`pg_restore --list` (and once a week by reading it into a temporary database), saves `config/`
and `results/` next to it, and only deletes its own files older than `BACKUP_BEWAAR_DAGEN`. Enable it on the host like the deploy timer: copy both files to
`/etc/systemd/system/` and enable `orchestrator-backup.timer`. Follow it in
`/var/log/orchestrator-backup.log`. A backup on the same disk does not protect against a
broken disk: copy `backup/` to another place regularly (encrypted).

The backup contains findings and the action log, so treat it as confidential: not in git
(`backup/` belongs in `.gitignore`), not on a shared disk without encryption.

**Restore** (replaces the current database):

1. STOP on.
2. `deploy/db-restore.sh backup/<file>.dump`. It saves the current database, reads the backup into
   a new database, swaps it in only when that worked, loads the schema and starts the app again.
3. Open `/logboek/verifieer`: the chain must be intact.

Files (`results/`, `config/`) are in `backup/bestanden-<date>.tgz`; see `docs/backup.md`.

## 8. AI sweep paused

- After 5 failed sweeps in a row the AI sweep pauses itself. The dashboard shows this, with
  the button **Resume AI sweep**.
- Usually Ollama is slow or gone (GPU problem), or the model name is wrong. Compare
  `AI_MODEL_OORDEEL` and `AI_MODEL_TRIAGE` with `ollama list` on the host. A 404 from Ollama
  means a wrong model name.
- Fix the cause first, only then resume. Every failed sweep doubles the waiting time
  (15 → 30 → … → 240 min), so Ollama is not overloaded.

## 9. Engagement from start to finish

Short version. The full guide, with the activation conditions and a table "why does my
run not start?", is in [`docs/klantopdracht.md`](klantopdracht.md).

1. **Create:** `/opdrachten` → new engagement with customer, scope (CIDR), time window,
   contact person and rules. Upload the signed permission document.
2. **Link targets:** add the targets. Everything is **production** by default (scans only).
   A target may only be attacked when it is a disposable clone **and** ClusterForge gives
   `pentest_allowed`.
3. **Activate:** only one engagement can be active at a time. Without an active engagement
   nothing runs.
4. **During the engagement:** follow up findings (owner, deadline), run targeted retests,
   merge duplicates on the target page.
5. **Close:** **stop** the engagement, then download the report (NL/EN, PDF) and the
   **archive (zip)**. The archive contains a `MANIFEST.sha256` and the engagement's action
   log; keep it together with the permission document. The PDF is built in the background:
   you get a waiting page that refreshes itself, with a download link as soon as it is
   ready. The file stays on the host for 24 hours (`results/rapporten/`, mode 600) and is
   deleted afterwards. For scripts, `?formaat=pdf&direct=1` returns the PDF straight away.

## 10. Health check

`GET /health` works without signing in and returns JSON with `ok`, `database`, the
background threads (`scheduler`, `watchdog`, `ai_sweep`, `cf_sync`), `killswitch`,
`ai_gepauzeerd` and `versie`. It contains no IP addresses or secrets.

- **HTTP 200**: the database works. Look at `ok`: `false` means a started thread died (it
  is listed in `dode_threads`). Restart the orchestrator.
- **HTTP 503**: the database is unreachable. First check whether the postgres container
  runs.
- A thread with `null` was deliberately not started (for example `SCHEDULER_ENABLED=false`).
  That is not an error.
- Monitoring (for example Uptime Kuma): HTTP(s) keyword check on
  `http://10.0.0.5:8090/health` with keyword `"ok":true`.
- After a rebuild the deploy timer waits up to 90 s for `/health` and writes the result to
  the deploy log.

**Prometheus (`/metrics`)**: counters only, no IP addresses or host names: open findings
per severity, overdue findings, runs per status, targets per target type, threads, kill
switch and AI pause.

- Enable: `(umask 077; head -c 32 /dev/urandom | base64 > config/metrics_token)`. No restart
  needed: the token is read on every request (also after rotating it). Without that file
  `/metrics` returns 404.
- Scrape config:
  `authorization: { type: Bearer, credentials_file: <path to a copy of the token> }` on
  `http://10.0.0.5:8090/metrics`.
- Alert ideas: `orch_up == 0`, `orch_thread_up == 0`, `orch_killswitch == 1` (someone
  pressed STOP), `orch_over_termijn > 0` (overdue findings),
  `orch_cf_sync_leeftijd_seconden > 10800` (three times `CF_SYNC_INTERVAL_MIN` without a
  successful sync), `orch_cf_sync_laatste_ok == 0`.

## 11. Adding a new exploit

An exploit is one row in `exploit_catalog`. The gates decide based on the
**destructiveness** you choose here, so a wrong label is a hole that no gate sees.
`tests/test_catalogus.py` checks the rules below for every exploit in the seed files.

1. **Choose the destructiveness honestly.**
   - `read-only`: only looks (port scan, versions, banners, certificates). Also runs on
     **production** and without a snapshot. So never brute force, `vuln`/`exploit`/`dos`
     scripts, nikto, sqlmap or hydra.
   - `intrusive`: tries something but normally changes nothing (nikto, `http-vuln-*`,
     `smb-vuln-*`). Only on a disposable clone with permission and a snapshot.
   - `exploit`: can change or exploit something (brute force, sqlmap). Same, and the
     engagement must allow `exploit`.
   When in doubt: the heavier label.
2. **Write the template.** One command, with `{ip}` as the only placeholder (put the port in
   the command itself; do not use `{port}`). No `;`, `&&`, `|`, `>` or `$(...)`. For nmap no
   `-oX`: the engine adds it and reads the XML. The engine prefixes `timeout ATTACK_TIMEOUT`.
3. **Redact the output.**
   - nmap: for a new NSE script, add a rule to `RULES` in `backend/findings.py` (fixed
     title, severity, why). For a web script also set `web_redact: True`, so only type +
     path is stored.
   - nikto/sqlmap: category **`web`**; the output then goes through
     `parse_web_text_findings` with the same redaction. Never run sqlmap with `--dump`,
     `--os-*`, `--file-*` or `--passwords`.
   - Another tool without a parser produces no findings; add a parser first.
4. **Put it in a seed file** (`db/seed.sql`, `db/seed_web.sql` or `db/seed_hardening.sql`)
   with the same `ON CONFLICT (id) DO UPDATE` clause as the other rows (a change then also
   reaches existing installations; `enabled` stays as the user set it), id `EXP-<group>-<name>`, a name, a description (what,
   why it is dangerous, fix) and a score from 0 to 10. If the tool is missing in the attack
   container, add it to `Dockerfile.attacker`.
5. **Test.** Run `pytest tests/test_catalogus.py` locally with the seeds loaded. After
   deploying: first on a disposable clone in the disposable VLAN, by hand from the target
   page, and check that the finding arrives redacted. An exploit you do not trust yet goes
   into the seed with `enabled = FALSE`; the scheduler then leaves it out.

What the gates do with it: scope and engagement always apply; from `intrusive` on, target
type (`wegwerp` = disposable), `pentest_allowed` and the snapshot are added, and autonomous
runs only with `SCHEDULER_INCLUDE_DESTRUCTIVE` inside the disposable VLAN. See
`docs/architectuur.md` §3.

## 12. Scope gate blocks everything

The scope gate is fail-closed: one line in `SCOPE_NEVER_TOUCH` that is not a valid IP or
subnet blocks **all** attacks and scans. A typo must never release the protected device
(the AI host). You recognise it like this:

- On the dashboard every target shows "⊘ no runs" with the reason
  "bad line in SCOPE_NEVER_TOUCH ('…'): everything blocked".
- At start-up the container log has a `SCOPE-MISMATCH` line for every target that is
  `in_scope`:
  `docker logs pentest-orchestrator 2>&1 | grep SCOPE-MISMATCH | tail -3`

What to do:

1. **Leave it like this until the line is correct.** Nothing runs, and that is safe. Do not
   switch STOP off and do not change targets to "get through anyway".
2. **Find the bad line.** The reason shows it between quotes. Or look at the list yourself
   (read-only):
   `grep SCOPE_NEVER_TOUCH config/config.env`
   The list is comma-separated. Every value must be an IP (`10.0.0.5`) or a subnet
   (`10.0.10.0/24`). Common causes: a space inside an IP, a `/33`, a host name instead of an
   IP, or a semicolon instead of a comma.
3. **Fix only that line.** Never remove a valid line, and certainly not the IP of the AI
   host (10.0.0.5). The container then has to restart to read the new value, like after any
   change to `config.env`.
4. **Check.** The dashboard shows the targets with their normal gate chain again. The AI
   host is still "never touch". After the restart
   `docker logs pentest-orchestrator 2>&1 | grep -c "foute regel in SCOPE_NEVER_TOUCH"` finds
   no new lines.

What you do **not** do: empty `SCOPE_NEVER_TOUCH` "to test", or widen
`SCOPE_ALLOWED_SUBNETS`. A bad line in `SCOPE_ALLOWED_SUBNETS` blocks nothing extra: that
line is skipped, because it can only make the scope smaller.

## 13. Report fails

A PDF report is built in the background: you first get a waiting page (`/rapporten/…`) that
refreshes itself until the report is ready. If that goes wrong you see one of these
messages. The HTML report (`/opdrachten/<id>/rapport`) does not depend on the PDF engine:
if the PDF does not work, open the HTML report in the browser and print it to PDF.

| What you see | Cause | What to do |
|---|---|---|
| "✗ Failed: PDF engine not available" | WeasyPrint or its libraries (Pango) are missing in the container | Rebuild the image. Until then: print the HTML report. |
| "✗ Failed: took longer than 15 min; start the report again" | The render hung (very large engagement or a stuck WeasyPrint) | Start the report again from the engagement. A new worker thread is used. If it keeps happening, check the log (below). |
| "✗ Failed: failed (…); details in the orchestrator log" | Another error (database, disk, permissions) | Find the real error in the log (below). The waiting page deliberately shows no details. |
| "queue full (5 reports); try again shortly" | 5 reports are already waiting | Wait a moment. Requesting the same engagement and language twice gives the same job, so reloading does not help. |
| "Unknown or expired report" | The orchestrator restarted (jobs live in memory), or the report is older than 24 hours | Start the report again from the engagement. A PDF stays on the host for at most 24 hours. |

The real error is in the container log (read-only):

`docker logs pentest-orchestrator 2>&1 | grep "rapport-PDF mislukt" | tail -3`

If all worker threads hang, `/health` shows `"rapport_pdf": false` (see
[10](#10-health-check)). New reports then wait until the container restarts. STOP, scans
and the rest of the dashboard keep working in the meantime.

What you do **not** do: take PDF files out of `results/rapporten/` by hand or put them
there. They are cleaned up after 24 hours, and downloading through the button writes an
entry to the action log (who took which customer report).

## 14. Restart in the middle of a run

A restart (power, update, `docker compose up --force-recreate`, crash) interrupts a running
run: the attack in the attack container stops, and the run stays on *running* in the
database. **Nothing is rolled back automatically.** What happens afterwards by itself:

| When | What | Where you see it |
|---|---|---|
| Right after the restart | The run is still *running*. The dashboard shows it as hanging. A linked snapshot is protected: the snapshot clean-up does not touch a snapshot of a run that is *running*. | Dashboard, target page |
| After `RUN_WATCHDOG_MIN` minutes (default 30) without progress | The watchdog marks the run as *aborted*. The reason says which step ran last and whether a snapshot is linked ("Linked snapshot … was NOT touched (not rolled back, not deleted); decide yourself."). | Run page, action log `watchdog.afgebroken` |
| After `SNAPSHOT_MAX_AGE_HOURS` hours (default 24) | The snapshot is no longer protected and the clean-up **deletes** it. After that you can no longer roll the target back. | Container log: `verlaten snapshot opgeruimd` (abandoned snapshot cleaned up) |

What to check yourself, preferably right away:

1. **Which run was going?** The dashboard shows it as hanging (*running*) or, after the
   watchdog, as *aborted* with the reason "Aborted by watchdog". If it was read-only
   (recon), there is nothing to recover: just start it again.
2. **Was it destructive?** Then it has a snapshot (target page, snapshots block: not rolled
   back). `/logboek` has a `proxmox.snapshot.einde` entry for that target, but no
   `proxmox.rollback.start`. The target may be half attacked.
3. **Roll back or not?** That is your decision, within 24 hours. Roll back in Proxmox to the
   snapshot named `preattack-…`. If you need more time, temporarily set
   `SNAPSHOT_CLEANUP_ENABLED=false` in config.env and set it back afterwards.
4. **Is the rest running again?** `/health` shows `"database": "ok"` and every thread `true`
   (see [10](#10-health-check)). The scheduler only starts again in the next window (:45).

What you do **not** do: set the run to succeeded or aborted in the database yourself (the
watchdog does that, with a reason and a log entry), or delete the `preattack-` snapshot
before you know whether the target has to be rolled back. A production target can never
have a snapshot or a destructive run (target-type gate), so after a restart the only thing
to do there is start the scan again.

## 15. Disk full

Everything of the orchestrator is on the host disk: the database (Docker volume `pgdata`),
the raw run output (`results/`), the backups (`backup/`), the Docker images and the build
cache. Every deploy rebuilds, so the build cache keeps growing.

**What fails first, and why that is safe:**

| Order | What | Effect |
|---|---|---|
| 1 | Postgres can no longer write | Every INSERT fails. The action log cannot record anything, and an attack command, snapshot or rollback logs **strictly**: without a log entry the action does **not** go ahead (fail-closed). So no attack starts any more. |
| 2 | Raw output of a run (`results/*.log`, `*.xml`) | The run fails or has no output; no new findings arrive. |
| 3 | Report, archive, backup | The report shows "Failed" (see [13](#13-report-fails)), the nightly backup fails (log `/var/log/orchestrator-backup.log`). |
| 4 | Deploy (rebuild) | The deploy timer cannot build the new image; the old version keeps running. |

Note: `/health` stays 200 as long as the database can still **read** (the check is a
`SELECT 1`). It does show `"schijf": {"vrij_procent": …, "laag": true}` as soon as free space
drops below `SCHIJF_MIN_VRIJ_PROCENT` (default 10), and `/metrics` reports
`orch_schijf_laag 1`. That measures the disk of `results/`; if the Docker volume is on
another disk, also check with `df -h /` and `docker system df`.

**What you may safely clean up**, in this order (most space, least risk first):

1. Docker build cache: `docker builder prune`. It is rebuilt on the next deploy.
2. Old, unused images: `docker image prune` (without `-a`: only untagged images).
3. Old raw run output: lower `RESULTS_BEWAAR_DAGEN` (default 180). The daily clean-up
   (`backend/opruimen.py`) then only deletes `*.log`/`*.xml` directly in `results/`, and
   never the output of runs with an open or accepted finding.
   Old history in the database: set `BEWAAR_LOGS_DAGEN`, `BEWAAR_VERGELIJK_DAGEN` and
   `BEWAAR_RUNS_DAGEN` (see [configuration](configuration.md)). Deleting frees space for new
   rows; the files themselves only shrink after `VACUUM FULL`, with the app stopped.
4. System journal: `journalctl --vacuum-size=200M`.
5. Backups older than the last **two** successful ones: only after copying those two to
   another place (see [7](#7-database-backup)).

**What you never delete:**

- The `pgdata` volume, so never `docker volume prune` or `docker system prune --volumes`. If
  the database container is stopped for a moment, Docker sees `pgdata` as unused and deletes
  it: all findings and the action log are then gone.
- Rows from `action_log`. That is not possible anyway: the database refuses DELETE and
  TRUNCATE. Do not try it with a disabled trigger; the chain then breaks visibly (see
  [6](#6-action-log-chain-broken)).
- `results/opdrachten/`: it holds the permission documents and customer logos. Without the
  permission document an engagement can no longer be proven.
- `config/`: the secret files with mode 600.
- The newest backup.

**Afterwards:**

1. Check that Postgres writes again: create a small item or check that `/logboek` shows a
   new entry after a click.
2. Check in `/logboek/verifieer` that the chain is still intact.
3. Check for runs hanging on *running*. A run that was going while the disk was full
   follows [14](#14-restart-in-the-middle-of-a-run).

## 16. ClusterForge unreachable or odd inventory

The orchestrator fetches its targets from ClusterForge every `CF_SYNC_INTERVAL_MIN` minutes
(default 60), or straight away with **⟳ Sync from ClusterForge** on the dashboard. Every
attempt is shown as a row in the CF panel (table `cf_sync_log`). In short: when in doubt,
nothing changes or it becomes stricter. A ClusterForge failure never opens up a target.

**What the orchestrator does, case by case:**

| What you see in the CF panel | Cause | What the orchestrator does |
|---|---|---|
| `no key file found (token file)` | `CLUSTERFORGE_INVENTORY_URL` is set, but the read token (`CLUSTERFORGE_INVENTORY_TOKEN_FILE`) is missing | Nothing is fetched. The targets stay as they were. |
| `CF read token not readable: …` | The token file exists but cannot be read (permissions) | Same: nothing fetched, nothing changed. |
| `CF inventory returned HTTP 401` (or 403) | Token wrong, revoked or without rights | Same. |
| `CF inventory returned HTTP 5xx` or `fetching CF inventory failed: …` | ClusterForge is down, or the network to it (time-out after `CLUSTERFORGE_TIMEOUT`, default 30 s) | Same. The next attempt follows by itself at the next interval. |
| `refused: CF does not supply a node_type yet` | The response lacks the `node_type` field (old ClusterForge version or wrong URL) | The **whole** sync is refused: better to set nothing than to guess the target type. |
| Green, but `0 fetched` | Empty inventory | Nothing is marked as gone: an empty list is more likely a ClusterForge failure than "everything is gone". |
| Green, with `N no longer in CF` | A node is no longer in ClusterForge | The target only gets a marker. The dashboard suggests archiving it; nothing is ever deleted automatically. |

**Always fail-safe, also on a successful sync:**

- A **new** target always arrives with `in_scope` FALSE (out of scope). Switching scope on
  stays your choice; an existing target keeps its scope.
- Only a node that ClusterForge explicitly marks as a clone (`template-clone` or a synonym
  from `_CF_KLOON_WOORDEN` in `backend/clusterforge.py`) becomes **disposable**.
  `production`, `unknown`, a missing or unknown `node_type`: all **production**, and
  production only gets scans.
- For a target that already exists, the sync only **withdraws**: a node that moves from
  clone to production, or loses `pentest_allowed` or `rollback_allowed` in ClusterForge,
  loses it here on the next sync. Granting is never automatic: if ClusterForge proposes
  more (disposable, attack or rollback permission) or a different `vm_id` or Proxmox node,
  the target page shows "ClusterForge proposes (not applied)" and an administrator applies
  it by editing the target. `vm_id` and the node of an existing target are only filled in
  when they are empty.
- `node_type` and tags are compared exactly (`clone-source` is not a clone).
- The ClusterForge URLs must use `https://`; over `http://` no key is sent and the sync
  fails, unless `CLUSTERFORGE_HTTP_TOESTAAN=true` (trusted LAN only).

**What to check:**

1. The CF panel: which message is shown for the latest attempt? Look it up in the table
   above. Monitoring sees the same in `/metrics`: `orch_cf_sync_laatste_ok` and
   `orch_cf_sync_leeftijd_seconden` (since the last successful sync; when the sync is off,
   both are missing).
2. On a key or 401 message: is the token file in `config/` mode **600**, and is it the
   `cfa_` read token (not the `cfi_` import token)? Replace it as in
   [5](#5-rotating-secrets).
3. On a network message: can the host reach ClusterForge? Check whether the ClusterForge web
   interface itself works.
4. On `refused: CF does not supply a node_type yet`: does `CLUSTERFORGE_INVENTORY_URL` point
   to `…/api/v1/pentest/nodes`? Another path does not supply that field.
5. Are the target types wrong (a clone as production)? Then the `node_type` in ClusterForge
   is the cause, not the orchestrator. Change it there and click
   **⟳ Sync from ClusterForge**.
6. Never set a target to disposable by hand to work around a ClusterForge error. The next
   sync withdraws it again when ClusterForge says production, and until then a production
   target could be attacked.

## 17. Proxmox unreachable or snapshot failed

A destructive attack only runs after a successful Proxmox snapshot (the snapshot gate).
Read-only scans do not need Proxmox and keep running. In short: when Proxmox has problems,
**no** attack happens. The only place where you have to act is a failed **rollback**.

**What you see and what the orchestrator does:**

| What you see | Cause | What the orchestrator does |
|---|---|---|
| Dashboard: "Proxmox (snapshot gate): ● unreachable" | The read check (`GET /version`, in the background when the dashboard opens, at most once a minute) fails | Information only. Every destructive run tries its own snapshot and is blocked if that fails. |
| Run blocked: `BLOCKED: snapshot failed (Proxmox token file not readable …)` | The token file (`PROXMOX_TOKEN_SECRET_FILE`) is missing or not readable | Not a single call goes to Proxmox; no attack. |
| Run blocked: `snapshot failed (… HTTP 401 …)` or `403` | Token wrong, expired or without rights | No attack. |
| Run blocked: `snapshot failed (… timed out …)` or `Connection refused` | Proxmox or the network to it has problems (`PROXMOX_TIMEOUT`, default 30 s per call) | No attack. |
| Run blocked: `Proxmox task … took too long` | The snapshot task was not finished within `PROXMOX_TASK_TIMEOUT` (default 120 s) | No attack. The task can still finish on Proxmox: a `preattack-` snapshot then remains, which the clean-up deletes later. |
| Run blocked: `Proxmox task ended with an error: …` | Proxmox refused the snapshot (node disk full, lock, …) | No attack. |
| Run blocked: `previous rollback on this target failed …` | See the red bar on the target page | No destructive run on this target until **Checked**. Read-only runs are still allowed. |
| Target page: red bar **⚠ Rollback failed** | Rolling back after the attack failed, or the run was aborted before its rollback (for example a restart in the middle of it) | The target may still be half attacked. The rollback point stays; the clean-up skips it. |

**Which guest is touched.** Before the snapshot the orchestrator reads the guest's own
address from Proxmox (the static `ip=` of a container or of cloud-init, otherwise the
container's interfaces or the QEMU guest agent) and refuses when it is not the target
address, or when no address can be determined. With `PROXMOX_VMID_RANGE` (for example
`9100-9199`) every snapshot, start, rollback and delete outside that range is refused as
well. Recommended on the Proxmox side: a token with privilege separation, limited to a pool
that holds only disposable guests, with `VM.Audit` (read the configuration) and, for VMs
with DHCP, `VM.Monitor` or `VM.GuestAgent.Audit` (read the guest agent).

| What you see | Cause | What the orchestrator does |
|---|---|---|
| Run blocked: `… does not have the target address …` | The `vm_id` of the target belongs to another guest | No snapshot, no attack. Correct the `vm_id` on the target page. |
| Run blocked: `address of vm … cannot be determined` | DHCP guest without a running guest agent, or the token may not read the configuration | No attack. Give the guest a static address or install the guest agent; check the token privileges. |
| Run blocked: `vm_id … outside PROXMOX_VMID_RANGE` | The target's `vm_id` is outside the configured range | No attack. |

Every snapshot attempt, successful or not, is in `/logboek` as `proxmox.snapshot.start` and
`proxmox.snapshot.einde`. On an error the result is `FOUT: …` (error). The token never
appears in a message; at most you see `***`.

**What to check:**

1. Open `/proxmox/test`. If you get `"ok": true` and a list of VMs, the connection works
   again. With `"ok": false` the reason is in `fout`.
2. Is the message about the token: is `config/proxmox_token` mode **600**, and does it
   belong to `PROXMOX_TOKEN_ID`? Replace it as in [5](#5-rotating-secrets).
3. Is the message about the network: does the Proxmox web interface itself work?
4. Is the message from Proxmox itself (task with an error): check the node's **Tasks** in
   Proxmox. A full disk on the node is the most common cause.

**On "Rollback failed":**

1. Go to the target in Proxmox. Under **Snapshots** you find the rollback point with the
   name from the red bar.
2. Roll back by hand there and start the target again. Or throw the clone away and clone it
   again from the template.
3. Click **Checked** on the target page. The old error message is kept in `/logboek`
   (`doel.rollback_nagekeken`). After that destructive runs are allowed again, and the
   clean-up may delete the rollback point after `SNAPSHOT_MAX_AGE_HOURS`.
4. Never click **Checked** without looking. The target could then be attacked again while
   it is still half broken.

**Not to be confused with:**

- **"● still present" for a run, with Rollback off on the target:** that is not an error.
  Without `rollback_allowed` the orchestrator deliberately does not roll back; the snapshot
  stays for you.
- **A run aborted by the watchdog:** the snapshot is then deliberately **not** touched. See
  [3](#3-hanging-run).
- **`herstarten na rollback mislukt` in the container log** (restart after rollback
  failed): the rollback itself worked, but the target is still powered off. Start it in
  Proxmox.
