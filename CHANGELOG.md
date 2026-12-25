# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Each release on GitHub copies its section
as release notes; the app shows them on *About & updates*.

## [Unreleased]

## [0.12.2] - 2026-12-25

The repository and the documentation have a new address that matches the name LabStrike. This release
switches the install command, the links in the app and the update check to it. The scans, the database
and the settings do not change.

**Upgrade notes.** Existing installations keep working and keep their settings.

- **One-line install**: update with the new command from the README. The old command still works and
  forwards to the new one.
- **Stack from source**: `git fetch` on the old address keeps working, because GitHub forwards it. To
  switch, run `git remote set-url origin https://github.com/jbogaert-labs/labstrike.git`.
- An address you set yourself (`UPDATE_RELEASES_URL`, `DOCS_URL`, `BRONCODE_URL` or
  `CODESCAN_PLATFORM_REPO`) is kept. Old GitHub addresses forward to the new ones.

### Changed

- **New addresses**: the repository is now `github.com/jbogaert-labs/labstrike` and the documentation is
  at `docs.jbogaert.be/labstrike/`. The install command, the links in the app and the update check use
  them. Image names, folders, service names and the names of settings stay the same.

## [0.12.1] - 2026-12-24

This release fixes four errors in the automatic retest, the database tests and the CVE look-up, and four
more around sign-in and permissions: the sessions of local accounts, API tokens, what read-only users
see and how often *Check now* asks the release source. There are no new settings.

**Upgrade notes.** Existing installations keep their settings.

- The update adds one column to the database by itself and signs nobody out. For a stack from source
  that is updated by hand, the database step in `docs/updating.md` adds the column; until then the app
  works as before.
- With sign-in switched off (`AUTH_ENABLED=false`), a browser extension or another site that sends an
  API token only gets through with a token that exists.

### Fixed

- **Automatic retest**: it now stops when the time window closes. Checks that no longer fit are skipped
  and listed with the reason; before, a check could still start with no time left.
- **MariaDB database test**: roles and the locked system account `mariadb.sys` are no longer reported as
  accounts without a password, which gave a healthy server a bad grade.
- **PostgreSQL 18 database test**: `log_connections` is read correctly in its new list form.
- **CVE look-up** also covers the versions found by the infrastructure tests (SSH, Docker, Nginx Proxy
  Manager and others); their reports kept showing "not looked up yet".
- **About & updates**: *Check now* asks the release source at most once every two minutes. Pressing it
  again sooner shows the previous result.

### Security

- **Local accounts**: a new password (`password`), a new MFA secret (`mfa-reset`) or disabling an
  account ends the sessions of that account that are already signed in, within 2 seconds. They do not
  come back when the account is enabled again. API tokens are separate and stay valid until
  `token-revoke`. The update itself signs nobody out.
- **API tokens**: the check on requests from other sites reads the token header exactly as the sign-in
  layer does, and its exception for tokens does not apply to the sign-in and sign-out paths. With
  sign-in switched off (`AUTH_ENABLED=false`), the exception only applies to a token that exists.
- **Read-only users** see that a password or secret is stored for a database or infrastructure target,
  without its last characters. Those are shown to administrators only.

## [0.12.0] - 2026-12-23

The app is now called LabStrike. This release makes the one-line install calmer and more complete
(light mode, first steps, nightly backup, restore script), keeps the app fast with a long history, and
makes updates, notifications and two nodes on one database more reliable.

**Upgrade notes.** Existing installations keep their settings. Check these:

- **Back up first**, the vault key included: MFA secrets are now encrypted with it
  (`GEHEIM_SLEUTEL` in `.env` for the one-line install; for a stack from source `results/sleutel/` or
  `config/geheim_sleutel` before the update, `keys/` after it).
- **One-line install**: run the install command again. It also brings the backup and restore scripts;
  add `BACKUP=1` once for the nightly backup.
- **Behind a reverse proxy**: set `WEB_PROXY_IPS`, otherwise all visitors share one address for the
  sign-in limits.
- Set `SCOPE_HOST_ADDRESSES` to the addresses of the machine the app runs on; they are never a target.
- **Stack from source, updated by hand** (without the update button): the database step is now part of
  the instructions in `docs/updating.md`. Do not skip it, otherwise the dashboard shows an error.
- **Stack from source**: after the first start, sign in once and then delete the old key copies in
  `results/sleutel`, see `docs/backup.md`.
- Old history is only deleted after you set `BEWAAR_LOGS_DAGEN`, `BEWAAR_VERGELIJK_DAGEN` and
  `BEWAAR_RUNS_DAGEN`.
- A filter on the title of a notification: titles now start with *LabStrike*.
- The update changes the database. Going back to 0.11 means restoring the backup.

### Added

- `WEB_PROXY_IPS`: address of the reverse proxy whose `X-Forwarded-For` is used as the visitor's
  address, for sign-in limits and the action log. `AUTH_PROXY_IPS` counts as well. Without either
  the header is ignored, also from 127.0.0.1. **Behind a reverse proxy, set this after upgrading.**
- **One-line install**: a new installation gets a nightly, verified database backup (systemd timer,
  03:30, 14 days). An existing installation gets it by running the command once with `BACKUP=1`.
- **One-line install**: a new `.env` lists `WEBPENTEST_ALLOWLIST`, `WEBPENTEST_LAN_VIPS` and
  `DBPENTEST_ALLOWLIST` with an explanation, and `compose.yaml` passes on the allowlists of the
  seven infra modules.
- `SCOPE_HOST_ADDRESSES`: the addresses of the machine the app runs on. They are never a target,
  like the AI server and the app's own addresses. New installations fill it in automatically; the
  dashboard asks for it when no such address lies within `SCOPE_ALLOWED_SUBNETS`. **Set this
  after upgrading an existing installation.**
- `SLEUTEL_DIR` (and `KEY_DIR` for the host folder in `.env`): where the app keeps the keys it makes
  itself, apart from the results. Existing keys are taken over at the first start. **After
  upgrading, delete the old copies**, see `docs/backup.md`.
- **Light and dark mode**: each user chooses dark, light or system at the top of the page. Without a
  choice the app stays dark, as before.
- **Appearance** (*About & updates* → *Appearance*, administrators): an accent colour, a background
  picture that can be turned off without losing it, and a logo, for everyone. Links and borders are
  adjusted where needed so that they stay readable. PNG, JPEG or WebP; stored in the database, so
  every node shows the same and a backup includes it. The style of client reports is separate.
- **Getting started** on the dashboard: the first steps, until the first scan. The one-line install
  shows its three modules with their latest findings.
- **QR code in the terminal** when a local account is created or its MFA is reset, so the authenticator
  app can scan it. The secret is still shown for typing it in.
- `TIMEZONE`: time zone for schedules, reports and shown times. Without it the app uses `TZ` of the
  container, otherwise UTC. **Existing installations keep Europe/Brussels** until you set it. The
  installers fill in the time zone of the host.
- The documentation site has pages for every module and guides, a list of the settings that work
  with the one-line install, how to uninstall, and a note on every page for that edition.
- Images also get a tag with `v`, for example `v0.12.0`.
- **Faster with a long history**: the run verdict (about 100 times faster with a year of runs), the
  dashboard and the CVE look-up no longer read all runs, findings and scan results again and again.
  Every reference between tables now has an index and two double indexes are gone.
- **Restore script** `db-restore.sh` (one-line install) or `deploy/db-restore.sh`: saves the current
  database, reads a backup into a new database and swaps it in only when that worked completely, then
  loads the schema. It replaces the manual `pg_restore --clean`, which could leave a mix of old and
  new data after an update.
- **Nightly backup** also saves `config/` and `results/` (permission documents, logos, stored audit
  accounts), without the keys, and once a week reads the backup back into a temporary database to
  check it. *About & updates* shows the date of the last backup. **One-line install: run the install
  command again to get the new scripts.**
- `DB_HOST` accepts several hosts, separated by commas: the app looks for the node that accepts writes,
  and reconnects within about a minute when a node disappears. The locks of that node are free after
  the same minute, so that another node can take over. `DB_STATEMENT_TIMEOUT` (default 120
  seconds) ends a database query that hangs.
- `BEWAAR_LOGS_DAGEN`, `BEWAAR_VERGELIJK_DAGEN` and `BEWAAR_RUNS_DAGEN`: delete old history from the
  database once a day, in small steps. New installations start with 90, 180 and 365 days.
  **Existing installations keep everything** until you set them. Findings, engagements and the action
  log always stay, and so does every run a finding refers to. Comparing runs says so when what an old
  run saw has been deleted.
- **Update from the app**: after a successful update the last three update backups stay; older ones
  are deleted.

### Changed

- **The app is now called LabStrike.** Only the visible name changes: the repository, images, paths,
  settings, API and documentation address stay the same. New MFA codes appear as *LabStrike* in the
  authenticator app; existing ones keep working. Notifications start with *LabStrike* instead of
  *Pentest*: **adjust a filter on the title in ntfy or another app** if you made one.
- **Calmer dashboard for the one-line install.** Parts that are not in that edition (scheduler,
  attacker container, snapshots) are no longer shown as errors. Start and Retest are greyed out with
  the reason.
- **A new installation starts with a neutral example engagement** that follows the scope in your
  settings until you edit it. It only runs after you activate it. Existing engagements do not change.
- **The installers** use `compose.yaml` of the latest release instead of the development branch, and
  say which hosts must be reachable when the images cannot be downloaded.
- **One-line install**: a new installation no longer looks up CVE details at NVD and FIRST unless
  `CVE_ENRICH_ENABLED=true` is in `.env`. **Existing installations keep the lookup on**: the install
  command adds that line when it is missing. If you replace `compose.yaml` by hand, add it yourself.
  Existing stacks from source keep their setting.
- **New stack from source**: CVE look-up, automatic light scans and AI assessment start switched off,
  like in the one-line install. Turn them on in `config/config.env`. Existing settings do not change.
- **Commands are in English**: `python -m backend.lokale_accounts` uses `create`, `password`, `unlock`,
  `disable`, `list` and so on, with `--role admin` or `read`. The previous Dutch names keep working.
  The start-up log is in English too, and only says *LOCKED* when there is no local account yet.
- **Live pages refresh only the status block** while a run is in progress. A form you are filling in
  stays as it is; the page tells you when there are new results.
- **PDF reports** are made in a separate process, which returns its memory afterwards. Resolved and
  dismissed findings are listed as table rows, which shortens long reports; accepted risks keep
  their details. The report page checks the recent part of the action log; the PDF and the archive
  still check all of it.
- **Faster pages**: database connections are reused, pages are compressed, and an index speeds up
  the look-up of earlier runs per target and check.
- **Compose files**: every container has a limit on memory, processes and open files, including the
  tool containers. Defaults and names are in `.env.example`; change them in `.env`.
- **Deep profile**: ZAP gets a fixed amount of memory (`DIEP_ZAP_GEHEUGEN_MB`, default 1024) instead
  of a quarter of the host's.
- Pages of a running scan update themselves and say so when the connection or the session is lost.
- The web server keeps idle connections open longer, which avoids an occasional 502 behind a reverse
  proxy, and shuts down within Docker's time limit.

### Fixed

- **Two nodes on one database** no longer both start the cycle, a light-scan round or a destructive
  run on the same target, and one node no longer closes the light scans of the other. A revoked
  session or a changed role applies on every node within 2 seconds. Connect to PostgreSQL directly,
  not through a pooler in transaction mode.
- **Changes and their record are saved together**: an engagement with its history, a resolved finding
  with its confirmation, and an action log line with its seal. The weekly notification is tried again
  when the app stopped while sending it, and the check of the action log at start-up no longer delays
  the first page.
- **Database connections are limited.** A very busy app opened connections until PostgreSQL refused
  everyone; it now uses 30 at most and says that the database is busy.
- **Sending a notification** no longer keeps a database row locked, and a notification that was being
  sent when the app stopped is sent again later.
- **Loading the database schema** during an update no longer removes and re-creates the triggers that
  guard destructive runs, waits at most five seconds for a table that is in use (then lets go and tries
  again) so the app keeps answering, and runs one at a time when two services start together.
- **Linux installer**: works for a user in the `docker` group. It used to stop with a message about the
  firewall, because Docker Compose could not read `.env`. Secrets added to an old `.env` always get their
  own line, and there is a clear message when Docker cannot be installed automatically.
  On Fedora and other systems without the `hostname` command it no longer stops before showing the address.
- **Windows installer**: works in Windows PowerShell 5.1 when Docker prints a warning or is not running,
  says so when Docker is set to Windows containers, fills in the time zone and adds missing secrets to an
  old `.env`.
- **Sign-in, locked and error pages are readable on a phone**, all in the same layout. The locked
  page links to the first steps in the documentation.
- **The rollback after a destructive run is no longer skipped** (when the target allows rollback), also
  when something unexpected goes wrong in between (database restart, full disk) or when its permission is withdrawn
  during the run. The rollback now comes right after the attack, before the run gets its final status:
  if the app stops during the rollback, the run still counts as in progress and the target is locked. If a run is aborted before its
  rollback, the target shows *Rollback failed* and its rollback point is kept until you check it.
- **The automatic retest keeps to the limits of the cycle**: read-only unless
  `SCHEDULER_INCLUDE_DESTRUCTIVE` is on, inside the time window, and no check twice per cycle. An unreachable target is not retested.
- **Self-update and auto-deploy** wait until no run is in progress. An interrupted update no longer
  stays "busy" forever and a request can be cancelled on *About & updates*. A failed update restores
  the database into an empty schema and always starts the app again; a custom `WEB_PORT` is used for
  the health check. Changed catalogue checks now reach existing installations (whether a check is
  enabled stays as you set it), and the tool containers are rebuilt when their parts change.
- **An update no longer interrupts a run that starts while the new version is being built.** The app,
  the containers and the database are only touched once it is quiet; until then a stopped update puts
  back the checkout and nothing else. With a very wide autonomous window (less than 15 minutes free per
  hour) updates no longer wait forever: they then only wait for real runs and cycles. The message names
  the window, and the steps on *About & updates* are translated.
- **Dashboard**: the text about the autonomous window and the *Run cycle now* tip follow your settings.
- **Start, Retest and Run cycle now** answer at once and do the work in the background.
- **A target can be moved in or out of scope on its own page.** Adding an existing address again keeps
  the fields you leave empty.
- **Infrastructure modules** read large inventories and API answers completely. An answer that is
  still too large is reported as incomplete instead of clean. A stopped segmentation measurement
  keeps what it found and no longer counts as a grade, the SSH port you set is always tested, and a
  target that never fits the time window is not retried in every window.
- **Snapshots**: `ROLLBACK_POLICY=ask` now locks the target and keeps the snapshot until you decide.
  `SNAPSHOT_PREFIX` is used for new snapshots too. A snapshot that was only removed is shown as
  *cleaned up* instead of *rolled back*, also for archived targets, and a guest that does not start
  after a rollback is shown on the target page.
- **Report**: *confirmed by retest* only appears for findings that are resolved, and the trend no longer
  compares with the same report in the other language.
- **A short database outage no longer signs out local accounts.** The dashboard shows that it is
  temporarily unavailable and continues with the same session.
- **Notifications**: findings that arrive within the quiet period are sent together afterwards instead
  of never; closing a finding or archiving a target also closes its problem; an engagement or weekly
  notification survives an outage of the notification server or of the app.
- **AI assessment** only looks at new and changed findings, and gives a run its verdict when all of
  them are assessed.
- **Retesting a duplicate** retests the main finding, so it is no longer reported as resolved by mistake.
- **English interface and report**: all finding titles, check names, refusals and notes are translated,
  and the CSV and JSON exports follow the language of the interface.
- **Proxmox connection test** without a token shows a readable message in the browser instead of JSON.
- **Dashboard** shows the configured time window and subnets instead of the defaults.
- **Smaller fixes**: one invalid address no longer stops the ClusterForge sync; a replaced software
  version leaves the CVE list after the next scan; a domain without DNS records is reported as such;
  web findings carry the port of the check; a scan stopped because the STOP state could not be read
  says so; the target import counts only what was added.
- **Cancel run** only accepts a run that is in progress. A request for a number that did not exist
  yet could stop a later run.
- **ClusterForge sync** only fills in the VM type and pentest window of an existing target when they
  are still empty. A different value is shown as a proposal on the target page.
- **The autonomous cycle is no longer skipped by the light scans.** Both use the same slot and
  window; they now take turns, wait for each other inside the window and still never run at the
  same time. The dashboard says so when a cycle is skipped twice or more in a row.
- **Self-update: another tag that moved upstream no longer blocks the update.** `deploy/self-update.sh` now fetches only the requested tag. Before, Git refused to overwrite a local tag that had moved upstream ("would clobber existing tag"), so the update stopped with "git fetch failed".
- The app keeps answering, the STOP button included, while an upload is saved or the database is slow.
- An address that does not exist, or that only works through a form, shows a page in your own language
  in the browser. Scripts and the API still get JSON.
- After an update the browser no longer keeps using the old script.
- Clicking a button twice on a slow connection no longer sends the form twice. Stop buttons always work.
- Deleting a target, erasing a stored secret and aborting a run now really ask for confirmation.
- Choosing a language or theme keeps the filters of the page.
- Phone: *Runs*, *Engagements*, *Code scan*, infrastructure reports and the client report no longer
  scroll sideways as a whole.
- **Updating the stack from source by hand**: the instructions left out loading the new database schema,
  after which the dashboard showed an error. They now include it, with a backup first.
- **A new stack from source has the whole catalogue.** 7 of the 23 checks were missing until the first
  update.
- `db-backup.sh` finds its own folder, so it also works from cron on a machine without systemd.
- *About & updates* in the one-line install says how to update, instead of naming a missing folder.
- *My account* shows the role in the language of the page and no longer says that everyone who signs in
  may change things; that has not been the case since 0.11.
- The dashboard no longer mentions an automatic AI assessment when AI is off.
- Every list and field on the dashboard has a name for screen readers, and links in text are underlined.

### Security

- **Source stack: the orchestrator no longer mounts the Docker socket.** A new container,
  `docker-proxy`, lets it run commands in the tool containers and refuses everything else. The
  orchestrator also drops nearly all capabilities.
- **Self-update** refuses a release tag that moved since this installation first saw it, or that is
  not on the default branch. With `deploy/release-signers` present, the tag must also be signed by
  one of those SSH keys. See *Verifying releases* in `docs/updaten.md`.
- **Audit logins** (Proxmox, Authentik, MySQL/MariaDB) remember the server's certificate at the
  first login and stop when it changes, before anything is sent. A renewed certificate from a
  public CA for the configured host name is accepted. After an expected change, run
  `python -m backend.certpin forget <ip>:<port>`. MySQL/MariaDB audit logins require TLS.
- **Local accounts**: the lock after `LOKAAL_SLOT_POGINGEN` failed sign-ins allows a small fixed
  number of checks until it ends; the right password and code, or the new command
  `python -m backend.lokale_accounts unlock <name>`, lifts it. A lock is written to the
  action log.
- **MFA secrets** are stored encrypted with the key in `GEHEIM_SLEUTEL_FILE`, like the audit
  secrets. Existing accounts are converted at start-up and keep working. **Back up that key
  together with the database**: a restored database without the key needs `mfa-reset` per account.
- **Deep profile**: ZAP uses the address from the scope check instead of resolving the host name
  itself, and finds no other host.
- **Action log**: refused requests from one address are recorded at most once a minute, with the
  number left out, and there is a limit on such rows for all addresses together.
- **Sign-in** counts attempts per client address before the password check and runs a limited
  number of checks at the same time (`LOKAAL_MAX_HASHES`, default 2).
- **Backups made by an update** no longer contain the vault and session keys.
- **Action log**: every new line gets a seal (HMAC) with a key outside the database. Existing lines
  stay valid. *Erase contact details* on the action log page removes contact details from
  engagement forms without changing a line or the chain.

## [0.11.0] - 2026-12-21

Security release. A separate AI-assisted security review of v0.10.0 reported 22 findings; this release fixes
them in order of severity, starting with the two high ones: unauthenticated read access in
locked mode (findings, reports, the action log and a stored Nginx Proxy Manager login) and
sqlmap following a redirect from the target to a host outside the scope. STOP now also stops
manual runs and attacks that are already running. Local sign-in and standalone operation are
unchanged.

**Upgrade notes.** Several defaults are now closed; check these before upgrading:

- If an Nginx Proxy Manager login was ever stored in this installation, rotate that password:
  it may have been readable without signing in.
- `SCOPE_ALLOWED_SUBNETS` has no default any more. Set it explicitly in `config/config.env`,
  otherwise every target is refused.
- Single sign-on users are read-only unless their group is listed in `AUTH_BEHEER_GROUPS`.
- The ClusterForge inventory URL must use `https://` (or set `CLUSTERFORGE_HTTP_TOESTAAN=true`).
- The Nginx Proxy Manager API checks need `INFRA_NPM_HTTP_LOGIN=true` when the admin API is
  plain HTTP; the PostgreSQL audit login requires TLS (`DBPENTEST_PG_SSLMODE=prefer` restores
  the old behaviour).
- Snapshots are only taken when the VM's address can be confirmed (static IP in the guest
  config or the QEMU guest agent); the Proxmox token needs `VM.Audit` and
  `VM.GuestAgent.Audit`. `PROXMOX_VMID_RANGE` can limit which VM IDs are touched.
- Database: `db/schema.sql` adds the column `targets.cf_voorstel` and the table
  `ingetrokken_sessies` (both idempotent).

### Added
- **Code scan of own repositories and images** (`/codescan`, `python -m backend.codescan`):
  runs Semgrep, gitleaks, Trivy, Grype, pip-audit, npm audit, govulncheck and OpenSSF Scorecard
  against the repository and published images of this platform and of every own project, and
  bundles the results per project (status per scanner, findings per severity, merged across
  tools, Markdown and JSON export). Only repositories of `CODESCAN_EIGENAARS` and images under
  `CODESCAN_IMAGE_PREFIXEN` are allowed; no server is contacted. See `docs/codescan.md`.
- **Code-scan image** (`Dockerfile.codescan`, service `codescan`, release image
  `pentest-codescan`): every scanner pinned (base images by digest, Python tools by hash),
  non-root, read-only, without capabilities and outside the host network.
- **Security scanning in CI** (`security.yml`): CodeQL (Python, JavaScript and the workflows
  themselves), Semgrep community rules, and Trivy on the orchestrator and database images and
  on the Dockerfiles/compose files. Results appear in the repository's Security tab; they do
  not block pull requests. Runs on every pull request, on `main` and weekly.
- **OpenSSF Scorecard** (`scorecard.yml`): weekly supply-chain check of the repository,
  published to the Security tab and the public Scorecard API.

### Changed
- **Development moved to this repository** (`jbogaert-labs/pentest` is now the source; there is
  no separate private export any more). The full test suite (about 2,700 tests, including the
  database and end-to-end tests), the backlog, the operations runbook and the self-deploy
  timer for a home-lab install now live here too.
- **CI** now runs everything on every pull request: gitleaks plus a scan for internal
  addresses and names, ruff, pip-audit, all tests against a throw-away PostgreSQL 16 with
  coverage (diff coverage on pull requests), a browser smoke test of the UI, the docs build,
  and builds of the orchestrator, database, plugin, scanner and Wireshark images.
- **Dependabot** opens one grouped pull request per week for Python packages, Docker base
  images and GitHub Actions.
- **Documentation in English**: the operations runbook (`docs/runbook.md`), the testing
  guide (`docs/testen.md`) and the server deploy guide (`deploy/README.md`) are translated.
  Planned work is tracked in GitHub Issues instead of `BACKLOG.md`.
- **Developer documentation in English**: the architecture and trust-boundary document, the
  client engagement guide, the module guides (web, database and infra pentest, light scans),
  the update guide and the contributor guides (translations, disputing a finding, adding a
  detection rule) are translated. The app itself stays fully bilingual (Dutch/English).

### Fixed
- **Dashboard and report count the same findings.** The engagement report also counted open
  findings without a target and on targets taken out of scope, so the dashboard could say
  "0" while the report said "5 open". All views now use one rule (linked target, in scope,
  not archived, not on the never-touch list).
- **Crash report export**: shortened IPv6 addresses (`fe80::1`, `2001:db8::5`, `::1`) are now
  masked too; before, only the full notation was.
- **Crash report export**: the e-mail masking pattern could take over a second on long log
  lines without an `@` (quadratic regex); it now has bounded lengths and stays linear.
- **Crash report download** uses the shared, safe `Content-Disposition` header builder.
- **English interface**: the engagement report follows the visitor's language when no
  `?taal=` is given, the reason an engagement cannot be activated is translated, and the
  developer notes at the top of each template are no longer sent to the browser.
- **Live update log** (*About & updates*): lines go through the same secret redaction as the
  action log before any logged-in user can read them.
- The **Traffic (Wireshark)** module is labelled *Experimental*, like the other infra modules.
- **The scheduler no longer stalls silently.** The AI assessment after each cycle ran inside
  the cycle and could hold the scheduler for hours with a slow model, so later windows were
  skipped. It now runs in the background, and the dashboard says why the scheduler is idle:
  a cycle that hangs, every target unreachable, or no cycle for two hours.

### Security
- **Locked mode no longer shows any data.** Without a way to sign in (login mode `auto`, no
  complete OIDC configuration and no local account) the dashboard used to serve every read:
  findings, raw tool output, reports, CSV/JSON exports, the action log, the engagement archive
  with client contact details, and a live Proxmox call with the stored token. Locked mode now
  serves only a set-up page that explains how to create the first account, plus `/health`,
  static files, the language switch and STOP. Reading a page in this state no longer writes
  to the action log. *(Security review PT-01, High)*
- **A visitor without a session is never an administrator.** With `AUTH_BEHEER_GROUPS` empty,
  the administrator check also passed a request without any session, so the second lock in
  the route handlers was open exactly when the login was. *(PT-01)*
- **`GET /proxmox/test` requires an administrator.** It uses the stored Proxmox token and
  lists the node's guests. *(PT-01)*
- **Secret form fields never reach the action log.** Redaction worked on field names only,
  so the Nginx Proxy Manager field `login` (`e-mail:password`) was stored in clear text in
  the append-only action log. Every field that a module marks as secret is now redacted,
  whatever its name. **Action for existing installs:** change the NPM password of every
  target that was saved with a login; the old log rows cannot be edited. *(PT-03, Medium)*
- **sqlmap no longer follows redirects to other hosts.** With `--batch`, sqlmap answered its
  own "follow this redirect?" question with yes and repeated its test requests against the
  address in the `Location` header, outside the scope gate. The catalogue entry now carries
  `--ignore-redirects`, existing databases are updated by the web seed, and the attack
  engine adds the option itself when an older catalogue row lacks it. A regression test
  with two loopback listeners checks that the second address stays silent.
  *(Security review PT-02, High)*
- **Deep web profile stays on the checked host.** nuclei is now always pinned to the
  address the scope gate just checked (host name as SNI and `Host` header) and never follows
  redirects (`-dr`); whatweb no longer follows redirects (`--follow-redirect=never`); ZAP is
  skipped when the start URL redirects to a host outside the scope. Before, these tools
  resolved the host themselves and followed redirects to any host, so another system could
  be fingerprinted and filed under the in-scope target. `docs/webpentest.md` now states
  what each tool does. *(PT-05, Medium)*
- **STOP now stops everything, including what is already running.** *(Security review
  PT-04, Medium)*
  - The kill switch is checked in the runner itself, so a manual run from the dashboard
    (`POST /run`) is refused while STOP is on, just like the scheduler and retests. Before,
    the button for a single attack kept working with the red STOP active.
  - A catalogue attack no longer blocks until it ends: the engine checks every second and
    stops the command inside the attack container (`timeout -k 10` for tools that ignore
    the signal). The run is marked as aborted and the rollback runs as usual. A new
    **Abort run** button on the run page stops a single run.
  - The check fails closed: when the database cannot be read, STOP counts as active for
    the scheduler and the web, database and infra modules.
  - The STOP button also writes `results/SCHEDULER_STOP`, so a stop survives a database
    outage; releasing STOP removes it.
- **ClusterForge proposes, the operator decides.** For a target that already exists, the
  inventory sync used to overwrite the target type, the attack and rollback permissions and
  the Proxmox VM ID and node, also for targets already in scope. It now only withdraws
  permissions automatically; anything that grants more, or a different VM ID or node, is
  stored as a proposal and shown on the target page for an administrator to apply. Clone
  markers are compared exactly instead of by substring, and the ClusterForge key is only
  sent over `https://` (new opt-out `CLUSTERFORGE_HTTP_TOESTAAN` for a trusted LAN).
  *(Security review PT-06, Medium)*
- **Snapshot and rollback are tied to the target address.** Before the first snapshot the
  orchestrator reads the guest's own address from Proxmox and refuses when it differs from
  the target address or cannot be determined. New setting `PROXMOX_VMID_RANGE` limits every
  snapshot, start, rollback and delete to a range of VM IDs. *(PT-07, Medium)*
- **The hard never-touch list works with the default configuration.** The host of
  `OLLAMA_URL` is now resolved (a host name used to leave the list empty), the
  orchestrator's own addresses are always included (new switch
  `SCOPE_EIGEN_ADRESSEN_BLOKKEREN`, on by default), and the list now also applies to
  catalogue attacks, not only to the web, database and infra modules. The effective list
  is logged at start-up, with a warning when it is empty. *(PT-08, Medium)*
- **The source install starts closed.** `config/config.env.example` now ships with an empty
  `SCOPE_ALLOWED_SUBNETS`, never-touch list, web allow-list and `SCOPE_CONFIRMED_BY`, and
  the built-in default scope is empty instead of `192.168.0.0/16`. The automatic "Homelab"
  engagement is only activated on an existing install that already has runs and a
  `SCOPE_CONFIRMED_BY`; a fresh install gets it as an inactive draft, and it never names a
  person the installer did not enter. **Existing installs:** make sure `config.env` sets
  `SCOPE_ALLOWED_SUBNETS` explicitly. *(Security review PT-09, Low)*
- **Safety switches refuse unreadable values.** `ONLY_PRIVATE_RANGES` and `WEB_CSRF_CHECK`
  used to switch off on an empty or mistyped value (`ture`). The orchestrator now refuses to
  start with a clear message; `on`/`off` and `ja`/`nee` are accepted too. *(PT-10, Low)*
- **The built-in web client connects to the address it checked.** It resolved the host for
  the scope check and then let the HTTP library resolve it again, so a DNS answer that
  changed in between could reach an unchecked address. Every request and the TLS check now
  connect to the checked address, with the host name as SNI and `Host` header. *(PT-11, Low)*
- **Traffic capture accepts local interface names only.** The interface field allowed
  `TCP@host:port`, which makes dumpcap open a remote capture connection outside the scope
  gate. *(PT-12, Low)*
- **Loopback, link-local, multicast and reserved addresses are never a target**, whatever
  the configuration says (Python's `is_private` counts loopback and link-local as private).
  *(PT-20, Info)*
- **Sign-in throttling per client address** (`LOKAAL_IP_POGINGEN`, default 10): after that many
  failed local sign-ins from one address within `LOKAAL_SLOT_MIN` minutes, the sign-in page
  answers HTTP 429 without checking the password. A locked account still accepts the correct
  password and code, and failed attempts during the lock no longer extend it, so nobody can keep
  the only admin account locked from the network.
- **Action log no longer accepts anonymous noise**: requests without a session (STOP, language,
  sign-in page) are logged as `anoniem` with the client address, without any form values, and
  at most once per address and path per minute (suppressed requests are counted in the next row).
- **Single sign-on users are read-only unless `AUTH_BEHEER_GROUPS` is set**: previously an empty
  list made every user that the identity provider let through an admin. Local accounts keep
  their own role. A warning is logged at startup when SSO is on without admin groups.
- **Credentials stay off plain HTTP**: the Nginx Proxy Manager check no longer sends its login
  to an `http://` admin API unless `INFRA_NPM_HTTP_LOGIN=true`; the PostgreSQL audit login
  requires TLS by default (`DBPENTEST_PG_SSLMODE=require`); a warning is logged when
  `OLLAMA_URL` points to a remote host over plain HTTP.
- **PDF reports cannot fetch external resources**: the renderer only loads embedded `data:`
  URLs, so a finding text can no longer make the server request a URL or read a local file.
- **Release workflow pins every GitHub Action to a commit SHA.**
- **Content-Security-Policy now sets `form-action`.** Forms may only post to the app itself
  (plus the Authentik host when OIDC login is configured, for the logout redirect). Before,
  `default-src` did not cover form targets, so injected markup could post data to any site.
  Found by an OWASP ZAP baseline scan of a local test instance.
- **The orchestrator image no longer runs as root.** It switches to a dedicated user
  (uid/gid 10001). The one-line install and the Lokale AI plugin also set this user in their
  compose file, and the migrate step hands the results volume to it, so existing installs
  keep their data. The home-lab stack (`docker-compose.yml`) keeps running the orchestrator
  as root on purpose, because it drives the attacker container through the Docker socket.
- **Signing out now ends the session on the server.** The session is a signed cookie; before,
  a copy of it kept working after logout until the maximum session age (12 hours by default).
  Each login now carries a random session id that logout revokes (new table
  `ingetrokken_sessies`). Sessions issued before this update count as expired, so everyone
  signs in once more after upgrading.
- **Protection against DNS rebinding.** Requests for an unknown host *name* get HTTP 421. IP
  addresses, `localhost`, single-label names and private suffixes (`.lan`, `.local`,
  `.home.arpa`, `.internal`, ...) always work, as do the hosts of `AUTH_REDIRECT_URL`,
  `ORCHESTRATOR_UI_URL` and `WEB_TOEGELATEN_ORIGINS`. If you open the dashboard by a public
  DNS name, add it to the new setting `WEB_TOEGELATEN_HOSTS` (`*.domain` allowed).
- **Dynamic pages are no longer cached** (`Cache-Control: no-store`), so findings, logs and
  API tokens do not linger in browser or proxy caches.
- **Unauthenticated CPU exhaustion fixed.** The action-log redaction of long command-line
  options was quadratic on input such as `--A--A--A...`; a rejected cross-site request with
  such a path cost about 10 seconds of CPU. The pattern is now linear and the regex fuzz test
  covers this shape.
- **Log lines cannot be forged.** Line breaks and control characters in logged values (login
  names, URL parameters, target names) are neutralised centrally, so the container log and
  the log file always get one line per message.
- **Invalid input returns 400 instead of 500.** Adding a target with something that is not an
  IP address (or with a NUL character or an out-of-range number) crashed with a database
  error; it is now validated, and any value PostgreSQL refuses as data gets a clear 400 page.

Found by a deep scan of the code (CodeQL security-extended, Semgrep community rules, bandit,
gitleaks, pip-audit, Trivy) and of the web interface (authenticated OWASP ZAP full scan plus
manual tests of authentication, sessions, CSRF, XSS, headers and the role matrix) against a
local test instance.

## [0.10.0] - 2026-12-19

New non-destructive scans in the deep web-pentest profile, a passive traffic module with a
Wireshark plugin, a crash reporter and a much richer *About & updates* page. The scanner and
Wireshark containers are now published release images. No database migration: the crash
reporter settings use the existing `app_instellingen` table.

### Added
- **Deep profile: DNS and e-mail hygiene** (`dns`): one `dig` call with plain lookups checks
  SPF (missing, `+all`/`?all`, duplicate records), DMARC (missing, `p=none`), CAA and DNSSEC
  for the target's domain. No zone transfer; skipped for IPs and internal domains (`.lan`,
  `.internal`, `.home.arpa`…); TXT contents are never stored.
- **Deep profile: technology fingerprint** (`whatweb`, aggression 1 = one GET): recognised
  web server, CMS and framework versions are listed and, for known products (nginx, Apache,
  PHP, WordPress, Drupal, IIS, Tomcat, Grafana…), fed into the CVE enrichment as CPEs.
- nuclei also runs the `takeover` templates by default (dangling CNAME / subdomain takeover).
- **Release image `pentest-scanner`** (linux/amd64 + linux/arm64) with build provenance, next
  to the orchestrator and database images. All release images now also carry an SBOM.
- **CI workflow** for pushes and pull requests: ruff, config/detection-rule/namespace checks,
  version pins, pytest, shellcheck, `mkdocs build --strict`, and a build + smoke test of the
  scanner image (every tool starts as non-root, read-only, without capabilities).
- **Infra module "Traffic (Wireshark)"** (`backend/infra_verkeer.py`): listens passively for
  a bounded time to the traffic of your own hosts (allowlist `VERKEER_ALLOWLIST`, empty by
  default) and reports 48 checks: cleartext passwords and sign-ins (Telnet, FTP, HTTP Basic,
  login forms over http, POP3/IMAP/SMTP, LDAP, PostgreSQL, SNMP community and SET, MQTT,
  Redis AUTH, SIP, HSRP/VRRP/OSPF/RIP), the Docker API on 2375 without TLS, NFS AUTH_SYS,
  weak encryption (old TLS, weak ciphers, SSH-1, SMBv1, SMB without signing, NTLMv1,
  Kerberos RC4, RDP without NLA, weak certificates in the handshake, anonymous NTLM/FTP) and
  LAN risks (LLMNR, NBNS, WPAD, mDNS, UPnP/SSDP, NTP mode 6/7, AXFR, DNS straight to the
  internet, rogue DHCP server or IPv6 router, duplicate IPs in ARP, CDP/LLDP). Nothing is sent; the capture lives
  only on the container's tmpfs and is always deleted after the analysis. Also available as
  an autonomous light scan (`--module verkeer`).
- **Wireshark plugin** `wireshark/pentest.lua`: the same rules as a Lua postdissector for
  Wireshark and tshark (`pentest.ernst == "hoog"`, Expert Information > Security).
- **Release image `pentest-wireshark`** (`Dockerfile.wireshark`, linux/amd64 + linux/arm64,
  SBOM + provenance): dumpcap + tshark + the plugin, non-root, only dumpcap gets
  `NET_RAW`/`NET_ADMIN` via file capabilities, read-only. CI builds it and runs a smoke test
  (the plugin loads with all rules, tshark runs as non-root without capabilities); the
  one-click self-update rebuilds it when `Dockerfile.wireshark` or the plugin changes.
- **Admin > Crash reports** (`/beheer/crashrapport`): unexpected errors (a request that
  crashes, a crashed thread, or any `log.exception` in a background task) are stored locally,
  grouped per fingerprint with a counter, redacted like the audit log. Administrators can turn
  it on/off, choose how many log lines go into the export, record a test crash, export a
  `.txt` crash log (IP and e-mail addresses masked by default) and open a pre-filled GitHub
  bug report (version, install type, error title; never the traceback). Nothing is sent
  automatically. New settings `CRASH_RAPPORT`, `CRASH_MAX`, `CRASH_ISSUE_URL`.
- **About & updates**: current and newest version side by side, the changelog of *every*
  release between them (not only the latest), both support buttons (Sponsor on GitHub, Buy
  me a coffee) at the top, and a **live update log**: `deploy/self-update.sh` now writes its
  full output (backup, docker build, health check, rollback) to `update/update.log`, and the
  page streams it while an update runs and reloads when the new version is up.
- **ClusterForge guidance** on About & updates: a clear "never do this under ClusterForge"
  list (no self-update, no manual `git pull`/`docker compose up` on nodes, no restores during
  a task, no version edits on a node) with the reason, also shown (collapsed) on installs
  without ClusterForge together with how to switch to `UPDATE_BEHEER=clusterforge`.
- Admin navigation (About & updates, Crash reports, Notifications) and an *Admin* link on the
  dashboard.
- The *Sponsor on GitHub* link can now be set in the UI, like the coffee and docs links.
- Tests for the update logic, the crash reporter, and a check that every translation key used
  in a template exists in every language.

### Changed
- The scanner image cross-compiles nuclei on the build platform instead of under QEMU, so the
  arm64 release build takes minutes instead of tens of minutes.
- `DIEP_TOOLS` defaults to `nmap,testssl,nuclei,zap,dns,whatweb`.

### Fixed
- One-click self-update (`deploy/self-update.sh`) now rebuilds the scanner container when
  `Dockerfile.scanner` or `docker-compose.yml` changes (non-fatal), so new tools arrive with
  the update.
- `deploy/self-update.sh`: `printf | grep -q` under `pipefail` could report "not found" by a
  SIGPIPE race (shellcheck SC2337); replaced by here-strings.

## [0.9.2] - 2026-12-17

Bilingual finishing touches: the last Dutch text that still came through in the English
interface. No database migration; just pull the new images.

### Fixed
- **Run page and run comparison**: severities in the "new / worse / gone" list
  (`[HOOG]`, `[MIDDEL → HOOG]`) and the comparison warnings are now translated.
- **Watchdog reason** for an aborted run (several sentences: no progress since…, last step,
  snapshot untouched) is translated sentence by sentence, including durations (`2 h 5 min`).
- **Engagements page**: error banner, the "closed now" reason (no active engagement, window
  over…), the target-import result and the event list (created, changed, activated…)
  follow the visitor's language.
- **Dashboard and infrastructure**: cycle/run trigger (`manual`) and the abort reason in
  the runs table.
- **Web pentest run**: the scan profile (light / heavy / deep).
- **Target page**: ClusterForge patch status; "CVEs" column header in English.
- **About & updates**: the reason a release check failed (no connection, HTTP error…).
- 404 messages of the web, infrastructure and database modules ("unknown run").

## [0.9.1] - 2026-12-16

Bilingual clean-up: with the interface in English, no Dutch text should come through
any more (and the other way round). No database migration; just pull the new images.

### Fixed
- **Finding titles and explanations** from the nmap/web/TLS/SSH rules, the web pentest
  (exposed files such as `.git`, `.env`, Actuator, phpMyAdmin, cookies, rate limiting) and the
  database module are now translated everywhere they are shown: dashboard, target page, run
  page, run comparison and the target's history.
- **Attack module names and descriptions** (exploit catalogue) are translated in the
  dashboard, the matrix, the run list and the report.
- **Client report and CSV/JSON export**: finding title, explanation and module name follow
  the report language (they stayed Dutch in the English report); "Own environment" for the
  homelab engagement.
- **Fix proposal on the target page** follows the visitor's language (it was always Dutch).
- **Infrastructure modules**: field labels, help texts, examples, light/heavy profile
  explanations, notes and details on the run page; Proxmox, NPM, Authentik, Docker, SSH and
  segmentation reasons that were glued together in code are now whole, translatable sentences.
- **Sign-in, locked and error pages** (Authentik and local sign-in, read-only, API token,
  report/export/compare errors) are shown in the visitor's language, with a matching
  `<html lang>`.
- Free-text reasons from the backend (blocked attacks, retests, watchdog, ClusterForge sync,
  duplicates, imports, accepted risk, CVE/NVD) got their English translation.
- Raw run output messages (truncated, hidden, cleaned up) follow the visitor's language.
- "Choose two different findings" pop-up and the "retest" label on the dashboard.

### Changed
- CLI tools (`python -m backend.lokale_accounts`, `python -m backend.scan`) speak the
  installation's default language (`APP_TAAL`). `backend.scan` also accepts English options:
  `--light`, `--target`, `--overdue-only` and `--module all`.
- Network segmentation policy accepts `all` / `none` next to `alles` / `geen`.
- The AI verdict's explanation is written in the installation's default language
  (it was always Dutch).
- `/metrics` help texts are in English (metric and label names unchanged, so existing
  dashboards and alerts keep working).
- The client archive's `FOUTEN.txt` / `ONTBREEKT.txt` are written in Dutch and English,
  like the reports in it.

## [0.9.0] - 2026-12-14

First public, versioned release. It bundles everything built so far, including the
plugin images on GHCR (see *Added* below).

### Highlights
- **Safety first:** attacks only run inside the active engagement's scope, a never-touch
  list always wins, production targets get read-only scans only, and every destructive
  attack needs a disposable clone, explicit permission and an automatic Proxmox snapshot
  (enforced in the runner, the scheduler *and* a database trigger).
- **Kill switch** in the UI and as a file sentinel; autonomous runs only in a fixed window.
- **Findings tracker:** severities, triage with reasons, owners, deadlines and SLA,
  targeted retests, duplicate merging, hardening score with coverage.
- **Local AI verdict** per finding and run (Ollama), with backoff when the model is down.
- **Engagements:** scope, time window, maximum destructiveness, authorisation document,
  reports in client style (HTML/PDF, English and Dutch), CSV/JSON export, archive with
  SHA-256 manifest.
- **Immutable action log** (append-only, hash chain).
- **Web pentest module** for your own sites and apps, with a prioritised fix report.
- **Sign-in:** local accounts with MFA, optional Authentik (OIDC / forward auth) on top.
- **Notifications** via ntfy (new/worse/resolved only, one problem ID per issue).
- **ClusterForge integration** (optional): inventory sync, findings push, patch status.
- **About & updates** (Admin): version, commit and build date; release check on GitHub
  Releases with release notes; one-click self-update with backup, health check and
  automatic rollback; "Managed by ClusterForge" mode with the exact update steps.
- **Multilingual UI** (English, Dutch): every screen, statuses and severities included;
  language per user and a default per installation. Add a language with one JSON file.
- Configurable documentation and "Buy me a coffee" links (no pop-ups, nothing hardcoded).

### Getting started
- One-line install:
  `curl -fsSL https://docs.jbogaert.be/pentest/install.sh | bash` (Linux, amd64/arm64)
  and `irm https://docs.jbogaert.be/pentest/install.ps1 | iex` (Windows, Docker
  Desktop). Checks CPU, RAM and disk, offers to install Docker, creates `.env` with random
  secrets and never overwrites it, so the same command also updates. Uses
  `deploy/compose.yaml` (prebuilt images for linux/amd64 and linux/arm64, safe read-only
  edition, port 8090).
- Requirements table (minimum and recommended) in the README and the install docs.
- From source: `deploy/install.sh` (git checkout, full stack), Docker Compose.
- Release workflow runs when a GitHub Release is published by hand and only adds the
  image digests to it.
- Documentation site (MkDocs, English and Dutch): install, configuration, backup,
  updating, FAQ.
- Demo data (`db/seed_demo.sql`) to try the app without your own network.

### License
- GNU AGPL-3.0 (`LICENSE`). A "Source code" link in the footer bar (`BRONCODE_URL`)
  covers the network-use clause.


### Added
- First public release in `jbogaert-labs/pentest`: images `ghcr.io/jbogaert-labs/pentest-orchestrator`
  and `ghcr.io/jbogaert-labs/pentest-db` (amd64 + arm64), documentation at docs.jbogaert.be/pentest/.
- `NAMESPACE` holds the GitHub/GHCR owner in one place; `python scripts/namespace.py --zet <org>`
  rewrites every repo, image and Discussions link, and the tests fail when one drifts.
- `CONTRIBUTING.md`; secret scanning with gitleaks in CI (`.gitleaks.toml`).
- New GitHub start page (README in English and Dutch) with logo and screenshots from demo
  data (`docs/assets/`), and `deploy/env.example` for a manual Compose install.
- *About & updates*: "💖 Sponsor on GitHub" and "☕ Buy me a coffee" buttons (`SPONSOR_URL`,
  `KOFFIE_URL`, both set by default; empty hides the button). `DOCS_URL` now defaults to
  the documentation site.
- Plugins that are not stable yet are labelled **Experimental** in the app (the six
  infrastructure modules and the database module; list in `backend/stabiliteit.py`).

### Changed
- Example values instead of real internal addresses and host names in the docs
  (`docs/aanvalsplan.md`, `docs/runbook.md`, ...) and in `config/config.env.example`
  (`SCHEDULER_DESTRUCTIVE_SUBNETS` is empty there too).

### Fixed
- Dashboard, report and `/metrics` now count open findings the same way: findings on
  archived targets or targets in `SCOPE_NEVER_TOUCH` no longer count.
- A target in the never-touch list is labelled "never touch" instead of "production".
- *About & updates* no longer claims "Managed by ClusterForge" just because a
  ClusterForge integration URL is set (`UPDATE_BEHEER=auto` now means `zelf`); the build
  date falls back to the date written during the image build.
- `/webpentest`, `/infra`, `/dbpentest` and `/opdrachten` show the same version as the dashboard.
- The language picker no longer stretches on sub-pages.
- `/infra` shows why a light scan failed, with a link to the run.
- Bilingual: titles and fix advice of all findings (web, infra, database), the verdict,
  the dashboard messages after an action and the 403/413/500 error pages now follow the
  chosen language. ntfy messages now use the box language (`APP_TAAL`); module Markdown
  downloads and free-form backend error reasons (scope refusals, failed runs) follow
  the chosen language too.

### Security
- Swagger `/docs`, `/redoc` and `/openapi.json` are off by default (`API_DOCS=false`).
- `/.well-known/security.txt` (RFC 9116), reachable without login (`SECURITY_CONTACT`).

### Added
- Own TLS score (SSL Labs-like) and header score (Observatory-like) per web run, measured
  locally by the box (no external service), shown on the run page, the overview and the
  Markdown report; included in the weekly light web scan.
- Public docs follow the release rule: `docs/<page>.md` (English) + `<page>.nl.md`
  (Dutch), MkDocs Material + mkdocs-static-i18n, new Security page. The docs workflow only
  builds (`mkdocs build --strict`); publishing to Pages happens centrally.
- Version line in the header of the three helper scripts; `/infra` offers them for
  download with their sha256.

### Changed
- No installation-specific defaults anymore: `NTFY_URL`, `CLUSTERFORGE_RUN_STATUS_URL`,
  `WEBPENTEST_ALLOWLIST` and `SCHEDULER_DESTRUCTIVE_SUBNETS` are empty by default (off /
  nothing allowed). The AI server (host of `OLLAMA_URL`, if it is an IP) is always refused
  as a web/database target, next to `SCOPE_NEVER_TOUCH`.

### Privacy
- No telemetry. The only outbound connections are the ones you configure (see PRIVACY.md);
  the release check runs only when you click it.

### Added
- **Plugin delivery (published images):** `deploy/plugin/compose.yml` installs the
  orchestrator from pinned GHCR images without a checkout or build
  (`ghcr.io/jbogaert-labs/pentest-orchestrator` and the new `ghcr.io/jbogaert-labs/pentest-db`
  with the schema built in, `Dockerfile.db`). Non-destructive only: no Docker socket, no
  attacker container, scheduler/destructive/ClusterForge fixed off, empty scope, login
  required, database on a unix socket only. Includes a ready catalog entry for Lokale AI
  (`deploy/plugin/lokale-ai/pentest/`). The release workflow now pushes both images and
  lists their digests. See `deploy/plugin/README.md`.
- `SCOPE_ALLOWED_SUBNETS` also accepts commas; a missing `config/eigen-projecten.json` now
  means "no own projects" instead of an error; without a session-secret file the session
  key is generated once in `RESULTS_DIR` so logins survive a restart.
- **Autonomous light scans:** the box itself runs the light (read-only) profile of the web
  and infra modules on saved targets, in a configurable window (default the :45-:00
  pentest window) and rhythm (default weekly), with ntfy notifications without IP
  addresses. Heavy or destructive checks never run autonomously. See `docs/lichte-scans.md`.
- **CLI** `python -m backend.scan --licht --module ...` to start light scans on the box
  without logging in to the dashboard.
- **Web pentest profile "deep (non-destructive)"**: the light checks plus nmap on all TCP
  ports (safe scripts only, own LAN addresses only), testssl.sh, nuclei (safe tags,
  rate-limited, no external callbacks) and an OWASP ZAP baseline (passive). The tools run in
  a new lightweight `scanner` container (no Kali; non-root, no capabilities, read-only) and
  a `zap` container. Manual only, with the extra confirmation. See `docs/webpentest.md`.
- **Web pentest via NPM**: connect to the NPM IP (own LAN VIP) and send the host name as Host
  header and TLS SNI, so a proxy host is tested by its real name without Cloudflare. The page
  lists the host names from the last NPM check that pass the web scope.
- **Zabbix and ntfy**: Zabbix agent (10050) is in the light port lists (SSH/hosts and
  segmentation, management port), 10051 and 2586 in heavy. An open agent gets one read-only
  `agent.version` query; an answer means it accepts more than the Zabbix server. The web pentest
  recognises an ntfy server and reports anonymous read access and open sign-up (GET only).
- **Light scans outside the manifest**: `LICHTE_SCANS_EXTRA_WEB` adds web targets (e.g. the ntfy
  server) to the autonomous light scans, behind the same scope gate.
- **Whitelist advice** (CrowdSec/fail2ban) next to every heavy/deep confirmation, with the box IP
  from `ORCHESTRATOR_BRON_IP`.

- **Fewer false positives** (security bundle supplement 3): a self-signed certificate or plain
  http on an own internal VIP is *info* (no more grade F), also for testssl/nuclei in the deep
  profile; regreSSHion based on the SSH banner is *info*; the CVE table says it is banner-based
  and not counted; nmap CPEs split `10.0p2` into version + update (far fewer wrong CVE matches);
  port 53 open on every probe host is recognised as a firewall DNS redirect; ZAP's
  anti-CSRF-token heuristic and CORS without credentials on ntfy are *info*.

### Security
- Audit secrets of the infra and database modules (Proxmox/Authentik tokens, NPM login,
  database audit password) are now stored **encrypted** (AES-256-GCM, bound to the target).
  Key in `config/geheim_sleutel` (`GEHEIM_SLEUTEL_FILE`); existing plain-text files are
  encrypted on first read. The page still shows only the last 4 characters.

### Changed
- Network segmentation page explains that the orchestrator's own zone needs its own line
  with at least one probe host; clearer error message.
- No separate Kali machine any more: new attack runs default to the attacker container.

### Fixed
- A stopped or interrupted web/infra/database run no longer stays "running" until a restart:
  the stop button and the next light-scan round clean it up.
- Web pentest: targets can be marked **behind NPM** (form checkbox or `achter_npm` in the
  manifest). Missing HTTPS is then *info*; direct reachability of the backend outside NPM
  is reported as *medium*.
- The AI sweep skips findings on never-touch targets (old runs) instead of retrying them.
- Starting a run no longer marks a run that is still alive in another process (CLI) as
  failed: runs keep a heartbeat and only runs without one are cleaned up.
- Scripts that only import the infra core now find all infra modules (they register
  themselves).
- SSH/hosts module: port 3389 (or 5900) is only reported as RDP (or VNC) after a harmless
  protocol check; another service on that port (e.g. an Authentik LDAP outpost) is *info*.
- Network segmentation without a policy reports open ports as *info* and suggests a
  starting policy based on the zones.
- Duplicate keys in `config/config.env` are reported at startup and by auto-deploy (names
  only); `scripts/config_ontdubbel.py --schrijf` comments out the ignored earlier lines.
- The AI sweep no longer fails as a whole on one old destructive run whose target is now
  production: the database safety trigger only re-checks a run when its status, target,
  attack or snapshot changes (still hard on insert and on every status change).
- An nmap run where no single port answered (target off or filtered) is now *aborted:
  target unreachable* instead of *succeeded*; the scheduler skips the rest of that target
  for the cycle.
- Web pentest: no HSTS finding when the target is an IP address (browsers ignore HSTS on
  IPs); a note asks to test the host name instead.
- Web pentest: single-page-app fallbacks (index.html on every path) no longer show up in
  the endpoint list.

### Added (logging)
- Persistent log file `results/logs/orchestrator.log` (rotating, same redaction as the
  container log; `LOG_BESTAND`, `LOG_BESTAND_MB`, `LOG_BESTAND_AANTAL`), so logs survive a
  container recreate. Every web and infra check is logged (name, duration, number of new
  findings; never content or secrets).
