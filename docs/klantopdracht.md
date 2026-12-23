# A client engagement from start to finish

This is the complete guide for one engagement, from the authorisation document to the
archive. Runbook §9 is the short version. The reasoning behind every gate is in
`docs/architectuur.md`.

The routes and files between backticks are checked in CI
(`tests/test_klantopdracht_doc.py`). If a route or file disappears, that test fails.

> **Rule of thumb:** without an active engagement nothing runs, not even a scan. An
> engagement only restricts. The global gates (scope, target type, permission, snapshot)
> always apply, whatever the engagement allows.

In the UI an engagement is called *opdracht* in Dutch; the routes keep that name
(`/opdrachten`).

## 0. Before you start: what you need

| What | Why |
|---|---|
| Signed authorisation document (PDF) | Without it a client engagement cannot be activated |
| Scope as a CIDR list + any exclusions | Must fall inside the box's `SCOPE_ALLOWED_SUBNETS` |
| Time window (start/end) and optionally a daily window | Outside the window the engagement gate refuses every run |
| Contact person at the client (name, email, phone) | Required for a client engagement; the person you call during an incident |
| Maximum destructiveness | `read-only`, `intrusive` or `exploit`; read-only by default |

An "own environment" (your own lab) may do without a contact person, but even then an
authorisation note is recommended.

## 1. Creating the engagement

Go to `/opdrachten` and fill in the form (saving goes through `POST /opdrachten`):

- **Client and name**: they appear on the report and in the name of the archive.
- **Scope**: one CIDR per line. Every range must fall inside `SCOPE_ALLOWED_SUBNETS`,
  otherwise the engagement cannot be activated. **Exclude** always takes precedence over
  scope.
- **Time window**: start and end (stored in UTC, shown in the time zone of the app, `TIMEZONE`). After the end
  the gate refuses everything, even if the engagement is still marked "active". You get an
  ntfy notification `OPDRACHT_WAARSCHUW_UUR` hours before the end (default 24) and one more
  if it has expired but is still active (`backend/opdrachtwacht.py`).
- **Daily window** (optional): e.g. 19:00-07:00 in the time zone of the app. A window across midnight
  works.
- **Max. destructiveness**: the heaviest kind of attack this engagement allows.
- **Autonomous allowed**: whether the scheduler may run on its own inside this engagement.
  Autonomous destructive runs are additionally bound to `SCHEDULER_INCLUDE_DESTRUCTIVE`
  (off by default) and to the disposable VLAN.
- **Rules**: free text with the agreements (included in the report and the archive).

Then upload the authorisation document through the button on the engagement
(`POST /opdrachten/{eid}/toestemming`). The file can be retrieved later through
`GET /opdrachten/{eid}/toestemming` and is also part of the archive. Allowed are PDF, PNG,
JPG, TXT, DOCX, EML and MSG up to 20 MB. The content must match the type: a renamed file
(e.g. HTML or a program saved as `.pdf`) is refused. On the box the document is stored with
mode 600, in a directory with mode 700. Every download of the document is recorded in the
action log (who, when, which hash).

Optional: the client's branding (logo, colour) for the report through
`POST /opdrachten/{eid}/huisstijl`.

Every change is recorded in the engagement audit and in the action log
(`backend/actielog.py`).

## 2. Linking targets

Two ways:

1. **One target**: on `/opdrachten`, attach an existing target to the engagement
   (`POST /opdrachten/doel`).
2. **CSV import** (`POST /opdrachten/{eid}/doelen-import`, code in
   `backend/doelimport.py`). Paste or upload a CSV with one line per target:
   `ip[,hostname[,rol[,vm_id[,proxmox_node[,vm_type]]]]]`; a header line is allowed.
   - First you get a **preview**: per line *new*, *link* or *refused* with the reason
     (outside the global scope, outside the scope of this engagement, excluded, invalid IP
     or host name, duplicate). Nothing is stored yet.
   - On **Import** everything is evaluated again and only the approved lines are stored.
     At most 500 lines.
   - New targets **always** come in as production (read-only scans only), and only *in
     scope* if you tick that box.

What is allowed on a target after that depends on the target type:

| Target type | What is allowed | Who sets it |
|---|---|---|
| `productie` (production, default) | Read-only scans only | Everyone, default |
| `wegwerp` (disposable) | Also intrusive/exploit, with a snapshot | Only the ClusterForge sync, for a `template-clone` |

A destructive run additionally needs `pentest_allowed` (from ClusterForge) and a successful
Proxmox snapshot. Otherwise the database triggers refuse it themselves.

## 3. Activating

Button **Activate** (`POST /opdrachten/{eid}/activeer`). Only one engagement can be active
at a time: the previous one is deactivated in the same transaction.

Activation only succeeds when:

1. the scope is filled in;
2. there is an authorisation document (required for a client engagement);
3. there is a contact person (except for an own environment);
4. the time window has not ended yet;
5. every scope range falls inside `SCOPE_ALLOWED_SUBNETS`.

If it fails, the reason is shown at the top of the page. Once it is active, a bar below it
says whether anything may run **now** (time window, daily window, permission) and, if not,
when it opens again. The usual per-target gates still apply after that. Scripts can fetch
the active engagement through `GET /api/opdrachten/actief`.

## 4. Running

Every run (button, retest or scheduler) goes through this engagement gate
(`backend/engagements.py`, `check_run`). In this order, it refuses when:

- there is no active engagement, or no authorisation document;
- the time window has not started yet or has already ended;
- it is currently outside the daily window;
- the target does not belong to **this** engagement (private ranges overlap between
  clients);
- the IP is excluded or falls outside the engagement's scope;
- the attack is more destructive than the engagement allows.

A refused run appears as *blocked* in the run list, with the reason. The trigger
`trg_runs_engagement` in `db/schema.sql` catches a direct insert.

Read-only recon (nmap, http-enum) is enough for a first picture. Attacks on a disposable
clone can be started per target from the target page.

## 5. Follow-up during the engagement

Everything is on the target page (`/targets/{target_id}`) and the dashboard:

- **Owner and deadline** per finding (`POST /findings/{finding_id}/opvolging`). The
  deadline follows from `SLA_DAGEN` per severity by default; overdue is shown in red.
- **My findings**: `?mijn=1` on the dashboard only shows what is assigned to you (based on
  your Authentik name or email).
- **Setting a status** (`POST /findings/{finding_id}/status`): e.g. Confirmed, In progress,
  Fixed, False positive or **Accepted risk**. An accepted risk needs a reason and an end
  date (at most `RISICO_MAX_DAGEN` days); after that it reopens automatically.
- **Bulk triage** (`POST /targets/{target_id}/bevindingen-bulk`): tick several findings and
  give them a status in one go, with one note. Rows hidden by the filter are never included
  silently. At most 200 at a time.
- **Duplicates**: merge them by hand (`POST /findings/{finding_id}/dubbel`), or all
  identical duplicates of a target at once (`POST /targets/{target_id}/ontdubbel`, the
  oldest one stays).
- **Retest** of one finding (`POST /findings/{finding_id}/hertest`): runs only the exploit
  that found the finding, through the same gates.
- **ClusterForge patch status** (`POST /targets/{target_id}/cf-patchstatus`): fetches what
  ClusterForge says has been patched. That is a *claim* (blue badge "CF: …"); only a retest
  proves it.

Findings are sent to the AI, redacted, for advice (`backend/ai.py`). That advice decides
nothing.

## 6. Closing

1. **Stop**: `POST /opdrachten/{eid}/stop`. From now on nothing runs inside this
   engagement any more. Stop before you generate the report, so it no longer changes.
2. **Report** (`GET /opdrachten/{opdracht_id}/rapport`, Dutch or English, HTML or PDF):
   - The PDF is generated in the background (`backend/rapportjob.py`): you get a waiting
     page (`/rapporten/{job_id}`) that refreshes itself and shows a download link as soon as
     the PDF is ready. The file stays on the box for 24 hours (mode 600) and is deleted
     afterwards. For a script, `?formaat=pdf&direct=1` returns the PDF immediately.
   - Per finding the report contains the deadline, a table of **accepted risks** (until
     when, why) and a **trend** compared to the previous report of the same engagement
     (open per severity, with the difference).
   - Every download is recorded in the action log.
3. **Archive** (`GET /opdrachten/{eid}/archief.zip`, code in `backend/archief.py`): the
   report in Dutch + English, findings with full history, runs, engagement audit, this
   engagement's action log with hashes, the authorisation document and a
   `MANIFEST.sha256`. Verify after unpacking: `sha256sum -c MANIFEST.sha256`. No raw attack
   output, no server paths.
4. **Keep**: archive + authorisation document together, outside the box (client file).

## 7. Cleaning up

- Raw output in `results/` is deleted automatically after `RESULTS_BEWAAR_DAGEN`
  (`backend/opruimen.py`).
- Old snapshots are cleaned up by `backend/cleanup.py`. It always leaves snapshots without
  a valid timestamp and snapshots of a run that is still busy.
- Targets remain after the engagement. Take them out of scope once the client is closed,
  so that a next engagement cannot reach them by accident.
- A hanging run or a snapshot that stays behind: see runbook §3. Do not clean up by hand in
  the database or on Proxmox without those steps.

## 8. Quick check: why does my run not start?

The messages below are shown in the language of the UI; the English versions are listed.

| Message starts with | Look at |
|---|---|
| "no active engagement" | §3, activating |
| "has not started yet" / "has expired" | Time window of the engagement |
| "outside the daily window" | Daily window (time zone of the app) |
| "target does not belong to the active engagement" | §2, linking targets |
| "is outside the scope" / "is excluded" | Scope and exclusions of the engagement |
| "allows at most …" | Max. destructiveness of the engagement |
| Something about target type, permission or snapshot | Global gates, see `docs/architectuur.md` §3 |
