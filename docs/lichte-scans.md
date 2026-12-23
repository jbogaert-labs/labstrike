# Light scans run by the host itself

*Code: `backend/lichtescans.py` (loop and logic), `backend/scan.py` (command line), table
`lichte_scans` in `db/schema.sql`.*

The orchestrator runs the **light** (read-only) profile of the web and infra modules by
itself, without anyone signing in to the dashboard. Heavy and destructive profiles **never**
run autonomously.

## What is scanned

| Module | Targets | Light profile |
|---|---|---|
| `web` | every app with a `web_url` in `config/eigen-projecten.json` (not `nooit_aanvallen`) | GET/HEAD/OPTIONS/TRACE only |
| `segmentatie` | saved targets on `/infra/segmentatie` | TCP connect to the probe hosts |
| `docker`, `ssh`, `proxmox`, `authentik`, `npm` | saved targets on `/infra/<module>` | see [`infra-pentest.md`](infra-pentest.md) |

On every scan each target goes through the module's scope gate again: allowlist, private
addresses only, and `SCOPE_NEVER_TOUCH` and the AI server (from `OLLAMA_URL`) always win. A
target that has fallen out of scope in the meantime gets the status `geweigerd` (refused).

## When

- A loop in the orchestrator, switched on with `LICHTE_SCANS_ENABLED=true` (off in a new installation),
  independent of `SCHEDULER_ENABLED` (that is the attack cycle).
- Only inside `LICHTE_SCANS_VENSTERS` (default `45-60` = minutes :45 to :00 of every hour).
  When the window closes, the running scan stops cleanly (`gestopt`, stopped) and that
  target follows in the next window.
- Rhythm: every target gets at most one successful scan per `LICHTE_SCANS_INTERVAL_UUR`
  (default 168 = weekly); after `mislukt` (failed) or `geweigerd` (refused) a new attempt
  follows after `LICHTE_SCANS_HERPROBEER_UUR` (24).
- One scan at a time, and never at the same time as an autonomous attack cycle or a run of
  the same module started in the UI (then `overgeslagen`, skipped; it is retried next time).
- Taking turns with the attack cycle: the cycle goes first, unless it ran in the previous hour and
  no light scan has had a turn since. A cycle that is due waits for the running light scan, and the
  light round then stops after that scan.
- Kill switch (STOP button or `touch config/SCHEDULER_STOP`) = nothing starts and the
  running scan stops.

## Starting it yourself (command line, no sign-in)

```sh
docker compose exec orchestrator python -m backend.scan --status
docker compose exec orchestrator python -m backend.scan --licht --module alle
docker compose exec orchestrator python -m backend.scan --licht --module web --doel vaultx
docker compose exec orchestrator python -m backend.scan --licht --module segment --alleen-achterstallig
```

`--licht` (light) is mandatory; the command line deliberately has no heavy profile. It
ignores the time window (it is your own command) but respects the kill switch. Exit code 0 =
everything done, 1 = at least one scan not done, 2 = not started.

## Results and notifications

The runs appear in `/webpentest` and `/infra` like any other run (started by
`scheduler:licht` or `cli:licht`); the `/infra` overview shows the latest light scans per
module. Notifications go through the central notification system (ntfy), without IP
addresses:

- `pentest-licht-<module>`: new findings (priority according to severity), and
  "Resolved" as soon as they are gone on a later scan;
- `pentest-licht-mislukt`: failed or refused scans, "Resolved" as soon as they succeed
  again.

## Network segmentation: the orchestrator's own zone

The orchestrator measures from its own zone. That zone must itself be a line in the zone
list, with a CIDR and at least one probe host (for example the gateway of that VLAN), and
*Zone of the orchestrator* must contain exactly that name. The probe host of the
orchestrator's own zone is not measured from the orchestrator; it is there for external
measuring points.

## Targets outside the manifest

`LICHTE_SCANS_EXTRA_WEB` = comma-separated URLs that get a light web scan in addition to the
`web_url`s from `config/eigen-projecten.json`, for example a central ntfy server. The same
scope gate applies (`WEBPENTEST_ALLOWLIST` for names, `WEBPENTEST_LAN_VIPS` for IP
addresses); anything outside it is refused. The `lichte_scans` table only stores a hashed
key (`web:extra:<hash>`), never the URL itself.
