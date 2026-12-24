# Running autonomously on a server

This lets the orchestrator on your host keep **itself** up to date through `git pull` and
run the pentests on a fixed schedule, without anyone having to log in.

Two parts: **(1) auto-deploy** and **(2) the autonomous scheduler**. Run all commands below
yourself on the host, as root.

> For a normal installation use the one-line installer and the release images
> (see [docs/install.md](../docs/install.md)). This page is for a host that builds the
> stack from a git checkout of this repository.

---

## 1. Auto-deploy through git pull

The host has a git checkout of this repository, in the examples
`/root/orchestrator-stack`. The script [`deploy/auto-deploy.sh`](auto-deploy.sh) performs
the deploy steps **idempotently**: it only rebuilds when something actually changed.

| Change on `main` | What the deploy does |
|---|---|
| nothing new | nothing (no-op, silent) |
| `backend/`, `web/`, `Dockerfile.orchestrator`, `docker-compose.yml` | rebuild the orchestrator |
| `Dockerfile.attacker` | rebuild the attack container (heavy image, only when needed) |
| `Dockerfile.scanner`, `docker-compose.yml` | build the scanner and pull ZAP (deep profile; not fatal) |
| `db/schema.sql` | reload the schema (idempotent) |
| `db/seed_web.sql` | reload the web seed (idempotent) |

Safeguards: `flock` (never two deploys at once), a pause file, and timestamped logging to
`/var/log/orchestrator-deploy.log`. `config/config.env` and the scheduler kill switch are
never touched.

### Install (systemd timer, recommended)

```bash
cd /root/orchestrator-stack
git fetch origin main && git reset --hard origin/main   # once, to get the current main
chmod +x deploy/auto-deploy.sh

sudo cp deploy/orchestrator-deploy.service /etc/systemd/system/
sudo cp deploy/orchestrator-deploy.timer   /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now orchestrator-deploy.timer

systemctl list-timers orchestrator-deploy.timer   # when is the next tick?
journalctl -u orchestrator-deploy.service -f      # follow along
```

Is your checkout somewhere else? Change `Environment=STACK_DIR=...` in the `.service`
file. To change the rhythm: `OnUnitActiveSec=` in the `.timer` (default 5 min).

> **Moving an existing checkout to this repository:** if your checkout still points to an
> older repository, first copy files that are not tracked any more (for example
> `config/eigen-projecten.json`) to a safe place, then run
> `git remote set-url origin https://github.com/jbogaert-labs/labstrike.git`. A
> `git reset --hard` deletes tracked files that no longer exist upstream.

### Alternative: plain cron

```bash
chmod +x /root/orchestrator-stack/deploy/auto-deploy.sh
sudo crontab -e
# an idempotent deploy tick every 5 minutes:
*/5 * * * * STACK_DIR=/root/orchestrator-stack /root/orchestrator-stack/deploy/auto-deploy.sh >/dev/null 2>&1
```

### Useful

```bash
# Force one deploy now (also without changes), for example to test:
FORCE=1 /root/orchestrator-stack/deploy/auto-deploy.sh

# Pause auto-deploy while you work by hand (and resume):
touch /root/orchestrator-stack/deploy/DEPLOY_PAUSE
rm    /root/orchestrator-stack/deploy/DEPLOY_PAUSE
```

**Failed rebuild:** the checkout is then already on the new commit. The file
`deploy/.deploy-onvoltooid` remembers the last commit that deployed successfully, so the
next tick retries the rebuild by itself, with the right list of changed files. After a
successful deploy the file disappears. You do not have to do anything; `FORCE=1` is not
needed.

---

## 2. Switching the autonomous scheduler on safely

The scheduler (`backend/scheduler.py`) only runs its cycle **inside the :45–:00 window**
of every hour and is **off** by default. Switch it on in `config/config.env`:

```ini
# config/config.env  (on the host, mode 600; listed in .gitignore)
SCHEDULER_ENABLED=true
# Destructive stays OFF until you explicitly decide otherwise:
SCHEDULER_INCLUDE_DESTRUCTIVE=false
# Autonomous destructive runs are only ever possible inside this disposable VLAN:
SCHEDULER_DESTRUCTIVE_SUBNETS="10.0.250.0/24"
```

Then restart the orchestrator (or let the next auto-deploy pick it up):

```bash
cd /root/orchestrator-stack
docker compose up -d --force-recreate orchestrator
docker compose logs -f orchestrator | grep -i scheduler   # 'scheduler gestart ...'
```

### What runs autonomously, and what is blocked?

For every in-scope target the cycle runs the enabled exploits. The **existing gates keep
applying in full** (scope → target type → `pentest_allowed` → snapshot → rollback). For
**autonomous destructive** runs an extra VLAN gate is added. A destructive exploit only
runs autonomously when **all four** are true:

1. `SCHEDULER_INCLUDE_DESTRUCTIVE=true` (your explicit decision), **and**
2. the target is `wegwerp` (disposable) **with** `pentest_allowed` (switches per target in
   the UI), **and**
3. the target IP is inside `SCHEDULER_DESTRUCTIVE_SUBNETS` (the disposable VLAN), **and**
4. it is inside the :45–:00 window.

If one is missing, that target gets **read-only recon at most** autonomously, never
anything destructive. Production nodes and everything that is `unknown` or production are
therefore always excluded. The snapshot gate in the runner applies regardless: no
successful Proxmox snapshot means no destructive run.

> **Only switch `SCHEDULER_INCLUDE_DESTRUCTIVE` on deliberately.** Leave item 1 on `false`
> until you really want autonomous destructive runs. With `false`, autonomous runs only do
> recon; you can still start every destructive exploit by hand per target.

### Kill switch: stop the scheduler immediately

Two independent paths (either one active = **all** autonomous runs stop at once; a running
cycle stops before the next run):

```bash
# A) On the host (always works, also when the UI or database is stuck):
touch /root/orchestrator-stack/config/SCHEDULER_STOP     # STOP
rm    /root/orchestrator-stack/config/SCHEDULER_STOP     # release

# B) In the web UI (:8090): the 'STOP' button / 'Release'
#    (sets a database flag, because the config volume is read-only in the container).
```

The kill switch takes priority over the time window and over "Run cycle now": while it is
on, nothing runs autonomously.

---

## Summary

- **Deploy**: a systemd timer runs `auto-deploy.sh`, which pulls `main` and only rebuilds
  what changed.
- **Running**: the scheduler runs by itself in the :45–:00 window against in-scope targets,
  with snapshot → attack → rollback through the existing runner gates.
- **Safe**: autonomous destructive runs only inside the disposable VLAN on disposable clones
  with permission, `SCHEDULER_INCLUDE_DESTRUCTIVE` off by default, and a kill switch (file +
  button) that stops everything immediately.
- **Light scans**: the host also runs the light, read-only profile of the web and infra
  modules on a fixed schedule (weekly by default, in the :45–:00 window), independent of
  `SCHEDULER_ENABLED`. By hand, without signing in:
  `docker compose exec orchestrator python -m backend.scan --licht --module alle`.
  See [`docs/lichte-scans.md`](../docs/lichte-scans.md).
- **Duplicate keys in config.env**: the orchestrator and auto-deploy report them (name
  only). Clean up with `python3 scripts/config_ontdubbel.py config/config.env --schrijf`
  (backup `config.env.bak-<time>`; the last line wins, as with Docker).
