# Demo data, screenshots and the demo GIF

Everything in `docs/img/` is made from **made-up demo data**, never from a real
installation. This page explains how to reproduce it.

## 1. Demo database

```sh
createdb demo
export PGDATABASE=demo
psql -f db/schema.sql -f db/seed.sql -f db/seed_web.sql -f db/seed_hardening.sql
psql -f db/seed_demo.sql
```

`db/seed_demo.sql` adds one active engagement ("Demo lab"), six targets in
`10.20.30.0/24` with hostnames under `.demo.example` (reserved by RFC 2606), runs,
findings in every severity and status, software versions and one snapshot. It refuses
to run on a database that already holds other targets, and it refuses to run twice.
Nothing is attacked: it only inserts rows.

## 2. Run the app against it

```sh
SCOPE_ALLOWED_SUBNETS=10.20.30.0/24 SCHEDULER_DESTRUCTIVE_SUBNETS=10.20.30.20/32 \
AUTH_ENABLED=false APP_TAAL=en ORCH_APP_VERSIE=0.9.0 \
uvicorn backend.main:app --host 127.0.0.1 --port 8765
```

Keep it on `127.0.0.1`: with `AUTH_ENABLED=false` anyone who can reach it can use it.

## 3. Screenshots and GIF

Take the screenshots with Playwright (viewport 1280×860, device scale factor 2) and
record the GIF as a series of screenshots (1100×700): dashboard → findings tab →
search and severity filter → target page → *About & updates* → switch to Dutch.
Assemble the frames with Pillow or ffmpeg and keep the GIF under ~1 MB.

## 4. README screenshots (`docs/assets/screenshots/`)

The GitHub start page uses five screenshots (dashboard, web pentest, infrastructure,
database pentest, report), taken from the same demo database plus **light runs against
throwaway demo containers** in a Docker network `10.20.30.0/24`:

- `nginx` as `shop.demo.example` (10.20.30.50) for the web pentest
  (`WEBPENTEST_ALLOWLIST=shop.demo.example`, `WEBPENTEST_LAN_VIPS=10.20.30.50`);
- the `pentest-db` image as `demo-pg` (10.20.30.60) for the database pentest;
- an OpenSSH container as `demo-bastion` (10.20.30.70, port 2222) for the SSH module.

The app's project manifest is replaced by a made-up one (`demo-shop`), and the screenshots
are taken signed in with a local demo account (no "sign-in is off" banner), English UI,
1280×860 at device scale factor 2.
