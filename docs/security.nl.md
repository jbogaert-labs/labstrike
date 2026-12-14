# Beveiliging

## Een kwetsbaarheid melden

Open **geen publieke issue**. Gebruik de privé-melding van GitHub (tabblad "Security" →
"Report a vulnerability"). Vermeld de versie (*Over & updates*), de stappen en de impact.
Laat echte hostnamen, IP-adressen, tokens en klantgegevens weg. Je krijgt binnen 7 dagen
een ontvangstbevestiging. Enkel de nieuwste release krijgt fixes.

De app biedt ook `/.well-known/security.txt` (RFC 9116) aan, zonder login. Zet
`SECURITY_CONTACT` (een `https://`-URL of `mailto:`) om naar je eigen contact te verwijzen;
leeg = de meldpagina op GitHub van `BRONCODE_URL`.

## Checklist hardening

- **Login**: maak een lokaal account met MFA aan voor je het dashboard openzet
  (`docker compose exec orchestrator python -m backend.lokale_accounts aanmaken <naam>`).
  Authentik/OIDC is optioneel en komt erbovenop; het vervangt de lokale login nooit.
  Zonder login is het dashboard vergrendeld (alleen-lezen), maar het toont nog steeds je
  doelen en bevindingen: zet het in die toestand nooit op internet.
- **API-documentatie**: `/docs`, `/redoc` en `/openapi.json` staan standaard uit (`API_DOCS=false`).
- **Scope**: `SCOPE_ALLOWED_SUBNETS` en `SCOPE_NEVER_TOUCH` worden in code afgedwongen vóór
  elke actie; productiedoelen worden enkel gescand.
- **Geheimen** staan in bestanden met modus 600 naast `config.env`, nooit in git of logs.
- **Reverse proxy**: TLS, HSTS en algemene headers horen in je reverse proxy. De app zelf
  stuurt CSP, `X-Frame-Options: DENY`, `nosniff` en `Referrer-Policy: same-origin`, en
  voegt HSTS toe als `AUTH_COOKIE_SECURE=true`.
- **Docker-socket**: de orchestrator mount die om de attacker-container aan te sturen. Dat
  staat gelijk aan root op de host, dus draai de stack op een aparte machine.
