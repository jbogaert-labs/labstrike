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
  Zonder login is het dashboard vergrendeld: het toont enkel een instelpagina en de
  STOP-knop, geen doelen, bevindingen, rapporten of logboek.
- **API-documentatie**: `/docs`, `/redoc` en `/openapi.json` staan standaard uit (`API_DOCS=false`).
- **Scope**: `SCOPE_ALLOWED_SUBNETS` en `SCOPE_NEVER_TOUCH` worden in code afgedwongen vóór
  elke actie; productiedoelen worden enkel gescand.
- **Geheimen** staan in bestanden met modus 600 naast `config.env`, nooit in git of logs. De
  sleutels die de app zelf maakt (kluis en sessie) staan apart van de resultaten: `keys/` in de
  broncode-stack (`KEY_DIR` in `.env`), een apart volume in de plugin, `.env` bij de installatie
  met één regel. Bewaar ze niet in dezelfde back-up als de data, zie [Back-up](backup.md).
- **Actielogboek**: elke nieuwe regel krijgt een HMAC met een sleutel buiten de database,
  bovenop de hashketen. Contactgegevens uit opdrachtformulieren staan naast het logboek en zijn
  te wissen op de pagina *Actielogboek*. Gebruikersnamen en client-adressen horen bij de regel zelf.
- **Grenzen**: elke container heeft een maximum aan geheugen, processen en open bestanden. De
  waarden staan in `.env.example` (broncode-stack) en zijn te wijzigen in `.env`.
- **Reverse proxy**: TLS, HSTS en algemene headers horen in je reverse proxy. De app zelf
  stuurt CSP, `X-Frame-Options: DENY`, `nosniff` en `Referrer-Policy: same-origin`, en
  voegt HSTS toe als `AUTH_COOKIE_SECURE=true`.
- **Docker-socket**: de installatie met één regel en de plugin gebruiken die niet. In de
  broncode-stack mount enkel de kleine container `docker-proxy` hem. Die laat de app commando's
  draaien in haar eigen toolcontainers en weigert al de rest: andere containers, containers
  starten of maken, en commando's met extra rechten. De attacker-container gebruikt wel het
  netwerk van de host, dus draai de broncode-stack op een aparte machine. Heb je enkel de
  leesmodules nodig? Gebruik dan de [installatie met één regel](install.md).
