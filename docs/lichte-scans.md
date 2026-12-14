# Lichte scans door de box zelf

*Sinds 13-12. Code: `backend/lichtescans.py` (lus + logica), `backend/scan.py` (CLI),
tabel `lichte_scans` in `db/schema.sql`.*

De orchestrator draait het **lichte** (read-only) profiel van de web- en
infra-modules zelf, zonder dashboardlogin, Kali-pc of Remote-Control-sessie. Zwaar en
destructief draaien **nooit** autonoom.

## Wat er gescand wordt

| Module | Doelen | Licht profiel |
|---|---|---|
| `web` | elke app met een `web_url` in `config/eigen-projecten.json` (niet `nooit_aanvallen`) | enkel GET/HEAD/OPTIONS/TRACE |
| `segmentatie` | opgeslagen doelen op `/infra/segmentatie` | TCP-connect naar de proefhosts |
| `docker`, `ssh`, `proxmox`, `authentik`, `npm` | opgeslagen doelen op `/infra/<module>` | zie [`infra-pentest.md`](infra-pentest.md) |

Elk doel gaat bij elke scan opnieuw door de scope-poort van de module: allowlist,
enkel privé-adressen, `SCOPE_NEVER_TOUCH` en de AI-server (uit `OLLAMA_URL`) winnen
altijd. Een doel dat intussen buiten scope valt, krijgt status `geweigerd`.

## Wanneer

- Lus in de orchestrator, aan met `LICHTE_SCANS_ENABLED=true` (standaard), los van
  `SCHEDULER_ENABLED` (dat is de aanvalscyclus).
- Enkel binnen `LICHTE_SCANS_VENSTERS` (standaard `45-60` = het pentestvenster
  :45-:00 uit het uurschema). Sluit het venster, dan stopt de lopende scan netjes
  (`gestopt`) en volgt dat doel het volgende venster.
- Ritme: elk doel hooguit één geslaagde scan per `LICHTE_SCANS_INTERVAL_UUR`
  (standaard 168 = wekelijks); na `mislukt`/`geweigerd` een nieuwe poging na
  `LICHTE_SCANS_HERPROBEER_UUR` (24).
- Eén scan tegelijk, en nooit tegelijk met een autonome aanvalscyclus of een run van
  dezelfde module die in de UI loopt (dan `overgeslagen`, volgende keer opnieuw).
- Kill-switch (STOP-knop of `touch config/SCHEDULER_STOP`) = niets starten en de
  lopende scan stopt.

## Zelf starten (CLI, zonder login)

```sh
docker compose exec orchestrator python -m backend.scan --status
docker compose exec orchestrator python -m backend.scan --licht --module alle
docker compose exec orchestrator python -m backend.scan --licht --module web --doel vaultx
docker compose exec orchestrator python -m backend.scan --licht --module segment --alleen-achterstallig
```

`--licht` is verplicht; een zwaar profiel bestaat in de CLI bewust niet. De CLI
negeert het venster (het is je eigen commando) maar respecteert de kill-switch.
Exit-code 0 = alles klaar, 1 = minstens één scan niet klaar, 2 = niet gestart.

## Resultaten en meldingen

De runs staan gewoon in `/webpentest` en `/infra` (gestart door `scheduler:licht` of
`cli:licht`); het overzicht `/infra` toont per module de laatste lichte scans.
Meldingen gaan via het centrale meldsysteem (ntfy), zonder IP's:

- `pentest-licht-<module>`: nieuwe bevindingen (prioriteit volgens ernst), en
  "Opgelost" zodra ze bij een volgende scan verdwenen zijn;
- `pentest-licht-mislukt`: mislukte of geweigerde scans, "Opgelost" zodra ze weer slagen.

## Netwerksegmentatie: de eigen zone

De orchestrator meet vanuit zijn eigen zone. Die zone moet zelf ook een regel in de
zonelijst zijn, met CIDR en minstens één proefhost (bv. de gateway van dat VLAN),
en bij *Zone van de orchestrator* staat exact die naam. De proefhost van de eigen
zone wordt vanaf de orchestrator niet gemeten; hij dient voor externe meetpunten.

## Doelen buiten het manifest (13-12)

`LICHTE_SCANS_EXTRA_WEB` = komma-gescheiden URL's die naast de `web_url`'s uit
`config/eigen-projecten.json` ook een lichte web-scan krijgen, bv. de centrale ntfy-server.
Dezelfde scope-poort geldt (`WEBPENTEST_ALLOWLIST` voor namen, `WEBPENTEST_LAN_VIPS` voor
IP's); wat erbuiten valt, wordt *geweigerd*. In de tabel `lichte_scans` staat enkel een
gehashte sleutel (`web:extra:<hash>`), nooit de URL zelf.
