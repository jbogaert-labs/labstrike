#!/usr/bin/env python3
# =============================================================================
# scripts/detectieregels.py  -  Overzicht van de detectieregels (backlog K9)
# =============================================================================
# WAT:   schrijft docs/detectieregels.md uit de regels in backend/findings.py:
#        per nmap-script wanneer het een bevinding wordt (match), wat als vals
#        alarm telt (negeer), titel, ernst, of het bewijs tot 'type + pad'
#        geredigeerd wordt, en het waarom + de fix. Plus de open-poortregels.
#          python scripts/detectieregels.py            -> doc schrijven
#          python scripts/detectieregels.py --controle -> exit 1 als de doc verouderd is
# WAAROM: de klant en de operator moeten kunnen nalezen waarom iets een bevinding
#        werd. Een handgeschreven lijst loopt na één PR achter; zo is de code de
#        bron en kleurt CI rood als ze uit elkaar lopen (zelfde aanpak als B12).
# =============================================================================
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
DOC = ROOT / "docs" / "detectieregels.md"

from backend import findings  # noqa: E402

KOP = """<!--
WAT:    Overzicht van elke detectieregel: wanneer nmap-uitvoer een bevinding wordt.
WAAROM: zodat operator en klant kunnen nalezen waarom iets een bevinding werd.
        GEGENEREERD door scripts/detectieregels.py uit backend/findings.py: niet
        met de hand aanpassen (CI controleert het). Backlog K9.
-->
# Detectieregels

Dit overzicht komt rechtstreeks uit `backend/findings.py`. Elke regel is getest tegen echte nmap-uitvoer: een voorbeeld dat moet afgaan en één dat stil moet blijven (`tests/test_nmap_echte_uitvoer.py`, `tests/test_open_poorten.py`, `tests/test_nikto_sqlmap_echt.py`).

- **Gaat af als**: een reguliere expressie (hoofdletterongevoelig) op de uitvoer van het script.
- **Vals alarm**: staat dit in de uitvoer, dan is het géén bevinding, ook al past "gaat af als".
- **Bewijs**: `type + pad` betekent dat enkel het soort probleem en het pad bewaard worden, nooit de inhoud. Anders de uitvoer zelf, met wachtwoorden en tokens vervangen door `***` en afgekapt op 500 tekens.
"""

VASTE_DELEN = """
## Hardening (TLS en SSH)

Deze regels zijn code, geen enkele expressie. Ze lezen de uitvoer van vier read-only scripts.

| Script | Bevinding | Ernst | Wanneer |
|---|---|---|---|
| `ssl-enum-ciphers` | TLS: verouderde protocolversie | MIDDEL | SSLv2, SSLv3, TLS 1.0 of TLS 1.1 wordt aanvaard |
| `ssl-enum-ciphers` | TLS: zwakke ciphers (graad C–F) | LAAG (C) / MIDDEL | nmap geeft de zwakste cipher graad C, D, E of F |
| `ssl-cert` | TLS: certificaat verlopen | MIDDEL | "Not valid after" (datum, tijd, tijdzone; standaard UTC) ligt in het verleden |
| `ssl-cert` | TLS: zwakke sleutel | MIDDEL | RSA- of DSA-sleutel korter dan 2048 bit, EC korter dan 224 bit |
| `ssl-cert` | TLS: zelfondertekend certificaat | LAAG | onderwerp en uitgever zijn gelijk |
| `ssh2-enum-algos` | SSH: verouderde algoritmes | LAAG | o.a. `diffie-hellman-group1-sha1`, `ssh-dss`, `3des-cbc`, `*-cbc`, `arcfour`, `hmac-md5` |
| `ssh-auth-methods` | SSH: inloggen met wachtwoord toegestaan | LAAG | `password` staat bij de ondersteunde methodes |

## Web-tools zonder nmap (nikto, sqlmap)

| Tool | Bevinding | Ernst | Wanneer | Bewijs |
|---|---|---|---|---|
| nikto | Web: nikto vond blootgestelde/interessante locaties | uit de module (standaard MIDDEL) | een `+`-regel met o.a. backup, admin, config, .git, .env, directory indexing, outdated, injection | `type + pad`, enkel paden op het doel (geen referentie-URL's) |
| sqlmap | Web: SQL-injectie bevestigd | uit de module (standaard KRITIEK) | sqlmap's eigen samenvatting ("identified/resumed the following injection point(s)", "is vulnerable"), of een vermoeden dat sqlmap niet zelf afwees | `type + pad` + parameternaam, nooit gedumpte data |

## Vangnet

Een nmap-script zonder eigen regel wordt een bevinding "`<script>`: kwetsbaar bevonden" als de uitvoer `VULNERABLE` zegt, en niet `NOT VULNERABLE` of `LIKELY VULNERABLE`. De ernst volgt uit de score van de module (standaard HOOG). Bij `http-*`-scripts wordt het bewijs `type + pad`.

## Altijd

- Een bevinding wordt enkel bewaard onder het doel als haar host **het IP van het doel** is. Een ander IP in de uitvoer wordt gelogd en genegeerd.
- De titel is vast per regel. Daardoor krijgt dezelfde kwetsbaarheid bij een hertest hetzelfde id, en werkt "verdwenen = opgelost".
"""


def _cel(t) -> str:
    return "—" if t in (None, "") else str(t).replace("|", "\\|").replace("\n", " ")


def markdown() -> str:
    regels = [KOP, "\n## nmap-scripts\n",
              "| Script | Bevinding | Ernst | Gaat af als | Vals alarm | Bewijs |",
              "|---|---|---|---|---|---|"]
    for sid in sorted(findings.RULES):
        r = findings.RULES[sid]
        regels.append(f"| `{sid}` | {_cel(r['titel'])} | {_cel(r['severity'] or 'uit de module')} | "
                      f"`{_cel(r['match'])}` | {('`' + _cel(r['negeer']) + '`') if r.get('negeer') else '—'} | "
                      f"{'type + pad' if r.get('web_redact') else 'uitvoer, geredigeerd'} |")
    regels += ["", "### Waarom en fix per script", ""]
    for sid in sorted(findings.RULES):
        regels.append(f"- **`{sid}`**: {_cel(findings.RULES[sid]['why'])}")
    regels += ["", "## Open poorten", "",
               "Een open **TCP**-poort is op zichzelf een bevinding (closed, filtered, open|filtered en UDP niet).",
               "", "| Poort | Bevinding | Ernst | Waarom en fix |", "|---|---|---|---|"]
    for poort in sorted(findings.BLOOTGESTELDE_POORTEN):
        p = findings.BLOOTGESTELDE_POORTEN[poort]
        regels.append(f"| {poort}/tcp | {_cel(p['titel'])} | {p['severity']} | {_cel(p['why'])} |")
    return "\n".join(regels) + "\n" + VASTE_DELEN


def main(argv: list[str]) -> int:
    tekst = markdown()
    if "--controle" not in argv:
        DOC.write_text(tekst, encoding="utf-8")
        print(f"{DOC.relative_to(ROOT)} geschreven ({len(findings.RULES)} regels)")
        return 0
    if not DOC.exists() or DOC.read_text(encoding="utf-8") != tekst:
        print("docs/detectieregels.md is verouderd: draai 'python scripts/detectieregels.py' en commit.")
        return 1
    print(f"detectieregels kloppen ({len(findings.RULES)} regels)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
