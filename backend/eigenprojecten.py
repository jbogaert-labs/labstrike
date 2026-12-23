# =============================================================================
# backend/eigenprojecten.py  -  Plugin: je eigen projecten als pentest-doelen
# =============================================================================
# WAT:   Leest het manifest config/eigen-projecten.json (je eigen software-
#        projecten: media-platform, homepage, vaultx, cssthema, clusterforge,
#        aiverslag) en
#        doet er twee dingen mee:
#          1. aanvalsplan(slug): toont per project het VOORBEREIDE aanvalsplan -
#             welke aanvallen uit de exploit_catalog van toepassing zijn op die
#             stack, geordend read-only -> intrusive -> exploit, met per aanval of
#             die op een productie-doel (enkel read-only) of pas op een wegwerp-
#             kloon (met snapshot) mag draaien.
#          2. registreer_doel(slug, ip, ...): registreert een project fail-safe als
#             target zodra de beheerder een host/IP opgeeft.
# WAAROM: De beheerder wilde "een plugin om al zijn eigen projecten te pentesten + de
#        aanvallen voorbereiden". Dit project bouwt PLATFORM/INTEGRATIE; het
#        uitvoeren van echte aanvallen gebeurt elders (rolscheiding). Deze module
#        bereidt dus alleen voor: ze kiest NOOIT zelf doelen aan en start NOOIT een
#        aanval.
#
# VEILIG - de harde grenzen van de rest van de orchestrator gelden ONVERKORT:
#   - Registratie is ALTIJD fail-safe: doeltype 'productie' (enkel read-only scans),
#     in_scope = FALSE (nooit automatisch live), pentest_allowed/rollback_allowed =
#     FALSE. Dit manifest kan een doel dus NOOIT destructief-aanvalbaar maken; dat
#     blijft jouw handmatige keuze op een wegwerp-kloon met snapshot.
#   - De globale scope-poort (scope.waarom_geblokkeerd) wordt vóór elke registratie
#     toegepast: een IP op de nooit-aanraken-lijst (o.a. de AI-box de AI-server) of buiten
#     de toegestane subnetten wordt geweigerd - nog vóór het in de DB komt.
#   - nooit_aanvallen=true (aiverslag, op de AI-box) -> het project wordt getoond
#     maar NOOIT geregistreerd of in een aanvalsplan gezet.
# =============================================================================
from __future__ import annotations

import ipaddress
import json
from pathlib import Path

from . import db, scope

# Vast pad: naast de andere config in config/. WAAROM vast en niet via een env-
# sleutel: dan hoeft er geen nieuwe CONFIG-sleutel bij (configref/docs) en kan het
# manifest zonder herbouw aangepast worden. parent.parent = repo-/app-root.
MANIFEST_PAD = Path(__file__).resolve().parent.parent / "config" / "eigen-projecten.json"

# Verplichte velden per project; een manifest dat er een mist is een fout in het
# bestand (fail-fast bij het laden i.p.v. een halve lijst stilletjes tonen).
_VERPLICHT = ("slug", "naam", "repo", "stack")

# Volgorde waarin een aanvalsplan getoond wordt: eerst het ongevaarlijke werk.
# WAAROM: recon (read-only) mag overal, ook op productie; intrusive/exploit enkel
# op een wegwerp-kloon met snapshot. Zo leest het plan van veilig naar gevaarlijk.
_DESTR_ORDE = {"read-only": 0, "intrusive": 1, "exploit": 2}


class ProjectError(ValueError):
    """Een vraag over/registratie van een eigen project kon niet (onbekend project,
    nooit-aanvallen, ongeldig IP, buiten scope). Gewone ValueError-subklasse zodat
    de web-laag er een nette 400 van kan maken."""


def _laad_manifest() -> list[dict]:
    """Leest en valideert het manifest. Gooit ProjectError bij een kapot/ongeldig
    bestand. WAAROM niet cachen: het manifest is klein en kan tussen deploys wijzigen;
    telkens vers lezen houdt het simpel en voorkomt een verouderde cache."""
    try:
        rauw = json.loads(MANIFEST_PAD.read_text(encoding="utf-8"))
    except FileNotFoundError:
        # Plugin-image (13-12): een installatie zonder config-map (Lokale AI) heeft geen
        # eigen projecten. Dat is geen fout: lege lijst, zodat /webpentest en de lichte
        # scans gewoon werken (handmatige URL). Een kapot bestand blijft wel een fout.
        return []
    except (OSError, ValueError) as e:
        raise ProjectError(f"manifest onleesbaar: {e}")
    projecten = rauw.get("projecten") if isinstance(rauw, dict) else None
    if not isinstance(projecten, list) or not projecten:
        raise ProjectError("manifest bevat geen 'projecten'-lijst")
    uit, gezien = [], set()
    for p in projecten:
        if not isinstance(p, dict):
            continue
        ontbreekt = [v for v in _VERPLICHT if not p.get(v)]
        if ontbreekt:
            raise ProjectError(f"project mist veld(en) {ontbreekt}: {p.get('slug') or p}")
        slug = str(p["slug"])
        if slug in gezien:
            raise ProjectError(f"dubbele slug in manifest: {slug}")
        gezien.add(slug)
        # Normaliseer de optionele velden zodat de rest van de module niet telkens
        # op None/ontbreken hoeft te checken.
        uit.append({
            "slug": slug,
            "naam": str(p["naam"]),
            "repo": str(p["repo"]),
            "stack": str(p["stack"]),
            "beschrijving": str(p.get("beschrijving") or ""),
            "poorten": [int(x) for x in (p.get("poorten") or []) if str(x).isdigit()],
            "categorieen": [str(c) for c in (p.get("categorieen") or [])],
            "ip": str(p.get("ip") or "").strip(),
            "nooit_aanvallen": bool(p.get("nooit_aanvallen")),
            "exploits": [str(e) for e in (p.get("exploits") or [])],
            "opmerking": str(p.get("opmerking") or ""),
            # Web-pentestmodule (13-12): publieke URL + API-paden die login vereisen.
            "web_url": str(p.get("web_url") or "").strip(),
            # 13-12: web_url is een interne VIP achter NPM (TLS eindigt op NPM).
            "achter_npm": p.get("achter_npm") is True,
            "web_paden": [str(x) for x in (p.get("web_paden") or [])
                          if isinstance(x, str) and x.startswith("/")],
            # Code-scan module (20-12): published container images of this project
            # (e.g. ghcr.io/<owner>/<name>:latest). Scope is checked in backend/codescan.py.
            "images": [str(x).strip() for x in (p.get("images") or []) if isinstance(x, str) and x.strip()],
        })
    return uit


def lijst() -> list[dict]:
    """Alle projecten uit het manifest (metadata, zonder DB-lookups)."""
    return _laad_manifest()


def get(slug: str) -> dict | None:
    """Eén project op slug, of None."""
    return next((p for p in _laad_manifest() if p["slug"] == slug), None)


def _get_of_fout(slug: str) -> dict:
    p = get(slug)
    if not p:
        raise ProjectError(f"onbekend project: {slug!r}")
    return p


def aanvalsplan(slug: str) -> dict:
    """Het voorbereide aanvalsplan voor één project: de exploit_catalog-rijen die bij
    zijn stack horen, geordend van read-only naar exploit, elk met waar hij mag draaien.

    Teruggave: {slug, naam, nooit_aanvallen, aanvallen:[...], ontbrekend:[id,...]}.
    'ontbrekend' = exploit-id's uit het manifest die (nog) niet in de catalogus staan
    (bv. seed niet geladen); zo zie je een typefout/ontbrekende seed i.p.v. stil niets.
    """
    p = _get_of_fout(slug)
    if p["nooit_aanvallen"] or not p["exploits"]:
        # Nooit-aanvallen (AI-box) of geen exploits: expliciet leeg plan, geen DB-call.
        return {"slug": slug, "naam": p["naam"], "nooit_aanvallen": p["nooit_aanvallen"],
                "aanvallen": [], "ontbrekend": []}

    ids = p["exploits"]
    rijen = db.query(
        """SELECT id, naam, categorie, beschrijving, destructiveness, default_score, enabled
           FROM exploit_catalog WHERE id = ANY(%s)""",
        (ids,),
    )
    per_id = {r["id"]: r for r in rijen}
    aanvallen = []
    for eid in ids:
        r = per_id.get(eid)
        if not r:
            continue  # komt in 'ontbrekend' terecht
        destr = r["destructiveness"]
        # Waar mag deze aanval draaien? read-only = overal (ook productie);
        # intrusive/exploit = ENKEL op een wegwerp-kloon met snapshot. Dit is puur
        # informatief voor het plan; de echte poort zit in de DB-trigger + runner.
        toegestaan = ("productie + wegwerp (read-only)" if destr == "read-only"
                      else "enkel wegwerp-kloon met snapshot")
        aanvallen.append({
            "id": r["id"], "naam": r["naam"], "categorie": r["categorie"],
            "beschrijving": r["beschrijving"], "destructiveness": destr,
            "default_score": float(r["default_score"]) if r["default_score"] is not None else None,
            "enabled": bool(r["enabled"]),
            "toegestaan_op": toegestaan,
        })
    aanvallen.sort(key=lambda a: (_DESTR_ORDE.get(a["destructiveness"], 9), a["id"]))
    ontbrekend = [eid for eid in ids if eid not in per_id]
    return {"slug": slug, "naam": p["naam"], "nooit_aanvallen": False,
            "aanvallen": aanvallen, "ontbrekend": ontbrekend}


def status() -> list[dict]:
    """Per project: metadata + voorbereid-plan-telling + hoeveel targets er al aan dit
    project gekoppeld zijn (eigen_project = slug). Voedt de API/het paneel. Eén DB-
    call voor alle projecten samen."""
    projecten = _laad_manifest()
    tellingen = {r["slug"]: r for r in db.query(
        """SELECT eigen_project AS slug, COUNT(*) AS aantal,
                  COUNT(*) FILTER (WHERE in_scope) AS in_scope,
                  array_agg(host(ip) ORDER BY ip) AS ips
           FROM targets WHERE eigen_project IS NOT NULL GROUP BY eigen_project""")}
    uit = []
    for p in projecten:
        t = tellingen.get(p["slug"])
        uit.append({
            "slug": p["slug"], "naam": p["naam"], "repo": p["repo"], "stack": p["stack"],
            "beschrijving": p["beschrijving"], "poorten": p["poorten"],
            "categorieen": p["categorieen"], "opmerking": p["opmerking"],
            "nooit_aanvallen": p["nooit_aanvallen"],
            "aantal_aanvallen": len(p["exploits"]),
            "geregistreerd": int(t["aantal"]) if t else 0,
            "in_scope": int(t["in_scope"]) if t else 0,
            "ips": list(t["ips"]) if t and t.get("ips") else [],
        })
    return uit


def _geldig_ip(ip: str) -> str:
    """Valideert en normaliseert een IP (IPv4-in-IPv6 -> IPv4, zoals doelimport)."""
    try:
        adres = ipaddress.ip_address(ip)
    except ValueError:
        raise ProjectError(f"geen geldig IP-adres: {ip!r}")
    if isinstance(adres, ipaddress.IPv6Address) and adres.ipv4_mapped:
        adres = adres.ipv4_mapped
    return str(adres)


def registreer_doel(slug: str, ip: str, door: str, hostname: str = "") -> dict:
    """Registreert een eigen project als target - FAIL-SAFE en idempotent.

    HARDE REGELS (identiek aan de CF-sync en de CSV-import):
      - nooit_aanvallen-project (AI-box) -> geweigerd.
      - IP door de globale scope-poort (scope.waarom_geblokkeerd) -> bij een reden
        geweigerd (nooit-aanraken-lijst / buiten de toegestane subnetten).
      - Nieuw doel: doeltype 'productie' (enkel read-only scans), in_scope = FALSE,
        pentest_allowed/rollback_allowed = FALSE. Dit kan een doel dus NOOIT live of
        destructief-aanvalbaar maken.
      - Bestaand doel (zelfde IP): enkel aan dit project koppelen (eigen_project
        zetten); doeltype/in_scope/toestemmingen blijven ONGEMOEID.

    Teruggave: {slug, ip, actie: 'nieuw'|'gekoppeld'}.
    """
    p = _get_of_fout(slug)
    if p["nooit_aanvallen"]:
        raise ProjectError(f"project {slug!r} staat als nooit-aanvallen (bv. op de AI-box) "
                            "en mag niet als doel geregistreerd worden")
    ip = _geldig_ip(ip)
    reden = scope.waarom_geblokkeerd(ip)
    if reden:
        raise ProjectError(f"IP {ip} geweigerd door de scope-poort: {reden}")
    if hostname and len(hostname) > 100:
        raise ProjectError("hostnaam te lang")

    bestaat = db.query("SELECT id FROM targets WHERE ip = %s", (ip,))
    if bestaat:
        # Enkel koppelen: raak doeltype/in_scope/toestemmingen NIET aan.
        db.execute("UPDATE targets SET eigen_project = %s, hostname = COALESCE(NULLIF(%s,''), hostname) "
                   "WHERE ip = %s", (slug, hostname, ip))
        actie = "gekoppeld"
    else:
        vlan = int(ip.split(".")[2]) if ip.count(".") == 3 else None
        db.execute(
            """INSERT INTO targets (ip, hostname, vlan, rol, in_scope, doeltype,
                                    pentest_allowed, rollback_allowed, eigen_project, notes)
               VALUES (%s, %s, %s, %s, FALSE, 'productie', FALSE, FALSE, %s, %s)
               ON CONFLICT (ip) DO UPDATE SET eigen_project = EXCLUDED.eigen_project""",
            (ip, hostname or None, vlan, f"eigen project: {slug}", slug,
             f"eigen project {slug} ({p['repo']})"))
        actie = "nieuw"
    return {"slug": slug, "ip": ip, "actie": actie}
