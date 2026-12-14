# =============================================================================
# backend/herstel.py  -  Herstelvoorstel + prioriteit per bevinding (backlog A3)
# =============================================================================
# WAT:   Maakt per bevinding één concreet herstelvoorstel: het bestaande advies per
#        aanvalsmodule/categorie (rapport_teksten), aangevuld met "werk <product>
#        <versie> bij" als die versie bekende CVE's heeft, en een prioriteit:
#          nu        = CVE in CISA-KEV (bewezen misbruik) of CVSS >= 9
#          deze week = CVSS >= 7 of EPSS >= 10 % of ernst KRITIEK/HOOG
#          gepland   = de rest
# WAAROM: Jonas (30-11): "bevindingen koppelen aan CVE/CVSS met een herstelvoorstel
#        per bevinding". Zo weet de lezer niet enkel WAT er mis is, maar ook wat hij
#        eerst moet doen. Pure functies: geen DB, geen internet (CVE-data komt uit
#        cve.voor_bevindingen), dus overal bruikbaar (UI, rapport, tests).
# =============================================================================
from __future__ import annotations

import re

from . import cve as cve_mod
from . import rapport_teksten as T

PRIORITEIT = {
    "nl": {"nu": "Nu", "week": "Deze week", "gepland": "Gepland"},
    "en": {"nu": "Now", "week": "This week", "gepland": "Planned"},
}


def _taal(taal) -> str:
    """R3: onbekende taal = Nederlands (was een KeyError in basisadvies)."""
    return taal if taal in PRIORITEIT else "nl"


def _cve_veilig(cve) -> dict:
    """R3: de CVE-samenvatting met enkel bruikbare waarden. WAAROM: een CVSS of EPSS
    als tekst gaf een TypeError bij '>=', NaN telde stil als 'niet hoog', een item
    zonder 'id' in de top-lijst gaf een KeyError, en het hele rapport viel weg."""
    if not isinstance(cve, dict):
        return {}
    top = cve.get("top") if isinstance(cve.get("top"), list) else []
    ids = [str(c["id"]) for c in top if isinstance(c, dict) and isinstance(c.get("id"), str)
           and re.fullmatch(r"CVE-\d{4}-\d{4,7}", c["id"])]
    aantal = cve.get("aantal")
    return {
        "max_cvss": cve_mod._getal_in(cve.get("max_cvss"), 0, 10),
        "max_epss": cve_mod._getal_in(cve.get("max_epss"), 0, 1),
        "kev": cve.get("kev") if isinstance(cve.get("kev"), int) and not isinstance(cve.get("kev"), bool)
        and cve.get("kev") > 0 else 0,
        "aantal": aantal if isinstance(aantal, int) and not isinstance(aantal, bool) and aantal > 0 else 0,
        "top": ids,
        "product": cve.get("product") if isinstance(cve.get("product"), str) else None,
        "version": cve.get("version") if isinstance(cve.get("version"), str) else None,
    }


def basisadvies(b: dict, taal: str = "nl") -> str:
    """Advies per module, anders per categorie, anders algemeen."""
    taal = _taal(taal)
    per_mod = T.HERSTEL_PER_MODULE.get(b.get("exploit_id") or "")
    if per_mod:
        return per_mod[taal]
    per_cat = T.HERSTEL_PER_CATEGORIE.get(b.get("categorie") or "")
    if per_cat:
        return per_cat[taal]
    return T.HERSTEL_ALGEMEEN[taal]


def prioriteit(b: dict, cve: dict | None) -> str:
    """'nu' / 'week' / 'gepland' (zie bovenaan)."""
    ernst = str(b.get("severity_txt") or b.get("severity") or "INFO").strip().upper()
    cve = _cve_veilig(cve)
    cvss = cve.get("max_cvss") or 0
    epss = cve.get("max_epss") or 0
    if cve.get("kev") or cvss >= 9:
        return "nu"
    if cvss >= 7 or epss >= 0.10 or ernst in ("KRITIEK", "HOOG"):
        return "week"
    return "gepland"


def _cve_zin(cve: dict, taal: str) -> str:
    prod = " ".join(x for x in (cve.get("product"), cve.get("version")) if x).strip() or "?"
    top = ", ".join(cve.get("top", [])[:3])
    cvss = f"{cve['max_cvss']:.1f}" if cve.get("max_cvss") is not None else "?"
    if taal == "en":
        zin = (f"Update {prod} to the latest supported vendor release: this version has "
               f"{cve['aantal']} known CVE(s), highest CVSS {cvss}")
        if cve.get("kev"):
            zin += f", {cve['kev']} of which are exploited in the wild (CISA KEV)"
        return zin + (f" (e.g. {top})." if top else ".")
    zin = (f"Werk {prod} bij naar de laatste ondersteunde versie van de leverancier: deze "
           f"versie heeft {cve['aantal']} bekende CVE('s), hoogste CVSS {cvss}")
    if cve.get("kev"):
        zin += f", waarvan {cve['kev']} actief misbruikt (CISA-KEV)"
    return zin + (f" (bv. {top})." if top else ".")


def voorstel(b: dict, cve: dict | None, taal: str = "nl") -> dict:
    """{prioriteit, prioriteit_label, tekst}. CVE-zin eerst (concreet), daarna het
    module-advies. Zonder CVE's enkel het module-advies."""
    taal = _taal(taal)
    p = prioriteit(b, cve)
    veilig = _cve_veilig(cve)
    delen = []
    if veilig.get("aantal"):
        delen.append(_cve_zin(veilig, taal))
    delen.append(basisadvies(b, taal))
    return {"prioriteit": p, "prioriteit_label": PRIORITEIT[taal][p], "tekst": " ".join(delen)}
