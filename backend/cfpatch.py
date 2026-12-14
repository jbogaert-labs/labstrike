# =============================================================================
# backend/cfpatch.py  -  CF-patchstatus per bevinding (backlog D10)
# =============================================================================
# WAT:   (1) haal_op(): bij ClusterForge teruglezen wat het na de laatste import
#            voor dit doel gefixt zegt te hebben, normaliseren en bewaren in de
#            tabel cf_patchstatus;
#        (2) laatste(): de recentste bewaarde stand voor een doel;
#        (3) koppel(): elk door CF gemeld item aan de bevinding(en) hangen waar het
#            over gaat, zodat de doelpagina per bevinding "CF: gefixt" kan tonen.
# WAAROM: tot nu toe zag enkel de hertest intern wat CF deed. Jonas wil op de
#        doelpagina zien welke bevindingen CF al gepatcht zegt te hebben, zodat hij
#        weet waar een hertest zin heeft.
# VEILIG: CF is CONTEXT, geen bewijs. Niets in deze module wijzigt een bevinding of
#        start een run: "opgelost" zet enkel onze eigen herscan. Fouten bij CF worden
#        bewaard als ok=False en breken niets.
# =============================================================================
from __future__ import annotations

import json

from . import db
from . import clusterforge
from .logging_setup import log

_log = log("cfpatch")


def haal_op(target_id: int, door: str = "ui", ruw: dict | None = None) -> dict:
    """Leest de CF-patchstatus voor dit doel en bewaart ze. 'ruw' laat de hertest het
    antwoord doorgeven dat ze al ophaalde (geen tweede call naar CF).
    Geeft de genormaliseerde stand terug, met 'bewaard' = of er iets opgeslagen is.
    Is er voor dit doel nooit iets naar CF gestuurd (geen cf_run_id), dan bewaren we
    niets: er valt dan niets te tonen."""
    # Late import: hertest importeert runner (zwaar) en runner mag ons niet nodig hebben.
    from . import hertest
    rij = db.query(
        """SELECT cf_run_id FROM attack_runs WHERE target_id = %s AND cf_run_id IS NOT NULL
           ORDER BY created_at DESC LIMIT 1""", (target_id,))
    if not rij:
        return {"ok": False, "status": "nog niets naar ClusterForge gestuurd voor dit doel",
                "aantal_gefixt": 0, "gefixt": [], "bewaard": False}
    if ruw is None:
        ruw = hertest.lees_cf_patchstatus(target_id)
    norm = clusterforge.normaliseer_cf_status(ruw)
    db.execute(
        """INSERT INTO cf_patchstatus (target_id, cf_run_id, ok, status, gefixt, door)
           VALUES (%s, %s, %s, %s, %s::jsonb, %s) RETURNING id""",
        (target_id, str(rij[0]["cf_run_id"]), norm["ok"], str(norm["status"])[:500],
         json.dumps(norm["gefixt"]), str(door or "?")[:200]))
    _log.info("CF-patchstatus doel %s: ok=%s, %s gefixt", target_id, norm["ok"], norm["aantal_gefixt"])
    return {**norm, "bewaard": True}


def laatste(target_id: int) -> dict | None:
    """De recentste bewaarde CF-stand voor een doel, of None. Nooit-fataal: ontbreekt
    de tabel nog (schema niet bijgewerkt), dan None i.p.v. een kapotte pagina."""
    try:
        r = db.query(
            """SELECT * FROM cf_patchstatus WHERE target_id = %s
               ORDER BY opgehaald_op DESC, id DESC LIMIT 1""", (target_id,))
    except Exception as e:
        _log.warning("CF-patchstatus niet geladen voor doel %s: %s", target_id, e)
        return None
    return r[0] if r else None


def _norm(s) -> str:
    return " ".join(str(s or "").lower().split())


def _poort(p) -> int | None:
    try:
        return int(str(p).split("/")[0])
    except (TypeError, ValueError):
        return None


def _titel_past(cf_titel: str, f: dict) -> bool:
    """Titel of CVE van het CF-item komt voor in de titel/het bewijs/de refs van de
    bevinding, of omgekeerd. Hoofdletterongevoelig."""
    t = _norm(cf_titel)
    # R8: minstens 4 tekens. WAAROM: een CF-titel als "a" of "ssh" zat als
    # deeltekst in bijna elke bevinding en kleurde zo alles op de host "CF: gefixt".
    if len(t) < 4:
        return False
    tekst = _norm(" ".join(str(f.get(k) or "") for k in ("title", "evidence", "refs", "why")))
    eigen = _norm(f.get("title"))
    return t in tekst or (len(eigen) >= 4 and eigen in t)


def koppel(bevindingen: list[dict], stand: dict | None) -> tuple[dict, list[dict]]:
    """Hangt de door CF gemelde items aan bevindingen.

    Regel per (item, bevinding), bewust streng zodat een vaag item niet alles
    'gefixt' kleurt:
      - host: leeg in het item, of gelijk aan de host van de bevinding;
      - en dan ofwel poort gelijk (en titel/CVE leeg of passend),
        ofwel geen poort maar wél passende titel/CVE.
      Een item met enkel een host (geen poort, titel of CVE) koppelt aan niets.

    Teruggave: ({finding_id: item}, [items die nergens bij pasten]).
    """
    if not stand or not stand.get("ok"):
        return {}, []
    items = stand.get("gefixt") or []
    if isinstance(items, str):          # psycopg geeft JSONB al als lijst; voor de zekerheid
        # N7: kapotte JSON in een oude rij mag de doelpagina niet breken.
        try:
            items = json.loads(items)
        except ValueError:
            return {}, []
    if not isinstance(items, list):
        return {}, []
    per: dict = {}
    los: list = []
    for it in items:
        if not isinstance(it, dict):
            continue
        host = str(it.get("host") or "").strip()
        poort = _poort(it.get("port"))
        sleutels = [x for x in (it.get("titel"), it.get("cve")) if x]
        geraakt = False
        for f in bevindingen:
            if host and host != str(f.get("host") or ""):
                continue
            titel_ok = any(_titel_past(s, f) for s in sleutels)
            if poort is not None:
                past = poort == f.get("port") and (not sleutels or titel_ok)
            else:
                past = titel_ok
            if past:
                per.setdefault(f["id"], it)
                geraakt = True
        if not geraakt:
            los.append(it)
    return per, los
