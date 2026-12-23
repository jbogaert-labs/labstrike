# =============================================================================
# backend/rundiff.py  -  Verschil tussen runs per doel (nieuw / weg / erger)
# =============================================================================
# WAT:   Na elke run vergelijken we de bevindingen van DEZE run met de toestand
#        van vóór de run, voor hetzelfde doel + dezelfde aanval:
#          - nieuw : bevinding die vóór de run niet open stond (echt nieuw, of een
#                    eerder opgeloste bevinding die terugkomt = regressie);
#          - weg   : open bevinding die deze run niet meer aantoont (de hertest-
#                    vergelijking in findings.markeer_opgelost_indien_verdwenen);
#          - erger : bevinding die al bestond maar nu een hogere severity heeft.
#        Is er een verschil, dan bewaren we het in run_diffs en werken we het
#        probleem "bevindingen op dit doel" bij (meldproblemen.py: vaste probleem-ID,
#        "Opgelost" met dezelfde ID, herhalingen gebundeld, centrale prioriteiten).
#        Is er GEEN verschil, dan gebeurt er niets (geen melding, geen rij).
#        Daarnaast geeft de runner elke run-uitkomst door (run_resultaat): mislukte
#        scans worden één probleem "scan mislukt" (prioriteit 4).
# WAAROM: de meeste runs (zeker de autonome cyclus) vinden steeds hetzelfde. Een
#        melding per run zou ruis zijn; de beheerder wil alleen weten wat veranderde.
#
# BUNDELEN: binnen 'with gebundeld(...)' (scheduler-cyclus, hertest van een doel)
#        verzamelen we alle verschillen en run-uitkomsten en werken we op het einde
#        elk probleem één keer bij (per doel één melding, alle mislukte scans samen
#        één melding) i.p.v. één bericht per (doel, aanval)-run.
#
# NIET-FATAAL: alles hier is extra. Faalt de DB-opslag of ntfy, dan loggen we een
#        waarschuwing; de run zelf, de findings en de veiligheidspoorten blijven
#        volledig onaangeroerd. Deze module beslist niets over aanvallen.
# GEEN SECRETS: de melding bevat enkel ip/hostnaam, severity, titel en poort —
#        nooit evidence/ruwe output (die kan geredigeerde maar gevoelige info bevatten).
# =============================================================================
from __future__ import annotations

import contextlib
import json
import threading

from . import db
from . import meldproblemen
from . import ntfy  # noqa: F401  (tests en oudere aanroepers patchen rundiff.ntfy)
from .config import config
from .logging_setup import log

_log = log("rundiff")

# Rangorde om 'erger' te bepalen en de meld-ondergrens toe te passen.
SEVERITY_RANG = {"INFO": 0, "LAAG": 1, "MIDDEL": 2, "HOOG": 3, "KRITIEK": 4}

# Statussen die als 'open' gelden vóór de run. Een bevinding die vóór de run in
# een van de AFGESLOTEN statussen stond en nu terug opduikt, is voor de melding
# 'nieuw' (regressie). 'Vals positief' en 'Geaccepteerd risico' zijn bewuste
# menselijke beslissingen: die opnieuw zien is géén verschil om te melden.
OPEN_STATUSSEN = ("Te verifiëren", "Bevestigd", "In behandeling")
TERUGGEKEERD_STATUSSEN = ("Gefixt", "Opgelost")
GENEGEERD_STATUSSEN = ("Vals positief", "Geaccepteerd risico", "Buiten scope", "Dubbel")
# R6: 'Buiten scope' en 'Dubbel' erbij. WAAROM: die golden als "open", zodat een
# dubbel (die naar een hoofdbevinding verwijst) of een buiten-scope-bevinding een
# "erger"-melding kon geven, terwijl een mens die bewust had weggezet.

def _rang(sev) -> int:
    return SEVERITY_RANG.get(_ernst(sev), 0)


def _ernst(sev) -> str:
    """R6: ernst in hoofdletters; onbekend of leeg = INFO. WAAROM: 'hoog' of een
    onbekende waarde stond letterlijk in de melding en in run_diffs, terwijl de
    rangorde ze als HOOG of INFO behandelde."""
    e = str(sev or "INFO").strip().upper()
    return e if e in SEVERITY_RANG else "INFO"


# -----------------------------------------------------------------------------
# 1. Toestand vóór de run vastleggen
# -----------------------------------------------------------------------------
def momentopname(finding_ids: list[str]) -> dict[str, dict]:
    """Leest status + severity van de bevindingen die deze run zal wegschrijven,
    VÓÓR findings.opslaan ze overschrijft (opslaan zet de severity bij een conflict
    gewoon op de nieuwe waarde, dus achteraf is 'erger' niet meer te zien).
    Geeft {finding_id: {status, severity}} terug; onbekende id's ontbreken (= nieuw)."""
    if not finding_ids:
        return {}
    rijen = db.query(
        "SELECT id, status, severity FROM findings WHERE id = ANY(%s)",
        (list(finding_ids),),
    )
    return {r["id"]: {"status": r["status"], "severity": r["severity"]} for r in rijen}


# -----------------------------------------------------------------------------
# 2. Het verschil berekenen (pure functie, zonder DB -> los te testen)
# -----------------------------------------------------------------------------
def bereken(voor: dict[str, dict], gezien: list[dict], weg: list[dict]) -> dict:
    """Berekent het verschil.
      voor   : momentopname() van vóór de run.
      gezien : de bevindingen die deze run aantoonde, als dicts met minstens
               id, severity, title, port, proto.
      weg    : de bevindingen die de hertest-vergelijking als 'Opgelost' markeerde
               (zelfde dict-vorm, severity = de laatst bekende).
    Geeft {nieuw: [...], weg: [...], erger: [...]} terug; elk item is een kleine
    dict die rechtstreeks in de melding en in run_diffs.details kan."""
    nieuw: list[dict] = []
    erger: list[dict] = []
    al_gehad: set[str] = set()
    for f in gezien:
        # Dezelfde bevinding kan twee keer in de output staan (bv. twee scripts die
        # hetzelfde melden); één keer tellen volstaat.
        if f["id"] in al_gehad:
            continue
        al_gehad.add(f["id"])
        item = {
            "id": f["id"], "severity": _ernst(f.get("severity")),
            "title": f.get("title") or "", "port": f.get("port"), "proto": f.get("proto"),
        }
        oud = voor.get(f["id"])
        if oud is None:
            nieuw.append(item)                         # nooit eerder gezien
            continue
        status = str(oud.get("status") or "")
        if status in TERUGGEKEERD_STATUSSEN:
            nieuw.append({**item, "teruggekeerd": True})  # regressie: was opgelost
            continue
        if status in GENEGEERD_STATUSSEN:
            continue                                   # bewust afgehandeld door een mens
        if _rang(item["severity"]) > _rang(oud.get("severity")):
            erger.append({**item, "was": _ernst(oud.get("severity"))})
    # R6: elke opgeloste bevinding één keer (een id kon dubbel in de lijst staan en
    # telde dan twee keer als "weg").
    weg_items, weg_gehad = [], set()
    for f in weg:
        if f["id"] in weg_gehad:
            continue
        weg_gehad.add(f["id"])
        weg_items.append({"id": f["id"], "severity": _ernst(f.get("severity")),
                          "title": f.get("title") or "", "port": f.get("port"), "proto": f.get("proto")})
    return {"nieuw": nieuw, "weg": weg_items, "erger": erger}


def is_leeg(verschil: dict) -> bool:
    return not (verschil.get("nieuw") or verschil.get("weg") or verschil.get("erger"))


def filter_min_severity(verschil: dict, minimum: str) -> dict:
    """Houdt enkel items op of boven 'minimum' over (voor de melding). Bij 'erger'
    telt de NIEUWE severity. Een onbekende minimumwaarde = INFO (alles melden)."""
    drempel = SEVERITY_RANG.get((minimum or "INFO").upper(), 0)
    return {k: [i for i in verschil.get(k, []) if _rang(i["severity"]) >= drempel]
            for k in ("nieuw", "weg", "erger")}


# -----------------------------------------------------------------------------
# 3. De melding opmaken
# -----------------------------------------------------------------------------
# Centraal meldingsysteem (8/12/2026): de melding zelf (titel, tekst, prioriteit,
# probleem-ID, "Opgelost") maakt meldproblemen.py. Dit bestand levert enkel het
# verschil per doel aan. Prioriteit per ernst: zie meldproblemen.SEVERITY_PRIO.


# -----------------------------------------------------------------------------
# 4. Bundelen per thread (scheduler-cyclus / hertest -> één melding)
# -----------------------------------------------------------------------------
# WAAROM thread-local: de scheduler draait in zijn eigen thread, web-requests in
# andere. Zo komt een handmatige run in de UI nooit per ongeluk in de bundel van
# een lopende cyclus terecht (en omgekeerd).
_lokaal = threading.local()


@contextlib.contextmanager
def gebundeld():
    """Verzamelt binnen dit blok alle verschillen en verstuurt ze op het einde als
    één melding. Genest gebruik (hertest binnen een cyclus) voegt samen in de
    buitenste bundel. Ook bij een uitzondering of afgebroken cyclus wordt wat al
    verzameld was nog verstuurd."""
    buiten = getattr(_lokaal, "bundel", None)
    if buiten is not None:
        yield                      # al in een bundel: de buitenste verstuurt
        return
    _lokaal.bundel = []
    try:
        yield
    finally:
        bundel, _lokaal.bundel = _lokaal.bundel, None
        if bundel:
            # N5: nooit-fataal. Een fout in de melding mocht vroeger uit dit blok
            # ontsnappen: de hertest gaf dan een 500 (terwijl de runs gedaan waren) en
            # een fout van de cyclus zelf werd erdoor verborgen.
            try:
                _verstuur(bundel)
            except Exception as e:
                _log.warning("gebundelde run-diff-melding mislukt: %s", type(e).__name__)


# -----------------------------------------------------------------------------
# 5. Ingang vanuit de runner
# -----------------------------------------------------------------------------
def _doel_label(target: dict) -> str:
    """Naam van het doel in de melding: de hostnaam, anders 'doel #id'. Nooit het IP
    (ntfy-handleiding 8/12). Zelfde regel als meldproblemen.doel_label."""
    return meldproblemen.doel_label(target)


def verwerk_run(target: dict, run_id: int, voor: dict[str, dict],
                gezien: list[dict], opgeloste_ids: list[str]) -> dict:
    """Berekent het verschil voor één run, bewaart het (als er iets is) en meldt
    het (meteen, of via de lopende bundel). Geeft het verschil terug.
    Niets veranderd -> geen rij, geen melding."""
    weg: list[dict] = []
    if opgeloste_ids:
        weg = db.query(
            "SELECT id, severity, title, port, proto FROM findings WHERE id = ANY(%s)",
            (list(opgeloste_ids),),
        )
    verschil = bereken(voor, gezien, weg)
    if is_leeg(verschil):
        return verschil

    rij = db.execute(
        """INSERT INTO run_diffs (run_id, target_id, n_nieuw, n_weg, n_erger, details)
           VALUES (%s, %s, %s, %s, %s, %s::jsonb)
           ON CONFLICT (run_id) DO NOTHING
           RETURNING id""",
        (run_id, target["id"], len(verschil["nieuw"]), len(verschil["weg"]),
         len(verschil["erger"]), json.dumps(verschil, default=str)),
    )
    # R6: bestond de rij voor deze run al (dezelfde run twee keer verwerkt, bv. na
    # een herhaalde aanroep of een herstart), dan is er al gemeld: niet nog eens.
    if not rij:
        _log.info("run-verschil van run %s bestond al; geen tweede melding", run_id)
        return verschil
    item = {"diff_id": rij["id"], "target_id": target["id"],
            "doel": _doel_label(target), "verschil": verschil}

    bundel = getattr(_lokaal, "bundel", None)
    if bundel is not None:
        bundel.append(item)
    else:
        _verstuur([item])
    return verschil


def run_resultaat(target: dict, exploit_id: str, geslaagd: bool, reden: str = "") -> None:
    """Meldt de uitkomst van een run aan het probleem 'scan/run mislukt'
    (meldproblemen.py): mislukt = erbij (prioriteit 4), geslaagd = eruit (en
    "Opgelost" zodra niets meer mislukt). Binnen een bundel (scheduler-cyclus,
    hertest) pas op het einde, als één melding. Nooit-fataal."""
    item = {"soort": "run", "target": target, "exploit_id": exploit_id,
            "geslaagd": bool(geslaagd), "reden": reden}
    bundel = getattr(_lokaal, "bundel", None)
    if bundel is not None:
        bundel.append(item)
        return
    try:
        _verstuur([item])
    except Exception as e:
        _log.warning("run-resultaat melden mislukt: %s", type(e).__name__)


def _verstuur(items: list[dict]) -> None:
    """Verwerkt een bundel: run-uitkomsten naar het probleem 'scan mislukt', run-
    verschillen per doel naar het probleem 'bevindingen op doel X'."""
    runs = [i for i in items if i.get("soort") == "run"]
    diffs = [i for i in items if i.get("soort") != "run"]
    if runs:
        _verwerk_runs(runs)
    if diffs:
        _verwerk_diffs(diffs)


def _verwerk_runs(runs: list[dict]) -> None:
    # De LAATSTE uitkomst per (doel, aanval) telt: mislukt en daarna (bv. bij een
    # hertest in dezelfde cyclus) geslaagd = geslaagd.
    laatste: dict = {}
    for r in runs:
        laatste[(r["target"]["id"], r["exploit_id"])] = r
    mislukt = [(r["target"], r["exploit_id"], r["reden"] or "mislukt")
               for r in laatste.values() if not r["geslaagd"]]
    geslaagd = [(r["target"]["id"], r["exploit_id"]) for r in laatste.values() if r["geslaagd"]]
    res = meldproblemen.runs_bijwerken(mislukt, geslaagd)
    if res["actie"] in ("gemeld", "opgelost"):
        _log.info("ntfy scan-mislukt: %s", res["info"])


def opdracht_nummer() -> int | None:
    """Het nummer van de actieve opdracht, of None (ook bij een fout: enkel context)."""
    try:
        from . import engagements
        e = engagements.actief()
        return e["id"] if e else None
    except Exception:
        return None


def _verwerk_diffs(items: list[dict]) -> None:
    """Per doel samenvoegen en het probleem 'bevindingen op dit doel' bijwerken
    (vaste probleem-ID pentest-doel-<id>). Legt het resultaat vast op de betrokken
    run_diffs-rijen (gemeld + info)."""
    # Per doel samenvoegen (meerdere aanvallen op hetzelfde doel -> één probleem).
    per_doel: dict[int, dict] = {}
    for i in items:
        d = per_doel.setdefault(i["target_id"], {"doel": i["doel"], "diff_ids": [],
                                                 "verschil": {"nieuw": [], "weg": [], "erger": []}})
        if i.get("diff_id"):
            d["diff_ids"].append(i["diff_id"])
        for k in ("nieuw", "weg", "erger"):
            d["verschil"][k].extend(i["verschil"][k])

    # Integratie opdrachten: het opdracht-NUMMER (niet de klantnaam) voor de titel,
    # zodat je bij meerdere opdrachten weet waar de melding over gaat. WAAROM geen
    # naam: ntfy kan een externe server zijn; een nummer verraadt geen klant.
    opdracht_nr = opdracht_nummer()

    for tid, d in per_doel.items():
        # Enkel nieuw/erger op of boven NTFY_MIN_SEVERITY openen een probleem. 'weg'
        # NIET filteren: een bevinding die weg is, mag altijd uit het probleem.
        v = filter_min_severity(d["verschil"], config.NTFY_MIN_SEVERITY)
        erbij = v["nieuw"] + v["erger"]
        eraf = [i["id"] for i in d["verschil"]["weg"]]
        if not erbij and not eraf:
            _markeer(d["diff_ids"], False, f"onder drempel {config.NTFY_MIN_SEVERITY}")
            continue
        try:
            res = meldproblemen.bevindingen_bijwerken(
                tid, d["doel"], erbij=erbij, eraf=eraf, open_statussen=OPEN_STATUSSEN,
                opdracht_nr=opdracht_nr)
        except Exception as e:
            # bevindingen_bijwerken vangt zelf alles; dit is een laatste vangnet
            # (bv. een fout in de opmaak). Enkel het type: de tekst kan de URL bevatten.
            res = {"actie": "fout", "info": f"ntfy-fout ({type(e).__name__})"}
        gemeld = res["actie"] in ("gemeld", "opgelost")
        (_log.info if gemeld or res["actie"] != "fout" else _log.warning)(
            "ntfy %s (doel %s): %s", res["actie"], tid, res["info"])
        _markeer(d["diff_ids"], gemeld, res["info"])


def _markeer(diff_ids: list[int], gemeld: bool, info: str) -> None:
    if not diff_ids:
        return
    try:
        db.execute(
            "UPDATE run_diffs SET gemeld = %s, melding_info = %s WHERE id = ANY(%s)",
            (gemeld, info[:300], list(diff_ids)),
        )
    except Exception as e:  # niet-fataal: de melding zelf is al wel/niet verstuurd
        _log.warning("run_diffs bijwerken mislukt: %s", e)
