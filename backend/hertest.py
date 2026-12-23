# =============================================================================
# backend/hertest.py  -  De patch->hertest-lus sluiten
# =============================================================================
# WAT:   Na een patch (door ClusterForge of met de hand) de betrokken aanvallen
#        OPNIEUW draaien op het doel en de status terugschrijven: een bevinding
#        die niet meer verschijnt = opgelost. Optioneel leest het eerst bij
#        ClusterForge terug wat díé automatisch gefixt heeft (GET /runs/{id}).
# WAAROM: Dit is het sluitstuk van stap 1 ("na CF-patch automatisch herscannen +
#        status terugschrijven"). De eigen herscan is de AUTORITEIT: pas als ónze
#        aanval de bevinding niet meer aantoont, geldt ze als opgelost. De
#        CF-terugmelding is context (wat CF denkt gefixt te hebben), geen bewijs.
#
# VEILIG: elke hertest loopt via runner.execute_run, dus langs dezelfde scope- en
#        snapshot-poorten als een gewone aanval. Een hertest van een destructieve
#        exploit maakt dus óók eerst een snapshot. Geen aparte, zwakkere weg.
# =============================================================================
from __future__ import annotations

from . import db
from . import clusterforge
from . import cfpatch
from . import runner
from . import rundiff
from . import findings as findings_mod
from .config import config
from .logging_setup import log

_log = log("hertest")


def open_findings_exploits(target_id: int) -> list[str]:
    """De exploit-id's die de nog-open bevindingen van dit target hebben aangetoond.
    WAAROM alleen deze: we hoeven niet de hele catalogus opnieuw te draaien, enkel
    de aanvallen die iets vonden. Dat houdt de hertest kort en gericht."""
    rijen = db.query(
        """SELECT DISTINCT exploit_id
           FROM findings
           WHERE target_id = %s
             AND exploit_id IS NOT NULL
             AND status <> ALL(%s)""",
        # 'Gefixt' telt hier bewust NIET als gesloten: een handmatig-gefixte bevinding
        # is precies wat de hertest moet bevestigen (-> 'Opgelost'). De overige
        # gesloten statussen (incl. 'Buiten scope') slaan we over.
        (target_id, [s for s in findings_mod.GESLOTEN_STATUSSEN if s != "Gefixt"]),
    )
    return [r["exploit_id"] for r in rijen]


def lees_cf_patchstatus(target_id: int) -> dict | None:
    """Leest bij ClusterForge terug wat het na de laatste import automatisch fixte,
    op basis van het bewaarde cf_run_id van de recentste CF-import voor dit target.
    Geeft None als er niets terug te lezen valt (geen cf_run_id of endpoint uit).
    Niet-fataal: een fout hier mag de hertest niet blokkeren."""
    rij = db.query(
        """SELECT cf_run_id FROM attack_runs
           WHERE target_id = %s AND cf_run_id IS NOT NULL
           ORDER BY created_at DESC LIMIT 1""",
        (target_id,),
    )
    if not rij:
        return None
    try:
        return clusterforge.run_status(rij[0]["cf_run_id"])
    except clusterforge.ClusterForgeError as e:
        return {"ok": False, "fout": str(e)}


def hertest_target(target_id: int, *, lees_cf: bool = True, enkel: set[str] | None = None,
                   max_sec=None) -> dict:
    """Draait de hertest voor één target: (optioneel) CF-status lezen, dan de
    exploits van de open bevindingen opnieuw draaien. runner.execute_run markeert
    per run de verdwenen bevindingen als 'Opgelost' en logt een fix-regel.

    enkel/max_sec zijn voor de autonome cyclus (bugaudit H3): 'enkel' = de checks die
    deze cyclus op dit doel nog mag draaien, max_sec = functie die de resterende
    venstertijd in seconden geeft. De knop in de UI laat beide weg.

    Teruggave: samenvatting met per-exploit het resultaat en de opgeloste id's.
    """
    target = db.query("SELECT * FROM targets WHERE id = %s", (target_id,))
    if not target:
        return {"status": "fout", "fout": "onbekend target"}
    target = target[0]

    # CF-terugmelding lezen en normaliseren naar een vaste vorm. Dit is CONTEXT:
    # het zegt wat CF dénkt gefixt te hebben. Het markeert zelf NIETS als opgelost —
    # dat doet pas onze eigen herscan hieronder (verdwenen bevinding = opgelost).
    cf_ruw = lees_cf_patchstatus(target_id) if lees_cf else None
    cf_status = clusterforge.normaliseer_cf_status(cf_ruw)
    # Dezelfde stand bewaren zodat de doelpagina ze per bevinding toont
    # (geen tweede call naar CF). Nooit-fataal: de hertest gaat hoe dan ook door.
    if cf_ruw is not None:
        try:
            cfpatch.haal_op(target_id, door="hertest", ruw=cf_ruw)
        except Exception as e:
            _log.warning("CF-patchstatus niet bewaard voor doel %s: %s", target_id, e)
    if cf_status.get("ok") and cf_status["aantal_gefixt"]:
        _log.info("target %s: CF claimt %s fix(es); onze herscan bevestigt dit zo meteen",
                  target_id, cf_status["aantal_gefixt"])

    exploit_ids = [e for e in open_findings_exploits(target_id) if enkel is None or e in enkel]
    resultaten = []
    opgelost_totaal: list[str] = []
    # Alle hertest-runs van dit doel samen -> één ntfy-melding met het verschil
    # (vooral 'weg' = bevestigde fixes). Binnen een scheduler-cyclus valt dit in de
    # bundel van de cyclus zelf.
    # O2: zelfde extra rem als de gerichte hertest (hertest_finding). Een niet-read-
    # only check draait enkel binnen het pentest-venster en nooit met de kill-switch
    # aan; de kill-switch stopt ook de lus zelf. Vroeger draaide de knop "hertest"
    # elke open check, ook nikto/sqlmap buiten het venster of na STOP.
    # Import hier: scheduler importeert hertest (circulaire import).
    from . import scheduler
    with rundiff.gebundeld():
        for eid in exploit_ids:
            exploit = db.query("SELECT * FROM exploit_catalog WHERE id = %s", (eid,))
            # S8: een check die niet meer in de catalogus staat (of uitgezet werd)
            # geeft "overgeslagen" met de reden. Vroeger viel een verdwenen check
            # stil weg (de knop telde hem nergens) en draaide een UITGEZETTE check
            # gewoon mee: uitzetten in de catalogus moet ook de hertest stoppen.
            if not exploit:
                resultaten.append({"exploit_id": eid, "status": "overgeslagen",
                                   "reden": "check staat niet meer in de catalogus", "reden_code": "weg",
                                   "run_id": None, "opgelost": []})
                continue
            if not exploit[0].get("enabled", True):
                resultaten.append({"exploit_id": eid, "status": "overgeslagen",
                                   "reden": "check staat uit in de catalogus", "reden_code": "uit",
                                   "run_id": None, "opgelost": []})
                continue
            if scheduler.killswitch_actief():
                resultaten.append({"exploit_id": eid, "status": "overgeslagen",
                                   "reden": "kill-switch staat aan", "reden_code": "killswitch",
                                   "run_id": None, "opgelost": []})
                continue
            if exploit[0].get("destructiveness") != "read-only" and not scheduler.in_venster():
                resultaten.append({"exploit_id": eid, "status": "overgeslagen",
                                   "reden": f"niet read-only en buiten het pentest-venster ({scheduler.venster_tekst()})",
                                   "reden_code": "venster",
                                   "run_id": None, "opgelost": []})
                continue
            # Autonoom: vóór elke check opnieuw kijken, met dezelfde grens als de gewone lus.
            # WAAROM: de planner kijkt maar één keer per doel; met veel open bevindingen
            # startten er anders nog checks nadat het venster dicht was.
            rest = max_sec() if max_sec else None
            if rest is not None and rest < config.SCHEDULER_MIN_REST_MIN * 60:
                resultaten.append({"exploit_id": eid, "status": "overgeslagen",
                                   "reden": "te weinig tijd over in het pentest-venster",
                                   "reden_code": "venster",
                                   "run_id": None, "opgelost": []})
                continue
            res = runner.execute_run(target, exploit[0], is_hertest=True,
                                     **({} if rest is None else {"max_sec": rest}))
            resultaten.append({"exploit_id": eid, "status": res["status"],
                               "run_id": res["run_id"], "opgelost": res["opgeloste_findings"]})
            opgelost_totaal.extend(res["opgeloste_findings"])

    return {
        "status": "klaar",
        "target_id": target_id,
        "cf_status": cf_status,
        "hertest_runs": resultaten,
        "opgeloste_findings": opgelost_totaal,
    }


# =============================================================================
# GERICHTE HERTEST  -  enkel de check van ÉÉN bevinding opnieuw draaien
# =============================================================================
# WAT:   De hertest-knop per bevinding. Draait uitsluitend de exploit die deze
#        bevinding aantoonde (findings.exploit_id) op haar doel, en schrijft het
#        resultaat terug op de bevinding (opgelost / nog aanwezig / onbeslist /
#        geblokkeerd / mislukt) + een audit-regel in finding_events.
# WAAROM: na een fix wil je niet de hele catalogus of alle open bevindingen van een
#        doel opnieuw aanvallen, maar snel en gericht die ene check bevestigen.
#
# POORTEN (niets nieuws, niets zwakker):
#   - De run zelf gaat via runner.execute_run, dus langs de scope-poort, doeltype-
#     poort (productie = ENKEL read-only), pentest_allowed-poort en snapshot-poort.
#     Een bevinding op productie die door een intrusive/exploit-check gevonden werd,
#     wordt dus GEBLOKKEERD (productie krijgt hooguit read-only).
#   - EXTRA voor niet-read-only checks: alleen binnen het pentest-venster (:45-:00)
#     en niet als de kill-switch aanstaat. WAAROM: een handmatige hertest mag de
#     uurplanning van de box en de STOP-knop niet omzeilen; read-only mag altijd.
#   - 'Buiten scope'-bevindingen worden nooit hertest (horen niet bij de opdracht).
#   - Een tweede klik terwijl dezelfde check al loopt, start niets dubbel.
# =============================================================================
def hertest_finding(finding_id: str, door: str = "ui") -> dict:
    """Hertest één bevinding. Teruggave:
      {ok, resultaat, detail, run_id, finding_id, target_id}  of  {ok: False, fout}.
    ok=False = er is NIETS gestart (en niets gelogd op de bevinding)."""
    rij = db.query("SELECT * FROM findings WHERE id = %s", (finding_id,))
    if not rij:
        return {"ok": False, "fout": "onbekende bevinding"}
    f = rij[0]
    if f["status"] == "Dubbel" and f.get("dubbel_van") and f["dubbel_van"] != finding_id:
        # Een run boekt altijd op de hoofdbevinding. De dubbel zelf leek daardoor
        # "verdwenen" en kreeg "opgelost", ook als het lek er nog was.
        hoofd = db.query("SELECT * FROM findings WHERE id = %s", (f["dubbel_van"],))
        if not hoofd:
            return {"ok": False, "fout": "onbekende bevinding"}
        f, finding_id = hoofd[0], hoofd[0]["id"]
    if f["status"] == "Buiten scope":
        return {"ok": False, "fout": "bevinding staat op 'Buiten scope' — niet hertesten"}
    if not f.get("target_id") or not f.get("exploit_id"):
        # Zonder doel of zonder aantonende check weten we niet WAT we moeten draaien
        # (bv. een geïmporteerde scan-bevinding). Liever niets doen dan gokken.
        return {"ok": False, "fout": "bevinding heeft geen gekoppeld doel of check om te hertesten"}

    target = db.query("SELECT * FROM targets WHERE id = %s", (f["target_id"],))
    exploit = db.query("SELECT * FROM exploit_catalog WHERE id = %s", (f["exploit_id"],))
    if not target:
        return {"ok": False, "fout": "doel bestaat niet meer"}
    if not exploit:
        # S8: duidelijk zeggen WAT er weg is (de check), niets starten, geen crash.
        return {"ok": False, "fout": f"check {f['exploit_id']} staat niet meer in de catalogus"}
    target, exploit = target[0], exploit[0]
    if not exploit.get("enabled"):
        return {"ok": False, "fout": f"check {exploit['id']} staat uit in de catalogus"}

    # Extra poort voor niet-read-only: venster + kill-switch (zie blokcommentaar).
    # Import hier (niet bovenaan): scheduler importeert hertest -> circulaire import.
    if exploit["destructiveness"] != "read-only":
        from . import scheduler
        if scheduler.killswitch_actief():
            return {"ok": False, "fout": "kill-switch staat aan — geen niet-read-only hertest"}
        if not scheduler.in_venster():
            return {"ok": False,
                    "fout": f"check is {exploit['destructiveness']}: hertest enkel binnen het "
                            f"pentest-venster ({scheduler.venster_tekst()})"}

    # Dubbele klik / al lopende run van exact deze check op dit doel -> niets starten.
    bezig = db.query(
        """SELECT id FROM attack_runs
           WHERE target_id = %s AND exploit_id = %s AND status = 'bezig' LIMIT 1""",
        (target["id"], exploit["id"]),
    )
    if bezig:
        return {"ok": False, "fout": f"deze check loopt al (run #{bezig[0]['id']})"}

    _log.info("gerichte hertest bevinding %s: %s op target %s (door %s)",
              finding_id, exploit["id"], target["id"], door)
    res = runner.execute_run(target, exploit, is_hertest=True)

    # Resultaat bepalen. Volgorde = van 'zeker' naar 'onzeker'; bij twijfel nooit
    # 'opgelost' (fail-safe: een bevinding sluit enkel als de run ze aantoonbaar niet
    # meer vindt én het doel bereikbaar was — dat bepaalt runner al via opgeloste_findings).
    if res.get("status") == "geblokkeerd":
        resultaat, detail = "geblokkeerd", res.get("reden") or "poort weigerde"
    elif res.get("status") == "mislukt":
        resultaat, detail = "mislukt", res.get("fout") or "run mislukt (zie run-output)"
    elif finding_id in (res.get("finding_ids") or []):
        resultaat, detail = "nog aanwezig", "de check toont de bevinding nog steeds aan"
    elif res.get("verwerkfout"):
        # De aanval liep, maar parsen/opslaan/vergelijken faalde (K2). Dan
        # is finding_ids onvolledig: 'niet gezien' zegt niets. Vroeger viel dit door
        # naar de tak 'doel bereikbaar' en werd het ten onrechte 'opgelost'.
        resultaat, detail = "onbeslist", f"uitvoer niet verwerkt: {res['verwerkfout']}"
    elif finding_id in (res.get("opgeloste_findings") or []):
        resultaat, detail = "opgelost", "de check toont de bevinding niet meer aan"
    elif res.get("doel_bereikbaar"):
        # Bv. een al gesloten bevinding (aanvaard risico, vals positief, al opgelost)
        # die je opnieuw controleert: doel bereikbaar en niet meer gezien. De status
        # zelf laten we staan (dat blijft een menselijke keuze), enkel het resultaat.
        resultaat, detail = "opgelost", "doel bereikbaar, check vindt de bevinding niet meer"
    else:
        # Niet gezien, maar ook niet bevestigd opgelost: doel onbereikbaar in de XML,
        # of een web-tool zonder XML (geen auto-'opgelost', zie runner 3c).
        resultaat, detail = "onbeslist", "niet meer gezien, maar doel niet bevestigd bereikbaar"

    findings_mod.leg_hertest_vast(finding_id, resultaat, detail, res.get("run_id"), door=door)
    return {"ok": True, "finding_id": finding_id, "target_id": target["id"],
            "resultaat": resultaat, "detail": detail, "run_id": res.get("run_id")}

