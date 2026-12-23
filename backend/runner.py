# =============================================================================
# backend/runner.py  -  Eén aanval-run volledig uitvoeren (herbruikbaar)
# =============================================================================
# WAT:   De complete uitvoer-pijplijn voor één (target, exploit): scope-poort ->
#        snapshot-poort -> aanval in de attacker-container -> rollback -> resultaat +
#        findings in de DB -> hertest-vergelijking -> doorsturen naar ClusterForge.
# WAAROM apart van main.py: deze logica zat eerst volledig in de web-handler
#        (start_run). De autonome scheduler (fase 5) en de patch->hertest-lus
#        moeten dezelfde pijplijn kunnen starten ZONDER een HTTP-request. Door
#        hem hier te centraliseren draait elke run — handmatig, gepland of een
#        hertest — langs exact dezelfde scope- en snapshot-poorten. Geen tweede,
#        afwijkende aanvalsweg die de veiligheidsregels zou kunnen omzeilen.
#
# TERUGGAVE: elke functie geeft een dict terug (geen HTTP-respons), zodat de
#        aanroeper (web, scheduler, hertest) zelf beslist wat ermee te doen.
# =============================================================================
from __future__ import annotations

import ipaddress
import threading
import time
from datetime import datetime, timezone

from . import achtergrond
from . import db
from . import proxmox
from . import cleanup
from . import clusterforge
from . import clusterslot
from . import findings as findings_mod
from . import ai
from . import rundiff
from . import vergelijk
from . import cve
from .config import config
from . import engine
from .engine import run_attack
from .scope import check_in_scope, ScopeError
from . import engagements
from .logging_setup import log
from . import actielog

_log = log("runner")


# U2: vaste weigerreden voor een doel met een mislukte rollback (runner + Q4).
ROLLBACK_FOUT_REDEN = ("vorige rollback op dit doel mislukte; het doel staat mogelijk nog "
                       "half aangevallen. Kijk het na en klik 'Nagekeken' op de doelpagina")


def _blokkeer(target_id: int, exploit_id: str, reden: str) -> dict:
    """Legt een geblokkeerde run vast (voor de audit-trail) en geeft dat terug.
    WAAROM altijd loggen: ook een geweigerde aanval hoort zichtbaar te zijn in de
    historiek — je wil kunnen zien dat de poort gewerkt heeft."""
    rij = db.execute(
        """INSERT INTO attack_runs (target_id, exploit_id, status, command)
           VALUES (%s, %s, 'geblokkeerd', %s) RETURNING id""",
        (target_id, exploit_id, reden),
    )
    # Ook in het onveranderlijke actielogboek: een geweigerde poging is een feit dat
    # je later moet kunnen aantonen (de poort werkte). Niet-streng: er gebeurt niets.
    doel_ip = db.query("SELECT ip FROM targets WHERE id = %s", (target_id,))
    actielog.log_actie(
        "run.geblokkeerd", doel=str(doel_ip[0]["ip"]) if doel_ip else None,
        target_id=target_id, run_id=(rij or {}).get("id"),
        commando=f"exploit {exploit_id}", resultaat=reden,
    )
    # Het nummer gaat mee: "Start" toont dan de geweigerde run met de reden.
    return {"status": "geblokkeerd", "reden": reden, "run_id": (rij or {}).get("id"),
            "finding_ids": [], "opgeloste_findings": []}


def _voortgang(run_id: int, fase: str) -> None:
    """Hartslag voor de watchdog: zet laatste_voortgang + de bereikte stap.
    WAAROM: de watchdog (watchdog.py) breekt een run af die te lang geen voortgang
    meldt; 'fase' komt in de afbreek-reden zodat je ziet WAAR hij bleef hangen.
    Niet-fataal: een DB-hik hier mag een lopende aanval nooit laten crashen."""
    try:
        db.execute(
            """UPDATE attack_runs SET laatste_voortgang = now(), voortgang_fase = %s
               WHERE id = %s AND status = 'bezig'""",
            (fase, run_id),
        )
    except Exception as e:
        _log.warning("voortgang van run %s niet bijgewerkt: %s", run_id, e)


def _was_afgebroken(run_id: int) -> bool:
    """Heeft de watchdog deze run intussen afgebroken? WAAROM: een run die écht
    hing maar later tóch terugkomt, mag zijn 'afgebroken'-status + reden niet stil
    overschrijven; de mens heeft die reden misschien al gezien en ernaar gehandeld."""
    rij = db.query("SELECT status FROM attack_runs WHERE id = %s", (run_id,))
    return bool(rij) and rij[0]["status"] == "afgebroken"


def _poorten_na_snapshot(target_id: int) -> str | None:
    """Q4: doeltype, scope en aanval-toestemming opnieuw uit de DB, vlak vóór een
    destructieve aanval. Geeft de weigerreden, of None als alles nog open staat.
    Een DB-fout of een verdwenen doel = weigeren (fail-closed)."""
    try:
        rij = db.query("SELECT in_scope, doeltype, pentest_allowed, rollback_fout FROM targets "
                       "WHERE id = %s", (target_id,))
    except Exception as e:
        _log.warning("doel %s niet opnieuw te lezen vóór de aanval: %s", target_id, e)
        return "doel niet opnieuw te controleren (DB-fout)"
    if not rij:
        return "doel bestaat niet meer"
    r = rij[0]
    if not r.get("in_scope"):
        return "doel staat intussen niet meer in scope"
    if (r.get("doeltype") or "productie") != "wegwerp":
        return "doel is intussen geen wegwerp-doel meer (productie: enkel read-only)"
    if not r.get("pentest_allowed"):
        return "aanval-toestemming (pentest_allowed) staat intussen uit"
    if r.get("rollback_fout"):   # U2: intussen mislukte een rollback op dit doel
        return ROLLBACK_FOUT_REDEN
    return None


# U5: één destructieve run tegelijk per doel. WAAROM: een handmatige cyclus, de
# autonome cyclus en de hertestknop konden tegelijk op hetzelfde doel aanvallen.
# Twee snapshots en twee rollbacks door elkaar: de ene rolt dan terug naar een staat
# die de andere al beschadigd had. Eén uvicorn-worker (Dockerfile), dus een slot in
# het geheugen volstaat. Read-only runs mogen naast elkaar lopen.
_doel_sloten: dict[int, threading.Lock] = {}
_doel_sloten_slot = threading.Lock()
BEZIG_REDEN = "er loopt al een destructieve run op dit doel; probeer het na die run opnieuw"


def _doel_slot(target_id: int) -> threading.Lock:
    with _doel_sloten_slot:
        return _doel_sloten.setdefault(int(target_id), threading.Lock())


def execute_run(target: dict, exploit: dict, *, is_hertest: bool = False,
                max_sec: int | None = None) -> dict:
    """Schil rond _execute_run: een destructieve run neemt eerst het slot van het
    doel (zonder te wachten). Is het bezet, dan wordt de run geblokkeerd met de
    reden in de historiek, zoals elke andere poort."""
    if exploit.get("destructiveness") == "read-only":
        return _met_herstel(target, exploit, is_hertest=is_hertest, max_sec=max_sec)
    slot = _doel_slot(target["id"])
    if not slot.acquire(blocking=False):
        return _blokkeer(target["id"], exploit["id"], f"GEBLOKKEERD: {BEZIG_REDEN}")
    tussen_nodes = None
    try:
        # Ook een andere node op dezelfde database mag nu niet op dit doel.
        tussen_nodes = clusterslot.neem(f"doel-{target['id']}")
        if tussen_nodes is None:
            return _blokkeer(target["id"], exploit["id"], f"GEBLOKKEERD: {BEZIG_REDEN}")
        return _met_herstel(target, exploit, is_hertest=is_hertest, max_sec=max_sec)
    finally:
        if tussen_nodes:
            tussen_nodes.geef_vrij()
        slot.release()


class _Herstel:
    """Bugaudit H1: onthoudt in het geheugen wat er na een snapshot nog hersteld moet
    worden. WAAROM: de rollback was de laatste stap van de run; elke onverwachte fout
    daarvóór (DB weg, schijf vol, fout sjabloon) sloeg hem over en het doel bleef
    aangevallen staan. Nu voert _met_herstel hem altijd uit, hoe de run ook eindigt."""

    def __init__(self, target: dict):
        self.target = target
        self.run_id: int | None = None
        self.snapname: str | None = None
        self.snapshot_id: int | None = None
        self.aangevallen = False

    def voer_uit(self) -> None:
        """Hoogstens één keer: terugrollen na een aanval, of de nutteloze snapshot
        weghalen als er nog niets aangevallen was. Gooit nooit."""
        snapname, self.snapname = self.snapname, None
        if not snapname:
            return
        t = self.target
        if not self.aangevallen:
            try:
                proxmox.delete_snapshot(t.get("proxmox_node") or config.PROXMOX_NODE, int(t["vm_id"]),
                                        t.get("vm_type"), snapname)
                cleanup.boek_opgeruimd(self.snapshot_id)
            except Exception as e:   # niet-fataal: de cleanup-sweep ruimt hem later op
                _log.warning("ongebruikte snapshot %s niet verwijderd: %s", snapname, e)
            return
        # Alleen als rollback_allowed aan staat. WAAROM: terugrollen stopt + herstart de
        # VM/CT; op een clusternode kan dat quorum breken. Staat het uit, dan blijft de
        # snapshot staan (met de hand terug te rollen; de cleanup ruimt hem later op).
        if not t.get("rollback_allowed"):
            _log.info("rollback overgeslagen voor vm %s: rollback staat uit op dit doel; de snapshot blijft staan",
                      t.get("vm_id"))
            return
        if config.ROLLBACK_POLICY == "ask":
            # Zelf beslissen: het doel gaat op slot en het terugrolpunt blijft bewaard tot
            # iemand het nakeek ("Nagekeken" op de doelpagina).
            _log.warning("rollback van vm %s naar %s wacht op een beslissing (ROLLBACK_POLICY=ask)",
                         t.get("vm_id"), snapname)
            _zet_op_slot(t, snapname, f"rollback naar {snapname} wacht op jouw beslissing (ROLLBACK_POLICY=ask)")
            return
        if config.ROLLBACK_POLICY != "always":
            _log.info("rollback overgeslagen voor vm %s: ROLLBACK_POLICY=%s; de snapshot blijft staan",
                      t.get("vm_id"), config.ROLLBACK_POLICY)
            return
        if self.run_id is not None:   # hartslag: terugrollen kan minuten duren
            _voortgang(self.run_id, "doel terugrollen na de aanval")
        try:
            _rollback(t, self.snapshot_id, snapname)
        except Exception as e:
            _log.error("ROLLBACK MISLUKT voor vm %s snapshot %s: %s", t.get("vm_id"), snapname, e)
            _zet_rollback_fout(t, snapname, e)


def _met_herstel(target: dict, exploit: dict, *, is_hertest: bool, max_sec: int | None) -> dict:
    """Draait _execute_run en herstelt het doel altijd, ook na een onverwachte fout.
    Zo'n fout boekt de run als 'mislukt' (als hij al bestond); de aanroeper, bv. de
    autonome cyclus, kan dan gewoon verder met het volgende doel."""
    herstel = _Herstel(target)
    try:
        return _execute_run(target, exploit, is_hertest=is_hertest, max_sec=max_sec, herstel=herstel)
    except Exception as e:
        if herstel.run_id is None:
            raise                    # de run bestond nog niet: niets af te sluiten
        _log.exception("run %s onverwacht gestopt", herstel.run_id)
        herstel.voer_uit()           # eerst het doel, dan pas de boekhouding
        try:
            db.execute(
                """UPDATE attack_runs SET status = 'mislukt', finished_at = now(),
                       command = COALESCE(command, %s) WHERE id = %s AND status = 'bezig'""",
                (f"INTERNE FOUT: {type(e).__name__}", herstel.run_id))
        except Exception as dbfout:  # de watchdog sluit de run later af
            _log.error("run %s niet als mislukt geboekt: %s", herstel.run_id, dbfout)
        rundiff.run_resultaat(target, exploit["id"], False, "interne fout")
        return {"status": "mislukt", "run_id": herstel.run_id, "finding_ids": [],
                "opgeloste_findings": [], "fout": f"interne fout: {type(e).__name__}",
                "is_hertest": is_hertest}
    finally:
        herstel.voer_uit()
        if herstel.run_id is not None:
            engine.vergeet_afbreken(herstel.run_id)


def _execute_run(target: dict, exploit: dict, *, is_hertest: bool = False,
                 max_sec: int | None = None, herstel: _Herstel) -> dict:
    """Voert één run uit. 'target' en 'exploit' zijn de DB-rijen (dicts).
    is_hertest=True zet in de DB vast dat dit een hertest-run is én zorgt dat de
    hertest-vergelijking draait (verdwenen finding = opgelost).

    Geeft terug: {status, run_id, finding_ids, opgeloste_findings, xml_pad, ...}.
    """
    target_id = target["id"]
    exploit_id = exploit["id"]

    # 0. KILL-SWITCH-POORT (PT-04, security review 21-12). Eén plek voor het
    #    dashboard (POST /run), de scheduler en hertests: met STOP actief start er
    #    niets. Vroeger controleerde enkel de scheduler en /hertest dit, zodat de knop
    #    voor één aanval bleef werken terwijl de rode STOP aan stond. Kan de stand
    #    niet gelezen worden, dan telt STOP als actief (fail-closed).
    try:
        from . import scheduler
        stop_aan = scheduler.killswitch_actief()
    except Exception:
        stop_aan = True
    if stop_aan:
        return _blokkeer(target_id, exploit_id, "GEBLOKKEERD (kill-switch): STOP is actief")

    # 1. HARDE SCOPE-POORT. Buiten scope -> niets uitvoeren, run 'geblokkeerd'.
    try:
        if not target.get("in_scope"):
            raise ScopeError("target staat niet op in_scope")
        check_in_scope(str(target["ip"]))
    except ScopeError as e:
        return _blokkeer(target_id, exploit_id, f"GEBLOKKEERD (scope): {e}")

    # 1-bis. OPDRACHT-POORT. Bovenop de globale scope moet er een actieve opdracht
    #     zijn, met toestemming, binnen haar tijd- en dagvenster, het doel moet bij
    #     die opdracht horen en binnen haar scope (min uitsluitingen) vallen, en de
    #     destructiviteit mag haar maximum niet overschrijden. Fail-safe: geen
    #     actieve opdracht = ook geen read-only run. Deze poort kan alleen beperken.
    try:
        opdracht = engagements.check_run(target, exploit["destructiveness"])
    except ScopeError as e:
        return _blokkeer(target_id, exploit_id, f"GEBLOKKEERD (opdracht): {e}")

    # 1b. DOELTYPE-POORT. Een destructieve aanval (intrusive/exploit) mag ALLEEN op
    #     een 'wegwerp'-doel (gekloonde template-VM). Productie-nodes krijgen enkel
    #     read-only scans — hoe dan ook, los van scope of snapshot. Fail-safe: alles
    #     wat niet expliciet 'wegwerp' is, telt als productie en wordt geweigerd.
    if exploit["destructiveness"] != "read-only" and (target.get("doeltype") or "productie") != "wegwerp":
        return _blokkeer(
            target_id, exploit_id,
            "GEBLOKKEERD: productie-doel — alleen read-only scans toegestaan. "
            "Markeer het doel als 'wegwerp' (gekloonde VM) om destructieve aanvallen toe te laten.",
        )

    # 1c. AANVAL-TOESTEMMING-POORT. Bovenop het doeltype moet een doel expliciet
    #     pentest_allowed hebben (door de beheerder of via ClusterForge aangezet). Fail-safe:
    #     default is FALSE, dus zonder expliciete toestemming geen destructieve aanval,
    #     ook niet op een wegwerp-doel. Read-only scans vallen hier buiten.
    if exploit["destructiveness"] != "read-only" and not target.get("pentest_allowed"):
        return _blokkeer(
            target_id, exploit_id,
            "GEBLOKKEERD: pentest_allowed staat uit voor dit doel. Zet aanval-"
            "toestemming aan (lokaal of via ClusterForge) om destructief te mogen.",
        )

    # 1d. ROLLBACK-POORT (U2; poort 1e in docs/architectuur.md). Mislukte de vorige rollback op dit doel, dan staat het
    #     mogelijk nog half aangevallen. WAAROM blokkeren: een nieuwe aanval maakt dan
    #     een snapshot van die beschadigde staat en stapelt schade op schade; het
    #     schone terugrolpunt raakt zo ondergesneeuwd. Pas na "Nagekeken" op de
    #     doelpagina mag er weer destructief gedraaid worden. Read-only mag wel.
    if exploit["destructiveness"] != "read-only" and target.get("rollback_fout"):
        return _blokkeer(target_id, exploit_id, f"GEBLOKKEERD: {ROLLBACK_FOUT_REDEN}")

    # 2. SNAPSHOT-POORT. Een destructieve aanval (intrusive/exploit) mag ALLEEN
    #    draaien na een geslaagde Proxmox-snapshot. Read-only slaat dit over.
    snapshot_id = None
    if exploit["destructiveness"] != "read-only":
        node = target.get("proxmox_node") or config.PROXMOX_NODE
        vm_id = target.get("vm_id")
        if not vm_id or not node:
            return _blokkeer(
                target_id, exploit_id,
                "GEBLOKKEERD: destructieve aanval, maar target heeft geen "
                "Proxmox vm_id/node om een snapshot van te maken",
            )
        snapname = cleanup.snapshot_prefix() + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        try:
            # PT-07: de gast moet zelf het doeladres dragen, anders geen snapshot
            # (en dus geen aanval): nooit een andere VM terugrollen.
            proxmox.create_snapshot(
                node, int(vm_id), target.get("vm_type"), snapname,
                beschrijving=f"orchestrator: vóór {exploit_id}",
                verwacht_ip=str(target["ip"]),
            )
        except proxmox.ProxmoxError as e:
            return _blokkeer(target_id, exploit_id, f"GEBLOKKEERD: snapshot mislukt ({e})")
        herstel.snapname = snapname
        snap = db.execute(
            """INSERT INTO snapshots (target_id, proxmox_snapname)
               VALUES (%s, %s) RETURNING id""",
            (target_id, snapname),
        )
        snapshot_id = herstel.snapshot_id = snap["id"]

        # 2b. POORTEN OPNIEUW, NU UIT DE DB (Q4). WAAROM: 'target' is de rij zoals de
        #     aanroeper die las; de scheduler doet dat soms minuten vóór de run, en de
        #     snapshot zelf duurt ook even. Zette iemand het doel intussen op productie,
        #     uit scope of de aanval-toestemming uit, dan ging de aanval toch door.
        #     Fail-closed: kan het doel niet gelezen worden, dan ook geen aanval. De
        #     snapshot is dan nutteloos en wordt (best effort) weer verwijderd.
        reden = _poorten_na_snapshot(target_id)
        if reden:
            herstel.snapname = None      # wordt hier zelf opgeruimd
            try:
                proxmox.delete_snapshot(node, int(vm_id), target.get("vm_type"), snapname)
                cleanup.boek_opgeruimd(snapshot_id)
                opgeruimd = "snapshot weer verwijderd"
            except Exception as e:   # niet-fataal: de cleanup-sweep ruimt hem later op
                _log.warning("snapshot %s na geblokkeerde run niet verwijderd: %s", snapname, e)
                opgeruimd = "snapshot blijft staan (opruimen mislukt)"
            return _blokkeer(target_id, exploit_id, f"GEBLOKKEERD: {reden} ({opgeruimd})")

    # 3. UITVOEREN in de attacker-container (snapshot al gekoppeld).
    run = db.execute(
        """INSERT INTO attack_runs (target_id, exploit_id, engine, status, started_at,
                                    snapshot_id, is_hertest, laatste_voortgang, voortgang_fase,
                                    engagement_id)
           VALUES (%s, %s, 'docker', 'bezig', now(), %s, %s, now(), 'run aangemaakt', %s)
           RETURNING id""",
        # engagement_id expliciet: de run hoort bij de opdracht die de poort doorliet.
        # laatste_voortgang/voortgang_fase: startpunt voor de watchdog (zie watchdog.py).
        (target_id, exploit_id, snapshot_id, is_hertest, opdracht["id"]),
    )
    run_id = herstel.run_id = run["id"]
    achtergrond.meld_run(run_id)     # de knop "Start" kan nu naar de runpagina
    # Hartslag vlak vóór het (lange) aanval-commando: de watchdog weet zo dat de
    # run tot hier kwam en meet de stilte vanaf de start van het commando.
    _voortgang(run_id, "aanval-commando in attacker-container")

    # De aanval zelf. Faalt de engine (container weg, socket onbereikbaar), dan
    # leggen we de run netjes als 'mislukt' vast, ruimen we een eventuele snapshot
    # alsnog op, en geven we een nette dict terug i.p.v. te crashen.
    herstel.aangevallen = True
    try:
        # Tweede argument is de POORT voor {port} in het sjabloon. Hier
        # stond target.get("vlan"), waardoor {port} het VLAN-nummer (bv. 250) werd.
        # Een doel heeft geen eigen poort; de poort staat vast in het sjabloon (zie
        # runbook §11 en tests/test_catalogus.py). Dus None: {port} wordt leeg.
        res = run_attack(str(target["ip"]), None, exploit["tool_template"],
                         target_id=target_id, run_id=run_id, max_sec=max_sec)
    except engine.EngineError as e:
        _log.error("run %s mislukt (engine): %s", run_id, e)
        herstel.voer_uit()           # vóór de eindstatus, zie stap 3a hieronder
        db.execute(
            """UPDATE attack_runs SET status = 'mislukt', finished_at = now(),
                   command = %s WHERE id = %s AND status = 'bezig'""",
            (f"ENGINE-FOUT: {e}", run_id),
        )
        # Centraal meldsysteem: "scan mislukt" (prioriteit 4). Enkel een vaste categorie
        # als reden, nooit de fouttekst (kan een IP of pad bevatten). Nooit-fataal.
        rundiff.run_resultaat(target, exploit_id, False, "engine-fout")
        return {"status": "mislukt", "run_id": run_id, "finding_ids": [],
                "opgeloste_findings": [], "fout": str(e), "is_hertest": is_hertest}
    geslaagd = res["exit_code"] == 0

    # 3a. ROLLBACK, vóór de eindstatus. Het resultaat staat op schijf, de verwerking
    #     hieronder heeft het doel niet meer nodig. WAAROM in deze volgorde: valt de app
    #     tijdens het terugrollen weg, dan staat de run nog op 'bezig'. De watchdog zet het
    #     doel dan op slot en de cleanup laat het terugrolpunt staan. Met een eindstatus
    #     ervoor zag niemand dat het doel nog aangevallen was.
    herstel.voer_uit()

    # Intussen afgebroken door de watchdog? Dan de status + reden laten staan, enkel
    # het commando en logpad aanvullen (voor het rapport), en GEEN findings/AI/CF
    # verwerken: de run telt als afgebroken. De rollback (stap 3a) is
    # dan wél gebeurd, want die herstelt het wegwerp-doel en hoort bij de aanval zelf.
    # PT-04: gestopt via STOP of "Run afbreken": de run telt als afgebroken (met reden),
    # het halve resultaat wordt niet verwerkt; de rollback is hierboven al gebeurd.
    if res.get("gestopt"):
        db.execute("""UPDATE attack_runs SET status = 'afgebroken', finished_at = now(),
                             afbreek_reden = %s WHERE id = %s AND status = 'bezig'""",
                   (res.get("stopreden") or "gestopt via STOP of 'Run afbreken'", run_id))
    if _was_afgebroken(run_id):
        _log.warning("run %s kwam terug nadat hij afgebroken werd; resultaat niet verwerkt", run_id)
        db.execute(
            "UPDATE attack_runs SET command = %s, raw_output_path = %s WHERE id = %s",
            (res["commando"], res["logpad"], run_id),
        )
        return {"status": "afgebroken", "run_id": run_id, "finding_ids": [],
                "opgeloste_findings": [], "is_hertest": is_hertest}

    # 'AND status = bezig' als vangnet tegen een race met de watchdog.
    db.execute(
        """UPDATE attack_runs
           SET status = %s, finished_at = now(), command = %s, raw_output_path = %s
           WHERE id = %s AND status = 'bezig'""",
        ("geslaagd" if geslaagd else "mislukt", res["commando"], res["logpad"], run_id),
    )
    # 3b. BEVINDINGEN PARSEN en in de tracker zetten. Zo vullen de open-findings-
    #     lijst, dekkingsmatrix en hardening-score zich vanzelf.
    #       - nmap-tools  -> uit de nmap-XML (parse_findings, met de RULES).
    #       - web-tools zonder XML (nikto/sqlmap) -> uit de tekst-stdout
    #         (parse_web_text_findings), DIRECT geredigeerd tot 'type + pad'.
    #     WAAROM de elif-tak: nikto en sqlmap zijn geen nmap en leveren geen XML;
    #     hun bevindingen zouden anders verloren gaan. De nmap-weg blijft exact
    #     zoals ze was — deze tak is puur additief en raakt bestaande runs niet.
    gevonden: list = []          # Finding-objecten uit deze run (voor de run-diff)
    xml_text = ""
    # Fouten bij het verwerken van het resultaat. Een fout in parsen,
    # opslaan of de hertest-vergelijking mocht vroeger tot buiten execute_run
    # doorvallen; dan stopte de run zonder eindstatus.
    # Nu: loggen, verder met wat wél lukte, rollback draait altijd.
    verwerkfout: str | None = None
    try:
        if res.get("xml_pad"):
            try:
                with open(res["xml_pad"], "r", errors="replace") as fh:
                    xml_text = fh.read()
            except OSError:
                xml_text = ""
            gevonden = findings_mod.parse_findings(xml_text, exploit)
        elif (exploit.get("categorie") == "web") and res.get("stdout"):
            # Niet-nmap web-tool (nikto/sqlmap): parse de tekst-output. Bevindingen
            # worden tot 'type + pad' geredigeerd in findings.parse_web_text_findings
            # (nooit response-bodies, broncode of gedumpte DB-inhoud).
            # Het IP van het doel meegeven; nooit een IP uit de tooluitvoer.
            gevonden = findings_mod.parse_web_text_findings(res["stdout"], exploit,
                                                             host=str(target["ip"]))
    except Exception as e:
        verwerkfout = f"bevindingen parsen mislukt: {e}"
        _log.error("run %s: %s", run_id, verwerkfout)
        gevonden = []

    # Enkel bevindingen over HET DOEL zelf bewaren. De nmap-XML en de
    # tooluitvoer komen (deels) van het doel; staat daar een ander IP in (een tweede
    # host in de XML, een sjabloon dat meer scant dan {ip}), dan hoort die bevinding
    # niet onder dit doel, en zeker niet in zijn hertest-vergelijking. Wegloggen,
    # niet stil laten verdwijnen.
    gevonden, vreemd = _enkel_doel(gevonden, str(target["ip"]))
    if vreemd:
        _log.warning("run %s: %s bevinding(en) voor een ander IP dan het doel genegeerd: %s",
                     run_id, len(vreemd), ", ".join(sorted(vreemd))[:200])

    # RUN-DIFF, deel 1: toestand van deze bevindingen VÓÓR het wegschrijven vastleggen.
    # WAAROM hier: findings.opslaan overschrijft de severity bij een conflict, dus
    # achteraf is 'erger' niet meer te zien. Niet-fataal: lukt dit niet, dan slaan
    # we de diff voor deze run over (voor_diff=None), de run gaat gewoon door.
    voor_diff = None
    # Ontdubbelen: elke gevonden bevinding naar het id waarop findings.opslaan ze
    # zal wegschrijven (de hoofdbevinding als ze een dubbel is). WAAROM hier al: de
    # run-diff moet over dezelfde id's gaan, anders meldt ntfy een dubbel als 'nieuw'.
    from . import ontdubbel
    hoofd_id = {}
    try:
        hoofd_id = {f.finding_id(): ontdubbel.hoofd_id_voor(f.finding_id(), f.host, f.port,
                                                             f.proto, f.title) for f in gevonden}
    except Exception as e:
        _log.warning("hoofd-id's run %s niet bepaald: %s", run_id, e)
    try:
        voor_diff = rundiff.momentopname([hoofd_id.get(f.finding_id(), f.finding_id())
                                          for f in gevonden])
    except Exception as e:
        _log.warning("run-diff momentopname run %s mislukt: %s", run_id, e)

    finding_ids: list[str] = []
    try:
        finding_ids = findings_mod.opslaan(gevonden, target_id, run_id) if gevonden else []
    except Exception as e:
        verwerkfout = f"bevindingen opslaan mislukt: {e}"
        _log.error("run %s: %s", run_id, verwerkfout)

    # 3b-bis. SOFTWAREVERSIES (nmap -sV) in de inventaris zetten voor de CVE-/EPSS-
    #     verrijking. Puur lokaal (XML -> DB, geen internet); het opzoeken bij NVD/
    #     FIRST gebeurt later in de achtergrond-thread van cve.py. WAAROM try/except:
    #     de verrijking is extra context en mag een run nooit laten mislukken.
    if xml_text:
        try:
            cve.inventaris_opslaan(xml_text, target_id, run_id)
        except Exception as e:
            _log.warning("softwareversies van run %s niet opgeslagen: %s", run_id, e)

    # 3c. HERTEST-VERGELIJKING. Alleen zinvol als het doel ook echt bereikbaar was
    #     (anders zou 'niets gevonden' ten onrechte 'alles opgelost' betekenen).
    #     Dit leunt op de nmap-XML (host_up_in_xml); voor web-tekst-tools zonder XML
    #     is xml_text leeg -> geen auto-'opgelost' (fail-safe: liever open laten dan
    #     ten onrechte sluiten). De herscan/CF-lus detecteert het later opnieuw.
    opgeloste: list[str] = []
    # doel_bereikbaar ook teruggeven: de gerichte hertest (hertest.hertest_finding)
    # heeft dit nodig om 'niet meer gezien' van 'niet kunnen kijken' te onderscheiden.
    doel_bereikbaar = geslaagd and findings_mod.host_up_in_xml(xml_text, str(target["ip"]))
    # Logreview 13-12 (bug 2): nmap draait met -Pn en 'slaagt' ook als het doel uit staat
    # (CT 9103 uit -> 250.10 kreeg 'geslaagd' zonder iets te zien). Een nmap-run zonder
    # één antwoordende poort is dus geen geslaagde scan: 'afgebroken' met reden 'doel
    # onbereikbaar'. Zo telt hij niet mee in score/dekking/AI-oordeel en kan de scheduler
    # de rest van dit doel overslaan. Enkel als er nmap-XML is (web-tools zonder XML
    # kunnen dit niet zeggen) en de rest van de verwerking blijft ongewijzigd.
    onbereikbaar = bool(geslaagd and xml_text.strip() and not doel_bereikbaar)
    if onbereikbaar:
        try:
            db.execute("""UPDATE attack_runs SET status = 'afgebroken', afbreek_reden = %s
                          WHERE id = %s AND status = 'geslaagd'""",
                       ("doel onbereikbaar: geen enkele poort antwoordde (doel uit of gefilterd?)", run_id))
            _log.warning("run %s: doel %s onbereikbaar -> afgebroken", run_id, target_id)
        except Exception as e:
            _log.warning("run %s: onbereikbaar markeren mislukt: %s", run_id, e)
    # Centraal meldsysteem: een mislukte scan opent (of vult) het probleem "scan
    # mislukt"; een geslaagde haalt hem eruit, zodat "Opgelost" volgt bij de volgende
    # geslaagde run. Puur informatief en nooit-fataal (run_resultaat vangt alles).
    # Pas hier: een doel dat uit staat, is geen geslaagde scan.
    rundiff.run_resultaat(target, exploit_id, geslaagd and not onbereikbaar,
                          "doel onbereikbaar" if onbereikbaar else
                          "" if geslaagd else f"exit-code {res['exit_code']}")
    # K2: na een verwerkfout is finding_ids onvolledig (of leeg). Vergelijken zou dan
    # elke open bevinding van deze module ten onrechte 'opgelost' zetten. Dus niet.
    if doel_bereikbaar and verwerkfout is None:
        try:
            opgeloste = findings_mod.markeer_opgelost_indien_verdwenen(
                target_id, exploit_id, finding_ids, run_id
            )
        except Exception as e:
            verwerkfout = f"hertest-vergelijking mislukt: {e}"
            _log.error("run %s: %s", run_id, verwerkfout)

    # 3c-ter. RUN-DIFF, deel 2: nieuw / weg / erger t.o.v. vóór de run berekenen,
    #     bewaren in run_diffs en (alleen als er iets veranderde) via ntfy melden.
    #     Binnen een scheduler-cyclus of hertest wordt dit gebundeld tot één melding.
    #     Niet-fataal en puur informatief: raakt geen enkele poort of finding-status.
    verschil = None
    if voor_diff is not None:
        try:
            gezien = [{"id": hoofd_id.get(f.finding_id(), f.finding_id()), "severity": f.severity, "title": f.title,
                       "port": f.port, "proto": f.proto} for f in gevonden]
            verschil = rundiff.verwerk_run(target, run_id, voor_diff, gezien, opgeloste)
        except Exception as e:
            _log.warning("run-diff run %s mislukt: %s", run_id, e)

    # 3c-quater. WAARNEMINGEN: welke bevindingen deze run zelf aantoonde
    #     en of het doel bereikbaar was, zodat je later twee willekeurige runs of een
    #     doel op twee data kan vergelijken. Nooit-fataal, raakt geen status.
    if geslaagd:
        vergelijk.waarnemingen_opslaan(
            run_id, [{"id": hoofd_id.get(f.finding_id(), f.finding_id()), "severity": f.severity}
                     for f in gevonden], doel_bereikbaar)

    # 3c-bis. AI-OORDEEL (fase 4): de lokale Ollama beoordeelt de nieuwe bevindingen
    #     (kwetsbaar/onzeker/niet-kwetsbaar + score) en vat dat samen op de run.
    #     Adviserend en niet-fataal: valt dit weg, dan blijft alles gewoon staan.
    if finding_ids and ai.beschikbaar():
        try:
            # Enkel wat nieuw, teruggekeerd of van ernst veranderd is; de rest houdt zijn
            # oordeel. Zonder momentopname: enkel wat nog geen oordeel heeft.
            voor = voor_diff or {}
            nu = {hoofd_id.get(f.finding_id(), f.finding_id()): f.severity for f in gevonden}
            anders = {i for i in finding_ids if i in voor and i in nu and
                      (voor[i]["severity"] != nu[i] or voor[i]["status"] in rundiff.TERUGGEKEERD_STATUSSEN)}
            ai.beoordeel_run(run_id, finding_ids, opnieuw=anders)
        except Exception as e:
            # De AI mag een aanval-run nooit laten crashen; oordeel is extra.
            _log.warning("AI-beoordeling run %s mislukt: %s", run_id, e)
    elif not finding_ids:
        # Geen bevindingen: geen Ollama nodig. Zonder dit bleef zo'n run voor altijd
        # 'nog-niet-beoordeeld' (testronde 30/11). De status staat hier al op
        # 'geslaagd' (hierboven gezet), dus deze run wordt meteen meegenomen.
        ai.werk_run_oordelen_bij()

    # 3d. DOORSTUREN NAAR CLUSTERFORGE (auto-push), als dat aanstaat. Niet-fataal.
    cf_resultaat = None
    if clusterforge.enabled() and res.get("xml_pad"):
        try:
            cf_resultaat = clusterforge.upload_nmap_xml([res["xml_pad"]])
            # Het run-id van CF bewaren, zodat we later de auto-patch-status kunnen
            # terug-lezen (GET /api/import/v1/runs/{id}) en de lus kunnen sluiten.
            if cf_resultaat.get("run_id"):
                db.execute(
                    "UPDATE attack_runs SET cf_run_id = %s WHERE id = %s",
                    (str(cf_resultaat["run_id"]), run_id),
                )
            # Voor het CF-sync-paneel in de UI: wanneer + met welk resultaat.
            clusterforge.log_sync(
                "nmap-import", True,
                f"HTTP {cf_resultaat.get('status')}, CF-run {cf_resultaat.get('run_id') or '?'}",
                run_id=run_id, target_id=target_id,
            )
        except Exception as e:
            # WAAROM elke Exception (niet enkel ClusterForgeError): deze push is
            # niet-fataal, en een onverwachte fout hier mag een geslaagde run niet
            # alsnog als mislukt boeken.
            cf_resultaat = {"fout": str(e)}
            clusterforge.log_sync("nmap-import", False, str(e), run_id=run_id, target_id=target_id)

    # 3e. GESTRUCTUREERDE FINDINGS-PUSH (JSON + CF-node-id, nmap-XML als bijlage), als
    #     dat aanstaat (CLUSTERFORGE_FINDINGS_URL). Rijker dan de ruwe XML-push; CF kan
    #     per node/host gericht patchen. Niet-fataal: faalt dit, dan blijft alles staan.
    if finding_ids and clusterforge.findings_enabled():
        try:
            push = clusterforge.push_findings(target, finding_ids, res.get("xml_pad"))
            # Resultaat (ook een 'overgeslagen') zichtbaar maken in het CF-sync-paneel.
            clusterforge.log_sync(
                "findings-push", bool(push.get("ok")),
                (f"{push.get('aantal')} findings, HTTP {push.get('status')}" if push.get("ok")
                 else push.get("reden") or push.get("fout") or "overgeslagen"),
                run_id=run_id, target_id=target_id,
            )
        except Exception as e:
            # Elke fout: niet-fataal.
            _log.warning("findings-push run %s mislukt: %s", run_id, e)
            clusterforge.log_sync("findings-push", False, str(e), run_id=run_id, target_id=target_id)

    return {
        "status": "afgebroken" if onbereikbaar else ("geslaagd" if geslaagd else "mislukt"),
        "onbereikbaar": onbereikbaar,
        "run_id": run_id,
        "finding_ids": finding_ids,
        "opgeloste_findings": opgeloste,
        "doel_bereikbaar": doel_bereikbaar,
        "xml_pad": res.get("xml_pad"),
        "cf": cf_resultaat,
        "is_hertest": is_hertest,
        "verschil": verschil,
        # K2: None als alles verwerkt is; anders de reden (de run zelf liep wel).
        "verwerkfout": verwerkfout,
    }


def _enkel_doel(gevonden: list, doel_ip: str) -> tuple[list, set[str]]:
    """(bevindingen over het doel, set van vreemde host-IP's). Vergelijkt als IP-adres
    (zo is '10.0.250.010' of een IPv6-schrijfwijze geen 'ander' IP). Een host die
    geen IP is, telt als vreemd: liever niets bewaren dan onder het verkeerde doel."""
    try:
        doel = ipaddress.ip_address(doel_ip)
    except ValueError:
        return gevonden, set()          # doel zonder geldig IP: niets te vergelijken
    eigen, vreemd = [], set()
    for f in gevonden:
        try:
            if ipaddress.ip_address(str(f.host)) == doel:
                eigen.append(f)
                continue
        except ValueError:
            pass
        vreemd.add(str(f.host) or "(leeg)")
    return eigen, vreemd


# Zo lang wacht een rollback op een database die even weg is (herstart). WAAROM: elke
# Proxmox-schrijfactie moet eerst in het actielogboek; zonder DB is er dus geen rollback.
_DB_WACHT_SEC = 120
_DB_WACHT_STAP = 3


def _wacht_op_db() -> None:
    """Wacht tot de database antwoordt, hoogstens _DB_WACHT_SEC. Gooit nooit."""
    einde = time.monotonic() + _DB_WACHT_SEC
    while True:
        try:
            db.query("SELECT 1 AS ok")
            return
        except Exception as e:
            if time.monotonic() >= einde:
                _log.error("database blijft weg vóór de rollback: %s", e)
                return
            time.sleep(_DB_WACHT_STAP)


def _rollback(target: dict, snapshot_id: int | None, snapname: str | None = None) -> None:
    """Rolt terug naar de snapshot, herstart het doel en ruimt de snapshot op.
    Faalt dit, dan blijft de snapshot staan zodat je 'm handmatig kan terugrollen.
    snapname komt uit het geheugen van de run (H1); zonder naam uit de DB."""
    node = target.get("proxmox_node") or config.PROXMOX_NODE
    vm_id = int(target["vm_id"])
    vm_type = target.get("vm_type")
    if snapname is None:
        snaprow = db.query("SELECT proxmox_snapname FROM snapshots WHERE id = %s", (snapshot_id,))
        if not snaprow:
            return
        snapname = snaprow[0]["proxmox_snapname"]
    else:
        _wacht_op_db()
    try:
        proxmox.rollback_snapshot(node, vm_id, vm_type, snapname)
    except Exception as e:
        # Terugrollen mislukt: de snapshot blijft staan zodat je 'm handmatig kan
        # terugrollen; de cleanup laat hem staan tot "Nagekeken".
        _log.error("ROLLBACK MISLUKT voor vm %s snapshot %s: %s", vm_id, snapname, e)
        _zet_rollback_fout(target, snapname, e)
        return
    # Vanaf hier is het doel hersteld; de boekhouding mag het herstarten niet tegenhouden.
    try:
        db.execute(
            "UPDATE snapshots SET rolled_back = TRUE, rolled_back_at = now() WHERE id = %s",
            (snapshot_id,),
        )
    except Exception as e:
        _log.warning("rollback van snapshot %s niet geboekt: %s", snapname, e)
    # Een disk-snapshot laat de VM/CT gestopt achter -> opnieuw starten.
    startfout = None
    try:
        proxmox.start_vm(node, vm_id, vm_type)
    except Exception as e:
        _log.warning("herstarten na rollback mislukt (vm %s): %s", vm_id, e)
        startfout = e
    # Snapshot opruimen zodat ze niet opstapelen (één per destructieve run).
    try:
        proxmox.delete_snapshot(node, vm_id, vm_type, snapname)
    except Exception as e:
        _log.warning("snapshot %s opruimen na rollback mislukt: %s", snapname, e)
    # Brak de watchdog deze run intussen af, dan zette hij het doel op slot (H1). De
    # rollback is nu toch gelukt, dus dat slot mag weg; enkel voor deze snapshot.
    if target.get("id") is not None:
        try:
            if db.query("SELECT 1 FROM targets WHERE rollback_fout_snap = %s AND id = %s",
                        (snapname, target["id"])):
                db.execute("""UPDATE targets SET rollback_fout = NULL, rollback_fout_snap = NULL,
                                     rollback_fout_at = NULL
                              WHERE id = %s AND rollback_fout_snap = %s""", (target["id"], snapname))
        except Exception as e:
            _log.warning("rollback-slot van doel %s niet gewist: %s", target["id"], e)
        # Teruggerold maar uit: zichtbaar op de doelpagina, niet enkel in de log.
        if startfout is not None:
            _zet_op_slot(target, snapname, f"teruggerold, maar opnieuw starten mislukt: {str(startfout)[:300]}")


def _zet_rollback_fout(target: dict, snapname: str, fout: Exception) -> None:
    """U2: de mislukte rollback op het doel vastleggen. WAAROM: enkel een logregel was te
    stil; het doel bleef gewoon aanvalbaar en de cleanup wiste na een tijd het
    terugrolpunt. Nu blokkeert de rollback-poort destructieve runs tot "Nagekeken"."""
    _zet_op_slot(target, snapname, f"rollback naar {snapname} mislukt: {str(fout)[:200]}")


def _zet_op_slot(target: dict, snapname: str, reden: str) -> None:
    try:
        db.execute(
            """UPDATE targets SET rollback_fout = %s, rollback_fout_snap = %s,
                      rollback_fout_at = now() WHERE id = %s""",
            (reden, snapname, target["id"]))
    except Exception as dbfout:   # niet-fataal: de logregel van de aanroeper staat er al
        _log.error("rollback-fout niet op doel %s gezet: %s", target.get("id"), dbfout)


def run_by_ids(target_id: int, exploit_id: str, *, is_hertest: bool = False) -> dict:
    """Gemak-wrapper: haalt de rijen op en voert de run uit. Geeft {'fout': ...}
    terug als target of exploit niet bestaat."""
    target = db.query("SELECT * FROM targets WHERE id = %s", (target_id,))
    exploit = db.query("SELECT * FROM exploit_catalog WHERE id = %s", (exploit_id,))
    if not target or not exploit:
        return {"status": "fout", "fout": "onbekend target of exploit", "run_id": None}
    return execute_run(target[0], exploit[0], is_hertest=is_hertest)
