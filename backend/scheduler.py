# =============================================================================
# backend/scheduler.py  -  Autonome runs in het :45-:00-venster (fase 5)
# =============================================================================
# WAT:   Een achtergrond-lus die in het pentest-venster van elk uur (minuut 45-59)
#        vanzelf de hele cyclus draait: voor elk in-scope doel de ingeschakelde
#        exploits uitvoeren (via runner.execute_run, dus langs de scope- én
#        snapshot-poort), en daarna de hertest-lus (verdwenen bevinding = opgelost).
# WAAROM het venster: het uurschema van de box is 00-15 ai-verslag, 20-40 media-
#        upscaling, 45-00 pentesting. Autonoom aanvallen mag ALLEEN in dat venster,
#        zodat het nooit botst met de andere taken op de box. Deze lus is de harde
#        implementatie van die regel.
#
# VEILIG:
#   - Standaard UIT (SCHEDULER_ENABLED=false); aanzetten is een bewuste keuze.
#   - Per uur max één autonome cyclus (scheduler_log), ook na een herstart.
#   - Destructieve exploits draaien autonoom alleen als SCHEDULER_INCLUDE_
#     DESTRUCTIVE aanstaat; de snapshot-poort in de runner blijft hoe dan ook.
#   - Scope blijft via de runner afgedwongen: de AI-box (nooit-aanraken) en elk
#     niet-in-scope doel worden geweigerd. De scheduler kan dat niet omzeilen.
#   - Draait als één achtergrond-thread; blokkerende docker/nmap-calls houden de
#     web-UI niet op (die blijft in de event-loop).
# =============================================================================
from __future__ import annotations

import contextlib
import ipaddress
import os
import threading
import time
from datetime import datetime, timedelta, timezone

from . import clusterslot
from . import db
from . import runner
from . import hertest
from . import cleanup
from . import ai
from . import rundiff
from . import engagements
from .config import config
from .logging_setup import log
from . import actielog

_log = log("scheduler")

_thread: threading.Thread | None = None
_stop = threading.Event()


def _venster() -> tuple[int, int] | None:
    """Q8: het venster (begin, einde) in minuten, of None als de instelling onzin is.
    WAAROM: SCHEDULER_WINDOW_END_MIN=70 liet rest_seconden 10 minuten te veel geven
    (de run-timeout liep dan tot na :00, in het media-blok), en begin >= einde of een
    negatieve waarde gaf stil gedrag. Fail-closed: onzin = venster dicht + één fout
    in het log."""
    b, e = config.SCHEDULER_WINDOW_START_MIN, config.SCHEDULER_WINDOW_END_MIN
    if not (0 <= b < e <= 60):
        sleutel = f"venster:{b}-{e}"
        if sleutel not in _al_gewaarschuwd:
            _al_gewaarschuwd.add(sleutel)
            _log.error("SCHEDULER_WINDOW_START_MIN/END_MIN = %s/%s ongeldig (nodig: 0 <= begin "
                       "< einde <= 60) -> geen autonome cycli.", b, e)
        return None
    return b, e


def venster_tekst() -> str:
    """Het ingestelde venster zoals op het scherm: ':45–:00'. Ongeldig = '—'."""
    v = _venster()
    return f":{v[0]:02d}–:{v[1] % 60:02d}" if v else "—"


def destructieve_netten() -> str:
    """De ingestelde subnetten voor autonome destructieve checks, voor op het scherm."""
    return ", ".join(config.SCHEDULER_DESTRUCTIVE_SUBNETS) or "SCHEDULER_DESTRUCTIVE_SUBNETS"


def _utc(nu: datetime | None) -> datetime:
    """Q8: altijd in UTC rekenen. WAAROM: in de nacht van de wintertijd komt 02:xx
    Brusselse tijd twee keer voor; in UTC bestaat elk uur maar één keer. Een tijd
    zonder tijdzone wordt als UTC gelezen (zoals datetime.now(timezone.utc))."""
    nu = nu or datetime.now(timezone.utc)
    return nu.replace(tzinfo=timezone.utc) if nu.tzinfo is None else nu.astimezone(timezone.utc)


def in_venster(nu: datetime | None = None) -> bool:
    """Zit 'nu' in het pentest-venster (standaard minuut 45-59)?"""
    v, nu = _venster(), _utc(nu)
    return v is not None and v[0] <= nu.minute < v[1]


def rest_seconden(nu: datetime | None = None) -> int:
    """Hoeveel seconden blijft het venster nog open? 0 = buiten het venster.
    Q8: naar beneden afgerond, inclusief microseconden (om :59:59.5 is dat 0, niet 1)."""
    v, nu = _venster(), _utc(nu)
    if v is None or not in_venster(nu):
        return 0
    verstreken = nu.minute * 60 + nu.second + nu.microsecond / 1_000_000
    return max(0, int(v[1] * 60 - verstreken))


def mag_cyclus_starten(nu: datetime | None = None) -> bool:
    """Mag een AUTONOME cyclus nu nog beginnen? Binnen het venster EN vóór
    SCHEDULER_LAATSTE_START_MIN. WAAROM: een inhaalcyclus na een herstart om :57
    loopt anders door tot na :00 (testronde 30/11: cycli om 01:58 en 23:47)."""
    nu = _utc(nu)
    return in_venster(nu) and nu.minute < config.SCHEDULER_LAATSTE_START_MIN


def _te_weinig_tijd() -> bool:
    """Minder dan SCHEDULER_MIN_REST_MIN over: geen nieuwe run meer starten."""
    return rest_seconden() < config.SCHEDULER_MIN_REST_MIN * 60


# De laatste controle kon de stand niet lezen (telt als STOP): enkel voor de reden die
# een gestopte run krijgt, nooit om toch door te gaan.
stand_onbekend = False


def killswitch_actief() -> bool:
    """Ligt de scheduler stil door de kill-switch? True als OF het sentinel-bestand
    bestaat (hands-on 'touch' op de box) OF de DB-vlag scheduler_control.killswitch
    aanstaat (UI-knop). WAAROM twee paden: het ./config-volume is read-only in de
    container, dus de UI zet de vlag in de DB; het bestand is het losse noodpad dat
    óók werkt als de UI/DB niet meewerkt. Eén van beide actief = geen autonome runs.
    Fail-safe maar niet-fataal: kan de DB niet gelezen worden, dan telt alleen het
    bestand en loggen we een waarschuwing (we blokkeren de thread niet op een DB-fout)."""
    global stand_onbekend
    stand_onbekend = False
    # 1. Bestand-sentinels (onafhankelijk van de DB; snelste noodrem): het handmatige
    #    bestand op de box en het bestand dat de STOP-knop zelf schrijft (PT-04).
    for bestand in (config.SCHEDULER_KILLSWITCH_FILE, ui_stopbestand()):
        try:
            if bestand and os.path.exists(bestand):
                return True
        except OSError:
            pass
    # 2. DB-vlag (gezet via de UI-knop).
    try:
        rij = db.query("SELECT killswitch FROM scheduler_control WHERE id = 1")
        if rij and rij[0].get("killswitch"):
            return True
    except Exception as e:
        # PT-04 (security review 21-12): FAIL-CLOSED. Vroeger telde een DB-fout als
        # "geen STOP", zodat een STOP die enkel in de DB stond vergeten werd precies
        # wanneer de DB problemen gaf. Onbekend = niets nieuws starten.
        _log.warning("kill-switch-stand onbekend (DB-fout), telt als ACTIEF: %s", e)
        stand_onbekend = True
        return True
    return False


def ui_stopbestand() -> str:
    """PT-04: bestand dat de STOP-knop naast de DB-vlag schrijft, in de (schrijfbare)
    results-map. Zo overleeft een STOP een DB-storing. Vrijgeven wist het weer."""
    return os.path.join(config.RESULTS_DIR, "SCHEDULER_STOP")


def _in_destructief_subnet(ip_str: str) -> bool:
    """Valt dit doel-IP binnen een van de toegestane AUTONOOM-destructief-subnetten
    (standaard het wegwerp-VLAN 10.0.250.0/24)? WAAROM: autonoom destructief mag
    enkel op een wegwerp-kloon in het wegwerp-VLAN. Fail-safe: een ongeldig IP of een
    IP buiten het bereik -> False, dus geen destructieve autonome run op dat doel."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for net in config.SCHEDULER_DESTRUCTIVE_SUBNETS:
        try:
            netwerk = ipaddress.ip_network(net, strict=False)
        except ValueError:
            continue  # een foute subnet-regel mag de check niet laten crashen
        if not _destructief_subnet_aanvaardbaar(netwerk):
            continue
        if ip in netwerk:
            return True
    return False


_al_gewaarschuwd: set[str] = set()


def _destructief_subnet_aanvaardbaar(netwerk) -> bool:
    """Een te breed of gevaarlijk destructief-subnet telt niet mee.
    WAAROM: één tikfout in config.env (192.168.0.0/16, 0.0.0.0/0) zou anders elk
    productie-doel autonoom destructief maken zodra het als wegwerp gemarkeerd staat.
    Regel: hooguit één VLAN (IPv4 /24 of smaller, IPv6 /64 of smaller) en nooit een
    subnet met een NOOIT-AANRAKEN-adres (de AI-box). Eén waarschuwing per subnet."""
    reden = None
    if netwerk.prefixlen < (24 if netwerk.version == 4 else 64):
        reden = "breder dan één VLAN"
    else:
        for adres in config.SCOPE_NEVER_TOUCH:
            try:
                if ipaddress.ip_network(adres, strict=False).overlaps(netwerk):
                    reden = f"bevat het nooit-aanraken-adres {adres}"
                    break
            except (ValueError, TypeError):
                continue
    if reden and str(netwerk) not in _al_gewaarschuwd:
        _al_gewaarschuwd.add(str(netwerk))
        _log.error("SCHEDULER_DESTRUCTIVE_SUBNETS: %s genegeerd (%s) -> daar autonoom enkel "
                   "read-only.", netwerk, reden)
    return reden is None


def _al_gedraaid_dit_uur(nu: datetime) -> bool:
    """Is er in het HUIDIGE klokuur al een autonome cyclus gestart? Zo voorkomen we
    dat de lus (die elke minuut kijkt) meerdere keren in hetzelfde venster start."""
    # Q8: in UTC, zodat het dubbele uur van de wintertijd twee aparte uren blijft.
    begin_uur = _utc(nu).replace(minute=0, second=0, microsecond=0)
    rij = db.query(
        """SELECT 1 FROM scheduler_log
           WHERE trigger = 'auto' AND started_at >= %s LIMIT 1""",
        (begin_uur,),
    )
    return bool(rij)


# U5: één cyclus tegelijk. WAAROM: twee snelle klikken op "Cyclus nu draaien" (of
# een klik tijdens de autonome cyclus om :45) startten twee volledige cycli naast
# elkaar, over dezelfde doelen. Niet wachten maar weigeren: een tweede cyclus achter
# de eerste aan zou buiten het venster kunnen doorlopen.
_cyclus_slot = threading.Lock()
CYCLUS_BEZIG = "er loopt al een cyclus"
# Hetzelfde slot tussen nodes (clusterslot.py); ook de lichte rondes nemen het.
CLUSTER_NAAM = "cyclus"
_cluster: clusterslot.Slot | None = None     # van de lopende cyclus of lichte ronde
SLOT_KWIJT = "het slot is door een andere node overgenomen"


@contextlib.contextmanager
def werkslot():
    """Het slot voor een cyclus of lichte ronde: eerst in dit proces, dan tussen de nodes.
    Geeft True als het gelukt is, False als er al iets loopt."""
    global _cluster
    if not _cyclus_slot.acquire(blocking=False):
        yield False
        return
    try:
        _cluster = clusterslot.neem(CLUSTER_NAAM)
        try:
            yield _cluster is not None
        finally:
            slot, _cluster = _cluster, None
            if slot:
                slot.geef_vrij()
    finally:
        _cyclus_slot.release()


def werkslot_kwijt() -> bool:
    """Vóór elke volgende run: is het slot na een databaseovername bij een andere node?"""
    slot = _cluster
    return slot is not None and not slot.nog_van_ons()


# -----------------------------------------------------------------------------
# Om de beurt met de autonome lichte scans (lichtescans.py)
# -----------------------------------------------------------------------------
# WAT:   beide lussen gebruiken hetzelfde slot (nooit tegelijk) en meestal hetzelfde
#        venster. De regels:
#          - standaard is de cyclus eerst; de lichte scans wachten dan op hem;
#          - draaide de cyclus het vorige uur nog en kwam er sindsdien geen lichte scan
#            aan bod terwijl er wel werk is, dan mogen de lichte scans eerst;
#          - loopt er een lichte scan, dan wacht de cyclus binnen het venster; de lichte
#            ronde stopt na die ene scan zodra de cyclus wacht.
# WAAROM: zonder beurten nam wie het eerst keek het slot voor het hele venster, en dat
#        was door de vaste poll-tik elk uur dezelfde. Zo komt elk van beide hooguit één
#        venster na elkaar niet aan bod.
_cyclus_wacht = threading.Event()   # de cyclus wacht tot een lopende lichte scan klaar is
_WACHT_STAP_SEC = 5
_VOORSPRONG_SPELING_SEC = 15


def _begin_uur(nu: datetime) -> datetime:
    return _utc(nu).replace(minute=0, second=0, microsecond=0)


def licht_beurt(nu: datetime | None = None) -> bool:
    """Mogen de lichte scans vóór de cyclus? Bij twijfel (DB-fout) niet."""
    if not config.LICHTE_SCANS_ENABLED:
        return False
    try:
        from . import lichtescans   # hier: lichtescans importeert zelf de scheduler
        nu = _utc(nu)
        if not (lichtescans.instellingen()["draait"] and lichtescans.mag_nu_starten(nu)):
            return False
        vorige = db.query("SELECT max(started_at) AS t FROM scheduler_log WHERE trigger = 'auto'")
        t = vorige[0]["t"] if vorige else None
        if t is None or t < _begin_uur(nu) - timedelta(hours=1):
            return False            # de cyclus miste het vorige uur: hij gaat voor
        if db.query("SELECT 1 FROM lichte_scans WHERE trigger = 'auto' AND gestart_op >= %s LIMIT 1", (t,)):
            return False            # de lichte scans kwamen sinds die cyclus al aan bod
        return lichtescans.heeft_werk(nu)
    except Exception as e:
        _log.warning("beurt van de lichte scans niet te bepalen: %s", type(e).__name__)
        return False


def licht_ruimte(nu: datetime | None = None) -> int | None:
    """Voor de lichte ronde: hoeveel seconden mag een nieuwe scan duren zonder de cyclus
    zijn beurt te ontnemen? None = geen grens, 0 = nu niet starten."""
    if not config.SCHEDULER_ENABLED or not (_thread and _thread.is_alive()):
        return None
    if _cyclus_wacht.is_set():
        return 0
    nu, v = _utc(nu), _venster()
    if v is None or nu.minute >= min(v[1], config.SCHEDULER_LAATSTE_START_MIN):
        return None
    if _al_gedraaid_dit_uur(nu) or licht_beurt(nu):
        return None
    return max(0, v[0] * 60 - nu.minute * 60 - nu.second)


def _wacht_op_beurt() -> bool:
    """Wacht, zolang er nog een cyclus mag starten, tot het slot vrij is en de cyclus aan
    de beurt is. False = niet gestart (STOP, afsluiten, of het startvenster is voorbij, of een
    andere node draait de cyclus van dit uur al)."""
    begin = time.monotonic()
    while True:
        bezet = _cyclus_slot.locked()
        # Ook een andere node of de CLI kan het werkslot hebben. WAAROM hier kijken: anders
        # weigerde run_cycle elke minuut (telkens een regel in het actielogboek) en telde de
        # gemiste cyclus nergens mee.
        if not bezet and clusterslot.bezet(CLUSTER_NAAM):
            if _al_gedraaid_dit_uur(datetime.now(timezone.utc)):
                return False
            bezet = True
        if not bezet:
            # Voorsprong voor de lichte scans: net lang genoeg voor hun volgende poll-tik,
            # en nooit zo lang dat de cyclus zelf zijn startvenster mist.
            voorsprong = (time.monotonic() - begin < config.SCHEDULER_POLL_SECONDS + _VOORSPRONG_SPELING_SEC
                          and mag_cyclus_starten(datetime.now(timezone.utc) + timedelta(minutes=2)))
            if not (voorsprong and licht_beurt()):
                return True
        else:
            _cyclus_wacht.set()
        if _stop.wait(_WACHT_STAP_SEC) or killswitch_actief():
            return False
        if not mag_cyclus_starten():
            if bezet:
                _noteer_overgeslagen()
            return False


def _noteer_overgeslagen() -> None:
    """Een autonome cyclus kwam dit venster niet aan bod: teller +1 voor het dashboard.
    Hoogstens één keer per uur: met twee nodes merken beide hetzelfde gemiste venster."""
    geteld = db.execute("""UPDATE scheduler_control SET overgeslagen = overgeslagen + 1,
                               overgeslagen_sinds = coalesce(overgeslagen_sinds, now()), overgeslagen_op = now()
                           WHERE id = 1 AND (overgeslagen_op IS NULL OR overgeslagen_op < %s)
                           RETURNING id""", (_begin_uur(datetime.now(timezone.utc)),))
    if not geteld:
        return
    _log.warning("autonome cyclus overgeslagen: ander werk hield het slot bezet tot minuut %s",
                 config.SCHEDULER_LAATSTE_START_MIN)
    actielog.log_actie("scheduler.cyclus_overgeslagen", actor="scheduler",
                       resultaat="ander werk hield het slot bezet")


def _autonome_cyclus() -> None:
    """Eén autonome cyclus, zodra hij aan de beurt is."""
    try:
        if not _wacht_op_beurt():
            return
        res = run_cycle("auto", eenmaal_per_uur=True) or {}
        if res.get("reden") != CYCLUS_BEZIG:
            db.execute("UPDATE scheduler_control SET overgeslagen = 0, overgeslagen_sinds = NULL "
                       "WHERE id = 1 AND overgeslagen > 0")
    finally:
        _cyclus_wacht.clear()


UUR_GEDAAN = "de cyclus van dit uur is al gedraaid"


def run_cycle(trigger: str = "auto", *, eenmaal_per_uur: bool = False) -> dict:
    """Neemt het cyclus-slot (zonder te wachten) en draait dan _run_cycle_met_log.
    Is er al een cyclus bezig, dan gebeurt er niets behalve een regel in het
    actielogboek, en krijg je {afgebroken: True, reden: CYCLUS_BEZIG} terug."""
    with werkslot() as vrij:
        if not vrij:
            _log.warning("cyclus (%s) niet gestart: %s", trigger, CYCLUS_BEZIG)
            actielog.log_actie("scheduler.cyclus_geweigerd", resultaat=f"trigger={trigger}: {CYCLUS_BEZIG}")
            return {"afgebroken": True, "runs": 0, "reden": CYCLUS_BEZIG}
        # De andere node kan de cyclus van dit uur gedraaid hebben tussen de controle in de
        # lus en dit slot. Nu we het slot hebben, is het antwoord definitief.
        if eenmaal_per_uur and _al_gedraaid_dit_uur(datetime.now(timezone.utc)):
            return {"afgebroken": True, "runs": 0, "reden": UUR_GEDAAN}
        return _run_cycle_met_log(trigger)


def _run_cycle_met_log(trigger: str = "auto") -> dict:
    """Schil rond _run_cycle voor het actielogboek.
    WAT:   logt 'scheduler.cyclus_start' en 'scheduler.cyclus_einde' (met samenvatting).
    WAAROM: zo zie je in het logboek welke aanval-regels bij welke cyclus horen. Een
    autonome cyclus ('auto') logt als actor 'scheduler'; een handmatige cyclus houdt
    de actor van de UI-request (wie op de knop drukte)."""
    actor = "scheduler" if trigger == "auto" else actielog.huidige_actor()
    with actielog.als_actor(actor):
        actielog.log_actie("scheduler.cyclus_start", resultaat=f"trigger={trigger}",
                           details={"destructief_toegestaan": config.SCHEDULER_INCLUDE_DESTRUCTIVE})
        try:
            # Via de bundel-schil (run-diff -> één ntfy-melding per cyclus).
            res = _run_cycle_gebundeld(trigger)
        except Exception as e:
            actielog.log_actie("scheduler.cyclus_einde", resultaat=f"FOUT: {e}")
            raise
        actielog.log_actie("scheduler.cyclus_einde", resultaat=(
            f"afgebroken ({res.get('reden', 'buiten venster')})" if res.get("afgebroken") else "klaar"),
            details=res)
        return res


def _run_cycle_gebundeld(trigger: str = "auto") -> dict:
    # INTEGRATIE: heette in de run-diff-PR '_run_cycle', net als de schil van het
    # actielogboek; na samenvoegen overschreef de ene def de andere en viel de
    # bundeling stil weg. Daarom een eigen naam: run_cycle (actielog) ->
    # _run_cycle_gebundeld (ntfy-bundel) -> _run_cycle (de eigenlijke cyclus).
    """Draait één volledige cyclus over alle in-scope doelen. Geeft een samenvatting
    terug en logt die in scheduler_log. 'trigger' = 'auto' (venster) of 'handmatig'.

    De run-verschillen (nieuw/weg/erger) van alle runs in deze cyclus worden
    gebundeld tot ÉÉN ntfy-melding op het einde (ook bij een afgebroken cyclus),
    i.p.v. één bericht per (doel, aanval). Niets veranderd = geen melding."""
    with rundiff.gebundeld():
        return _run_cycle(trigger)


def _run_cycle(trigger: str) -> dict:
    """De eigenlijke cyclus (zie run_cycle); apart zodat de bundel er rond kan.
    H1: ook een onverwachte fout sluit de logregel af, anders lijkt de cyclus eeuwig
    bezig."""
    log = db.execute(
        "INSERT INTO scheduler_log (trigger) VALUES (%s) RETURNING id", (trigger,)
    )
    try:
        return _doe_cyclus(trigger, log["id"])
    except Exception:
        try:
            db.execute("UPDATE scheduler_log SET finished_at = now(), samenvatting = %s WHERE id = %s",
                       ("gestopt door een onverwachte fout (zie de containerlog)", log["id"]))
        except Exception as e:
            _log.error("cyclus %s niet afgesloten: %s", log["id"], e)
        raise


def _doe_cyclus(trigger: str, log_id: int) -> dict:

    # OPDRACHT-POORT voor de cyclus. Fail-safe: geen actieve opdracht = geen
    # cyclus. Een autonome ('auto') cyclus mag bovendien alleen als de opdracht
    # autonoom_toegestaan heeft; een handmatige cyclus is je eigen klik.
    opdracht = engagements.actief()
    if not opdracht:
        _log.warning("geen actieve opdracht -> cyclus (%s) niet gestart", trigger)
        _sluit_log(log_id, 0, 0, 0, afgebroken=True, reden="geen actieve opdracht")
        return {"afgebroken": True, "runs": 0, "reden": "geen actieve opdracht"}
    if trigger == "auto" and not opdracht.get("autonoom_toegestaan"):
        _sluit_log(log_id, 0, 0, 0, afgebroken=True,
                   reden=f"opdracht '{opdracht['naam']}' staat geen autonome runs toe")
        return {"afgebroken": True, "runs": 0, "reden": "opdracht niet autonoom"}

    # Welke exploits mogen mee? Read-only altijd; destructief alleen als toegestaan.
    if config.SCHEDULER_INCLUDE_DESTRUCTIVE:
        exploits = db.query(
            "SELECT * FROM exploit_catalog WHERE enabled = TRUE ORDER BY destructiveness, id"
        )
    else:
        exploits = db.query(
            "SELECT * FROM exploit_catalog WHERE enabled = TRUE AND destructiveness = 'read-only' ORDER BY id"
        )

    # Enkel de doelen van de actieve opdracht. De runner checkt dit ook nog eens
    # per run; hier filteren we vooraf zodat de log niet volloopt met weigeringen.
    targets = db.query(
        "SELECT * FROM targets WHERE in_scope = TRUE AND engagement_id = %s ORDER BY ip",
        (opdracht["id"],),
    )
    # Exploits boven het maximum van de opdracht vallen er vooraf al uit.
    maxi = engagements.DESTRUCTIVITEIT.index(opdracht.get("max_destructiveness") or "read-only")
    exploits = [x for x in exploits if engagements.DESTRUCTIVITEIT.index(x["destructiveness"]) <= maxi]

    n_runs = 0
    n_findings = 0
    n_opgelost = 0
    # Bugaudit H3: per doel de checks die de hertest-lus hieronder nog mag draaien:
    # dezelfde selectie als deze lus, min wat deze cyclus al draaide.
    voor_hertest: dict[int, set[str]] = {}
    for target in targets:
        # Productie-doel? Dan autonoom ALLEEN read-only scans. De runner weigert een
        # destructieve run op een niet-wegwerp doel sowieso (doeltype-poort); dit
        # slaat zo'n run proactief over, zodat we de log niet vol geblokkeerde runs
        # zetten en geen tijd verspillen in het venster.
        # Destructief autonoom mag alleen op een wegwerp-doel dat óók expliciet
        # pentest_allowed heeft (CF/de beheerder) ÉN in het wegwerp-VLAN (10.0.250.0/24)
        # zit. Alle drie fail-safe: elk ontbrekend stuk -> enkel read-only op dit doel.
        # Het :45-:00-venster (hieronder) is het toegestane aanval-venster. De VLAN-
        # poort is de extra 'autonoom'-rem: zonder mens die meekijkt nooit destructief
        # buiten het wegwerp-VLAN, ook niet als een productie-doel per ongeluk als
        # wegwerp + pentest_allowed gemarkeerd zou staan.
        wegwerp = (target.get("doeltype") or "productie") == "wegwerp"
        in_wegwerp_vlan = _in_destructief_subnet(str(target["ip"]))
        # U2: na een mislukte rollback ook geen destructieve run (de runner weigert
        # die toch; zo vult de cyclus de historiek niet met geblokkeerde runs).
        mag_destructief = (wegwerp and bool(target.get("pentest_allowed")) and in_wegwerp_vlan
                           and not target.get("rollback_fout"))
        voor_hertest[target["id"]] = {x["id"] for x in exploits
                                      if x["destructiveness"] == "read-only" or mag_destructief}
        onbereikbaar = False
        for exploit in exploits:
            if exploit["destructiveness"] != "read-only" and not mag_destructief:
                continue
            # Logreview 13-12 (bug 2): doel bleek onbereikbaar (uit) -> rest van dit doel
            # deze cyclus overslaan i.p.v. elke aanval een lege 'geslaagd'-run te geven.
            if onbereikbaar:
                break
            # Kill-switch per direct? Dan de cyclus meteen afbreken (geen nieuwe run).
            if killswitch_actief():
                _log.warning("kill-switch actief -> cyclus (%s) afgebroken na %s runs", trigger, n_runs)
                _sluit_log(log_id, n_runs, n_findings, n_opgelost, afgebroken=True, reden="kill-switch")
                return {"afgebroken": True, "runs": n_runs, "reden": "kill-switch"}
            if werkslot_kwijt():
                _log.warning("cyclus (%s) gestopt na %s runs: %s", trigger, n_runs, SLOT_KWIJT)
                _sluit_log(log_id, n_runs, n_findings, n_opgelost, afgebroken=True, reden=SLOT_KWIJT)
                return {"afgebroken": True, "runs": n_runs, "reden": SLOT_KWIJT}
            # Buiten het venster geraakt tijdens een lange cyclus? Netjes stoppen,
            # zodat we nooit buiten :45-:00 blijven aanvallen.
            # Ook stoppen als er te weinig tijd over is voor nog een run.
            if trigger == "auto" and (not in_venster() or _te_weinig_tijd()):
                _sluit_log(log_id, n_runs, n_findings, n_opgelost, afgebroken=True)
                return {"afgebroken": True, "runs": n_runs}
            # Autonoom: de run mag niet langer duren dan het venster nog open is.
            res = runner.execute_run(target, exploit,
                                     max_sec=rest_seconden() if trigger == "auto" else None)
            n_runs += 1
            voor_hertest[target["id"]].discard(exploit["id"])
            if res.get("onbereikbaar"):
                onbereikbaar = True
                voor_hertest[target["id"]].clear()   # ook de hertest kan niets zien
                _log.warning("doel %s onbereikbaar -> overige aanvallen deze cyclus overgeslagen", target["id"])
            n_findings += len(res.get("finding_ids") or [])
            n_opgelost += len(res.get("opgeloste_findings") or [])

    # Na de aanval-ronde: hertest-lus (bevestigt fixes van eerdere cycli).
    if config.SCHEDULER_HERTEST:
        for target in targets:
            # Kill-switch of venster-einde? Beide remmen gelden ook hier, zodat 'stop'
            # echt alles stillegt. H3: de hertest is niet vanzelf read-only (hij draait
            # de checks van open bevindingen); voor_hertest houdt hem binnen dezelfde
            # grenzen als de gewone lus.
            if killswitch_actief():
                break
            if werkslot_kwijt():
                _log.warning("hertest van cyclus (%s) gestopt: %s", trigger, SLOT_KWIJT)
                break
            if trigger == "auto" and (not in_venster() or _te_weinig_tijd()):
                break
            h = hertest.hertest_target(target["id"], enkel=voor_hertest[target["id"]],
                                       max_sec=rest_seconden if trigger == "auto" else None)
            n_opgelost += len(h.get("opgeloste_findings") or [])

    # Nog-niet-beoordeelde (open) bevindingen alsnog door de AI halen — ook die het
    # pentesting-project rechtstreeks pushte. Niet-fataal. Automatische aanroep:
    # respecteert de AI-backoff/pauze, dus een falende Ollama wordt hier niet extra
    # belast (zie ai.automatisch_toegestaan).
    # Webcheck 20-12 point 3: on a separate thread, never inside the cycle. WHY: the
    # sweep handles up to 100 findings with a read timeout of AI_TIMEOUT (120 s)
    # each. With a slow or overloaded model that kept the scheduler thread busy for
    # hours, so the next :45 windows passed without a cycle while the scheduler
    # still showed "active". The sweep's own lock prevents overlapping sweeps.
    _ai_sweep_op_achtergrond()

    # Opruimen: verlaten orchestrator-snapshots weg (robuustheid, fase 5).
    try:
        cleanup.ruim_verlaten_snapshots()
    except Exception as e:
        _log.warning("snapshot-cleanup in cyclus mislukt: %s", e)

    _sluit_log(log_id, n_runs, n_findings, n_opgelost)
    _log.info("cyclus (%s) klaar: %s runs, %s bevindingen, %s opgelost",
              trigger, n_runs, n_findings, n_opgelost)
    return {"afgebroken": False, "runs": n_runs, "findings": n_findings, "opgelost": n_opgelost}


def _ai_sweep_veilig() -> None:
    try:
        ai.beoordeel_onbeoordeeld()
    except Exception as e:
        _log.warning("AI-sweep onbeoordeelde bevindingen mislukt: %s", e)


def _ai_sweep_op_achtergrond() -> threading.Thread:
    """Start the AI sweep for not-yet-assessed findings without waiting for it."""
    t = threading.Thread(target=_ai_sweep_veilig, name="ai-sweep-cyclus", daemon=True)
    t.start()
    return t


# -----------------------------------------------------------------------------
# Webcheck 20-12 point 3: say on the dashboard WHY the scheduler is idle
# -----------------------------------------------------------------------------
# Before, the dashboard said "scheduler active" and showed the last cycle time,
# and you had to work out yourself that nothing had happened for hours. stilval()
# returns None when all is well, otherwise a reason code plus details. Read-only.
OVERGESLAGEN_VANAF = 2   # skipped windows in a row before the dashboard says so
STIL_NA_UUR = 2   # no cycle started for this long while enabled = idle


def stilval(nu: datetime | None = None) -> dict | None:
    """Reason codes: 'cyclus_hangt' (a cycle has been running for over an hour),
    'geen_cyclus' (enabled, no kill switch, but no cycle for STIL_NA_UUR hours),
    'overgeslagen' (OVERGESLAGEN_VANAF windows in a row other work kept the slot),
    'onbereikbaar' (the last run on every in-scope target of the active engagement
    found the target unreachable: cycles run but test nothing), or None.
    Never raises: a dashboard helper must not break the dashboard."""
    if not config.SCHEDULER_ENABLED:
        return None
    try:
        if killswitch_actief():
            return None
        nu = _utc(nu)
        laatste = db.query("SELECT id, started_at, finished_at FROM scheduler_log "
                           "ORDER BY started_at DESC LIMIT 1")
        if laatste and laatste[0]["finished_at"] is None \
                and nu - laatste[0]["started_at"] > timedelta(hours=1):
            return {"reden": "cyclus_hangt", "sinds": laatste[0]["started_at"], "cyclus": laatste[0]["id"]}
        over = db.query("SELECT overgeslagen, overgeslagen_sinds FROM scheduler_control WHERE id = 1")
        if over and (over[0]["overgeslagen"] or 0) >= OVERGESLAGEN_VANAF:
            return {"reden": "overgeslagen", "aantal": over[0]["overgeslagen"],
                    "sinds": over[0]["overgeslagen_sinds"]}
        opdracht = engagements.actief()
        doelen = db.query(
            # Per target only its newest run, through idx_runs_target_tijd: this runs on every
            # dashboard load and must not read the whole history.
            """SELECT t.id, host(t.ip) AS ip, t.hostname, r.id AS run_id,
                      r.afbreek_reden, r.started_at
               FROM targets t
               LEFT JOIN LATERAL (SELECT id, afbreek_reden, started_at FROM attack_runs
                                  WHERE target_id = t.id AND started_at IS NOT NULL
                                  ORDER BY created_at DESC LIMIT 1) r ON TRUE
               WHERE t.in_scope AND NOT COALESCE(t.gearchiveerd, FALSE) AND t.engagement_id = %s
               ORDER BY t.id""",
            (opdracht["id"],)) if opdracht else []
        if doelen and all(str(d.get("afbreek_reden") or "").startswith("doel onbereikbaar") for d in doelen):
            return {"reden": "onbereikbaar", "doelen": doelen,
                    "sinds": max((d["started_at"] for d in doelen if d.get("started_at")), default=None)}
        if not laatste or nu - laatste[0]["started_at"] > timedelta(hours=STIL_NA_UUR):
            return {"reden": "geen_cyclus", "sinds": laatste[0]["started_at"] if laatste else None}
    except Exception as e:
        _log.warning("scheduler idle check failed: %s", type(e).__name__)
    return None


def _sluit_log(log_id, n_runs, n_findings, n_opgelost, afgebroken=False, reden="buiten venster"):
    tekst = f"{n_runs} runs, {n_findings} bevindingen, {n_opgelost} opgelost"
    if afgebroken:
        tekst += f" (afgebroken: {reden})"
    db.execute(
        "UPDATE scheduler_log SET finished_at = now(), samenvatting = %s WHERE id = %s",
        (tekst, log_id),
    )


def _loop():
    """De achtergrond-lus: kijkt periodiek of het venster open is en er dit uur nog
    niet gedraaid is; zo ja, draait één cyclus."""
    while not _stop.is_set():
        try:
            nu = datetime.now(timezone.utc)
            # Kill-switch heeft voorrang op alles: ligt die aan, dan start er geen
            # enkele autonome cyclus, ongeacht het venster.
            if killswitch_actief():
                pass
            # mag_cyclus_starten i.p.v. in_venster: geen late inhaalcyclus na een
            # herstart (bv. om :57) die tot na :00 doorloopt.
            elif mag_cyclus_starten(nu) and not _al_gedraaid_dit_uur(nu):
                _log.info("venster open (:%02d) -> autonome cyclus", nu.minute)
                _autonome_cyclus()
        except Exception as e:
            # Een fout in één cyclus mag de scheduler-thread niet doden; de volgende
            # ronde probeert opnieuw. (De runner logt de details per run al.)
            _log.error("scheduler-lus ving een fout op: %s", e)
        # Wachten met kleine stappen zodat stop() snel aanslaat.
        _stop.wait(config.SCHEDULER_POLL_SECONDS)


def start() -> None:
    """Start de achtergrond-thread, maar alleen als de scheduler aanstaat."""
    global _thread
    if not config.SCHEDULER_ENABLED:
        return
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    _thread = threading.Thread(target=_loop, name="orchestrator-scheduler", daemon=True)
    _thread.start()
    _log.info("scheduler started (window minute %s-%s, autonomous destructive=%s, "
              "disposable subnets=%s, stop file=%s)",
              config.SCHEDULER_WINDOW_START_MIN, config.SCHEDULER_WINDOW_END_MIN,
              config.SCHEDULER_INCLUDE_DESTRUCTIVE,
              ",".join(config.SCHEDULER_DESTRUCTIVE_SUBNETS),
              config.SCHEDULER_KILLSWITCH_FILE)
    if killswitch_actief():
        _log.warning("NOTE: the kill switch is ON at start-up; the scheduler runs nothing until it is off")


def stop() -> None:
    """Stopt de achtergrond-thread (voor een nette shutdown)."""
    _stop.set()


def set_killswitch(aan: bool, door: str = "ui") -> None:
    """Zet de DB-kill-switch aan of uit (UI-knop). De achtergrond-thread blijft leven,
    maar killswitch_actief() laat 'm per direct niets meer draaien. Het losse bestand-
    sentinel staat hier los van; die blijft gelden zolang het bestand bestaat.
    PT-04: STOP schrijft ook ui_stopbestand(), vóór de DB. Lukt de DB dan niet, maar
    het bestand wel, dan is de noodrem toch actief (fout gelogd, niet doorgegeven).
    Vrijgeven wist het bestand pas NA de DB-wijziging (bij twijfel blijft STOP aan)."""
    bestand_ok = False
    if aan:
        try:
            os.makedirs(os.path.dirname(ui_stopbestand()), exist_ok=True)
            with open(ui_stopbestand(), "w") as f:
                f.write(f"STOP door {door}\n")
            bestand_ok = True
        except OSError as e:
            _log.warning("stopbestand niet geschreven (DB-vlag blijft gelden): %s", e)
    try:
        db.execute(
            """UPDATE scheduler_control
               SET killswitch = %s, changed_at = now(), changed_by = %s WHERE id = 1""",
            (aan, door),
        )
    except Exception as e:
        if aan and bestand_ok:
            _log.error("kill-switch niet in de DB gezet, het stopbestand houdt STOP actief: %s", e)
            return
        raise
    if not aan:
        try:
            os.remove(ui_stopbestand())
        except FileNotFoundError:
            pass
    _log.warning("kill-switch (DB) gezet op %s door %s", "AAN" if aan else "uit", door)
    # Onveranderlijk vastleggen wie de noodrem trok of losliet.
    actielog.log_actie("scheduler.killswitch", resultaat="AAN" if aan else "uit",
                       details={"door": door})
