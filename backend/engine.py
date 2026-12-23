# =============================================================================
# backend/engine.py  -  De aanval-engine (fase 1: Kali-docker-container)
# =============================================================================
# WAT:   Voert één aanval-commando uit IN de attacker-container en geeft de
#        output terug. Praat met de docker-socket (geen SSH nodig).
# WAAROM abstractie: de rest van de code roept 'run_attack(...)' aan en weet
#        niet of de aanval in een container of (later) op de Kali-VM draait.
#        Zo kunnen we in fase 6 een andere engine inpluggen zonder de rest te
#        wijzigen.
# =============================================================================
import os
import threading
import time
import uuid
from datetime import datetime, timezone

import docker

from .config import config
from .logging_setup import log
from . import actielog
from . import hartslag

_log = log("engine")


class EngineError(RuntimeError):
    """Een aanval kon niet uitgevoerd worden (attacker-container weg, docker-socket
    onbereikbaar, ...). De aanroeper markeert de run dan als 'mislukt' i.p.v. te
    crashen, en ruimt een eventueel al gemaakte snapshot alsnog op."""


# WAAROM lazy: de docker-client maken we pas bij het eerste gebruik, niet bij het
# importeren van deze module. Zo start de web-UI óók als de docker-socket er even
# niet is (dan faalt alleen de aanval netjes, i.p.v. dat de hele app niet opstart).
_client = None


def _get_client():
    global _client
    if _client is None:
        try:
            _client = docker.from_env()
        except Exception as e:  # docker.errors.DockerException e.d.
            raise EngineError(f"geen verbinding met de docker-socket: {e}")
    return _client


def _vul_template(template: str, ip: str, port) -> str:
    """
    Vervangt {ip} en {port} in het commando-sjabloon van de exploit-catalogus.
    WAAROM sjablonen i.p.v. vrije commando's: zo kiest de AI/gebruiker alleen uit
    nagekeken aanvallen, en staat nooit een willekeurig commando op scherp.
    """
    return template.format(ip=ip, port=(port if port not in (None, "", 0) else ""))


# PT-02 (security review 21-12): de scope-poort controleert het adres waarmee een
# commando START; wat de tool daarna doet, bepaalt de tool. Tools die uit zichzelf een
# redirect naar een andere host volgen, krijgen hier altijd de optie die dat uitzet,
# ook als een oude catalogusrij die nog mist. Sleutel = eerste woord van het commando.
_REDIRECT_UIT = {"sqlmap": "--ignore-redirects"}


def _blijf_op_doel(commando: str) -> str:
    """Voegt de 'volg geen redirects'-optie toe voor tools die anders buiten de scope
    zouden gaan (_REDIRECT_UIT). Een commando dat de optie al heeft, blijft gelijk."""
    woorden = commando.split()
    optie = _REDIRECT_UIT.get(woorden[0]) if woorden else None
    if optie and optie not in woorden:
        return f"{commando} {optie}"
    return commando


# PT-04 (security review 21-12): een catalogusaanval was één blokkerende docker exec;
# STOP liet het lopende commando tot ATTACK_TIMEOUT (standaard 15 min) doorgaan. Nu
# draait de exec in een thread en kijken we elke seconde of de run moet stoppen:
# kill-switch (STOP-knop of stopbestand) of "deze run afbreken" in de UI.
_afbreken: set[int] = set()
_afbreken_lock = threading.Lock()


def breek_af(run_id: int) -> None:
    """Vraagt de lopende aanval van deze run te stoppen (UI-knop "Run afbreken")."""
    with _afbreken_lock:
        _afbreken.add(int(run_id))


def _moet_stoppen(run_id: int | None) -> bool | str:
    """STOP actief (fail-closed bij twijfel) of deze run afgebroken? Een tekst = stoppen
    met die reden: de stand van STOP kon niet gelezen worden."""
    if run_id is not None:
        with _afbreken_lock:
            if run_id in _afbreken:
                return True
    try:
        from . import scheduler
        actief = scheduler.killswitch_actief()
        return hartslag.STAND_ONBEKEND if actief and scheduler.stand_onbekend else actief
    except Exception:   # kan de stand niet bepaald worden: stoppen (fail-closed)
        return hartslag.STAND_ONBEKEND


def _dood(container, pidpad: str) -> None:
    """Stuurt TERM naar de 'timeout'-wrapper van DEZE aanval (pid uit pidpad); timeout
    geeft het door aan de tool en doodt die na 10 s hard (-k 10). Niet-fataal."""
    try:
        container.exec_run(cmd=["/bin/sh", "-c", f'kill -TERM "$(cat {pidpad})" 2>/dev/null; rm -f {pidpad}'])
    except Exception as e:
        _log.warning("aanval kon niet gestopt worden in de container: %s", e)


def _wis_pid(container, pidpad: str) -> None:
    try:
        container.exec_run(cmd=["/bin/sh", "-c", f"rm -f {pidpad}"])
    except Exception as e:
        _log.debug("pid-bestand %s niet gewist: %s", pidpad, e)


def vergeet_afbreken(run_id: int) -> None:
    """De run is helemaal klaar: een verzoek dat te laat kwam (tijdens de verwerking of de
    rollback) niet laten staan."""
    with _afbreken_lock:
        _afbreken.discard(run_id)


def run_attack(ip: str, port, tool_template: str, *, target_id: int | None = None,
               run_id: int | None = None, max_sec: int | None = None, stop=None) -> dict:
    """
    Voert het commando uit in de attacker-container. Geeft een dict terug met het
    exacte commando, de exit-code, de output en het pad naar het ruwe logbestand.

    Let op: de SCOPE-controle gebeurt in main.py VÓÓR deze functie wordt
    aangeroepen. Deze functie voert enkel uit wat ze krijgt.

    target_id/run_id zijn enkel voor het actielogboek (koppeling doel/run).
    """
    commando = _blijf_op_doel(_vul_template(tool_template, ip, port))

    os.makedirs(config.RESULTS_DIR, exist_ok=True)
    # WAAROM micro-seconden + korte willekeurige staart: twee runs die in dezelfde
    # seconde op hetzelfde doel starten kregen vroeger dezelfde bestandsnaam en
    # overschreven elkaars log/XML (run 17 ging zo verloren). Deze 'basis' is per
    # run uniek, ook bij parallelle runs, zodat geen enkele output nog botst.
    stempel = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    veilig_ip = ip.replace(".", "-")
    basis = f"{stempel}_{veilig_ip}_{uuid.uuid4().hex[:6]}"

    # Voor nmap-commando's genereren we ook een XML-rapport (-oX). WAAROM: dat is
    # het formaat dat ClusterForge via zijn import-endpoint verwacht, en zo kunnen
    # we de scan gestructureerd doorsturen. De XML wordt in de attacker-container
    # weggeschreven en daarna uitgelezen naar de results-map van de orchestrator.
    is_nmap = commando.strip().startswith("nmap")
    xml_in_container = f"/tmp/orch_{basis}.xml" if is_nmap else None
    commando_run = commando + (f" -oX {xml_in_container}" if is_nmap else "")

    # 'timeout' (coreutils) in de container kapt een hangend commando af, zodat
    # één traag toestel de boel niet laat vastlopen.
    # max_sec: de autonome scheduler geeft de resterende venstertijd mee, zodat een
    # run nooit voorbij :00 doorloopt (nooit langer dan ATTACK_TIMEOUT, min. 30 s).
    # 0 = het venster is net dicht: dat is de kortste limiet, niet "geen limiet".
    limiet = config.ATTACK_TIMEOUT if max_sec is None else max(30, min(config.ATTACK_TIMEOUT, int(max_sec)))
    # -k 10: wie STOP of de tijdslimiet negeert, wordt 10 s later hard gestopt.
    volledig = f"timeout -k 10 {limiet} {commando_run}"
    # PT-04: de shell schrijft zijn pid weg en vervangt zich dan (exec) door 'timeout',
    # zodat we precies dit proces kunnen stoppen, ook als er andere aanvallen lopen.
    pidpad = f"/tmp/orch_{basis}.pid"
    in_shell = f"echo $$ > {pidpad}; exec {volledig}"
    stop = stop or (lambda: _moet_stoppen(run_id))

    # ACTIELOGBOEK (streng): het EXACTE commando dat zo in de container draait, vóór
    # het draait. WAAROM streng: geen aanval zonder spoor. Lukt de logregel niet,
    # dan voeren we niets uit; EngineError laat de runner de run netjes als
    # 'mislukt' vastleggen (en een eventuele snapshot opruimen), net als bij een
    # onbereikbare container. Secrets worden in actielog.redigeer() weggehaald.
    try:
        start_id = actielog.log_actie(
            "aanval.start", doel=ip, target_id=target_id, run_id=run_id,
            commando=volledig, details={"container": config.ATTACKER_CONTAINER,
                                        "sjabloon": tool_template},
            streng=True,
        )
    except actielog.ActielogFout as e:
        raise EngineError(str(e))

    try:
        return _voer_aanval_uit(ip, commando, volledig, in_shell, pidpad, basis, xml_in_container,
                                start_id, stop, target_id, run_id)
    finally:
        # Ook na een fout het afbreekverzoek vergeten.
        if run_id is not None:
            vergeet_afbreken(run_id)


def _voer_aanval_uit(ip, commando, volledig, in_shell, pidpad, basis, xml_in_container,
                     start_id, stop, target_id, run_id) -> dict:
    """Het uitvoerende deel van run_attack (na de streng gelogde start)."""
    is_nmap = xml_in_container is not None
    # De attacker-container ophalen en het commando starten. Faalt dit (container
    # weg/gestopt, socket onbereikbaar), dan gooien we EngineError zodat de run
    # netjes als 'mislukt' wordt vastgelegd en de snapshot alsnog opgeruimd wordt.
    gestopt: bool | str = False
    try:
        container = _get_client().containers.get(config.ATTACKER_CONTAINER)
        start = time.time()
        uitkomst: dict = {}

        def _draai():
            try:
                uitkomst["res"] = container.exec_run(
                    cmd=["/bin/sh", "-lc", in_shell],
                    demux=True,          # stdout en stderr apart
                )
            except Exception as e:  # socket weg midden in de run
                uitkomst["fout"] = e
        th = threading.Thread(target=_draai, daemon=True, name=f"aanval-{run_id}")
        th.start()
        while th.is_alive():
            th.join(timeout=1.0)
            if th.is_alive() and not gestopt and (stand := stop()):
                gestopt = stand
                _log.warning("run %s: STOP/afbreken, aanval in de container wordt gestopt", run_id)
                _dood(container, pidpad)
        if "fout" in uitkomst:
            raise uitkomst["fout"]
        resultaat = uitkomst["res"]
        # Het pid-bestand is enkel nodig zolang het commando loopt. _dood ruimt het zelf op.
        if not gestopt:
            _wis_pid(container, pidpad)
    except EngineError:
        raise
    except Exception as e:  # docker.errors.NotFound / APIError e.d.
        _log.error("aanval kon niet starten in container %s: %s", config.ATTACKER_CONTAINER, e)
        actielog.log_actie("aanval.einde", doel=ip, target_id=target_id, run_id=run_id,
                           commando=volledig, resultaat=f"FOUT: container niet bruikbaar: {e}",
                           details={"start_id": start_id})
        raise EngineError(f"attacker-container '{config.ATTACKER_CONTAINER}' niet bruikbaar: {e}")
    duur = round(time.time() - start, 1)

    stdout_b, stderr_b = resultaat.output
    stdout = (stdout_b or b"").decode(errors="replace")
    stderr = (stderr_b or b"").decode(errors="replace")

    # Ruwe output bewaren (voor het rapport en om later te kunnen nalezen).
    logpad = os.path.join(config.RESULTS_DIR, f"{basis}.log")
    with open(logpad, "w") as f:
        f.write(f"# commando: {commando}\n# exit: {resultaat.exit_code}  duur: {duur}s\n\n")
        f.write("=== stdout ===\n" + stdout + "\n\n=== stderr ===\n" + stderr + "\n")

    # ACTIELOGBOEK: afloop van het commando (exit-code, duur, waar de ruwe output
    # staat). De output zelf niet: die kan gevoelige data bevatten en staat al in
    # het logbestand. Niet-streng: het commando heeft al gedraaid.
    actielog.log_actie(
        "aanval.einde", doel=ip, target_id=target_id, run_id=run_id, commando=volledig,
        resultaat=("gestopt (STOP/afbreken), " if gestopt else "") + f"exit {resultaat.exit_code}",
        details={"start_id": start_id, "duur_s": duur, "logpad": logpad},
    )

    # XML uit de container halen en lokaal bewaren (voor de ClusterForge-upload).
    xml_pad = None
    if is_nmap:
        try:
            uit = container.exec_run(cmd=["/bin/sh", "-lc", f"cat {xml_in_container}"])
            xml_bytes = uit.output or b""
            if uit.exit_code == 0 and xml_bytes.strip():
                xml_pad = os.path.join(config.RESULTS_DIR, f"{basis}.xml")
                with open(xml_pad, "wb") as f:
                    f.write(xml_bytes)
            container.exec_run(cmd=["/bin/sh", "-lc", f"rm -f {xml_in_container}"])
        except Exception:
            xml_pad = None

    return {
        "commando": commando,
        "exit_code": resultaat.exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "duur_s": duur,
        "logpad": logpad,
        "xml_pad": xml_pad,
        "gestopt": bool(gestopt),
        "stopreden": gestopt if isinstance(gestopt, str) else "gestopt via STOP of 'Run afbreken'",
    }


def attacker_bereikbaar() -> bool:
    """Checkt of de attacker-container draait (voor een statuslampje in de UI)."""
    try:
        c = _get_client().containers.get(config.ATTACKER_CONTAINER)
        return c.status == "running"
    except Exception:
        return False
