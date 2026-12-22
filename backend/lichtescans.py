# =============================================================================
# backend/lichtescans.py  -  Autonome LICHTE scans van de web- en infra-modules
# =============================================================================
# WAT:   De box draait zelf, op een vast ritme, het LICHTE (read-only) profiel van
#        elke module op de doelen die de beheerder zelf opsloeg:
#          - web         : de web_url van elke app in config/eigen-projecten.json;
#          - segmentatie, docker, ssh, proxmox, authentik, npm, verkeer : de opgeslagen
#            infra-doelen (tabel infra_doelen).
#        Twee ingangen, dezelfde code en dezelfde poorten:
#          - de achtergrond-lus (start()/stop(), vanuit main.py) binnen de vensters
#            van LICHTE_SCANS_VENSTERS (standaard :45-:00, het pentestvenster);
#          - de CLI 'python -m backend.scan --licht --module ...' (backend/scan.py).
#        Elke poging komt in de tabel lichte_scans; nieuwe/verdwenen bevindingen en
#        mislukte scans gaan via het centrale meldsysteem (meldproblemen) naar ntfy.
# WAAROM: "kan pentest niet zelf die scans draaien?" Zonder login
#        weigert het dashboard (vergrendelde stand) elke POST, en Kali valt weg.
#        De lichte profielen zijn enkel lezen (GET/HEAD, TCP-connect, banners), dus
#        die mag de box zelfstandig doen.
# HARDE REGELS (niets hiervan is hier te omzeilen):
#   - ENKEL profiel 'licht'. Zwaar en destructief draaien nooit autonoom; die
#     blijven in de UI met jouw per-run-bevestiging (en destructief enkel in het
#     wegwerp-VLAN via de bestaande scheduler-poorten).
#   - De scope-poort van de module zelf (webpentest.start / infrakern.start) beslist:
#     allowlist, privé-adressen, SCOPE_NEVER_TOUCH en de AI-box (_ALTIJD_NOOIT)
#     winnen altijd. Wij geven enkel de bevestiging door die de beheerder gaf door het doel
#     op te slaan; een doel dat intussen buiten scope valt, wordt 'geweigerd'.
#   - Kill-switch (STOP-knop of config/SCHEDULER_STOP) = niets starten, lopende scan stopt.
#   - Eén scan tegelijk: in het proces via het cyclus-slot van de scheduler (dus ook
#     nooit tegelijk met een autonome aanvalscyclus; om de beurt, zie scheduler.py), tussen processen (CLI naast de
#     web-app) via een bestandslot.
#   - Een autonome scan stopt zelf als het venster sluit (timer -> module.stop()).
#   - Meldingen bevatten nooit IP's: enkel module, doelnaam, ernst, titel (en voor
#     web het pad).
# =============================================================================
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import threading
from datetime import datetime, timedelta, timezone

from . import db
from . import hartslag
from . import infrakern as k
from . import infra_segmentatie  # noqa: F401  (registreert de module)
from . import infra_docker  # noqa: F401  (registreert de module)
from . import infra_ssh  # noqa: F401  (registreert de module)
from . import infra_proxmox  # noqa: F401  (registreert de module)
from . import infra_authentik  # noqa: F401  (registreert de module)
from . import infra_npm  # noqa: F401  (registreert de module)
from . import infra_verkeer  # noqa: F401  (registreert de module)
from . import meldproblemen
from . import ntfy
from . import scheduler
from . import webpentest
from . import webscope
from .config import config
from .logging_setup import log

_log = log("lichtescans")

# Volgorde = volgorde waarin een ronde ze afloopt (goedkoopste/meest gevraagde eerst).
SOORTEN = ("web", "segmentatie", "docker", "ssh", "proxmox", "authentik", "npm", "verkeer")
# Korte namen die de beheerder typt in de CLI.
ALIASSEN = {"segment": "segmentatie", "seg": "segmentatie", "pve": "proxmox", "sso": "authentik",
            "wireshark": "verkeer"}
MAX_GESTOPT = 3
PROFIEL = "licht"           # het ENIGE profiel dat hier ooit gestart wordt
DOOR_AUTO = "scheduler:licht"
DOOR_CLI = "cli:licht"
# Bestandslot tussen processen (web-app + CLI in dezelfde container delen /tmp).
LOCKBESTAND = "/tmp/orchestrator-lichte-scans.lock"
# Probleem-ID's voor het centrale meldsysteem (ntfy sequence_id).
PROBLEEM_MISLUKT = "pentest-licht-mislukt"


def probleem_id(soort: str) -> str:
    return f"pentest-licht-{soort}"


class LichteScanFout(ValueError):
    """Ongeldige vraag (onbekende module, slot bezet, ...)."""


def normaliseer_soort(naam: str) -> str:
    s = (naam or "").strip().lower()
    s = ALIASSEN.get(s, s)
    if s not in SOORTEN:
        raise LichteScanFout(f"onbekende module: {naam!r} (kies uit {', '.join(SOORTEN)})")
    return s


# =============================================================================
# 1) Vensters (minuten van het uur)
# =============================================================================
_al_gewaarschuwd: set[str] = set()


def vensters() -> list[tuple[int, int]]:
    """LICHTE_SCANS_VENSTERS ('45-60' of '15-20,40-45') -> [(45, 60)].
    Fail-closed: een ongeldig stuk telt niet mee (één fout in het log); niets geldig
    = geen enkel venster = nooit autonoom."""
    uit = []
    for stuk in (config.LICHTE_SCANS_VENSTERS or "").split(","):
        stuk = stuk.strip()
        if not stuk:
            continue
        try:
            b, e = (int(x) for x in stuk.split("-", 1))
            if not 0 <= b < e <= 60:
                raise ValueError
            uit.append((b, e))
        except ValueError:
            if stuk not in _al_gewaarschuwd:
                _al_gewaarschuwd.add(stuk)
                _log.error("LICHTE_SCANS_VENSTERS: %r ongeldig (nodig: begin-einde, 0 <= begin < "
                           "einde <= 60) -> dit stuk telt niet mee.", stuk)
    return uit


def _utc(nu: datetime | None) -> datetime:
    nu = nu or datetime.now(timezone.utc)
    return nu.replace(tzinfo=timezone.utc) if nu.tzinfo is None else nu.astimezone(timezone.utc)


def rest_seconden(nu: datetime | None = None) -> int:
    """Seconden tot het huidige venster sluit; 0 = buiten elk venster."""
    nu = _utc(nu)
    t = nu.minute * 60 + nu.second + nu.microsecond / 1_000_000
    for b, e in vensters():
        if b * 60 <= t < e * 60:
            return max(0, int(e * 60 - t))
    return 0


def mag_nu_starten(nu: datetime | None = None) -> bool:
    """In een venster én nog minstens LICHTE_SCANS_MIN_REST_MIN minuten over."""
    return rest_seconden(nu) >= config.LICHTE_SCANS_MIN_REST_MIN * 60


# =============================================================================
# 2) Doelen per module
# =============================================================================
def doelen(soort: str) -> list[dict]:
    """De doelen die de beheerder zelf opsloeg. Geeft {sleutel, naam, ...} terug.
    web: apps met een web_url (nooit_aanvallen, zoals de AI-box-app, valt eruit);
    infra: de opgeslagen doelen van die module. De scope-check zelf gebeurt pas bij
    het starten (in de module), zodat een gewijzigde allowlist meteen telt."""
    if soort == "web":
        from . import eigenprojecten
        uit = [{"sleutel": f"web:{p['slug']}", "naam": p["slug"], "url": p["web_url"],
                "achter_npm": bool(p.get("achter_npm"))}
               for p in eigenprojecten.lijst()
               if p.get("web_url") and not p.get("nooit_aanvallen")]
        # Logreview 13-12: doelen buiten het manifest/de inventaris (bv. de centrale ntfy).
        # Zelfde scope-poort bij het starten; de sleutel is gehasht (de URL kan een IP zijn).
        for url in config.LICHTE_SCANS_EXTRA_WEB:
            h = hashlib.sha256(url.encode()).hexdigest()[:12]
            if not any(d["url"] == url for d in uit):
                uit.append({"sleutel": f"web:extra:{h}", "naam": f"extra-{h[:6]}", "url": url,
                            "app": "", "achter_npm": False})
        return uit
    return [{"sleutel": f"infra:{d['id']}", "naam": d["naam"], "id": int(d["id"])}
            for d in k.doelen(soort)]


def _laatste(soort: str, sleutel: str, statussen: tuple[str, ...]) -> dict | None:
    rijen = db.query(
        """SELECT * FROM lichte_scans WHERE soort = %s AND doel_sleutel = %s AND status = ANY(%s)
           ORDER BY id DESC LIMIT 1""", (soort, sleutel, list(statussen)))
    return rijen[0] if rijen else None


def achterstallig(soort: str, doel: dict, nu: datetime | None = None) -> bool:
    """Moet dit doel (weer) gescand worden? Ja als er binnen LICHTE_SCANS_INTERVAL_UUR
    geen geslaagde lichte scan was ÉN binnen LICHTE_SCANS_HERPROBEER_UUR geen
    mislukte/geweigerde poging. 'gestopt' (venster dicht, STOP) en 'overgeslagen'
    (iets anders bezig) tellen niet: die proberen we het volgende venster opnieuw. Stopte
    het doel MAX_GESTOPT keer na elkaar, dan past het niet in het venster en wacht het ook."""
    nu = _utc(nu)
    klaar = _laatste(soort, doel["sleutel"], ("klaar",))
    if klaar and klaar["gestart_op"] > nu - timedelta(hours=config.LICHTE_SCANS_INTERVAL_UUR):
        return False
    fout = _laatste(soort, doel["sleutel"], ("mislukt", "geweigerd"))
    if fout and fout["gestart_op"] > nu - timedelta(hours=config.LICHTE_SCANS_HERPROBEER_UUR):
        return False
    recent = db.query("""SELECT status, gestart_op FROM lichte_scans WHERE soort = %s AND doel_sleutel = %s
                         AND status <> 'overgeslagen' ORDER BY id DESC LIMIT %s""",
                      (soort, doel["sleutel"], MAX_GESTOPT))
    return not (len(recent) == MAX_GESTOPT and all(r["status"] == "gestopt" for r in recent)
                and recent[0]["gestart_op"] > nu - timedelta(hours=config.LICHTE_SCANS_HERPROBEER_UUR))


def _autonome_soorten() -> list[str]:
    toegelaten = {ALIASSEN.get(s, s) for s in config.LICHTE_SCANS_MODULES}
    return [s for s in SOORTEN if s in toegelaten]


def heeft_werk(nu: datetime | None = None) -> bool:
    """Is er minstens één doel dat autonoom gescand moet worden?"""
    return any(achterstallig(s, d, nu) for s in _autonome_soorten() for d in doelen(s))


# =============================================================================
# 3) Eén doel scannen (synchroon)
# =============================================================================
def _ander_werk_bezig(soort: str) -> str:
    """Loopt er (in een ANDER proces of via de UI) al een run van deze module?
    WAAROM: webpentest.start/infrakern.start ruimen 'bezig'-rijen op als wezen; vanuit
    de CLI zou dat een lopende UI-run ten onrechte op 'mislukt' zetten. Enkel runs met
    een recente hartslag tellen (zonder hartslag = wees na een herstart/afbreken)."""
    tabel = "webpentest_runs" if soort == "web" else "infra_runs"
    # 13-12 ronde 2: 'levend' = recente hartslag (backend/hartslag.py) i.p.v. "jonger
    # dan 2 uur"; een wees blokkeert de module zo niet langer dan WEES_NA_SEC.
    rijen = db.query(
        f"SELECT 1 FROM {tabel} WHERE status IN ('wachtrij', 'bezig') "   # noqa: S608 (vaste tabelnaam)
        f"AND NOT ({hartslag.WEES_SQL}) LIMIT 1")
    return "er loopt al een run van deze module" if rijen else ""


def _sleutel_bevinding(doel_naam: str, b: dict) -> str:
    """Stabiele sleutel per bevinding, GEHASHT: host/onderwerp kunnen een IP bevatten
    en de sleutel komt in de DB van het meldsysteem."""
    ruw = "|".join([doel_naam, b.get("check", ""), b.get("host", ""), b.get("pad", ""),
                    b.get("onderwerp", "")])
    return hashlib.sha256(ruw.encode()).hexdigest()[:20]


def _item(soort: str, doel_naam: str, b: dict) -> dict:
    """Wat er van een bevinding in een melding mag: geen host/onderwerp/detail (IP's)."""
    ernst = str(b.get("ernst") or "info")
    return {"doel": doel_naam, "soort": soort, "ernst": ernst, "titel": str(b.get("titel") or "")[:120],
            "pad": str(b.get("pad") or "")[:80] if soort == "web" else "",
            "prio": meldproblemen.prio_voor_severity(ernst.upper())}


def scan_doel(soort: str, doel: dict, *, trigger: str, max_sec: int | None = None,
              _web_start=None, _infra_start=None) -> dict:
    """Draait het LICHTE profiel op één doel en wacht tot het klaar is. Geeft
    {status, run_id, reden, bevindingen, oordeel} terug en schrijft lichte_scans.
    status: klaar | gestopt | mislukt | geweigerd (scope/doel) | overgeslagen (bezig).
    max_sec: de scan wordt na zoveel seconden gestopt (einde venster)."""
    door = DOOR_AUTO if trigger == "auto" else DOOR_CLI
    rij = db.execute(
        """INSERT INTO lichte_scans (soort, doel_sleutel, doel_naam, trigger, status)
           VALUES (%s, %s, %s, %s, 'bezig') RETURNING id""",
        (soort, doel["sleutel"], doel["naam"], trigger))
    scan_id = int(rij["id"])
    res = {"status": "mislukt", "run_id": None, "reden": "", "bevindingen": [], "oordeel": None}
    stopper = webpentest.stop if soort == "web" else k.stop
    timer = None
    try:
        bezig = _ander_werk_bezig(soort)
        if bezig:
            res.update(status="overgeslagen", reden=bezig)
            return res
        if max_sec is not None:
            # Venster sluit -> de module stopt netjes (status 'gestopt', geen halve rij).
            timer = threading.Timer(max(1, max_sec), stopper)
            timer.daemon = True
            timer.start()
        try:
            if soort == "web":
                _, host = webscope.controleer_url(doel["url"])
                run_id = (_web_start or webpentest.start)(
                    doel["url"], app=doel.get("app", doel["naam"]), profiel=PROFIEL, door=door, bevestig_host=host,
                    eigen_server=True, zwaar_bevestigd=False, synchroon=True,
                    achter_npm=bool(doel.get("achter_npm")))
                run = webpentest.get_run(run_id)
            else:
                run_id = (_infra_start or k.start)(
                    doel["id"], profiel=PROFIEL, door=door, bevestig_naam=doel["naam"], eigen_doel=True,
                    zwaar_bevestigd=False, synchroon=True)
                run = k.get_run(run_id)
        except (webscope.WebScopeError, webpentest.WebPentestError, k.InfraError) as e:
            tekst = str(e)
            if "er loopt al" in tekst:
                res.update(status="overgeslagen", reden="er loopt al een run van deze module")
            else:
                # Scope/doel klopt niet (meer). De reden kan een IP bevatten: die blijft in
                # de DB en de CLI-uitvoer, nooit in een melding.
                res.update(status="geweigerd", reden=tekst[:300])
            return res
        run = run or {}
        res.update(run_id=run_id, status=run.get("status") or "mislukt",
                   reden=str(run.get("fout") or "")[:300], bevindingen=list(run.get("bevindingen") or []),
                   oordeel=run.get("oordeel"))
        if res["status"] not in ("klaar", "gestopt", "mislukt"):
            res["status"] = "mislukt"
        return res
    except Exception as e:   # nooit de lus laten crashen; type volstaat (geen inhoud)
        _log.exception("lichte scan %s/%s crashte", soort, doel["naam"])
        res.update(status="mislukt", reden=f"interne fout: {type(e).__name__}")
        return res
    finally:
        if timer:
            timer.cancel()
        sleutels = [_sleutel_bevinding(doel["naam"], b) for b in res["bevindingen"]]
        try:
            db.execute(
                """UPDATE lichte_scans SET status=%s, run_id=%s, reden=%s, aantal=%s,
                       bevinding_sleutels=%s::jsonb, klaar_op=now() WHERE id=%s""",
                (res["status"], res["run_id"], res["reden"] or None, len(res["bevindingen"]),
                 json.dumps(sleutels), scan_id))
        except Exception as e:
            _log.warning("lichte scan #%s niet afgesloten: %s", scan_id, type(e).__name__)
        res["scan_id"] = scan_id
        _log.info("lichte scan %s/%s (%s): %s%s", soort, doel["naam"], trigger, res["status"],
                  f" (run #{res['run_id']})" if res["run_id"] else "")


# =============================================================================
# 4) Een ronde: alle (of gekozen) modules en doelen na elkaar
# =============================================================================
@contextlib.contextmanager
def _slot():
    """Eén ronde tegelijk: cyclus-slot van de scheduler (in dit proces, dus ook niet
    naast een aanvalscyclus) + bestandslot (tussen web-app en CLI)."""
    if not scheduler._cyclus_slot.acquire(blocking=False):
        raise LichteScanFout("er loopt al een cyclus of lichte-scanronde in de orchestrator")
    fh = None
    try:
        fh = open(LOCKBESTAND, "a+")
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise LichteScanFout("er loopt al een lichte-scanronde (ander proces)")
        _ruim_wezen_op()
        yield
    finally:
        if fh:
            fh.close()   # sluiten geeft het flock vrij
        scheduler._cyclus_slot.release()


def _ruim_wezen_op() -> None:
    """Security-bundel 13-12: een afgebroken lichte scan (CLI-proces gestopt met Ctrl-C of
    'docker compose exec' afgebroken) liet zijn rij op 'bezig' staan tot een herstart, en
    _ander_werk_bezig blokkeerde die module dan 2 uur. Wie het bestandslot heeft, weet
    zeker dat er geen andere lichte scan loopt: alles van ons dat nog 'bezig' staat, is
    dus een wees. Enkel rijen die door een lichte scan gestart zijn (door = *:licht);
    een run die de beheerder in de UI startte, blijft onaangeroerd. Niet-fataal."""
    try:
        db.execute("""UPDATE lichte_scans SET status = 'mislukt', klaar_op = now(),
                          reden = 'onderbroken (lichte scan afgebroken)' WHERE status = 'bezig'""")
        for tabel in ("webpentest_runs", "infra_runs"):
            db.execute(
                f"UPDATE {tabel} SET status = 'mislukt', klaar_op = now(), "   # noqa: S608 (vaste naam)
                "fout = 'onderbroken (lichte scan afgebroken)' "
                "WHERE status IN ('wachtrij', 'bezig') AND gestart_door IN (%s, %s)",
                (DOOR_AUTO, DOOR_CLI))
    except Exception as e:
        _log.warning("wezen van lichte scans opruimen mislukt: %s", type(e).__name__)


def ronde(trigger: str = "auto", *, soorten=None, doel_naam: str = "",
          alleen_achterstallig: bool = True, nu: datetime | None = None) -> list[dict]:
    """Loopt de modules af en scant elk (achterstallig) doel met het LICHTE profiel.
    trigger 'auto' = achtergrond-lus (venster + kill-switch); 'cli' = jouw commando
    (geen venster, wel kill-switch). Geeft per doel het resultaat terug."""
    if trigger not in ("auto", "cli"):
        raise LichteScanFout(f"onbekende trigger: {trigger!r}")
    gekozen = [normaliseer_soort(s) for s in (soorten or SOORTEN)]
    if trigger == "auto":
        # Autonoom enkel de modules die in LICHTE_SCANS_MODULES staan.
        gekozen = [s for s in gekozen if s in _autonome_soorten()]
    uit: list[dict] = []
    with _slot():
        for soort in gekozen:
            per_soort = []
            for doel in doelen(soort):
                if doel_naam and doel["naam"] != doel_naam:
                    continue
                if alleen_achterstallig and not achterstallig(soort, doel, nu):
                    continue
                if scheduler.killswitch_actief():
                    _log.warning("kill-switch actief -> lichte-scanronde (%s) gestopt", trigger)
                    _meld(per_soort, soort)
                    return uit
                max_sec = None
                if trigger == "auto":
                    # De aanvalscyclus krijgt zijn beurt (scheduler.licht_ruimte): stoppen
                    # als hij wacht, en geen scan die tot in zijn startvenster loopt.
                    ruimte = scheduler.licht_ruimte()
                    if not mag_nu_starten() or (
                            ruimte is not None and ruimte < config.LICHTE_SCANS_MIN_REST_MIN * 60):
                        _meld(per_soort, soort)
                        return uit
                    max_sec = rest_seconden() if ruimte is None else min(ruimte, rest_seconden())
                res = scan_doel(soort, doel, trigger=trigger, max_sec=max_sec)
                res.update(soort=soort, doel=doel["naam"], sleutel=doel["sleutel"])
                per_soort.append(res)
                uit.append(res)
                if res["status"] == "overgeslagen":
                    break   # module bezet: rest van deze module volgende keer
            _meld(per_soort, soort)
    return uit


# =============================================================================
# 5) Meldingen (centraal meldsysteem, nooit IP's)
# =============================================================================
def _vorige_sleutels(soort: str, sleutel: str, behalve_id: int) -> list[str]:
    rijen = db.query(
        """SELECT bevinding_sleutels FROM lichte_scans WHERE soort=%s AND doel_sleutel=%s
           AND status='klaar' AND id < %s ORDER BY id DESC LIMIT 1""", (soort, sleutel, behalve_id))
    return list(rijen[0]["bevinding_sleutels"] or []) if rijen else []


def _tekst_soort(soort: str):
    def maak(items: dict, nieuw: list[str], t: dict):
        n = len(items)
        # Webcheck 14-12: zinnen in de taal van de box (meldproblemen._z / _w).
        z, w = meldproblemen._z, meldproblemen._w
        titel = (z("Pentest licht ({soort}): {n} open bevinding", soort=soort, n=n) if n == 1 else
                 z("Pentest licht ({soort}): {n} open bevindingen", soort=soort, n=n))
        regels = []
        for sl, i in sorted(items.items(), key=lambda kv: -int(kv[1].get("prio") or 0)):
            merk = z("+ nieuw") if sl in nieuw else z("• open")
            pad = f" {i['pad']}" if i.get("pad") else ""
            regels.append(f"{merk} [{w(str(i.get('ernst'))).upper()}] {w(i.get('titel'))} ({i.get('doel')}{pad})")
        return titel, "\n".join(meldproblemen._knip(regels))
    return maak


def _tekst_mislukt(items: dict, nieuw: list[str], t: dict):
    n = len(items)
    z, w = meldproblemen._z, meldproblemen._w
    regels = [f"{'+' if sl in nieuw else '•'} {i.get('soort')}: {i.get('doel')} ({w(i.get('status'))})"
              for sl, i in sorted(items.items())]
    regels.append(z("Opgelost volgt vanzelf zodra deze lichte scans weer slagen."))
    titel = (z("Pentest licht: {n} scan mislukt", n=n) if n == 1 else
             z("Pentest licht: {n} scans mislukt", n=n))
    return titel, "\n".join(meldproblemen._knip(regels))


def _meld(resultaten: list[dict], soort: str) -> None:
    """Nieuwe/verdwenen bevindingen per module + mislukte scans naar het meldsysteem.
    Nooit-fataal (meldproblemen.bijwerken vangt alles zelf op)."""
    if not resultaten:
        return
    erbij, eraf = {}, []
    mislukt, weer_ok = {}, []
    for r in resultaten:
        sleutel_m = f"{soort}:{r['doel']}"
        if r["status"] == "klaar":
            weer_ok.append(sleutel_m)
            nu_sl = set()
            for b in r["bevindingen"]:
                sl = _sleutel_bevinding(r["doel"], b)
                nu_sl.add(sl)
                erbij[sl] = _item(soort, r["doel"], b)
            eraf += [s for s in _vorige_sleutels(soort, r["sleutel"], r.get("scan_id") or 0)
                     if s not in nu_sl]
        elif r["status"] in ("mislukt", "geweigerd"):
            mislukt[sleutel_m] = {"soort": soort, "doel": r["doel"], "status": r["status"],
                                  "prio": ntfy.PRIO_DEGRADED}
    if erbij or eraf:
        _probleem_bevindingen(soort, erbij, eraf)
    if mislukt or weer_ok:
        _probleem_mislukt(soort, mislukt, weer_ok)


def _pad(soort: str) -> str:
    return "/webpentest" if soort == "web" else f"/infra/{soort}"


def _probleem_bevindingen(soort: str, erbij: dict, eraf: list[str]) -> dict:
    return meldproblemen.bijwerken(
        probleem_id(soort), meldproblemen.SOORT_BEVINDINGEN, erbij=erbij, eraf=eraf,
        maak_tekst=_tekst_soort(soort),
        opgelost_tekst=(meldproblemen._z("Opgelost: lichte scan {soort}", soort=soort),
                        meldproblemen._z("Alle gemelde bevindingen van deze module zijn verdwenen.")),
        click=ntfy.link(_pad(soort)), tags=["shield"])


def _probleem_mislukt(soort: str, mislukt: dict, weer_ok: list[str]) -> dict:
    return meldproblemen.bijwerken(
        PROBLEEM_MISLUKT, meldproblemen.SOORT_RUN_MISLUKT, erbij=mislukt, eraf=weer_ok,
        maak_tekst=_tekst_mislukt,
        opgelost_tekst=(meldproblemen._z("Opgelost: lichte scans slagen weer"),
                        meldproblemen._z("Alle lichte scans zijn weer geslaagd.")),
        click=ntfy.link(_pad(soort)), tags=["warning"])


def onderhoud_probleem(p: dict, opnieuw: bool) -> dict | None:
    """Voor meldproblemen.onderhoud(): items van intussen verwijderde doelen sluiten, en
    versturen wat nog klaarstond. None = niets te doen."""
    items = p["items"] or {}
    namen: dict[str, set[str]] = {}

    def weg(i: dict) -> bool:
        soort = str(i.get("soort") or "")
        if soort not in SOORTEN:
            return False
        if soort not in namen:
            namen[soort] = {d["naam"] for d in doelen(soort)}
        return i.get("doel") not in namen[soort]
    eraf = [k for k, i in items.items() if weg(i)]
    if not eraf and not opnieuw:
        return None
    if p["probleem_id"] == PROBLEEM_MISLUKT:
        soort = next((str(i["soort"]) for i in items.values() if i.get("soort") in SOORTEN), "web")
        return _probleem_mislukt(soort, {}, eraf)
    soort = p["probleem_id"].removeprefix(probleem_id(""))
    return _probleem_bevindingen(soort, {}, eraf) if soort in SOORTEN else None


# =============================================================================
# 6) Status voor de UI en de CLI
# =============================================================================
def status(nu: datetime | None = None) -> list[dict]:
    """Per module: aantal doelen, hoeveel achterstallig, de laatste lichte scans."""
    uit = []
    for soort in SOORTEN:
        try:
            ds = doelen(soort)
            n_achter = sum(1 for d in ds if achterstallig(soort, d, nu))
            laatste = db.query(
                # reden mee (webcheck 13-12 punt 8): "ssh-hosts: mislukt" stond in de UI
                # zonder oorzaak; die zat enkel in de DB. Nu zichtbaar op /infra.
                """SELECT id, doel_naam, trigger, status, run_id, aantal, gestart_op, klaar_op, reden
                   FROM lichte_scans WHERE soort = %s ORDER BY id DESC LIMIT 3""", (soort,))
        except Exception as e:   # UI mag niet breken op een ontbrekende tabel (voor schema.sql)
            _log.warning("status lichte scans %s: %s", soort, type(e).__name__)
            ds, n_achter, laatste = [], 0, []
        uit.append({"soort": soort, "doelen": len(ds), "achterstallig": n_achter,
                    "autonoom": soort in {ALIASSEN.get(s, s) for s in config.LICHTE_SCANS_MODULES},
                    "laatste": laatste})
    return uit


def instellingen() -> dict:
    return {"aan": config.LICHTE_SCANS_ENABLED, "interval_uur": config.LICHTE_SCANS_INTERVAL_UUR,
            "vensters": [f":{b:02d}-:{e % 60:02d}" for b, e in vensters()],
            "draait": bool(_thread and _thread.is_alive())}


# =============================================================================
# 7) Achtergrond-lus
# =============================================================================
_thread: threading.Thread | None = None
_stop = threading.Event()


def _loop() -> None:
    while not _stop.is_set():
        try:
            if (not scheduler.killswitch_actief() and mag_nu_starten()
                    and scheduler.licht_ruimte() != 0):   # 0 = de cyclus is eerst
                ronde("auto")
        except LichteScanFout as e:
            _log.info("lichte-scanronde niet gestart: %s", e)   # bv. aanvalscyclus bezig
        except Exception as e:
            _log.error("lichte-scanlus ving een fout op: %s", type(e).__name__)
        _stop.wait(config.SCHEDULER_POLL_SECONDS)


def start() -> None:
    """Start de lus als LICHTE_SCANS_ENABLED aanstaat (los van SCHEDULER_ENABLED: dat is
    de aanvalscyclus; lichte scans zijn enkel lezen)."""
    global _thread
    if not config.LICHTE_SCANS_ENABLED or (_thread and _thread.is_alive()):
        return
    _stop.clear()
    _thread = threading.Thread(target=_loop, name="lichte-scans", daemon=True)
    _thread.start()
    _log.info("automatic light scans on (windows %s, every %s h, modules %s)",
              config.LICHTE_SCANS_VENSTERS, config.LICHTE_SCANS_INTERVAL_UUR,
              ",".join(config.LICHTE_SCANS_MODULES))


def stop() -> None:
    _stop.set()
