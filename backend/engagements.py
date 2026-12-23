# =============================================================================
# backend/engagements.py  -  Opdrachten (engagements): scope per opdracht
# =============================================================================
# WAT:   Eén opdracht = één afgebakende pentest-afspraak: eigen scope (subnetten +
#        uitsluitingen), regels (max. destructiviteit, autonoom ja/nee, vrije
#        tekst), tijdvenster (begin/einde + optioneel dagvenster), contactpersoon
#        en toestemmingsdocument. Er is hooguit ÉÉN actieve opdracht tegelijk.
#        De scope-poort (runner) en de scheduler gebruiken de actieve opdracht.
# WAAROM: om met echte klantopdrachten te werken moet elke aanval herleidbaar zijn
#        tot een getekende afspraak, en mag hij nooit buiten de afgesproken scope
#        of het afgesproken venster vallen. De homelab wordt zelf één opdracht.
#
# VEILIG (alleen BEPERKEN, nooit verruimen):
#   - De opdracht-poort komt BOVENOP de bestaande remmen (globale scope uit
#     config.env, nooit-aanraken-lijst, in_scope, doeltype, pentest_allowed,
#     snapshot, VLAN-250 voor autonoom, :45-:00-venster). Niets daarvan vervalt.
#   - Fail-safe: geen actieve opdracht = de runner weigert ELKE run (ook read-only)
#     en de scheduler start geen cyclus.
#   - Een opdracht kan alleen subnetten bevatten die binnen SCOPE_ALLOWED_SUBNETS
#     vallen; verruimen kan dus enkel via een bewuste config-wijziging.
#   - Wijzigen kan alleen als de opdracht NIET actief is (eerst stopzetten), zodat
#     de scope nooit 'onder een lopende aanval' verandert. Elke actie wordt gelogd
#     in engagement_events.
# =============================================================================
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
from datetime import datetime, time, timedelta, timezone

from . import db, tijdzone
from .config import config
from .logging_setup import log
from .scope import ScopeError

_log = log("opdrachten")

_TZ = tijdzone.ZONE      # ingestelde tijdzone (TIMEZONE)

# Volgorde van destructiviteit (gelijk aan de enum-volgorde in schema.sql).
DESTRUCTIVITEIT = ["read-only", "intrusive", "exploit"]

# Toegestane extensies voor het toestemmingsdocument. WAAROM een whitelist: het
# bestand wordt enkel bewaard en terug aangeboden; we willen geen uitvoerbare
# bestanden of HTML (XSS bij openen) op de box.
TOEGESTANE_EXT = {".pdf", ".png", ".jpg", ".jpeg", ".txt", ".docx", ".eml", ".msg"}
MAX_DOC_BYTES = 20 * 1024 * 1024  # 20 MB is ruim genoeg voor een getekende PDF

# De INHOUD moet bij de extensie passen. WAT: per binair formaat de
# vaste beginbytes ("magic"); tekstformaten (.txt/.eml) mogen geen NUL-bytes
# bevatten. WAAROM: de extensie alleen zegt niets; een hernoemde .exe of HTML als
# ".pdf" kwam er tot nu toe door. Het document is juridisch bewijs, dus liever een
# duidelijke weigering bij uploaden dan later een onleesbaar bestand in het archief.
_MAGIC = {
    ".pdf": (b"%PDF-",),
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".docx": (b"PK\x03\x04",),                          # Office Open XML = zip
    ".msg": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",),  # Outlook = OLE2-container
}
_TEKST_EXT = {".txt", ".eml"}


def inhoud_past(ext: str, inhoud: bytes) -> bool:
    """Past de inhoud bij de extensie? Binair: begint met de juiste magic. Tekst:
    geen NUL-byte in de eerste 64 KB (UTF-8, Latin-1 en gewone mail kunnen allemaal)."""
    if ext in _TEKST_EXT:
        return b"\x00" not in inhoud[:65536]
    return any(inhoud.startswith(m) for m in _MAGIC.get(ext, ()))


# -----------------------------------------------------------------------------
# Lezen
# -----------------------------------------------------------------------------
def actief() -> dict | None:
    """De actieve opdracht, of None. Nooit-fataal: bestaat de tabel nog niet
    (schema.sql nog niet herladen), dan None — en dus fail-safe: niets draait."""
    try:
        rij = db.query("SELECT * FROM engagements WHERE actief = TRUE LIMIT 1")
    except Exception as e:
        _log.warning("actieve opdracht niet leesbaar (fail-safe: geen): %s", e)
        return None
    return rij[0] if rij else None


def alle() -> list[dict]:
    return db.query(
        """SELECT e.*,
                  (SELECT COUNT(*) FROM targets t WHERE t.engagement_id = e.id) AS n_doelen,
                  (SELECT COUNT(*) FROM findings f WHERE f.engagement_id = e.id) AS n_findings
           FROM engagements e ORDER BY e.actief DESC, e.updated_at DESC""")


def get(eid: int) -> dict | None:
    rij = db.query("SELECT * FROM engagements WHERE id = %s", (eid,))
    return rij[0] if rij else None


def events(eid: int | None = None, limiet: int = 50) -> list[dict]:
    if eid is None:
        return db.query(
            """SELECT ev.*, e.naam FROM engagement_events ev
               LEFT JOIN engagements e ON e.id = ev.engagement_id
               ORDER BY ev.created_at DESC LIMIT %s""", (limiet,))
    return db.query(
        """SELECT ev.*, e.naam FROM engagement_events ev
           LEFT JOIN engagements e ON e.id = ev.engagement_id
           WHERE ev.engagement_id = %s ORDER BY ev.created_at DESC LIMIT %s""",
        (eid, limiet))


def _event(eid: int | None, actie: str, details: str = "", door: str = "ui") -> None:
    """Audit-regel. WAAROM: elke wijziging aan scope/toestemming moet achteraf
    aantoonbaar zijn (wie, wanneer, wat)."""
    db.execute(
        "INSERT INTO engagement_events (engagement_id, actie, details, door) VALUES (%s,%s,%s,%s)",
        (eid, actie, details[:2000], door),
    )


def _met_event(sql: str, params: tuple, actie: str, details: str = "", door: str = "ui") -> dict | None:
    """Een wijziging en haar audit-regel in één opdracht: samen of geen van beide. 'sql' is
    een INSERT/UPDATE die RETURNING ... AS eid geeft. Niets gewijzigd = geen audit-regel en
    None; anders {id: nummer van de opdracht}."""
    return db.execute(
        f"WITH w AS ({sql}) INSERT INTO engagement_events (engagement_id, actie, details, door) "   # noqa: S608 (vaste SQL)
        "SELECT eid, %s, %s, %s FROM w RETURNING engagement_id AS id",
        (*params, actie, details[:2000], door))


# -----------------------------------------------------------------------------
# Poort-logica (puur, zonder DB, zodat ze los te testen is)
# -----------------------------------------------------------------------------
def _in_netten(ip, netten) -> str | None:
    """Geeft het eerste net terug waar ip in valt, of None. Foute regels slaan we
    over (een typfout mag de check niet laten crashen; fail-safe = niet-in-scope)."""
    for net in netten or []:
        try:
            if ip in ipaddress.ip_network(str(net).strip(), strict=False):
                return str(net)
        except ValueError:
            continue
    return None


def toestemming_ok(e: dict) -> bool:
    """Is er geldige toestemming? Een geüpload document (met hash), óf — enkel voor
    een eigen omgeving (homelab) — een geschreven bevestiging in toestemming_notitie."""
    if e.get("toestemming_sha256") and e.get("toestemming_bestand"):
        return True
    return bool(e.get("eigen_omgeving")) and bool((e.get("toestemming_notitie") or "").strip())


def in_dagvenster(e: dict, nu: datetime) -> bool:
    """Valt 'nu' binnen het dagvenster (in de ingestelde tijdzone)? Geen dagvenster = altijd.
    Ondersteunt vensters over middernacht (bv. 22:00-06:00). Begin = einde = leeg
    venster = nooit (fail-closed; opslaan weigert dat sinds P6)."""
    start, eind = e.get("dag_start"), e.get("dag_eind")
    if not start or not eind:
        return True
    t = nu.astimezone(_TZ).time()
    if start <= eind:
        return start <= t < eind
    return t >= start or t < eind


def waarom_niet(e: dict | None, target: dict, destructiveness: str,
                nu: datetime | None = None) -> str | None:
    """Kern van de opdracht-poort. Geeft de weigerreden terug, of None als deze run
    binnen de actieve opdracht mag. Volgorde = van grof naar fijn, zodat de reden
    zo leesbaar mogelijk is. Beslist enkel over BEPERKEN; de globale poorten in
    scope.py/runner.py draaien hoe dan ook ook."""
    nu = nu or datetime.now(timezone.utc)
    if not e:
        return "geen actieve opdracht — zonder opdracht draait er niets"
    naam = e.get("naam")
    if not toestemming_ok(e):
        return f"opdracht '{naam}' heeft geen toestemmingsdocument"
    if e.get("venster_start") and nu < e["venster_start"]:
        return f"opdracht '{naam}' is nog niet begonnen (start {e['venster_start']:%Y-%m-%d %H:%M} UTC)"
    if e.get("venster_eind") and nu >= e["venster_eind"]:
        return f"opdracht '{naam}' is verlopen (einde {e['venster_eind']:%Y-%m-%d %H:%M} UTC)"
    if not in_dagvenster(e, nu):
        return (f"buiten het dagvenster van opdracht '{naam}' "
                f"({e['dag_start']:%H:%M}-{e['dag_eind']:%H:%M}, tijdzone {tijdzone.naam()})")
    # Het doel moet bij DEZE opdracht horen. WAAROM naast de subnet-check: privé-
    # ranges overlappen tussen klanten; een doel van een vorige opdracht mag niet
    # mee 'omdat het IP toevallig past'.
    if target.get("engagement_id") != e.get("id"):
        return f"doel hoort niet bij de actieve opdracht '{naam}'"
    try:
        ip = ipaddress.ip_address(str(target.get("ip")))
    except ValueError:
        return f"ongeldig IP {target.get('ip')!r}"
    uitgesloten = _in_netten(ip, e.get("scope_uitsluiten"))
    if uitgesloten:
        return f"{ip} is uitgesloten in opdracht '{naam}' ({uitgesloten})"
    if not _in_netten(ip, e.get("scope_subnets")):
        return f"{ip} valt buiten de scope van opdracht '{naam}'"
    maxd = e.get("max_destructiveness") or "read-only"
    if DESTRUCTIVITEIT.index(destructiveness) > DESTRUCTIVITEIT.index(maxd):
        return f"opdracht '{naam}' staat maximaal '{maxd}' toe, deze aanval is '{destructiveness}'"
    return None


def nu_open(e: dict | None, nu: datetime | None = None) -> dict:
    """Mag er NU iets draaien binnen deze opdracht, los van het doel?
    Geeft {open: bool, reden: str|None, opent_om: datetime|None}. 'opent_om' is
    het eerstvolgende moment (UTC) waarop tijd- en dagvenster samen open zijn, of
    None als dat nooit meer gebeurt (verlopen) of niet van de tijd afhangt (geen
    toestemming). WAAROM apart van waarom_niet(): dit is enkel voor weergave op
    /opdrachten en neemt geen doel mee; de poort zelf blijft waarom_niet()."""
    nu = nu or datetime.now(timezone.utc)
    if not e:
        return {"open": False, "reden": "geen actieve opdracht", "opent_om": None}
    if not toestemming_ok(e):
        return {"open": False, "reden": "geen toestemmingsdocument", "opent_om": None}
    eind = e.get("venster_eind")
    if eind and nu >= eind:
        return {"open": False, "reden": "tijdvenster is voorbij", "opent_om": None}
    # P6: een leeg dagvenster (begin = einde, van vóór de controle in opslaan) gaat
    # nooit open. Zeg dat, i.p.v. een "opent om" dat nooit komt.
    if e.get("dag_start") and e.get("dag_start") == e.get("dag_eind"):
        return {"open": False, "reden": "dagvenster is leeg (begin = einde)", "opent_om": None}
    start = e.get("venster_start")
    kandidaat = max(nu, start) if start else nu
    # Eerstvolgend moment binnen het dagvenster vanaf 'kandidaat' (in de ingestelde tijdzone).
    if not in_dagvenster(e, kandidaat):
        lokaal = kandidaat.astimezone(_TZ)
        opening = datetime.combine(lokaal.date(), e["dag_start"], tzinfo=_TZ)
        if opening <= lokaal:
            opening = datetime.combine(lokaal.date() + timedelta(days=1), e["dag_start"], tzinfo=_TZ)
        kandidaat = opening.astimezone(timezone.utc)
    if eind and kandidaat >= eind:
        return {"open": False, "reden": "het dagvenster gaat niet meer open vóór het einde",
                "opent_om": None}
    if kandidaat <= nu:
        return {"open": True, "reden": None, "opent_om": None}
    reden = ("tijdvenster is nog niet begonnen" if start and nu < start
             else "buiten het dagvenster")
    return {"open": False, "reden": reden, "opent_om": kandidaat}


def check_run(target: dict, destructiveness: str) -> dict:
    """Harde poort voor de runner: geeft de actieve opdracht terug of werpt
    ScopeError (de runner legt de run dan als 'geblokkeerd' vast)."""
    e = actief()
    reden = waarom_niet(e, target, destructiveness)
    if reden:
        raise ScopeError(reden)
    return e


# -----------------------------------------------------------------------------
# Schrijven (UI)
# -----------------------------------------------------------------------------
def _netten_uit_tekst(tekst: str) -> list[str]:
    """Splitst invoer (komma, spatie of nieuwe regel) en normaliseert elk net."""
    netten = []
    for deel in re.split(r"[\s,;]+", tekst or ""):
        if not deel:
            continue
        try:
            netten.append(str(ipaddress.ip_network(deel, strict=False)))
        except ValueError:
            raise ValueError(f"'{deel}' is geen geldig IP of subnet")
    return netten


def valideer_scope(netten: list[str]) -> None:
    """Elk opdracht-subnet moet volledig binnen een globaal toegestaan subnet
    (SCOPE_ALLOWED_SUBNETS) vallen. WAAROM: een opdracht mag nooit verruimen; wil
    je een nieuw bereik aanvallen, dan is dat een bewuste config-wijziging op de box."""
    globaal = []
    for g in config.SCOPE_ALLOWED_SUBNETS:
        try:
            globaal.append(ipaddress.ip_network(g, strict=False))
        except ValueError:
            continue
    for n in netten:
        net = ipaddress.ip_network(n, strict=False)
        if not any(net.version == g.version and net.subnet_of(g) for g in globaal):
            raise ValueError(f"{n} valt buiten de globale scope (SCOPE_ALLOWED_SUBNETS); "
                             "een opdracht kan de scope alleen beperken")


def _tijd(waarde: str) -> time | None:
    waarde = (waarde or "").strip()
    if not waarde:
        return None
    t = time.fromisoformat(waarde)
    # P6: het dagvenster geldt altijd in de ingestelde tijdzone. WAAROM: '08:00+05:00' werd stil
    # opgeslagen als 08:00 (de kolom is TIME zonder zone): je dacht 04:00 Brussel en
    # kreeg 08:00. Liever een duidelijke weigering.
    if t.tzinfo is not None:
        raise ValueError("geef het dagvenster zonder tijdzone (het geldt altijd in de tijdzone van de app)")
    return t


def _datumtijd(waarde: str) -> datetime | None:
    """'2026-12-01T09:00' uit een datetime-local-veld = tijd in de ingestelde tijdzone."""
    waarde = (waarde or "").strip()
    if not waarde:
        return None
    dt = datetime.fromisoformat(waarde)
    return dt.replace(tzinfo=_TZ) if dt.tzinfo is None else dt


def opslaan(velden: dict, eid: int | None = None, door: str = "ui") -> int:
    """Nieuwe opdracht aanmaken of een bestaande (niet-actieve) wijzigen. Werpt
    ValueError met een leesbare reden bij foute invoer."""
    naam = (velden.get("naam") or "").strip()
    if not naam:
        raise ValueError("naam is verplicht")
    # N6: de naam komt in rapporten, bestandsnamen en de UI; 200 tekens is ruim.
    if len(naam) > 200:
        raise ValueError("naam is te lang (max. 200 tekens)")
    subnets = _netten_uit_tekst(velden.get("scope_subnets", ""))
    uitsluiten = _netten_uit_tekst(velden.get("scope_uitsluiten", ""))
    valideer_scope(subnets)
    maxd = velden.get("max_destructiveness") or "read-only"
    if maxd not in DESTRUCTIVITEIT:
        raise ValueError(f"onbekende destructiviteit {maxd!r}")
    vs, ve = _datumtijd(velden.get("venster_start", "")), _datumtijd(velden.get("venster_eind", ""))
    if vs and ve and ve <= vs:
        raise ValueError("einde van het tijdvenster ligt vóór het begin")
    ds, de = _tijd(velden.get("dag_start", "")), _tijd(velden.get("dag_eind", ""))
    if bool(ds) != bool(de):
        raise ValueError("vul het dagvenster volledig in (begin én einde) of laat het leeg")
    # P6: begin = einde is een leeg venster: de poort weigert dan elke run en
    # /opdrachten beloofde een opening die nooit kwam. Wie geen grens wil, laat het leeg.
    if ds and ds == de:
        raise ValueError("begin en einde van het dagvenster zijn gelijk; laat het leeg voor de hele dag")

    params = (naam, (velden.get("klant") or "").strip() or None, subnets, uitsluiten, maxd,
              bool(velden.get("autonoom_toegestaan")), (velden.get("regels") or "").strip() or None,
              vs, ve, ds, de,
              (velden.get("contact_naam") or "").strip() or None,
              (velden.get("contact_email") or "").strip() or None,
              (velden.get("contact_telefoon") or "").strip() or None,
              bool(velden.get("eigen_omgeving")),
              (velden.get("toestemming_notitie") or "").strip() or None)
    samenvatting = (f"scope={','.join(subnets) or '-'} uitsluiten={','.join(uitsluiten) or '-'} "
                    f"max={maxd} autonoom={bool(velden.get('autonoom_toegestaan'))} "
                    f"venster={vs or '-'}..{ve or '-'} dag={ds or '-'}-{de or '-'}")
    if eid is None:
        return _met_event(
            """INSERT INTO engagements (naam, klant, scope_subnets, scope_uitsluiten,
                   max_destructiveness, autonoom_toegestaan, regels, venster_start,
                   venster_eind, dag_start, dag_eind, contact_naam, contact_email,
                   contact_telefoon, eigen_omgeving, toestemming_notitie)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id AS eid""",
            params, "aangemaakt", samenvatting, door)["id"]
    huidig = get(eid)
    if not huidig:
        raise ValueError("onbekende opdracht")
    if huidig["actief"]:
        raise ValueError("een actieve opdracht kan je niet wijzigen — zet ze eerst stop")
    if not _met_event(
        """UPDATE engagements SET naam=%s, klant=%s, scope_subnets=%s, scope_uitsluiten=%s,
               max_destructiveness=%s, autonoom_toegestaan=%s, regels=%s, venster_start=%s,
               venster_eind=%s, dag_start=%s, dag_eind=%s, contact_naam=%s, contact_email=%s,
               contact_telefoon=%s, eigen_omgeving=%s, toestemming_notitie=%s, updated_at=now()
           WHERE id = %s AND NOT actief RETURNING id AS eid""",
            params + (eid,), "gewijzigd", samenvatting, door):
        raise ValueError("een actieve opdracht kan je niet wijzigen — zet ze eerst stop")
    return eid


def waarom_niet_activeerbaar(e: dict) -> str | None:
    """Voorwaarden om een opdracht actief te zetten (fail-safe: liever weigeren)."""
    if not e.get("scope_subnets"):
        return "geen scope ingevuld"
    if not toestemming_ok(e):
        return ("geen toestemmingsdocument geüpload" if e.get("eigen_omgeving")
                else "geen toestemmingsdocument geüpload (vereist voor een klantopdracht)")
    if not e.get("eigen_omgeving") and not (e.get("contact_naam") or "").strip():
        return "geen contactpersoon ingevuld"
    if e.get("venster_eind") and datetime.now(timezone.utc) >= e["venster_eind"]:
        return "het tijdvenster is al voorbij"
    try:
        valideer_scope(list(e.get("scope_subnets") or []))
    except ValueError as fout:
        return str(fout)
    return None


def activeer(eid: int, door: str = "ui") -> None:
    """Zet deze opdracht actief en alle andere uit, in één transactie. WAAROM één
    transactie: er mag nooit een moment zijn met twee actieve opdrachten (de
    partiële unieke index bewaakt dat ook in de DB)."""
    e = get(eid)
    if not e:
        raise ValueError("onbekende opdracht")
    reden = waarom_niet_activeerbaar(e)
    if reden:
        raise ValueError(f"kan '{e['naam']}' niet activeren: {reden}")
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT id, naam FROM engagements WHERE actief = TRUE AND id <> %s", (eid,))
        vorige = cur.fetchall()
        cur.execute("UPDATE engagements SET actief = FALSE, updated_at = now() WHERE actief = TRUE AND id <> %s", (eid,))
        cur.execute("UPDATE engagements SET actief = TRUE, updated_at = now() WHERE id = %s", (eid,))
        for v in vorige:
            cur.execute("INSERT INTO engagement_events (engagement_id, actie, details, door) VALUES (%s,'gestopt',%s,%s)",
                        (v["id"], f"automatisch gestopt: '{e['naam']}' geactiveerd", door))
        cur.execute("INSERT INTO engagement_events (engagement_id, actie, details, door) VALUES (%s,'geactiveerd','',%s)",
                    (eid, door))
        conn.commit()
    _log.warning("opdracht '%s' (#%s) geactiveerd door %s", e["naam"], eid, door)


def stop(eid: int, door: str = "ui") -> None:
    """Zet de opdracht uit. Daarna draait er niets meer tot een opdracht actief is."""
    # N6: een onbekend nummer gaf een 500 (het event schendt de foreign key) en
    # logde "opdracht #N gestopt" voor iets dat niet bestaat.
    if not get(eid):
        raise ValueError("onbekende opdracht")
    _met_event("UPDATE engagements SET actief = FALSE, updated_at = now() WHERE id = %s RETURNING id AS eid",
               (eid,), "gestopt", "", door)
    _log.warning("opdracht #%s gestopt door %s", eid, door)


def koppel_doel(target_id: int, eid: int | None, door: str = "ui") -> None:
    """Een doel aan een opdracht hangen (of loskoppelen met None)."""
    if eid is not None and not get(eid):
        raise ValueError("onbekende opdracht")
    # N6: een onbekend doel gaf "Doel gekoppeld" en een event, terwijl er niets
    # veranderde. RETURNING toont of er echt een rij was.
    if not _met_event("UPDATE targets SET engagement_id = %s WHERE id = %s RETURNING engagement_id AS eid",
                      (eid, target_id), "doel-gekoppeld" if eid else "doel-losgekoppeld",
                      f"target {target_id}", door):
        raise ValueError("onbekend doel")


def _opslagmap(eid: int) -> str:
    return os.path.join(config.RESULTS_DIR, "opdrachten", str(int(eid)))


def beveilig_opslag() -> dict:
    """Zet bij het opstarten alles onder RESULTS_DIR/opdrachten/ op map
    700 en bestand 600 (toestemmingsdocumenten en huisstijl-logo's). WAAROM: sinds
    F6 (#97) schrijven we zo, maar bestanden van daarvoor hielden hun oude rechten
    en vroegen een handmatige chmod op de box. Idempotent en niet-fataal; volgt geen
    symlinks (een symlink naar elders mag nooit van rechten veranderen).
    Geeft {mappen, bestanden} terug: hoeveel er werkelijk aangepast zijn."""
    uit = {"mappen": 0, "bestanden": 0}
    basis = os.path.join(config.RESULTS_DIR, "opdrachten")
    if not os.path.isdir(basis) or os.path.islink(basis):
        return uit

    def zet(pad: str, mode: int, soort: str) -> None:
        try:
            st = os.lstat(pad)
            if (st.st_mode & 0o777) != mode:
                os.chmod(pad, mode)
                uit[soort] += 1
        except OSError as e:
            _log.warning("rechten van %s niet aangepast: %s", pad, e)

    zet(basis, 0o700, "mappen")
    for map_, submappen, bestanden in os.walk(basis, followlinks=False):
        for d in submappen:
            p = os.path.join(map_, d)
            if not os.path.islink(p):
                zet(p, 0o700, "mappen")
        for f in bestanden:
            p = os.path.join(map_, f)
            if not os.path.islink(p):
                zet(p, 0o600, "bestanden")
    if uit["mappen"] or uit["bestanden"]:
        _log.warning("engagement storage closed off: %s folder(s) -> 700, %s file(s) -> 600",
                     uit["mappen"], uit["bestanden"])
    return uit


def veilige_bestandsnaam(naam: str | None, standaard: str = "toestemming") -> str:
    """Originele bestandsnaam zonder pad en met enkel veilige tekens.
    WAT:   alles na de laatste '/' of '\\', andere tekens dan letters, cijfers, spatie,
           '.', '-' en '_' worden '_', geen punt vooraan, max 200 tekens.
    WAAROM: de naam komt van de browser van wie uploadt. os.path.basename op Linux
           laat 'x\\..\\..\\y.pdf' staan; in het opdracht-archief (zip) werd dat een
           pad dat bij uitpakken op Windows buiten de map kan schrijven (zip-slip)."""
    naam = re.split(r"[/\\]", naam or "")[-1]
    naam = re.sub(r"[^A-Za-z0-9._ -]", "_", naam).strip().lstrip(".")[:200].strip()
    return naam or standaard


def bewaar_toestemming(eid: int, bestandsnaam: str, inhoud: bytes, door: str = "ui") -> str:
    """Bewaart het toestemmingsdocument onder RESULTS_DIR/opdrachten/<id>/ en legt
    naam + SHA-256 vast. WAAROM de hash: zo kan je later aantonen dat het document
    waarop de aanval steunde niet achteraf vervangen is. Geeft de hash terug."""
    e = get(eid)
    if not e:
        raise ValueError("onbekende opdracht")
    if e["actief"]:
        raise ValueError("zet de opdracht eerst stop om het document te vervangen")
    ext = os.path.splitext(bestandsnaam or "")[1].lower()
    if ext not in TOEGESTANE_EXT:
        raise ValueError(f"bestandstype {ext or '(geen)'} niet toegestaan "
                         f"({', '.join(sorted(TOEGESTANE_EXT))})")
    if not inhoud:
        raise ValueError("leeg bestand")
    if len(inhoud) > MAX_DOC_BYTES:
        raise ValueError("bestand is groter dan 20 MB")
    if not inhoud_past(ext, inhoud):
        raise ValueError(f"de inhoud is geen geldig {ext}-bestand (hernoemd of beschadigd?)")
    sha = hashlib.sha256(inhoud).hexdigest()
    map_ = _opslagmap(eid)
    # F6: map 700 en bestand 600. WAAROM: een getekend toestemmingsdocument bevat
    # namen, handtekeningen en scope van een klant; enkel de orchestrator hoeft het
    # te lezen. O_CREAT met mode zet de rechten vanaf de eerste byte (geen venster
    # waarin het bestand even leesbaar is), en chmod daarna dekt een bestaand
    # bestand (zelfde hash opnieuw geüpload) en een umask die strenger/losser is.
    os.makedirs(map_, mode=0o700, exist_ok=True)
    os.chmod(map_, 0o700)
    # Bestandsnaam op de schijf = hash + extensie: geen padtrucs met de originele naam.
    pad = os.path.join(map_, f"toestemming-{sha[:16]}{ext}")
    fd = os.open(pad, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(inhoud)
    os.chmod(pad, 0o600)
    db.execute(
        """UPDATE engagements SET toestemming_bestand=%s, toestemming_naam=%s,
               toestemming_sha256=%s, toestemming_geupload_op=now(), updated_at=now()
           WHERE id = %s""",
        (pad, veilige_bestandsnaam(bestandsnaam), sha, eid))
    _event(eid, "toestemming-geupload", f"{veilige_bestandsnaam(bestandsnaam)} sha256={sha}", door)
    return sha


# -----------------------------------------------------------------------------
# Migratie: de homelab wordt één opdracht
# -----------------------------------------------------------------------------
# Een verse installatie krijgt een neutrale voorbeeldopdracht (Engels, zoals de rest van
# wat een nieuwe gebruiker als eerste ziet). Bestaande installaties houden 'Homelab'.
VOORBEELD_NAAM = "Example engagement"
VOORBEELD_REGELS = ("Example rules: read-only scans of my own systems. Nothing that changes, slows down or "
                    "stops a service. Addresses in SCOPE_NEVER_TOUCH stay off limits.")


def _voorbeeld_scope_bijwerken(subnets: list[str]) -> None:
    """De voorbeeldopdracht volgt de scope uit de instellingen zolang niemand ze aanraakte.
    WAAROM: bij de eerste start is de scope vaak nog leeg; wie die daarna invult, zou
    anders een voorbeeld zonder scope overhouden. Na één wijziging of activering blijft
    de app ervan af."""
    db.execute(
        """UPDATE engagements e SET scope_subnets = %s, updated_at = now()
           WHERE naam = %s AND NOT actief AND scope_subnets <> %s::text[]
             AND NOT EXISTS (SELECT 1 FROM engagement_events ev
                             WHERE ev.engagement_id = e.id AND ev.actie <> 'migratie')""",
        (subnets, VOORBEELD_NAAM, subnets))


def migreer_homelab() -> None:
    """Eenmalig (idempotent): maakt opdracht 'Homelab' (of, bij een verse installatie
    zonder runs, een neutrale voorbeeldopdracht) aan uit de huidige config
    (SCOPE_ALLOWED_SUBNETS + SCOPE_CONFIRMED_BY), zet ze actief, en hangt alle
    bestaande doelen, runs en bevindingen eraan. WAAROM actief: zo blijft het
    gedrag na de uitrol exact zoals ervoor (zelfde scope, alle bestaande remmen),
    in plaats van dat de homelab plots stilvalt. De homelab-opdracht staat
    'exploit' toe omdat dat vandaag al kon op wegwerp-klonen; de doeltype-,
    toestemming-, snapshot- en VLAN-250-poorten blijven daar gewoon bovenop.
    Draait maar één keer: een 'migratie'-event in engagement_events markeert dat,
    zodat een later bewust verwijderde/gestopte homelab niet vanzelf terugkomt."""
    subnets = []
    for s in config.SCOPE_ALLOWED_SUBNETS:
        try:
            subnets.append(str(ipaddress.ip_network(s, strict=False)))
        except ValueError:
            continue
    try:
        if db.query("SELECT 1 FROM engagement_events WHERE actie = 'migratie' LIMIT 1"):
            _voorbeeld_scope_bijwerken(subnets)
            return
    except Exception as e:
        _log.warning("opdrachten-migratie overgeslagen (schema.sql nog niet herladen?): %s", e)
        return
    # PT-09 (security review 21-12): nooit een naam invullen die de installateur niet
    # zelf gaf, en een NIEUWE installatie (nog geen enkele echte run) krijgt de
    # opdracht enkel als ontwerp: de beheerder activeert ze zelf na het nakijken van
    # scope en toestemming. Bestaande installaties met runs blijven werken zoals ervoor.
    bevestigd = config.SCOPE_CONFIRMED_BY or "(niet ingevuld: SCOPE_CONFIRMED_BY)"
    with db.connect() as conn, conn.cursor() as cur:
        # Bestaat er (handmatig) al een actieve opdracht, dan zetten we de homelab
        # niet actief: nooit stilletjes een andere opdracht overrulen.
        cur.execute("SELECT id FROM engagements WHERE actief = TRUE")
        al_actief = cur.fetchone() is not None
        cur.execute("SELECT 1 FROM attack_runs WHERE status <> 'geblokkeerd' LIMIT 1")
        heeft_runs = cur.fetchone() is not None
        if not heeft_runs or not config.SCOPE_CONFIRMED_BY or not subnets:
            al_actief = True   # = niet automatisch activeren
        if heeft_runs:
            naam, klant, maxdes, autonoom = "Homelab", "eigen", "exploit", True
            regels = ("Bestaande homelab-regels: productie = enkel scans; destructief enkel op "
                      "wegwerp-klonen met pentest_allowed + snapshot; autonoom destructief enkel "
                      "in VLAN 250 en alleen in het :45-:00-venster. Nooit-aanraken-lijst blijft gelden.")
            notitie = f"Eigen homelab, scope bevestigd door {bevestigd} (SCOPE_CONFIRMED_BY)."
        else:
            naam, klant, maxdes, autonoom = VOORBEELD_NAAM, "My own environment", "read-only", False
            regels = VOORBEELD_REGELS
            notitie = ("My own systems" + (f", scope confirmed by {config.SCOPE_CONFIRMED_BY}."
                                           if config.SCOPE_CONFIRMED_BY else
                                           ". Check the scope before you activate this example."))
        cur.execute(
            """INSERT INTO engagements (naam, klant, scope_subnets, scope_uitsluiten,
                   max_destructiveness, autonoom_toegestaan, regels, eigen_omgeving,
                   toestemming_notitie, contact_naam, actief)
               VALUES (%s, %s, %s, '{}', %s, %s, %s, TRUE, %s, %s, %s)
               ON CONFLICT (naam) DO NOTHING RETURNING id""",
            (naam, klant, subnets, maxdes, autonoom, regels, notitie,
             config.SCOPE_CONFIRMED_BY or None, not al_actief))
        rij = cur.fetchone()
        if rij is None:
            cur.execute("SELECT id FROM engagements WHERE naam = %s", (naam,))
            rij = cur.fetchone()
        hid = rij["id"]
        # Bestaande data aan de homelab hangen (alleen wat nog nergens bij hoort).
        cur.execute("UPDATE targets SET engagement_id = %s WHERE engagement_id IS NULL", (hid,))
        n_t = cur.rowcount
        # Runs in een savepoint: de bestaande snapshot-trigger controleert óók bij
        # een UPDATE; een oude destructieve run op een doel dat intussen 'productie'
        # is, zou de hele migratie laten falen. Lukt het niet, dan blijven die runs
        # zonder opdracht (= 'van vóór de opdrachten') en gaat de rest gewoon door.
        try:
            with conn.transaction():
                cur.execute("UPDATE attack_runs SET engagement_id = %s WHERE engagement_id IS NULL", (hid,))
                n_r = cur.rowcount
        except Exception as fout:
            _log.warning("runs niet aan de homelab gekoppeld (trigger weigerde): %s", fout)
            n_r = 0
        cur.execute("UPDATE findings SET engagement_id = %s WHERE engagement_id IS NULL", (hid,))
        n_f = cur.rowcount
        if naam == VOORBEELD_NAAM:
            details = f"Example engagement created from the settings; {n_t} targets linked"
        else:
            details = (f"opdracht '{naam}' aangemaakt uit config; {n_t} doelen, {n_r} runs, "
                       f"{n_f} bevindingen gekoppeld; actief={not al_actief}")
        cur.execute(
            "INSERT INTO engagement_events (engagement_id, actie, details, door) VALUES (%s,'migratie',%s,'systeem')",
            (hid, details))
        conn.commit()
    _log.warning("opdrachten-migratie: '%s' (#%s) aangemaakt, %s doelen gekoppeld", naam, hid, n_t)
