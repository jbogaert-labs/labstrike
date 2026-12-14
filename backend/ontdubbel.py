# =============================================================================
# backend/ontdubbel.py  -  Dubbele bevindingen herkennen en samenvoegen
# =============================================================================
# WAT:   (1) Groepen dubbele bevindingen per doel vinden:
#          - 'identiek'  : zelfde host, poort, protocol en titel (op hoofdletters/
#                          spaties na) maar een ander id. Dat is zeker een dubbel.
#          - 'zelfde dienst': zelfde host, poort en protocol, verschillende titels,
#                          allebei nog open (bv. 'MariaDB blootgesteld' + een
#                          script-bevinding op dezelfde 3306). MOGELIJK een dubbel;
#                          enkel een mens beslist.
#        (2) Eén bevinding markeren als 'Dubbel' van een hoofdbevinding: status
#            'Dubbel', kolom dubbel_van, audit-regel in finding_events op allebei.
#        (3) In findings.opslaan: een nieuwe scan schrijft naar de hoofdbevinding
#            i.p.v. een dubbel opnieuw aan te maken (zie hoofd_id_voor).
# WAAROM: Jonas zag de MariaDB-bevinding op .10.42 dubbel. Een dubbel vertekent de
#        hardening-score, het rapport en de opvolging (twee eigenaars, twee
#        deadlines voor één probleem).
# VEILIG: niets wordt verwijderd (bewijs en audit blijven). Puur administratief:
#        raakt geen aanval-, scope- of snapshot-poort. Automatisch samenvoegen gebeurt
#        ENKEL voor 'identiek' en enkel op een klik (gelogd), nooit stil.
# =============================================================================
from __future__ import annotations

import re

from . import db
from .logging_setup import log

_log = log("ontdubbel")

DUBBEL = "Dubbel"


def norm_titel(titel: str | None) -> str:
    """Titel voor vergelijking: kleine letters, spaties samengevoegd, zonder
    afsluitende leestekens. WAAROM: kleine tekstwijzigingen in de parser (een
    dubbele spatie, een punt) mogen geen tweede bevinding opleveren."""
    t = re.sub(r"\s+", " ", (titel or "").strip().lower())
    return t.rstrip(" .:;")


# Zelfde normalisatie in SQL (voor groeperen in de database).
_SQL_NORM = "rtrim(lower(regexp_replace(btrim(title), '\\s+', ' ', 'g')), ' .:;')"


def groepen(target_id: int) -> list[dict]:
    """Dubbel-groepen voor één doel. Elke groep: {soort, host, port, proto, leden[]}
    met leden gesorteerd op 'hoofd eerst' (oudste). Gesloten bevindingen tellen mee
    bij 'identiek' (een opgeloste + een open kopie is nog steeds een dubbel), maar
    niet bij 'zelfde dienst' (daar gaat het om open werk)."""
    from .findings import GESLOTEN_STATUSSEN
    rijen = db.query(
        f"""SELECT id, host(host) AS host, port, proto, title, severity::text AS severity,
                   status::text AS status, created_at, {_SQL_NORM} AS sleutel
            FROM findings
            WHERE target_id = %s AND status <> %s
            ORDER BY created_at, id""",
        (target_id, DUBBEL),
    )
    per_sleutel: dict[tuple, list] = {}
    per_poort: dict[tuple, list] = {}
    for r in rijen:
        per_sleutel.setdefault((r["host"], r["port"], r["proto"], r["sleutel"]), []).append(r)
        if r["status"] not in GESLOTEN_STATUSSEN:
            per_poort.setdefault((r["host"], r["port"], r["proto"]), []).append(r)

    uit: list[dict] = []
    identiek_ids: set[str] = set()
    for (host, port, proto, _), leden in per_sleutel.items():
        if len(leden) > 1:
            uit.append({"soort": "identiek", "host": host, "port": port, "proto": proto,
                        "leden": leden})
            identiek_ids.update(m["id"] for m in leden)
    for (host, port, proto), leden in per_poort.items():
        # Poort 0 = host-niveau (geen dienst): verschillende host-scripts zijn daar
        # bijna altijd verschillende problemen; die stellen we niet voor.
        if port == 0:
            continue
        titels = {m["sleutel"] for m in leden}
        if len(leden) > 1 and len(titels) > 1:
            uit.append({"soort": "zelfde dienst", "host": host, "port": port, "proto": proto,
                        "leden": leden})
    return uit


_RIJ_SQL = """SELECT id, host(host) AS host, status::text AS status, severity::text AS severity,
                  last_seen_run, dubbel_van FROM findings WHERE id = ANY(%s)"""


def _regel_fout(dubbel_id: str, hoofd_id: str, d: dict | None, h: dict | None) -> str | None:
    """De regels van markeer() op twee rijen; None = mag. Apart zodat we ze eerst
    zonder slot (snel) en daarna onder slot (P3) op dezelfde manier toepassen."""
    from .findings import GESLOTEN_STATUSSEN
    if not d or not h:
        return "onbekende bevinding"
    if d["host"] != h["host"]:
        return "enkel bevindingen op dezelfde host kunnen dubbel zijn"
    if h["status"] == DUBBEL:
        return f"{hoofd_id} is zelf al een dubbel; kies de hoofdbevinding"
    if d["status"] == DUBBEL:
        return f"{dubbel_id} staat al op 'Dubbel'"
    # P3: een OPEN bevinding mag niet verdwijnen onder een GESLOTEN hoofdbevinding.
    # WAAROM: de dubbel krijgt status 'Dubbel' en de hoofdbevinding blijft 'Opgelost':
    # het open probleem viel dan stil uit de open lijst, het rapport en de score.
    if h["status"] in GESLOTEN_STATUSSEN and d["status"] not in GESLOTEN_STATUSSEN:
        return (f"{hoofd_id} is gesloten ({h['status']}) en {dubbel_id} is nog open; "
                f"kies {dubbel_id} als hoofdbevinding of heropen {hoofd_id} eerst")
    return None


def markeer(dubbel_id: str, hoofd_id: str, door: str = "ui", notitie: str = "") -> dict:
    """Markeert dubbel_id als 'Dubbel' van hoofd_id. Geeft {ok, ...} of {ok: False, fout}.
    Regels (fail-safe, anders niets wijzigen):
      - twee verschillende, bestaande bevindingen op DEZELFDE host;
      - de hoofdbevinding is zelf geen dubbel (geen ketens);
      - een open bevinding gaat niet op in een gesloten hoofdbevinding (P3);
      - de hoofdbevinding krijgt de zwaarste severity van de twee (risico gaat nooit
        verloren door samenvoegen) en de recentste last_seen_run;
      - wie al naar dubbel_id wees, wijst daarna naar hoofd_id (P3: geen ketens)."""
    if not dubbel_id or not hoofd_id or dubbel_id == hoofd_id:
        return {"ok": False, "fout": "kies twee verschillende bevindingen"}
    rijen = {r["id"]: r for r in db.query(_RIJ_SQL, ([dubbel_id, hoofd_id],))}
    fout = _regel_fout(dubbel_id, hoofd_id, rijen.get(dubbel_id), rijen.get(hoofd_id))
    if fout:
        return {"ok": False, "fout": fout}

    notitie = (notitie or "").strip()[:1000] or None
    # P3: alles in één transactie, met beide rijen op slot (vaste volgorde = geen
    # deadlock) en de regels opnieuw onder slot. WAAROM: twee gelijktijdige klikken
    # "A dubbel van B" en "B dubbel van A" kwamen allebei door de controle hierboven
    # en maakten een kring A->B->A; een nieuwe scan schreef dan naar een dubbel.
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute(_RIJ_SQL + " ORDER BY id FOR UPDATE", ([dubbel_id, hoofd_id],))
        rijen = {r["id"]: r for r in cur.fetchall()}
        d, h = rijen.get(dubbel_id), rijen.get(hoofd_id)
        fout = _regel_fout(dubbel_id, hoofd_id, d, h)
        if fout:
            conn.rollback()
            return {"ok": False, "fout": fout}
        # Zwaarste severity naar de hoofdbevinding. Volgorde van de enum = KRITIEK
        # eerst, dus LEAST() in enum-volgorde geeft de zwaarste.
        cur.execute(
            """UPDATE findings h SET
                   severity = LEAST(h.severity, d.severity),
                   last_seen_run = GREATEST(h.last_seen_run, d.last_seen_run),
                   updated_at = now()
               FROM findings d
               WHERE h.id = %s AND d.id = %s""",
            (hoofd_id, dubbel_id),
        )
        cur.execute(
            "UPDATE findings SET status = %s, dubbel_van = %s, updated_at = now() WHERE id = %s",
            (DUBBEL, hoofd_id, dubbel_id),
        )
        # P3: bestaande dubbels van dubbel_id wijzen voortaan naar hoofd_id. WAAROM:
        # anders ontstaat X -> dubbel_id -> hoofd_id, en hoofd_id_voor(X) gaf dan
        # dubbel_id terug: een nieuwe scan schreef naar een bevinding op 'Dubbel'.
        cur.execute("UPDATE findings SET dubbel_van = %s, updated_at = now() "
                    "WHERE dubbel_van = %s RETURNING id", (hoofd_id, dubbel_id))
        verhuisd = [r["id"] for r in cur.fetchall()]
        # Audit op allebei (en op elke verhuisde dubbel), zodat je vanaf elke kant
        # ziet wat er gebeurde.
        ins = """INSERT INTO finding_events (finding_id, oud_status, nieuw_status, notitie, door, soort, detail)
                 VALUES (%s, %s, %s, %s, %s, 'dubbel', %s)"""
        cur.execute(ins, (dubbel_id, d["status"], DUBBEL, notitie, door, f"dubbel van {hoofd_id}"))
        cur.execute(ins, (hoofd_id, h["status"], h["status"], notitie, door,
                          f"{dubbel_id} samengevoegd als dubbel"))
        for fid in verhuisd:
            cur.execute(ins, (fid, DUBBEL, DUBBEL, notitie, door,
                              f"hoofdbevinding {dubbel_id} -> {hoofd_id} (samengevoegd)"))
        conn.commit()
    _log.info("bevinding %s gemarkeerd als dubbel van %s (door %s)", dubbel_id, hoofd_id, door)
    return {"ok": True, "dubbel": dubbel_id, "hoofd": hoofd_id, "verhuisd": verhuisd}


def ontdubbel_identiek(target_id: int, door: str = "ui") -> int:
    """Voegt alle 'identiek'-groepen van één doel samen (oudste = hoofd). Geeft het
    aantal gemarkeerde dubbels terug. 'Zelfde dienst' blijft bewust handwerk."""
    n = 0
    for g in groepen(target_id):
        if g["soort"] != "identiek":
            continue
        # P3: de oudste OPEN bevinding is de hoofdbevinding; enkel als alles
        # gesloten is, de oudste. WAAROM: een oude 'Opgelost' + een nieuwe open
        # kopie maakte de gesloten de hoofd, en het open probleem verdween.
        from .findings import GESLOTEN_STATUSSEN
        open_ = [m for m in g["leden"] if m["status"] not in GESLOTEN_STATUSSEN]
        hoofd = (open_ or g["leden"])[0]["id"]
        for m in [m for m in g["leden"] if m["id"] != hoofd]:
            if markeer(m["id"], hoofd, door=door,
                       notitie="automatisch: identieke host/poort/titel").get("ok"):
                n += 1
    return n


def hoofd_id_voor(fid: str, host: str, port: int, proto: str, titel: str) -> str:
    """Welk id moet een nieuw gescande bevinding krijgen? WAAROM: zonder dit maakt
    de volgende scan een als 'Dubbel' gemarkeerde bevinding gewoon opnieuw 'open'
    (ON CONFLICT heropent niets, maar de dubbel zou last_seen krijgen i.p.v. de
    hoofdbevinding), of komt er een nieuwe kopie naast een bestaande met een licht
    andere titel. Volgorde:
      1. bestaat fid en is het een dubbel -> het id van zijn hoofdbevinding;
      2. bestaat fid -> fid;
      3. bestaat er een niet-dubbel met dezelfde host/poort/proto/genormaliseerde
         titel -> dat id (oudste);
      4. anders fid (echt nieuw).
    Nooit-fataal: bij een DB-fout (bv. kolom dubbel_van nog niet aangemaakt) fid."""
    try:
        eigen = db.query("SELECT status::text AS status, dubbel_van FROM findings WHERE id = %s", (fid,))
        if eigen:
            # P3: een keten (van vóór de fix in markeer, of een kring) volgen tot een
            # bevinding die geen dubbel is; hooguit 10 stappen, dan het laatste id.
            # WAAROM: zonder dit schreef een nieuwe scan naar een bevinding op 'Dubbel'.
            huidig, rij, gezien = fid, eigen[0], {fid}
            while rij["status"] == DUBBEL and rij["dubbel_van"] and len(gezien) <= 10:
                volgende = rij["dubbel_van"]
                if volgende in gezien:   # kring: stop bij de eerste die we herzien
                    _log.warning("dubbel-kring rond %s; schrijf naar %s", fid, huidig)
                    break
                gezien.add(volgende)
                r = db.query("SELECT status::text AS status, dubbel_van FROM findings WHERE id = %s",
                             (volgende,))
                if not r:
                    break
                huidig, rij = volgende, r[0]
            return huidig
        zelfde = db.query(
            f"""SELECT id FROM findings
                WHERE host = %s AND port = %s AND proto = %s AND status <> %s
                  AND {_SQL_NORM} = %s
                ORDER BY created_at, id LIMIT 1""",
            (host, port, proto, DUBBEL, norm_titel(titel)),
        )
        return zelfde[0]["id"] if zelfde else fid
    except Exception as e:
        _log.warning("hoofd-id bepalen voor %s mislukt (gebruik eigen id): %s", fid, e)
        return fid
