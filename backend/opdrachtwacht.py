# =============================================================================
# backend/opdrachtwacht.py  -  Melding als de actieve opdracht afloopt (backlog F7)
# =============================================================================
# WAT:   Kijkt (elk uur, vanuit de risico-lus) naar de ACTIEVE opdracht en stuurt
#        één ntfy-melding als:
#          (a) haar tijdvenster binnen OPDRACHT_WAARSCHUW_UUR eindigt ("bijna-einde");
#          (b) haar tijdvenster al voorbij is terwijl ze nog actief staat ("verlopen").
#        Elke melding komt ook als event bij de opdracht (engagement_events), en dat
#        event is meteen het geheugen: per opdracht en per einddatum gaat elke soort
#        melding maar één keer weg. Wordt het einde verschoven, dan mag het opnieuw.
# WAAROM: na het venster weigert de opdracht-poort alles; zonder melding merk je pas
#        dat de opdracht "stil" ligt als je kijkt. En een verlopen opdracht die actief
#        blijft staan, hoort gestopt en afgerond te worden (rapport, archief).
# VEILIG: enkel lezen + een melding + een event. Zet NIETS stop of aan: stoppen blijft
#        een menselijke handeling. Zonder ntfy wordt het event wel bewaard (zodat je
#        het op /opdrachten ziet), maar wordt er niets verstuurd.
# =============================================================================
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from . import db, engagements, i18n, ntfy, tijdzone
from .config import config
from .logging_setup import log

_log = log("opdrachtwacht")
_TZ = tijdzone.ZONE      # ingestelde tijdzone (TIMEZONE)


def _al_gemeld(eid: int, actie: str, sleutel: str) -> bool:
    """Is deze melding voor deze opdracht en deze einddatum al gegeven?"""
    return bool(db.query(
        "SELECT 1 FROM engagement_events WHERE engagement_id = %s AND actie = %s AND details LIKE %s LIMIT 1",
        (eid, actie, f"%{sleutel}%")))


def _utc(t: datetime) -> datetime:
    """R7: een tijd zonder tijdzone geldt als UTC. WAAROM: een naïeve venster_eind
    (of 'nu') gaf 'can't compare offset-naive and offset-aware datetimes' in de
    risico-lus: de melding kwam dan nooit."""
    return t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t


@contextmanager
def _slot():
    """R7: één controle tegelijk (ook over workers heen), via pg_try_advisory_lock op
    een eigen verbinding. Geeft True als we het slot hebben, anders False. WAAROM:
    'al gemeld?' lezen en daarna het event schrijven is geen atomaire stap; twee
    controles in hetzelfde uur (twee workers, of een herstart) stuurden elk een
    melding. Wie het slot niet krijgt, slaat deze ronde over."""
    with db.connect() as conn:
        rij = conn.execute("SELECT pg_try_advisory_lock(hashtextextended('opdrachtwacht', 0)) AS ok").fetchone()
        try:
            yield bool(rij and rij["ok"])
        finally:
            if rij and rij["ok"]:
                conn.execute("SELECT pg_advisory_unlock(hashtextextended('opdrachtwacht', 0))")


def soort(e: dict | None, nu: datetime) -> str | None:
    """Welke melding hoort bij deze opdracht nu? 'verlopen', 'bijna-einde' of None.
    Puur (zonder DB), zodat de grenzen los te testen zijn."""
    if not e or not e.get("actief") or not e.get("venster_eind"):
        return None
    eind, nu = _utc(e["venster_eind"]), _utc(nu)
    if nu >= eind:
        return "verlopen"
    try:
        venster = timedelta(hours=config.OPDRACHT_WAARSCHUW_UUR)
    except OverflowError:   # R7: absurd groot getal = altijd binnen de waarschuwing
        venster = timedelta.max
    if config.OPDRACHT_WAARSCHUW_UUR > 0 and eind - nu <= venster:
        return "bijna-einde"
    return None


def controleer(nu: datetime | None = None) -> str | None:
    """Eén controle. Geeft de soort melding terug die nu gegeven werd, anders None."""
    nu = _utc(nu or datetime.now(timezone.utc))
    with _slot() as mag:
        if not mag:
            _log.info("opdrachtwacht: een andere controle loopt al; deze ronde overgeslagen")
            return None
        return _controleer(nu)


MAX_POGINGEN = 5
_pogingen: dict[tuple, int] = {}      # in het geheugen: na een herstart gewoon opnieuw


def _controleer(nu: datetime) -> str | None:
    e = engagements.actief()
    s = soort(e, nu)
    if not s:
        return None
    eind = _utc(e["venster_eind"])
    eind_be = eind.astimezone(_TZ)
    # R7: de sleutel altijd in UTC. WAAROM: hetzelfde einde als '+01:00' of '+00:00'
    # gaf twee verschillende sleutels en dus een tweede melding.
    sleutel = f"einde={eind.astimezone(timezone.utc).isoformat()}"
    actie = f"melding-{s}"
    if _al_gemeld(e["id"], actie, sleutel):
        return None
    if s == "verlopen":
        # Backlog K8: het opdracht-NUMMER, niet de naam. WAAROM: ntfy kan een externe
        # server zijn (ntfy.sh); de naam bevat vaak de klant. Zo doet rundiff.py het
        # al. De naam staat op /opdrachten.
        # ntfy in de taal van de box (APP_TAAL): sjabloon(…, None) vertaalt de NL-zin.
        titel = i18n.sjabloon("Opdracht #{nr} is verlopen", None, nr=e["id"])
        tekst = i18n.sjabloon("Het tijdvenster eindigde {eind}, maar de opdracht staat nog actief. "
                              "Er draait niets meer. Stop ze op /opdrachten en maak rapport en archief.",
                              None, eind=f"{eind_be:%d-%m-%Y %H:%M}")
        prio = ntfy.PRIORITEIT_HOOG
    else:
        uren = max(1, round((eind - nu).total_seconds() / 3600))
        titel = i18n.sjabloon("Opdracht #{nr} eindigt over ~{uren} u", None, nr=e["id"], uren=uren)
        tekst = i18n.sjabloon("Het tijdvenster eindigt {eind}. Daarna weigert de opdracht-poort elke run. "
                              "Verleng het venster (opdracht stoppen, aanpassen, opnieuw activeren) of rond af.",
                              None, eind=f"{eind_be:%d-%m-%Y %H:%M}")
        prio = ntfy.PRIORITEIT_STANDAARD
    verstuurd = False
    poging = (e["id"], actie, sleutel)
    if ntfy.enabled():
        try:
            # Klik-link naar /opdrachten: daar stop/verleng je de opdracht.
            # Vaste probleem-ID per opdracht (centraal meldsysteem): "verlopen" vervangt
            # "eindigt over ~N u" op de gsm i.p.v. er een tweede melding naast te zetten.
            ntfy.verstuur(titel, tekst, prioriteit=prio, tags=["calendar"], click=ntfy.link("/opdrachten"),
                          probleem_id=f"pentest-opdracht-{int(e['id'])}")
            verstuurd = True
        except Exception as fout:  # nooit-fataal; het event hieronder blijft
            _log.warning("opdracht-melding niet verstuurd: %s", type(fout).__name__)
            # Een storing van een uur mag de enige waarschuwing niet kosten: het volgende
            # uur opnieuw, tot MAX_POGINGEN. Pas dan staat ze als niet verstuurd in de historiek.
            _pogingen[poging] = _pogingen.get(poging, 0) + 1
            if _pogingen[poging] < MAX_POGINGEN:
                return None
    _pogingen.pop(poging, None)
    # Event = geheugen + zichtbaar op /opdrachten. Ook zonder ntfy, zodat we niet
    # elk uur opnieuw proberen en je het in de historiek van de opdracht ziet.
    engagements._event(e["id"], actie, f"{sleutel} ntfy={'ja' if verstuurd else 'nee'}", "systeem")
    _log.info("opdracht %s: %s (ntfy %s)", e["id"], actie, "verstuurd" if verstuurd else "niet verstuurd")
    return s
