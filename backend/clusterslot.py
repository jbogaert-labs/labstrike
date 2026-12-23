# =============================================================================
# backend/clusterslot.py  -  Sloten die ook tussen twee nodes gelden
# =============================================================================
# WAT:   neem(naam) neemt een slot in PostgreSQL (pg_try_advisory_lock) zonder te wachten.
#        Bezet, in dit proces, in een ander proces of op een andere node: None.
# WAAROM: een threading.Lock ziet enkel het eigen proces. Met twee nodes op dezelfde
#        database startten beide een aanvalscyclus, 1 milliseconde na elkaar.
# HOE:   het slot hoort bij de databasesessie, dus bij een eigen verbinding buiten de
#        voorraad. Valt het proces of de node weg, dan sluit PostgreSQL die verbinding en
#        is het slot vanzelf vrij: een vergeten slot bestaat niet. Valt de node zonder
#        afsluiten van het net, dan merkt PostgreSQL dat na ongeveer een minuut
#        (tcp_keepalives in config.dsn).
# LET OP: na een overname van de database is de sessie weg, en het slot dus ook. Lang werk
#        vraagt daarom vóór elke volgende stap nog_van_ons(): dat neemt het slot opnieuw,
#        of zegt dat een ander het intussen heeft.
#        Werkt niet door een pooler in transactiemodus (pgbouncer); verbind rechtstreeks.
# =============================================================================
from __future__ import annotations

import contextlib

import psycopg

from . import db
from .config import config
from .logging_setup import log

_log = log("clusterslot")

# Eerste helft van de sleutel: enkel van deze module (db/schema.sql en huisstijl.py
# gebruiken andere sloten). De tweede helft is hashtext(naam).
_RUIMTE = 0x5054


class Slot:
    def __init__(self, naam: str):
        self.naam = naam
        self._conn = None

    def _probeer(self) -> bool:
        conn = psycopg.connect(config.dsn(), autocommit=True)
        try:
            vrij = conn.execute("SELECT pg_try_advisory_lock(%s, hashtext(%s))", (_RUIMTE, self.naam)).fetchone()[0]
        except BaseException:
            conn.close()
            raise
        if not vrij:
            conn.close()
            return False
        self._conn = conn
        return True

    def nog_van_ons(self) -> bool:
        """Hebben we het slot nog? Is de verbinding intussen gebroken, dan proberen we het
        één keer opnieuw te nemen. Database onbereikbaar of slot bezet = nee."""
        try:
            if self._conn is not None:
                self._conn.execute("SELECT 1")
                return True
        except psycopg.Error:
            _log.warning("slot %s: verbinding met de database verloren", self.naam)
            self.geef_vrij()
        try:
            return self._probeer()
        except psycopg.Error:
            return False

    def geef_vrij(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            with contextlib.suppress(Exception):
                conn.close()         # de sessie eindigt, en het slot met haar


def neem(naam: str) -> Slot | None:
    """Het slot, of None als een ander het heeft. Werpt psycopg.Error als de database
    onbereikbaar is: zonder zekerheid begint er niets."""
    slot = Slot(naam)
    return slot if slot._probeer() else None


def bezet(naam: str) -> bool:
    """Heeft iemand het slot nu? Enkel om te weten of wachten zin heeft: wie iets wil
    starten, moet het slot zelf nemen."""
    return bool(db.query(
        """SELECT 1 FROM pg_locks
           WHERE locktype = 'advisory' AND granted AND objsubid = 2
             AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
             AND classid = %s::bigint::oid AND objid = (hashtext(%s)::bigint & 4294967295)::oid
           LIMIT 1""", (_RUIMTE, naam)))
