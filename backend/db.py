# =============================================================================
# backend/db.py  -  Databasetoegang (PostgreSQL via psycopg v3)
# =============================================================================
# WAT:   Kleine helpers om te verbinden en te queryen. Verbindingen komen uit een
#        kleine voorraad (pool) en gaan er na elk 'with'-blok weer in.
# WAAROM een pool: elke vraag opende een eigen verbinding (aanmelden, versleutelen,
#        nieuw proces in PostgreSQL). Het dashboard doet er tientallen per keer.
# WAAROM apart bestand: de rest van de code (main.py) hoeft niet te weten hóé de
#        database werkt, enkel welke functies er zijn.
# =============================================================================
import atexit
import threading
import time
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row

from .config import config

POOL_MAX = 10           # PostgreSQL staat standaard 100 verbindingen toe
POOL_WACHT_S = 2.0      # zo lang wachten op een vrije verbinding, dan een losse
LOS_MAX = 20            # hoogstens zoveel losse: anders neemt één drukke app alle 100 in
_los = threading.BoundedSemaphore(LOS_MAX)
_pools: dict = {}       # dsn -> pool (de tests wisselen van database)
_pool_slot = threading.Lock()
STORING_S = 5.0         # na een mislukte verbinding: zo lang niet op de voorraad wachten
_storing_tot = {"t": 0.0}


def _pool():
    """De voorraad voor de huidige database; aangemaakt bij het eerste gebruik."""
    from psycopg_pool import ConnectionPool
    dsn = config.dsn()
    with _pool_slot:
        p = _pools.get(dsn)
        if p is None:
            p = _pools[dsn] = ConnectionPool(
                dsn, min_size=0, max_size=POOL_MAX, open=True, name="app",
                kwargs={"row_factory": dict_row},
                # Vóór elk gebruik nakijken of de verbinding nog leeft: na een herstart van
                # PostgreSQL zouden de eerste vragen anders mislukken.
                check=ConnectionPool.check_connection,
                max_idle=300, max_lifetime=3600)
        return p


def sluit_pools() -> None:
    """Alle voorraden sluiten (bij het stoppen van de app)."""
    with _pool_slot:
        pools = list(_pools.values())
        _pools.clear()
    for p in pools:
        p.close(timeout=2)


atexit.register(sluit_pools)      # scripts en tests sluiten de app niet af via main.py


class TeDruk(psycopg.OperationalError):
    """Alle verbindingen zijn bezet, de voorraad en de losse."""


@contextmanager
def _losse():
    """Een verbinding buiten de voorraad, begrensd op LOS_MAX tegelijk."""
    slot = _los
    if not slot.acquire(timeout=POOL_WACHT_S):
        raise TeDruk("de database heeft het te druk; probeer het zo opnieuw")
    try:
        try:
            los = psycopg.connect(config.dsn(), row_factory=dict_row)
        except psycopg.OperationalError:
            _storing_tot["t"] = time.monotonic() + STORING_S
            raise
        _storing_tot["t"] = 0.0
        with los:
            yield los
    finally:
        slot.release()


@contextmanager
def connect():
    """Verbinding die rijen als dict teruggeeft (makkelijk in templates). Gebruik altijd
    'with': commit aan het einde, rollback bij een fout, en daarna terug in de voorraad.

    Komt er binnen POOL_WACHT_S niets vrij, dan opent deze functie een losse verbinding.
    WAAROM: een vraag binnen een ander 'with connect()'-blok heeft er een tweede nodig;
    met een volle voorraad zouden zulke blokken eeuwig op elkaar wachten. En ligt
    PostgreSQL plat, dan komt hier de echte foutmelding uit. Ook losse verbindingen zijn
    begrensd (LOS_MAX); daarna volgt TeDruk."""
    from psycopg_pool import PoolClosed, PoolTimeout
    pool = _pool()
    try:
        # Ligt de database plat, dan meteen de echte fout geven en niet bij elke vraag
        # opnieuw POOL_WACHT_S wachten.
        if time.monotonic() < _storing_tot["t"]:
            raise PoolTimeout("storing")
        conn = pool.getconn(timeout=POOL_WACHT_S)
    except (PoolTimeout, PoolClosed):
        with _losse() as los:
            yield los
        return
    try:
        with conn:          # sluit niet: de verbinding hoort bij de voorraad
            yield conn
    finally:
        pool.putconn(conn)


def query(sql: str, params: tuple = ()) -> list[dict]:
    """SELECT -> lijst van dicts."""
    with connect() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def execute(sql: str, params: tuple = (), daarna=None):
    """INSERT/UPDATE -> commit. Geeft de eventuele RETURNING-rij terug.
    daarna(conn, rij): werk dat in dezelfde transactie hoort, vóór de commit."""
    with connect() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        row = None
        if cur.description:          # er is een RETURNING-clausule
            row = cur.fetchone()
        if daarna is not None:
            daarna(conn, row)
        conn.commit()
        return row


def wait_until_ready(pogingen: int = 30, pauze_s: float = 1.0):
    """
    Wacht tot de database antwoordt. WAAROM: bij 'docker compose up' kan de
    orchestrator net iets eerder klaar zijn dan Postgres; dit voorkomt een crash
    bij de start. (depends_on healthcheck dekt het meeste al af; dit is extra.)
    """
    import time
    for i in range(pogingen):
        try:
            with connect() as conn, conn.cursor() as cur:
                cur.execute("SELECT 1")
            return
        except Exception:
            if i == pogingen - 1:
                raise
            time.sleep(pauze_s)
