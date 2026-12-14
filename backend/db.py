# =============================================================================
# backend/db.py  -  Databasetoegang (PostgreSQL via psycopg v3)
# =============================================================================
# WAT:   Kleine helpers om te verbinden en te queryen. Elke aanroep opent en
#        sluit netjes een verbinding (eenvoudig en veilig voor een homelab-tool).
# WAAROM apart bestand: de rest van de code (main.py) hoeft niet te weten hóé de
#        database werkt, enkel welke functies er zijn.
# =============================================================================
import psycopg
from psycopg.rows import dict_row

from .config import config


def connect():
    """Opent een verbinding die rijen als dict teruggeeft (makkelijk in templates)."""
    return psycopg.connect(config.dsn(), row_factory=dict_row)


def query(sql: str, params: tuple = ()) -> list[dict]:
    """SELECT -> lijst van dicts."""
    with connect() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def execute(sql: str, params: tuple = ()):
    """INSERT/UPDATE -> commit. Geeft de eventuele RETURNING-rij terug."""
    with connect() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        row = None
        if cur.description:          # er is een RETURNING-clausule
            row = cur.fetchone()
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
