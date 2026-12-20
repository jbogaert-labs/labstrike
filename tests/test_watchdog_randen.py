# =============================================================================
# tests/test_watchdog_randen.py  -  Watchdog bij rare DB-waarden (backlog P4)
# =============================================================================
# WAT:   (1) een hartslag of starttijd in de toekomst houdt een run niet eeuwig op
#            'bezig': dan telt created_at, en de reden zegt waarom;
#        (2) een run zonder starttijd en zonder hartslag valt terug op created_at;
#        (3) een afgeronde run (geslaagd, mislukt, afgebroken) wordt nooit aangeraakt,
#            hoe oud ook;
#        (4) een absurde RUN_WATCHDOG_MIN geeft geen DB-fout in elke ronde.
# WAAROM: de watchdog is de enige die een vastgelopen run afsluit (run #122). Loopt
#        hij stil vast op een rare waarde, dan merkt niemand het.
# =============================================================================
import os

import pytest

from backend import watchdog
from backend.config import config

IP = "10.0.250.181"


# ---------------------------------------------------------------- zonder DB
def test_drempel_heeft_bovengrens(monkeypatch):
    monkeypatch.setattr(config, "ATTACK_TIMEOUT", 900)
    monkeypatch.setattr(config, "RUN_WATCHDOG_MIN", 3_000_000_000)
    assert watchdog.drempel_min() == watchdog.MAX_DREMPEL_MIN < 2**31
    monkeypatch.setattr(config, "RUN_WATCHDOG_MIN", 0)
    assert watchdog.drempel_min() == 0


def test_reden_meldt_tijd_in_toekomst():
    r = watchdog._reden({"voortgang_fase": "nmap", "tijd_in_toekomst": True}, 30)
    assert "in de toekomst" in r
    assert "in de toekomst" not in watchdog._reden({"voortgang_fase": "nmap"}, 30)


# ---------------------------------------------------------------- met DB
db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


@pytest.fixture
def runs(monkeypatch):
    from backend import db
    monkeypatch.setattr(config, "RUN_WATCHDOG_MIN", 30)
    monkeypatch.setattr(config, "ATTACK_TIMEOUT", 900)
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'p4') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = 'p4' RETURNING id", (IP,))["id"]
    exp = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' "
                   "ORDER BY id LIMIT 1")[0]["id"]
    gemaakt = []

    def maak(status="bezig", *, aangemaakt="3 hours", start=None, hartslag=None):
        """Tijden als interval t.o.v. nu: '3 hours' = 3 u geleden, '-2 days' = binnen 2 dagen."""
        rid = db.execute(
            """INSERT INTO attack_runs (target_id, exploit_id, status, created_at, started_at,
                                        laatste_voortgang)
               VALUES (%s, %s, %s, now() - %s::interval,
                       now() - %s::interval, now() - %s::interval) RETURNING id""",
            (tid, exp, status, aangemaakt, start, hartslag))["id"]
        gemaakt.append(rid)
        return rid
    yield maak
    # Niets mag op 'bezig' achterblijven voor andere tests.
    db.execute("UPDATE attack_runs SET status = 'afgebroken' WHERE id = ANY(%s) AND status = 'bezig'",
               (gemaakt,))


def _status(rid):
    from backend import db
    return db.query("SELECT status::text AS s, afbreek_reden FROM attack_runs WHERE id = %s", (rid,))[0]


@db_nodig
def test_hartslag_in_de_toekomst_houdt_run_niet_vast(runs):
    rid = runs(aangemaakt="3 hours", start="3 hours", hartslag="-2 days")
    assert rid in [r["id"] for r in watchdog.controleer()]
    rij = _status(rid)
    assert rij["s"] == "afgebroken" and "in de toekomst" in rij["afbreek_reden"]


@db_nodig
def test_starttijd_in_de_toekomst_zonder_hartslag(runs):
    rid = runs(aangemaakt="3 hours", start="-1 year")
    assert rid in [r["id"] for r in watchdog.controleer()]


@db_nodig
def test_kleine_klokafwijking_telt_wel(runs):
    # 2 min in de toekomst = binnen de speling: dat is een levende run.
    rid = runs(aangemaakt="3 hours", start="3 hours", hartslag="-2 minutes")
    assert rid not in [r["id"] for r in watchdog.controleer()]
    assert _status(rid)["s"] == "bezig"


@db_nodig
def test_zonder_start_en_hartslag_telt_aanmaak(runs):
    oud, nieuw = runs(aangemaakt="2 hours"), runs(aangemaakt="1 minute")
    ids = [r["id"] for r in watchdog.controleer()]
    assert oud in ids and nieuw not in ids


@db_nodig
@pytest.mark.parametrize("status", ["geslaagd", "mislukt", "afgebroken", "geblokkeerd"])
def test_afgeronde_run_nooit_aangeraakt(runs, status):
    rid = runs(status, aangemaakt="30 days", start="30 days", hartslag="-1 day")
    assert rid not in [r["id"] for r in watchdog.controleer()]
    rij = _status(rid)
    assert rij["s"] == status and not rij["afbreek_reden"]


@db_nodig
def test_absurde_drempel_geen_db_fout(runs, monkeypatch):
    monkeypatch.setattr(config, "RUN_WATCHDOG_MIN", 3_000_000_000)
    rid = runs(aangemaakt="3 hours")
    assert rid not in [r["id"] for r in watchdog.controleer()]
