# =============================================================================
# tests/test_opdracht_migratie.py  -  Homelab-migratie en activeer-voorwaarden (I10)
# =============================================================================
# WAT:   zonder DB (verbinding nagebootst):
#        (1) migreer_homelab: draait maar één keer (migratie-event), slaat over als
#            de tabel nog niet bestaat, zet de homelab NIET actief als er al een
#            actieve opdracht is, neemt enkel geldige subnets uit de config over,
#            gaat door als de snapshot-trigger het koppelen van oude runs weigert,
#            en legt een migratie-event vast;
#        (2) waarom_niet_activeerbaar: elke weigerreden (geen scope, geen
#            toestemming, geen contact, venster voorbij, scope buiten de globale);
#        (3) actief(): een DB-fout = geen actieve opdracht (fail-safe: niets draait).
# WAAROM: de migratie draait bij elke start op de box en raakt alle doelen, runs en
#        bevindingen. Ze stond volledig ongetest. engagements.py stond op 85 %.
# =============================================================================
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest

from backend import engagements as E
from backend.config import config


class NepCursor:
    def __init__(self, al_actief, homelab_bestaat, runs_trigger_faalt, heeft_runs=True):
        self.al_actief, self.bestaat, self.trigger = al_actief, homelab_bestaat, runs_trigger_faalt
        self.heeft_runs = heeft_runs
        self.sql, self._volgende, self.rowcount = [], None, 0

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=()):
        self.sql.append((sql, params))
        if "SELECT id FROM engagements WHERE actief" in sql:
            self._volgende = {"id": 1} if self.al_actief else None
        elif "FROM attack_runs WHERE status" in sql:      # PT-09: bestaande installatie?
            self._volgende = {"?": 1} if self.heeft_runs else None
        elif "INSERT INTO engagements" in sql:
            self._volgende = None if self.bestaat else {"id": 42}
        elif "WHERE naam = %s" in sql:
            self._volgende = {"id": 42}
        elif "UPDATE attack_runs" in sql and self.trigger:
            raise RuntimeError("trg_snapshot_required: productie")
        self.rowcount = 3

    def fetchone(self):
        return self._volgende


class NepConn:
    def __init__(self, cur):
        self.cur, self.gecommit = cur, False

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def cursor(self):
        return self.cur

    @contextmanager
    def transaction(self):
        yield

    def commit(self):
        self.gecommit = True


def _migreer(monkeypatch, al_actief=False, bestaat=False, trigger=False, gedaan=False,
             heeft_runs=True, bevestigd="Tester"):
    cur = NepCursor(al_actief, bestaat, trigger, heeft_runs)
    monkeypatch.setattr(config, "SCOPE_CONFIRMED_BY", bevestigd)
    conn = NepConn(cur)
    monkeypatch.setattr(E.db, "query", lambda sql, p=(): [{"?": 1}] if gedaan else [])
    monkeypatch.setattr(E.db, "connect", lambda: conn)
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.10.0/24", "geen-net", "10.0.250.7/24"])
    E.migreer_homelab()
    return cur, conn


def _sql(cur, stuk):
    return [(s, p) for s, p in cur.sql if stuk in s]


# ---------------------------------------------------------------- (1) migratie
def test_eerste_keer_actief_met_geldige_subnets(monkeypatch):
    cur, conn = _migreer(monkeypatch)
    (_, p), = _sql(cur, "INSERT INTO engagements")
    assert p[:2] == ("Homelab", "eigen") and p[3:5] == ("exploit", True)   # bestaand: ongewijzigd
    assert p[2] == ["10.0.10.0/24", "10.0.250.0/24"]          # ongeldig weg, genormaliseerd
    assert p[-1] is True                                             # actief: er was er geen
    (_, ev), = _sql(cur, "INSERT INTO engagement_events")
    assert ev[0] == 42 and "actief=True" in ev[1]
    assert conn.gecommit


def test_nieuwe_installatie_niet_automatisch_actief(monkeypatch):
    # PT-09: zonder echte runs (verse installatie) of zonder SCOPE_CONFIRMED_BY: enkel
    # een ontwerp-opdracht, nooit actief en nooit op naam van iemand anders.
    for kw in ({"heeft_runs": False}, {"bevestigd": ""}):
        cur, _ = _migreer(monkeypatch, **kw)
        (_, p), = _sql(cur, "INSERT INTO engagements")
        assert p[-1] is False
    assert p[-2] is None and "niet ingevuld" in p[6]


def test_verse_installatie_krijgt_een_neutraal_engels_voorbeeld(monkeypatch):
    cur, _ = _migreer(monkeypatch, heeft_runs=False, bevestigd="")
    (_, p), = _sql(cur, "INSERT INTO engagements")
    assert p[0] == E.VOORBEELD_NAAM and p[2] == ["10.0.10.0/24", "10.0.250.0/24"]
    assert p[3:5] == ("read-only", False) and p[-1] is False
    assert not any(w in " ".join(map(str, p)).lower() for w in ("homelab", "eigen", "vlan"))


def test_overrulet_nooit_een_actieve_opdracht(monkeypatch):
    cur, _ = _migreer(monkeypatch, al_actief=True, bestaat=True)
    (_, p), = _sql(cur, "INSERT INTO engagements")
    assert p[-1] is False
    assert _sql(cur, "WHERE naam = %s")[0][1] == ("Homelab",)                       # bestaande homelab gebruikt
    assert "actief=False" in _sql(cur, "INSERT INTO engagement_events")[0][1][1]


def test_trigger_op_oude_runs_stopt_de_migratie_niet(monkeypatch):
    cur, conn = _migreer(monkeypatch, trigger=True)
    assert _sql(cur, "UPDATE findings") and conn.gecommit
    assert "0 runs" in _sql(cur, "INSERT INTO engagement_events")[0][1][1]


def test_draait_maar_een_keer_en_niet_zonder_tabel(monkeypatch):
    verbonden = []
    monkeypatch.setattr(E.db, "connect", lambda: verbonden.append(1))
    monkeypatch.setattr(E.db, "query", lambda sql, p=(): [{"?": 1}])
    monkeypatch.setattr(E.db, "execute", lambda sql, p=(): None)
    E.migreer_homelab()

    def boem(sql, p=()):
        raise RuntimeError("relation engagement_events does not exist")
    monkeypatch.setattr(E.db, "query", boem)
    E.migreer_homelab()
    assert verbonden == []


# ---------------------------------------------------------------- (2) activeren
GOED = {"scope_subnets": ["10.0.250.0/24"], "toestemming_sha256": "ab", "toestemming_bestand": "/x",
        "contact_naam": "Piet", "eigen_omgeving": False, "venster_eind": None}


@pytest.mark.parametrize("wijziging, reden", [
    ({"scope_subnets": []}, "geen scope"),
    ({"toestemming_sha256": None}, "vereist voor een klantopdracht"),
    ({"toestemming_sha256": None, "eigen_omgeving": True}, "geen toestemmingsdocument"),
    ({"contact_naam": "  "}, "geen contactpersoon"),
    ({"venster_eind": datetime.now(timezone.utc) - timedelta(hours=1)}, "al voorbij"),
    ({"scope_subnets": ["10.0.0.0/8"]}, "buiten de globale scope"),
])
def test_activeer_weigert(monkeypatch, wijziging, reden):
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.250.0/24"])
    assert E.waarom_niet_activeerbaar(GOED) is None
    assert reden in E.waarom_niet_activeerbaar({**GOED, **wijziging})


# ---------------------------------------------------------------- (3) fail-safe
def test_actief_bij_db_fout_is_geen(monkeypatch):
    def boem(*a, **k):
        raise RuntimeError("DB weg")
    monkeypatch.setattr(E.db, "query", boem)
    assert E.actief() is None
