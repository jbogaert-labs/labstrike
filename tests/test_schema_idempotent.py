# =============================================================================
# tests/test_schema_idempotent.py  -  Schema-update twee keer (backlog S1)
# =============================================================================
# WAT:   met test-DB (die het schema al één keer kreeg): db/schema.sql en de seeds
#        nog eens draaien geeft geen fout, en daarna zijn tabellen, kolommen,
#        constraints, indexen, triggers, views, functies en het aantal rijen in de
#        catalogus precies gelijk.
# WAAROM: elke uitrol draait schema.sql opnieuw op de bestaande DB. Een niet-
#        idempotente regel (een CREATE zonder IF NOT EXISTS, een seed die dubbel
#        invoegt, een trigger die verdubbelt) breekt de uitrol of verandert stil data.
# =============================================================================
import os
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
ROOT = Path(__file__).resolve().parent.parent
BESTANDEN = ["db/schema.sql", "db/seed.sql", "db/seed_web.sql", "db/seed_hardening.sql"]

_VINGERAFDRUK = {
    "kolommen": """SELECT table_name, column_name, data_type, is_nullable, column_default
                   FROM information_schema.columns WHERE table_schema = 'public'
                   ORDER BY 1, 2""",
    "constraints": """SELECT conrelid::regclass::text AS t, conname, pg_get_constraintdef(oid) AS d
                      FROM pg_constraint WHERE connamespace = 'public'::regnamespace ORDER BY 1, 2""",
    "indexen": "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = 'public' ORDER BY 1",
    "triggers": """SELECT tgrelid::regclass::text AS t, tgname, pg_get_triggerdef(oid) AS d
                   FROM pg_trigger WHERE NOT tgisinternal ORDER BY 1, 2""",
    "views": "SELECT viewname, definition FROM pg_views WHERE schemaname = 'public' ORDER BY 1",
    "functies": """SELECT proname, pg_get_functiondef(p.oid) AS d FROM pg_proc p
                   WHERE pronamespace = 'public'::regnamespace ORDER BY 1""",
    "types": """SELECT t.typname, string_agg(e.enumlabel, ',' ORDER BY e.enumsortorder) AS l
                FROM pg_type t JOIN pg_enum e ON e.enumtypid = t.oid GROUP BY 1 ORDER BY 1""",
    "catalogus": "SELECT COUNT(*) AS n, string_agg(id, ',' ORDER BY id) AS ids FROM exploit_catalog",
}


def _tabellen_met_insert() -> set[str]:
    """Elke tabel waar schema of seed rijen in zet: het aantal rijen mag niet groeien."""
    import re
    return {t for pad in BESTANDEN
            for t in re.findall(r"INSERT INTO ([a-z_]+)", (ROOT / pad).read_text(encoding="utf-8"))}


def _vingerafdruk(db):
    uit = {k: db.query(sql) for k, sql in _VINGERAFDRUK.items()}
    for t in sorted(_tabellen_met_insert()):
        uit[f"rijen:{t}"] = db.query(f"SELECT COUNT(*) AS n FROM {t}")   # naam uit eigen bestand
    return uit


def _draai(db, pad):
    with db.connect() as conn:
        conn.execute((ROOT / pad).read_text(encoding="utf-8"))
        conn.commit()


def test_schema_en_seeds_twee_keer():
    from backend import db
    for pad in BESTANDEN:          # zorg dat alles minstens één keer gedraaid is
        _draai(db, pad)
    voor = _vingerafdruk(db)
    for pad in BESTANDEN:
        _draai(db, pad)
    na = _vingerafdruk(db)
    verschil = [k for k in voor if voor[k] != na[k]]
    assert not verschil, f"schema of seed niet idempotent: {verschil}"


def test_seed_werkt_een_oude_check_bij_maar_laat_de_keuze_staan():
    """Een gewijzigde check bereikt ook een bestaande installatie; een uitgezette blijft uit."""
    from backend import db
    _draai(db, "db/seed.sql")
    cid = "EXP-recon-nmap-top100"
    vers = db.query("SELECT tool_template FROM exploit_catalog WHERE id = %s", (cid,))[0]["tool_template"]
    db.execute("UPDATE exploit_catalog SET tool_template = 'nmap oud {ip}', enabled = FALSE WHERE id = %s", (cid,))
    try:
        _draai(db, "db/seed.sql")
        rij = db.query("SELECT tool_template, enabled FROM exploit_catalog WHERE id = %s", (cid,))[0]
        assert rij == {"tool_template": vers, "enabled": False}
    finally:
        db.execute("UPDATE exploit_catalog SET enabled = TRUE WHERE id = %s", (cid,))
