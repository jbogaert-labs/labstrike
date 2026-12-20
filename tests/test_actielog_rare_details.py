# =============================================================================
# tests/test_actielog_rare_details.py  -  Actielogboek met rare details (backlog Q2)
# =============================================================================
# WAT:   (1) details met sleutels van gemengde types, een object dat naar zichzelf
#            wijst, set/Decimal/datum/bytes: de regel wordt geschreven, nooit een
#            uitzondering uit log_actie (ook niet bij een strenge regel);
#        (2) een NUL-teken in doel, resultaat of details blokkeert de regel niet
#            (en dus ook geen strenge handeling); het staat er zichtbaar als '\0';
#        (3) een te groot details-object wordt afgekapt;
#        (4) daarna is de hash-keten nog intact.
# WAAROM: het actielogboek is fail-closed voor aanvallen: kan een regel niet
#        geschreven worden, dan gaat de handeling niet door. Een rare waarde in de
#        details mag dus nooit een geldige handeling tegenhouden of laten crashen.
# =============================================================================
import os
from datetime import datetime, timezone
from decimal import Decimal

import pytest

from backend import actielog

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


def _rij(rid):
    from backend import db
    return db.query("SELECT doel, resultaat, details FROM action_log WHERE id = %s", (rid,))[0]


def _rond():
    d = {"a": 1}
    d["zelf"] = d
    return d


@pytest.mark.parametrize("details, verwacht", [
    ({1: "een", "b": 2}, '"1": "een"'),
    (_rond(), "details_niet_leesbaar"),
    ({"s": {3, 1}}, '"s": '),
    ({"d": Decimal("1.50"), "t": datetime(2026, 12, 1, tzinfo=timezone.utc)}, "2026-12-01"),
    ({"b": b"\x01"}, '"b"'),
    ([1, 2, 3], "[1, 2, 3]"),
])
@pytest.mark.parametrize("streng", [False, True])
def test_rare_details_worden_geschreven(details, verwacht, streng):
    rid = actielog.log_actie("test.q2", actor="test", details=details, streng=streng)
    assert rid, "regel niet geschreven"
    assert verwacht in _rij(rid)["details"]


def test_nul_teken_blokkeert_niets():
    rid = actielog.log_actie("test.q2.nul", actor="test", doel="bestand\x00.pdf",
                             resultaat="ok\x00", details={"naam": "x\x00y"}, streng=True)
    assert rid
    r = _rij(rid)
    assert r["doel"] == "bestand\\0.pdf" and r["resultaat"] == "ok\\0"
    assert "\x00" not in r["details"]


def test_te_groot_wordt_afgekapt():
    rid = actielog.log_actie("test.q2.groot", actor="test", details={"x": "a" * 50_000})
    assert rid
    d = _rij(rid)["details"]
    assert len(d) <= actielog._MAX["details"] + 20 and d.endswith("(afgekapt)")


def test_hash_van_de_regel_klopt():
    # Enkel deze regel narekenen: andere tests breken de keten soms bewust (M7).
    from backend import db
    rid = actielog.log_actie("test.q2.keten", actor="test", details={1: "a", "b": "\x00"})
    r = db.query("SELECT * FROM action_log WHERE id = %s", (rid,))[0]
    assert actielog.reken_hash(r) == r["hash"]
