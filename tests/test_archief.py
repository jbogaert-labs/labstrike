# =============================================================================
# tests/test_archief.py  -  Doel archiveren ("uit de lijst halen") en terugzetten
# =============================================================================
# WAT:   Archiveren zet het doel buiten scope en trekt pentest_allowed en
#        rollback_allowed in; terugzetten maakt het weer zichtbaar maar laat scope en
#        toestemmingen UIT. Er wordt niets verwijderd.
# WAAROM: testronde 30/11 punt 5 (Plex-media2 is weg). Een gearchiveerd doel mag
#        nooit meer aangevallen kunnen worden, ook niet na terugzetten zonder dat
#        De beheerder de scope zelf weer aanzet.
# =============================================================================
import os

import pytest
from starlette.requests import Request

from backend import db, main

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")

IP = "10.0.250.92"


def _req():
    # Minimale request: auth.actor() valt zonder login terug op 'ui'.
    return Request({"type": "http", "method": "POST", "path": "/", "headers": []})


def _doel(tid):
    return db.query("""SELECT gearchiveerd, gearchiveerd_door, in_scope, pentest_allowed,
                              rollback_allowed FROM targets WHERE id = %s""", (tid,))[0]


def test_archiveren_en_terugzetten():
    tid = db.execute("""INSERT INTO targets (ip, hostname, in_scope, doeltype,
                                             pentest_allowed, rollback_allowed)
                        VALUES (%s, 'archief-test', TRUE, 'wegwerp', TRUE, TRUE)
                        ON CONFLICT (ip) DO UPDATE SET in_scope = TRUE, pentest_allowed = TRUE,
                               rollback_allowed = TRUE, gearchiveerd = FALSE
                        RETURNING id""", (IP,))["id"]

    r = main.archiveer_doel(_req(), tid, terug="")
    assert r.status_code == 303 and "archief=weg" in r.headers["location"]
    d = _doel(tid)
    assert d["gearchiveerd"] and d["gearchiveerd_door"] == "ui"
    assert not d["in_scope"] and not d["pentest_allowed"] and not d["rollback_allowed"]

    main.herstel_doel(_req(), tid, terug="")
    d = _doel(tid)
    assert not d["gearchiveerd"] and d["gearchiveerd_door"] is None
    # Fail-safe: terugzetten zet scope en toestemmingen NIET weer aan.
    assert not d["in_scope"] and not d["pentest_allowed"] and not d["rollback_allowed"]
    assert db.query("SELECT 1 FROM targets WHERE id = %s", (tid,))  # niets verwijderd
