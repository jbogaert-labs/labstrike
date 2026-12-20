# =============================================================================
# tests/test_ontdubbel_randen.py  -  Ontdubbelen-randen (backlog P3)
# =============================================================================
# WAT:   (1) een open bevinding gaat niet op in een gesloten hoofdbevinding;
#        (2) "alles ontdubbelen" kiest de oudste OPEN bevinding als hoofd;
#        (3) wie al naar een bevinding wees, wijst na het samenvoegen naar de nieuwe
#            hoofd (geen keten X -> A -> B), met een auditregel;
#        (4) een kring A -> B -> A (twee gelijktijdige klikken) kan niet meer
#            ontstaan; een bestaande keten of kring stuurt een nieuwe scan nooit naar
#            een bevinding op 'Dubbel';
#        (5) geen dubbels = niets gewijzigd.
# WAAROM: een dubbel die het open werk verbergt of een scan die naar een dubbel
#        schrijft, vertekent score, rapport en opvolging.
# =============================================================================
import os
import threading

import pytest

from backend import ontdubbel

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
IP = "10.0.250.180"


@pytest.fixture
def doel():
    from backend import db
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'p3') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = 'p3' RETURNING id", (IP,))["id"]
    db.execute("DELETE FROM finding_events WHERE finding_id LIKE 'F-p3-%%'")
    db.execute("UPDATE findings SET dubbel_van = NULL WHERE id LIKE 'F-p3-%%'")
    db.execute("DELETE FROM findings WHERE id LIKE 'F-p3-%%'")
    return tid


def _f(tid, fid, *, status="Bevestigd", titel="Redis zonder wachtwoord", port=6379, minuut=0,
       dubbel_van=None):
    from backend import db
    db.execute("""INSERT INTO findings (id, target_id, host, port, proto, title, severity, status,
                                        created_at, dubbel_van)
                  VALUES (%s, %s, %s, %s, 'tcp', %s, 'HOOG', %s,
                          now() - interval '1 day' + make_interval(mins => %s), %s)""",
               (fid, tid, IP, port, titel, status, minuut, dubbel_van))


def _status(fid):
    from backend import db
    r = db.query("SELECT status::text AS s, dubbel_van FROM findings WHERE id = %s", (fid,))[0]
    return r["s"], r["dubbel_van"]


def test_open_niet_onder_gesloten_hoofd(doel):
    _f(doel, "F-p3-oud", status="Opgelost", minuut=0)
    _f(doel, "F-p3-nieuw", minuut=5)
    res = ontdubbel.markeer("F-p3-nieuw", "F-p3-oud")
    assert not res["ok"] and "gesloten" in res["fout"]
    assert _status("F-p3-nieuw") == ("Bevestigd", None)
    # andersom mag wel: de gesloten kopie gaat op in de open bevinding
    assert ontdubbel.markeer("F-p3-oud", "F-p3-nieuw")["ok"]
    assert _status("F-p3-oud") == ("Dubbel", "F-p3-nieuw")


def test_alles_ontdubbelen_kiest_oudste_open(doel):
    _f(doel, "F-p3-a", status="Opgelost", minuut=0)
    _f(doel, "F-p3-b", minuut=5, titel="Redis zonder wachtwoord.")
    _f(doel, "F-p3-c", minuut=9, titel="redis  zonder wachtwoord")
    assert ontdubbel.ontdubbel_identiek(doel, door="test") == 2
    assert _status("F-p3-b") == ("Bevestigd", None)
    assert _status("F-p3-a") == ("Dubbel", "F-p3-b")
    assert _status("F-p3-c") == ("Dubbel", "F-p3-b")


def test_alles_gesloten_dan_oudste(doel):
    _f(doel, "F-p3-a", status="Opgelost", minuut=0)
    _f(doel, "F-p3-b", status="Vals positief", minuut=5)
    assert ontdubbel.ontdubbel_identiek(doel, door="test") == 1
    assert _status("F-p3-b") == ("Dubbel", "F-p3-a")


def test_geen_dubbels_niets_gewijzigd(doel):
    _f(doel, "F-p3-a", minuut=0)
    _f(doel, "F-p3-b", minuut=5, titel="Iets heel anders", port=22)
    assert ontdubbel.ontdubbel_identiek(doel, door="test") == 0
    assert _status("F-p3-a") == ("Bevestigd", None) and _status("F-p3-b") == ("Bevestigd", None)


def test_bestaande_dubbels_verhuizen_mee(doel):
    from backend import db
    _f(doel, "F-p3-a", minuut=0)
    _f(doel, "F-p3-b", minuut=5)
    _f(doel, "F-p3-x", minuut=9)
    assert ontdubbel.markeer("F-p3-x", "F-p3-a")["ok"]
    # nu gaat de hoofd van x zelf op in b
    res = ontdubbel.markeer("F-p3-a", "F-p3-b")
    assert res["ok"] and res["verhuisd"] == ["F-p3-x"]
    assert _status("F-p3-x") == ("Dubbel", "F-p3-b")
    detail = db.query("SELECT detail FROM finding_events WHERE finding_id = 'F-p3-x' "
                      "ORDER BY id DESC LIMIT 1")[0]["detail"]
    assert "F-p3-a -> F-p3-b" in detail
    # een nieuwe scan van x schrijft naar b, nooit naar a (op 'Dubbel')
    assert ontdubbel.hoofd_id_voor("F-p3-x", IP, 6379, "tcp", "Redis zonder wachtwoord") == "F-p3-b"


def test_oude_keten_wordt_gevolgd(doel):
    _f(doel, "F-p3-b", minuut=0)
    _f(doel, "F-p3-a", status="Dubbel", minuut=5, dubbel_van="F-p3-b")
    _f(doel, "F-p3-x", status="Dubbel", minuut=9, dubbel_van="F-p3-a")
    assert ontdubbel.hoofd_id_voor("F-p3-x", IP, 6379, "tcp", "x") == "F-p3-b"


def test_oude_kring_loopt_niet_vast(doel):
    from backend import db
    _f(doel, "F-p3-a", minuut=0)
    _f(doel, "F-p3-b", status="Dubbel", minuut=5, dubbel_van="F-p3-a")
    db.execute("UPDATE findings SET status = 'Dubbel', dubbel_van = 'F-p3-b' WHERE id = 'F-p3-a'")
    # geen eindeloze lus; geeft een bestaand id terug
    assert ontdubbel.hoofd_id_voor("F-p3-a", IP, 6379, "tcp", "x") in ("F-p3-a", "F-p3-b")


def test_twee_gelijktijdige_klikken_geen_kring(doel):
    _f(doel, "F-p3-a", minuut=0)
    _f(doel, "F-p3-b", minuut=5)
    uit = []
    start = threading.Barrier(2)

    def klik(d, h):
        start.wait()
        uit.append(ontdubbel.markeer(d, h, door="test"))

    t1 = threading.Thread(target=klik, args=("F-p3-a", "F-p3-b"))
    t2 = threading.Thread(target=klik, args=("F-p3-b", "F-p3-a"))
    t1.start(); t2.start(); t1.join(); t2.join()   # noqa: E702
    assert sum(1 for r in uit if r["ok"]) == 1
    sa, sb = _status("F-p3-a"), _status("F-p3-b")
    assert [sa[0], sb[0]].count("Dubbel") == 1


def test_een_tegelijk_onder_slot_wordt_herzien(doel, monkeypatch):
    # Simuleer de race deterministisch: de eerste (slotloze) controle ziet beide als
    # open, maar vlak daarna is de hoofd al 'Dubbel' geworden.
    from backend import db
    _f(doel, "F-p3-a", minuut=0)
    _f(doel, "F-p3-b", minuut=5)
    echt = db.query

    def query_en_dan_wijzig(sql, p=()):
        rijen = echt(sql, p)
        db.execute("UPDATE findings SET status = 'Dubbel', dubbel_van = 'F-p3-a' WHERE id = 'F-p3-b'")
        return rijen
    monkeypatch.setattr(ontdubbel.db, "query", query_en_dan_wijzig)
    res = ontdubbel.markeer("F-p3-a", "F-p3-b")
    assert not res["ok"] and "zelf al een dubbel" in res["fout"]
    assert _status("F-p3-a") == ("Bevestigd", None)
