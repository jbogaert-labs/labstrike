# =============================================================================
# tests/test_logo_opruimen.py  -  Oude huisstijl-logo's opruimen (backlog Q9)
# =============================================================================
# WAT:   (1) een vervangen logo verdwijnt van de schijf, het nieuwe blijft;
#        (2) "logo weg" haalt het bestand ook echt weg;
#        (3) enkel bestanden met onze naamvorm (logo-<hash>.png/.jpg): het
#            toestemmingsdocument, andere bestanden en symlinks blijven staan;
#        (4) bij het opstarten worden achtergebleven logo's van vroeger opgeruimd;
#        (5) twee uploads tegelijk: het logo dat in de DB staat, bestaat op schijf.
# WAAROM: klantlogo's bleven voor altijd staan, ook na vervangen of verwijderen.
#        Het slot per opdracht voorkomt dat de ene upload het bestand van de andere
#        opruimt voordat die in de DB staat.
# =============================================================================
import os
import threading

import pytest

from backend import huisstijl

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
JPG = b"\xff\xd8\xff" + b"\x01" * 32


def test_ruim_enkel_eigen_logos(tmp_path, monkeypatch):
    monkeypatch.setattr(huisstijl.engagements, "_opslagmap", lambda eid: str(tmp_path))
    houden = tmp_path / "logo-aaaaaaaaaaaaaaaa.png"
    weg = tmp_path / "logo-bbbbbbbbbbbbbbbb.jpg"
    blijven = ["toestemming-abc.pdf", "logo-kort.png", "logo-cccccccccccccccc.svg", "notities.txt"]
    for p in [houden, weg] + [tmp_path / n for n in blijven]:
        p.write_bytes(b"x")
    elders = tmp_path.parent / "elders-q9.png"
    elders.write_bytes(b"x")
    os.symlink(elders, tmp_path / "logo-dddddddddddddddd.png")
    assert huisstijl.ruim_oude_logos(1, str(houden)) == 1
    assert houden.exists() and not weg.exists() and elders.exists()
    assert all((tmp_path / n).exists() for n in blijven)
    assert os.path.islink(tmp_path / "logo-dddddddddddddddd.png")


def test_houden_buiten_de_map_beschermt_niets_daarbinnen(tmp_path, monkeypatch):
    monkeypatch.setattr(huisstijl.engagements, "_opslagmap", lambda eid: str(tmp_path))
    (tmp_path / "logo-aaaaaaaaaaaaaaaa.png").write_bytes(b"x")
    assert huisstijl.ruim_oude_logos(1, "/elders/logo-aaaaaaaaaaaaaaaa.png") == 1


def test_map_bestaat_niet(tmp_path, monkeypatch):
    monkeypatch.setattr(huisstijl.engagements, "_opslagmap", lambda eid: str(tmp_path / "nooit"))
    assert huisstijl.ruim_oude_logos(1, None) == 0


db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


@pytest.fixture
def opdracht(tmp_path, monkeypatch):
    from backend import db
    monkeypatch.setattr(huisstijl.engagements, "_opslagmap", lambda eid: str(tmp_path / str(eid)))
    oid = db.execute("INSERT INTO engagements (naam, scope_subnets, max_destructiveness) "
                     "VALUES ('q9-logo', ARRAY['10.0.199.0/24'], 'read-only') "
                     "ON CONFLICT (naam) DO UPDATE SET naam = EXCLUDED.naam RETURNING id")["id"]
    yield oid, db, tmp_path / str(oid)
    db.execute("UPDATE engagements SET rapport_logo = NULL WHERE id = %s", (oid,))


def _logos(map_):
    return sorted(n for n in os.listdir(map_) if n.startswith("logo-"))


@db_nodig
def test_vervangen_en_weg(opdracht):
    oid, db, map_ = opdracht
    huisstijl.bewaar(oid, logo=PNG)
    eerste = db.query("SELECT rapport_logo FROM engagements WHERE id = %s", (oid,))[0]["rapport_logo"]
    huisstijl.bewaar(oid, logo=JPG)
    tweede = db.query("SELECT rapport_logo FROM engagements WHERE id = %s", (oid,))[0]["rapport_logo"]
    assert not os.path.exists(eerste) and _logos(map_) == [os.path.basename(tweede)]
    huisstijl.bewaar(oid, kleur="#112233")                  # zonder logo: blijft
    assert _logos(map_) == [os.path.basename(tweede)]
    huisstijl.bewaar(oid, logo_weg=True)
    assert _logos(map_) == []


@db_nodig
def test_opstart_ruimt_achtergebleven_logos(opdracht):
    oid, db, map_ = opdracht
    huisstijl.bewaar(oid, logo=PNG)
    (map_ / "logo-0123456789abcdef.jpg").write_bytes(JPG)      # van vóór Q9
    huidig = db.query("SELECT rapport_logo FROM engagements WHERE id = %s", (oid,))[0]["rapport_logo"]
    assert huisstijl.ruim_alle_oude_logos() >= 1
    assert _logos(map_) == [os.path.basename(huidig)]


@db_nodig
def test_twee_uploads_tegelijk(opdracht):
    oid, db, map_ = opdracht
    logos = [b"\x89PNG\r\n\x1a\n" + bytes([i]) * 32 for i in range(6)]
    start = threading.Barrier(len(logos))

    def upload(inhoud):
        start.wait()
        huisstijl.bewaar(oid, logo=inhoud)
    th = [threading.Thread(target=upload, args=(lg,)) for lg in logos]
    for t in th:
        t.start()
    for t in th:
        t.join()
    huidig = db.query("SELECT rapport_logo FROM engagements WHERE id = %s", (oid,))[0]["rapport_logo"]
    assert os.path.exists(huidig) and _logos(map_) == [os.path.basename(huidig)]
