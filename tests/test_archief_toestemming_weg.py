# =============================================================================
# tests/test_archief_toestemming_weg.py  -  Archief zonder toestemmingsdocument (S7)
# =============================================================================
# WAT:   het toestemmingsdocument staat in de DB maar is weg, is een map, is
#        onleesbaar of verdwijnt net tussen controle en lezen: de zip komt er toch,
#        met FOUTEN.txt en opdracht/toestemming/ONTBREEKT.txt (naam + SHA-256 van
#        de upload). Geen serverpad in die tekst. Een aanwezig document zit er gewoon in.
# WAAROM: vroeger: os.path.isfile() en dan open(). Onleesbaar (rechten) of net
#        weggehaald gaf een crash, en dan kreeg de klant helemaal geen dossier.
# =============================================================================
import builtins
import io
import zipfile

import pytest

from backend import actielog, archief, rapport

SHA = "ab" * 32


@pytest.fixture
def nep(tmp_path, monkeypatch):
    stand = {"eng": {"id": 5, "naam": "x", "toestemming_bestand": str(tmp_path / "weg.pdf"),
                     "toestemming_naam": "Toestemming Klant.pdf", "toestemming_sha256": SHA}}

    def query(sql, p=()):
        return [stand["eng"]] if "FROM engagements" in sql else []
    monkeypatch.setattr(archief.db, "query", query)
    monkeypatch.setattr(rapport, "laad_opdracht", lambda oid: {"id": oid, "naam": "Klant"})
    monkeypatch.setattr(rapport, "laad_gegevens", lambda o: {"doelen": [], "bevindingen": []})
    monkeypatch.setattr(rapport, "genereer", lambda oid, taal, f, **_: ("<h1>r</h1>", "r") if f == "html" else (b"%PDF", "r"))
    monkeypatch.setattr(actielog, "verifieer_keten", lambda: {"ok": True})
    return stand


def _zip(nep):
    return zipfile.ZipFile(io.BytesIO(archief.bouw(5)[0]))


def _controle(z, reden):
    namen = z.namelist()
    assert "rapport/rapport-nl.html" in namen and "MANIFEST.sha256" in namen
    assert f"toestemmingsdocument {reden}" in z.read("FOUTEN.txt").decode()
    ontbreekt = z.read("opdracht/toestemming/ONTBREEKT.txt").decode()
    assert "Toestemming Klant.pdf" in ontbreekt and SHA in ontbreekt
    assert "/tmp" not in ontbreekt and "weg.pdf" not in ontbreekt
    # MANIFEST dekt ook de vermelding.
    assert "opdracht/toestemming/ONTBREEKT.txt" in z.read("MANIFEST.sha256").decode()


def test_bestand_weg(nep):
    _controle(_zip(nep), "staat in de DB maar niet meer op schijf")


def test_pad_is_een_map(nep, tmp_path):
    (tmp_path / "map").mkdir()
    nep["eng"]["toestemming_bestand"] = str(tmp_path / "map")
    _controle(_zip(nep), "staat in de DB maar niet meer op schijf")


@pytest.mark.parametrize("fout", [PermissionError, FileNotFoundError])
def test_onleesbaar_of_net_weg(nep, tmp_path, monkeypatch, fout):
    doc = tmp_path / "doc.pdf"
    doc.write_bytes(b"%PDF")
    nep["eng"]["toestemming_bestand"] = str(doc)
    echt = builtins.open

    def nep_open(pad, *a, **k):
        if str(pad) == str(doc):
            raise fout(13, "nee", str(pad))
        return echt(pad, *a, **k)
    monkeypatch.setattr(builtins, "open", nep_open)
    reden = ("kon niet gelezen worden (PermissionError)" if fout is PermissionError
             else "staat in de DB maar niet meer op schijf")
    _controle(_zip(nep), reden)


def test_rare_sha_wordt_onbekend(nep):
    nep["eng"]["toestemming_sha256"] = "<script>"
    z = _zip(nep)
    assert "SHA-256 bij upload: onbekend" in z.read("opdracht/toestemming/ONTBREEKT.txt").decode()


def test_aanwezig_document_zit_erin(nep, tmp_path):
    doc = tmp_path / "doc.pdf"
    doc.write_bytes(b"%PDF-1.7 echt")
    nep["eng"]["toestemming_bestand"] = str(doc)
    z = _zip(nep)
    docs = [n for n in z.namelist() if n.startswith("opdracht/toestemming/")]
    assert len(docs) == 1 and z.read(docs[0]) == b"%PDF-1.7 echt" and docs[0].endswith(".pdf")
    assert "FOUTEN.txt" not in z.namelist()
    assert "opdracht/toestemming/ONTBREEKT.txt" not in z.namelist()


def test_geen_toestemming_geen_vermelding(nep):
    nep["eng"]["toestemming_bestand"] = None
    z = _zip(nep)
    assert "FOUTEN.txt" not in z.namelist()
    assert not any(n.startswith("opdracht/toestemming/") for n in z.namelist())
