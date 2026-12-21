# =============================================================================
# tests/test_archief_klantveilig.py  -  Archief-zip: namen en inhoud (O6)
# =============================================================================
# WAT:   (1) een opdrachtnaam vol Unicode, '../', NUL of enkel leestekens geeft een
#            veilige zipnaam (en de download-header past, M4);
#        (2) elke naam ín de zip is relatief, zonder '..', backslash, NUL of
#            stuurteken, ook met een vreemde toestemmingsnaam;
#        (3) geen serverpad in opdracht.json (ook niet het logo, O6) en geen ruwe
#            fouttekst in FOUTEN.txt (een DB-melding met pad of wachtwoord).
# WAAROM: het archief is het klantdossier. Bugs: rapport_logo stond als serverpad
#        in opdracht.json; FOUTEN.txt bevatte de volledige fouttekst.
# =============================================================================
import io
import json
import zipfile

import pytest

from backend import actielog, archief, rapport, webbeveiliging


@pytest.fixture
def nep(tmp_path, monkeypatch):
    doc = tmp_path / "doc.pdf"
    doc.write_bytes(b"%PDF-1.7")
    stand = {"eng": {"id": 5, "naam": "x", "toestemming_bestand": str(doc),
                     "toestemming_naam": "a\x00b\x1b[0m.pdf",
                     "rapport_logo": "/app/results/opdrachten/5/logo.png"},
             "naam": "Klant", "log_fout": None}

    def query(sql, p=()):
        if "FROM engagements" in sql:
            return [stand["eng"]]
        if "FROM action_log" in sql and stand["log_fout"]:
            raise stand["log_fout"]
        return []
    monkeypatch.setattr(archief.db, "query", query)
    monkeypatch.setattr(rapport, "laad_opdracht", lambda oid: {"id": oid, "naam": stand["naam"]})
    monkeypatch.setattr(rapport, "laad_gegevens", lambda o: {"doelen": [], "bevindingen": []})
    monkeypatch.setattr(rapport, "genereer", lambda oid, taal, f, **_: ("<h1>r</h1>", "r") if f == "html"
                        else (_ for _ in ()).throw(rapport.RapportFout(
                            "PDF-motor niet beschikbaar: cannot load /usr/lib/libpango.so")))
    monkeypatch.setattr(actielog, "verifieer_keten", lambda: {"ok": True})
    return stand


@pytest.mark.parametrize("naam, begin", [
    ("Łódź Bakkerij 株", "archief-Łódź-Bakkerij-株-"),
    ("../../etc/passwd", "archief-etc-passwd-"),
    ("a\x00b\r\nc", "archief-a-b--c-"),
    ("!!!", "archief-5-"),
])
def test_zipnaam(nep, naam, begin):
    nep["naam"] = naam
    _, zipnaam = archief.bouw(5)
    assert zipnaam.startswith(begin) and zipnaam.endswith(".zip")
    assert "/" not in zipnaam and "\x00" not in zipnaam
    webbeveiliging.bijlage(zipnaam)["Content-Disposition"].encode("latin-1")


def test_namen_in_de_zip(nep):
    z = zipfile.ZipFile(io.BytesIO(archief.bouw(5)[0]))
    for n in z.namelist():
        assert not n.startswith("/") and ".." not in n and "\\" not in n
        assert all(ord(c) >= 32 for c in n), repr(n)


def test_geen_serverpad_en_geen_ruwe_fout(nep):
    nep["log_fout"] = RuntimeError('connection to "/var/run/postgresql" failed: password=Geheim88')
    z = zipfile.ZipFile(io.BytesIO(archief.bouw(5)[0]))
    opdracht = json.loads(z.read("opdracht/opdracht.json"))
    assert "rapport_logo" not in opdracht and "toestemming_bestand" not in opdracht
    alles = b"".join(z.read(n) for n in z.namelist()).decode("utf-8", "replace")
    assert "/app/results" not in alles and "Geheim88" not in alles and "/var/run" not in alles
    fouten = z.read("FOUTEN.txt").decode()
    assert "actielogboek: niet gelukt (RuntimeError" in fouten
    assert "rapport nl (pdf): PDF-motor niet beschikbaar\n" in fouten and "libpango" not in fouten
