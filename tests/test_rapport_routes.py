# =============================================================================
# tests/test_rapport_routes.py  -  Rapport-, export- en archiefroutes via de app (G9)
# =============================================================================
# WAT:   de randen van de routes die klantgegevens naar buiten brengen, zonder DB
#        (generator, export en archief nagebootst):
#        (1) /opdrachten/{id}/rapport: bekijken en directe PDF komen in het
#            logboek (I2); onbekende taal of formaat valt terug op nl/html,
#            onbekende opdracht = 404, geen PDF-motor = 503, volle wachtrij = 429,
#            een foutmelding wordt ge-escaped;
#        (2) bevindingen-export: onbekende opdracht = 404, een logboekfout houdt de
#            download niet tegen, de bestandsnaam is veilig;
#        (3) archief.zip: komt met naam, sha256 en actor in het actielogboek; een
#            fout stuurt terug naar /opdrachten met de melding, zonder logregel.
# WAAROM: test_rapportjob.py dekt de PDF-wachtrij en test_export.py de inhoud;
#        de foutpaden en de logging van wie welk dossier meenam stonden nergens.
# =============================================================================
import hashlib

import pytest
from fastapi.testclient import TestClient

from backend import actielog, archief, export, rapport, rapportjob
from backend.config import config


@pytest.fixture
def c(monkeypatch):
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    gelogd = []
    monkeypatch.setattr(actielog, "log_actie", lambda *a, **k: gelogd.append((a[0], k)))
    cl = TestClient(app, follow_redirects=False)
    cl.gelogd = gelogd
    return cl


# ---------------------------------------------------------------- (1) rapport
def test_taal_en_formaat_vallen_terug(c, monkeypatch):
    gevraagd = []
    monkeypatch.setattr(rapport, "genereer",
                        lambda oid, taal, formaat: gevraagd.append((oid, taal, formaat)) or ("<h1>ok</h1>", "r.html"))
    r = c.get("/opdrachten/4/rapport?taal=fr&formaat=docx")
    assert r.status_code == 200 and "<h1>ok</h1>" in r.text
    assert gevraagd == [(4, "nl", "html")]
    c.get("/opdrachten/4/rapport?taal=en")
    assert gevraagd[-1] == (4, "en", "html")
    # I2: elk bekijken staat in het logboek, met opdracht en taal.
    assert [s for s, _ in c.gelogd] == ["rapport.bekeken", "rapport.bekeken"]
    assert c.gelogd[-1][1]["resultaat"] == "HTML en" and c.gelogd[-1][1]["doel"] == "opdracht 4"


def test_bekijken_logfout_houdt_rapport_niet_tegen(c, monkeypatch):
    monkeypatch.setattr(rapport, "genereer", lambda oid, taal, formaat: ("<h1>ok</h1>", "r.html"))

    def boem(*a, **k):
        raise RuntimeError("logboek stuk")
    monkeypatch.setattr(actielog, "log_actie", boem)
    assert c.get("/opdrachten/4/rapport").status_code == 200


@pytest.mark.parametrize("melding, code", [
    ("opdracht 7 bestaat niet", 404),
    ("enkel opdracht 0 kan zonder DB", 404),
    ("PDF-motor niet beschikbaar: <script>x</script>", 503),
])
def test_rapportfout_geeft_juiste_code_en_escaped(c, monkeypatch, melding, code):
    def boem(*a):
        raise rapport.RapportFout(melding)
    monkeypatch.setattr(rapport, "genereer", boem)
    r = c.get("/opdrachten/7/rapport?formaat=pdf&direct=1")
    assert r.status_code == code
    assert "<script>" not in r.text
    assert c.gelogd == []                       # niets gemaakt = niets gelogd


def test_volle_wachtrij_geeft_429(c, monkeypatch):
    monkeypatch.setattr(rapport, "laad_opdracht", lambda oid: {"id": oid})

    def vol(*a, **k):
        raise rapportjob.RapportJobFout("wachtrij vol (3 rapporten)")
    monkeypatch.setattr(rapportjob, "start", vol)
    r = c.get("/opdrachten/2/rapport?formaat=pdf")
    assert r.status_code == 429 and "wachtrij vol" in r.text


def test_pdf_direct_is_download(c, monkeypatch):
    monkeypatch.setattr(rapport, "genereer", lambda oid, taal, formaat: (b"%PDF-1.7", f"rapport-{oid}-{taal}.pdf"))
    r = c.get("/opdrachten/5/rapport?formaat=pdf&direct=1&taal=en")
    assert r.headers["content-type"] == "application/pdf"
    assert [s for s, _ in c.gelogd] == ["rapport.download"]      # I2: ook de directe PDF
    assert 'attachment; filename="rapport-5-en.pdf"' == r.headers["content-disposition"]


# ---------------------------------------------------------------- (2) export
def test_export_onbekende_opdracht_404(c, monkeypatch):
    def boem(oid, taal):
        raise rapport.RapportFout("opdracht 8 bestaat niet")
    monkeypatch.setattr(export, "items", boem)
    assert c.get("/opdrachten/8/bevindingen.json").status_code == 404
    assert c.gelogd == []


def test_export_logfout_houdt_download_niet_tegen(c, monkeypatch):
    monkeypatch.setattr(export, "items", lambda oid, taal: ({"naam": "../Klant A/..", "id": oid}, []))

    def boem(*a, **k):
        raise RuntimeError("logboek stuk")
    monkeypatch.setattr(actielog, "log_actie", boem)
    r = c.get("/opdrachten/3/bevindingen.csv?taal=xx")
    assert r.status_code == 200
    naam = r.headers["content-disposition"]
    assert "/" not in naam.split("filename=")[1] and " " not in naam.split("filename=")[1]


# ---------------------------------------------------------------- (3) archief
def test_archief_wordt_gelogd_met_hash(c, monkeypatch):
    data = b"PK\x03\x04nep-zip"
    monkeypatch.setattr(archief, "bouw", lambda eid: (data, f"opdracht-{eid}.zip"))
    r = c.get("/opdrachten/6/archief.zip")
    assert r.status_code == 200 and r.content == data
    assert r.headers["content-type"] == "application/zip"
    assert 'filename="opdracht-6.zip"' in r.headers["content-disposition"]
    (soort, k), = c.gelogd
    assert soort == "opdracht.archief" and k["doel"] == "opdracht 6"
    assert k["details"] == {"opdracht_id": 6, "sha256": hashlib.sha256(data).hexdigest()}
    assert k["actor"]


def test_archief_fout_stuurt_terug_zonder_log(c, monkeypatch):
    def boem(eid):
        raise rapport.RapportFout("opdracht 6 bestaat niet")
    monkeypatch.setattr(archief, "bouw", boem)
    r = c.get("/opdrachten/6/archief.zip")
    assert r.status_code == 303 and r.headers["location"].startswith("/opdrachten?fout=")
    assert "bestaat%20niet" in r.headers["location"]
    assert c.gelogd == []
