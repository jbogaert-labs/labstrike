# =============================================================================
# tests/test_archief_randen.py  -  Opdracht-archief: randen en zip-slip (I7)
# =============================================================================
# WAT:   archief.bouw() zonder DB (rapport, DB en logboek nagebootst):
#        (1) bugfix: de originele naam van het toestemmingsdocument werd enkel met
#            os.path.basename opgeschoond; 'x\..\..\y.pdf' bleef op Linux staan en
#            werd een zip-item dat bij uitpakken op Windows buiten de map schrijft.
#            Nu: enkel veilige tekens, zowel bij upload als in het archief;
#        (2) wat niet lukt (geen PDF-motor, document weg van schijf, logboek
#            onleesbaar) komt in FOUTEN.txt en het archief komt er toch;
#        (3) het manifest klopt voor elk bestand, en commando's in runs.json zijn
#            geredigeerd.
# WAAROM: het archief is wat een klant bewaart als bewijs. Het moet altijd
#        gemaakt kunnen worden, veilig uit te pakken zijn en nagerekend kunnen worden.
#        archief.py stond op 84 %.
# =============================================================================
import hashlib
import io
import zipfile

import pytest

from backend import actielog, archief, engagements, rapport


@pytest.fixture
def nep(tmp_path, monkeypatch):
    doc = tmp_path / "toestemming-abc.pdf"
    doc.write_bytes(b"%PDF-1.7 getekend")
    eng = {"id": 5, "naam": "Klant/Z", "toestemming_bestand": str(doc),
           "toestemming_naam": "..\\..\\Windows\\evil.pdf"}
    stand = {"eng": eng, "pdf_stuk": False, "log_stuk": False}

    def query(sql, p=()):
        if "FROM engagements" in sql:
            return [stand["eng"]]
        if "FROM attack_runs r" in sql:
            return [{"id": 1, "command": "hydra -l admin --password Geheim77 ssh://x"}]
        if "FROM action_log" in sql:
            if stand["log_stuk"]:
                raise RuntimeError("tabel weg")
            return [{"id": 9, "actie": "x"}]
        return []
    monkeypatch.setattr(archief.db, "query", query)
    monkeypatch.setattr(rapport, "laad_opdracht", lambda oid: {"id": oid, "naam": "Klant/Z"})
    monkeypatch.setattr(rapport, "laad_gegevens", lambda o: {"doelen": [], "bevindingen": []})

    def genereer(oid, taal, formaat, **_):
        if formaat == "pdf" and stand["pdf_stuk"]:
            raise rapport.RapportFout("PDF-motor niet beschikbaar")
        return ("<h1>r</h1>", "r.html") if formaat == "html" else (b"%PDF", "r.pdf")
    monkeypatch.setattr(rapport, "genereer", genereer)
    monkeypatch.setattr(actielog, "verifieer_keten", lambda: {"ok": True})
    return stand, doc


def _zip(data):
    return zipfile.ZipFile(io.BytesIO(data))


# ---------------------------------------------------------------- (1) zip-slip
def test_geen_pad_in_zip_namen(nep):
    data, naam = archief.bouw(5)
    namen = _zip(data).namelist()
    assert "opdracht/toestemming/evil.pdf" in namen
    assert all(".." not in n and "\\" not in n for n in namen), namen
    assert naam.startswith("archief-Klant-Z-")


@pytest.mark.parametrize("invoer, uit", [
    ("scope.pdf", "scope.pdf"), ("..\\..\\evil.pdf", "evil.pdf"), ("a/b/../c.pdf", "c.pdf"),
    (".verborgen.pdf", "verborgen.pdf"), ("Klant É 1.pdf", "Klant _ 1.pdf"), ("Getekend contract.pdf", "Getekend contract.pdf"), ("", "toestemming"),
    (None, "toestemming"), ("..", "toestemming")])
def test_veilige_bestandsnaam(invoer, uit):
    assert engagements.veilige_bestandsnaam(invoer) == uit


# ---------------------------------------------------------------- (2) fouten
def test_wat_niet_lukt_komt_in_fouten(nep):
    stand, doc = nep
    stand["pdf_stuk"] = True
    stand["log_stuk"] = True
    doc.unlink()
    z = _zip(archief.bouw(5)[0])
    fouten = z.read("FOUTEN.txt").decode()
    assert "rapport nl (pdf): PDF-motor niet beschikbaar" in fouten
    # O6: een onverwachte fout komt enkel als soort in het archief (dat naar de klant
    # gaat), niet met haar tekst.
    assert "niet meer op schijf" in fouten and "actielogboek: niet gelukt (RuntimeError" in fouten
    assert "tabel weg" not in fouten
    assert "rapport/rapport-nl.html" in z.namelist() and "rapport/rapport-nl.pdf" not in z.namelist()


# ---------------------------------------------------------------- (3) manifest
def test_manifest_klopt_en_commando_geredigeerd(nep):
    z = _zip(archief.bouw(5)[0])
    regels = z.read("MANIFEST.sha256").decode().splitlines()
    assert len(regels) == len(z.namelist()) - 1
    for regel in regels:
        hash_, naam = regel.split("  ", 1)
        assert hashlib.sha256(z.read(naam)).hexdigest() == hash_, naam
    runs = z.read("data/runs.json").decode()
    assert "Geheim77" not in runs and "FOUTEN.txt" not in z.namelist()
    assert "toestemming_bestand" not in z.read("opdracht/opdracht.json").decode()


def test_keten_een_keer_gecontroleerd(monkeypatch):
    # Het archief controleert de hash-keten één keer en geeft die uitkomst door aan
    # beide rapporten en aan logboek/keten.json (elke controle loopt alle regels af).
    from backend import actielog, archief, rapport
    tellingen = []
    keten = {"ok": True, "aantal": 1, "laatste_id": 1, "laatste_hash": "h"}
    monkeypatch.setattr(actielog, "verifieer_keten", lambda *a, **k: tellingen.append(1) or keten)
    gekregen = []
    monkeypatch.setattr(rapport, "genereer",
                        lambda oid, taal, f, keten=None: gekregen.append(keten) or ("<h1>r</h1>", "r"))
    monkeypatch.setattr(rapport, "laad_opdracht", lambda oid: {"id": oid, "naam": "x"})
    monkeypatch.setattr(archief.db, "query", lambda *a, **k: [])
    monkeypatch.setattr(archief, "_actielog_regels", lambda oid: [])
    try:
        archief.bouw(1)
    except Exception:
        pass   # onderdelen zonder echte DB mogen falen; het gaat om de ketencontrole
    assert len(tellingen) == 1
    assert gekregen and all(k is keten for k in gekregen)
