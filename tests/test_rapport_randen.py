# =============================================================================
# tests/test_rapport_randen.py  -  Randen van rapport en huisstijl (backlog J8)
# =============================================================================
# WAT:   zonder DB (nep-db):
#        (1) logo: geen pad, verdwenen bestand, geen PNG/JPEG meer, te groot ->
#            gewoon geen logo; een geldige PNG wordt een data:-URI;
#        (2) huisstijl opslaan: onbekende opdracht, foute kleur, logo weghalen;
#        (3) oud schema zonder opdrachten-tabel: enkel 'Homelab' (opdracht 0);
#            een onbekende opdracht geeft RapportFout;
#        (4) hertestresultaat in elke volgorde van bewijs, en de score-keuze
#            (onleesbare score overslaan);
#        (5) nooit-fataal: logboek-anker, vorig moment en moment bewaren als de
#            DB faalt; trend met JSON als tekst; PDF-motor ontbreekt -> RapportFout;
#        (6) web-bewijs zonder 'type:' wordt in het rapport opnieuw tot pad herleid.
# WAAROM: het rapport gaat naar een klant. Een ontbrekend logo of een DB-hik mag
#        het rapport niet breken, en geen inhoud mag erdoor glippen. rapport.py en
#        huisstijl.py stonden op 87 %.
# =============================================================================
from datetime import datetime

import pytest

from backend import huisstijl, pdfmaker, rapport

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def _weg(*a, **k):
    raise RuntimeError("DB weg")


# ---------------------------------------------------------------- (1) logo
def test_logo_randen(tmp_path):
    assert huisstijl.logo_data_uri(None) is None
    assert huisstijl.logo_data_uri(str(tmp_path / "weg.png")) is None
    (tmp_path / "gif.png").write_bytes(b"GIF89a" + b"\x00" * 10)
    assert huisstijl.logo_data_uri(str(tmp_path / "gif.png")) is None
    (tmp_path / "groot.png").write_bytes(PNG + b"\x00" * huisstijl.MAX_LOGO_BYTES)
    assert huisstijl.logo_data_uri(str(tmp_path / "groot.png")) is None
    (tmp_path / "ok.png").write_bytes(PNG)
    assert huisstijl.logo_data_uri(str(tmp_path / "ok.png")).startswith("data:image/png;base64,")


# ---------------------------------------------------------------- (2) huisstijl
def test_huisstijl_bewaren_randen(monkeypatch):
    monkeypatch.setattr(huisstijl.engagements, "get", lambda eid: None)
    with pytest.raises(ValueError, match="onbekende opdracht"):
        huisstijl.bewaar(9)
    monkeypatch.setattr(huisstijl.engagements, "get", lambda eid: {"id": eid})
    with pytest.raises(ValueError):
        huisstijl.bewaar(9, kleur="rood; background:url(x)")

    sql, events = [], []
    monkeypatch.setattr(huisstijl.db, "execute", lambda q, p: sql.append((q, p)))
    monkeypatch.setattr(huisstijl.engagements, "_event", lambda *a: events.append(a))
    # Q9: het slot per opdracht vraagt een echte DB; hier een lege context.
    monkeypatch.setattr(huisstijl, "_slot", lambda eid: __import__("contextlib").nullcontext())
    huisstijl.bewaar(9, kleur="#1A2B3C", label="Vertrouwelijk", logo_weg=True)
    assert "rapport_logo=NULL" in sql[0][0] and sql[0][1][0] == "#1a2b3c"
    assert "logo=weg" in events[0][2]


# ---------------------------------------------------------------- (3) oud schema
def test_oud_schema_enkel_homelab(monkeypatch):
    monkeypatch.setattr(rapport, "_tabel_bestaat", lambda naam: False)
    assert [o["naam"] for o in rapport.lijst_opdrachten()] == ["Homelab"]
    assert rapport.laad_opdracht(rapport.HOMELAB_ID)["naam"] == "Homelab"
    with pytest.raises(rapport.RapportFout, match="enkel opdracht 0"):
        rapport.laad_opdracht(5)


def test_onbekende_opdracht(monkeypatch):
    monkeypatch.setattr(rapport, "_tabel_bestaat", lambda naam: True)
    monkeypatch.setattr(rapport.db, "query", lambda q, p=(): [])
    with pytest.raises(rapport.RapportFout, match="bestaat niet"):
        rapport.laad_opdracht(424242)


# ---------------------------------------------------------------- (4) hertest + score
WANNEER = datetime(2026, 11, 30, 10, 0)          # zonder tijdzone: telt als UTC


@pytest.mark.parametrize("b, fix, hertest, soort", [
    ({"status": "Opgelost"}, {"verified_run_id": 4, "verified_op": WANNEER, "beschrijving": "patch"}, None,
     "opgelost"),
    ({"status": "Opgelost", "hertest_resultaat": "opgelost", "hertest_run_id": 5, "hertest_at": WANNEER},
     None, None, "opgelost"),
    ({"status": "Open", "hertest_resultaat": "nog aanwezig", "hertest_run_id": 6}, None, None, "aanwezig"),
    ({"status": "Open", "last_seen_run": 7}, None, {"id": 7, "finished_at": WANNEER}, "aanwezig"),
    ({"status": "Opgelost", "last_seen_run": 3}, None, {"id": 7, "finished_at": WANNEER}, "opgelost"),
    # Een aanvaard risico of een met de hand gesloten bevinding is niet "bevestigd door hertest".
    ({"status": "Geaccepteerd risico", "hertest_resultaat": "opgelost", "hertest_run_id": 5}, None, None,
     "afgesloten_zonder"),
    ({"status": "Geaccepteerd risico", "last_seen_run": 3}, None, {"id": 7, "finished_at": WANNEER},
     "afgesloten_zonder"),
    ({"status": "Gefixt"}, {"verified_run_id": 4, "verified_op": WANNEER, "beschrijving": "patch"}, None,
     "afgesloten_zonder"),
    ({"status": "Geaccepteerd risico"}, None, None, "afgesloten_zonder"),
    ({"status": "Open"}, None, {"id": 7}, "niet"),
])
def test_hertestresultaat_volgorde(b, fix, hertest, soort):
    for taal in ("nl", "en"):
        r = rapport.hertest_resultaat(b, fix, hertest, taal)
        assert r["soort"] == soort and r["tekst"]
    if fix:
        assert "patch" in r["fix"]


def test_score_keuze_slaat_onleesbare_over():
    score, vector, bron = rapport._cvss({"cvss_score": "geen", "ai_score": 6.25})
    assert bron == "AI" and score == round(6.25, 1) and vector is None
    assert rapport._cvss({"cvss_score": None, "ai_score": None, "default_score": 4})[2] == "module"


def test_naieve_datum_als_utc():
    # 10:00 UTC = 11:00 in Brussel (wintertijd).
    assert "11:00" in rapport._fmt(WANNEER, "nl")


# ---------------------------------------------------------------- (5) nooit-fataal
def test_db_fouten_breken_het_rapport_niet(monkeypatch):
    from backend import actielog
    monkeypatch.setattr(actielog, "verifieer_keten", _weg)
    assert rapport._logboek_anker(1) is None
    monkeypatch.setattr(rapport.db, "query", _weg)
    assert rapport.vorig_moment(1) is None
    monkeypatch.setattr(rapport.db, "execute", _weg)
    rapport.bewaar_moment(1, "nl", [{"ernst": "HOOG", "open": 2}])     # geen exceptie


def test_trend_met_json_als_tekst():
    telling = [{"ernst": "HOOG", "open": 1}, {"ernst": "MIDDEL", "open": 3}]
    zin = rapport.bereken_trend(telling, {"open_per_ernst": '{"HOOG": 3, "MIDDEL": 3}',
                                          "aantal_open": 6, "gemaakt_op": WANNEER}, "nl")
    assert zin is not None
    assert telling[0]["verschil"] == -2 and telling[1]["verschil"] == 0
    assert rapport.bereken_trend(telling, None, "nl") is None


def test_pdf_motor_ontbreekt(monkeypatch):
    def zonder(*_a, **_k):
        raise pdfmaker.GeenMotor("cannot load library libpango")
    monkeypatch.setattr(pdfmaker, "maak", zonder)
    with pytest.raises(rapport.RapportFout, match="PDF-motor niet beschikbaar"):
        rapport.render_pdf("<p>x</p>")


# ---------------------------------------------------------------- (6) web-bewijs
def test_oud_web_bewijs_wordt_pad():
    b = {"title": "Web: blootgestelde .git-repository", "categorie": "web",
         "evidence": "/.git/config\n[core]\n\tpassword = Geheim123\nurl = https://x"}
    tekst = rapport.veilig_bewijs(b)
    assert "Geheim123" not in tekst and "[core]" not in tekst and "/.git/config" in tekst
