# =============================================================================
# tests/test_huisstijl.py  -  Rapport in klantstijl (backlog A1), zonder DB
# =============================================================================
# WAT:   kleur enkel #rrggbb, logo enkel PNG/JPEG (op inhoud, niet op naam), label
#        zonder CSS-tekens, en het rapport toont kleur/label/opsteller/logo als
#        data:-URI zonder het serverpad van het logo.
# WAAROM: het rapport gaat naar klanten; de huisstijl mag geen CSS/HTML of
#        serverpaden in het document kunnen smokkelen.
# =============================================================================
from datetime import datetime, timezone

import pytest

from backend import huisstijl, rapport

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
NU = datetime(2026, 11, 30, 18, 0, tzinfo=timezone.utc)


def test_kleur_validatie():
    assert huisstijl.kleur_of_standaard("#AABBCC") == "#aabbcc"
    assert huisstijl.kleur_of_standaard("red; } body { x") == huisstijl.STANDAARD_KLEUR
    assert huisstijl.kleur_of_standaard(None) == huisstijl.STANDAARD_KLEUR


def test_logo_type_op_inhoud():
    assert huisstijl.logo_type(PNG) == ("image/png", ".png")
    assert huisstijl.logo_type(b"\xff\xd8\xff\xe0rest")[0] == "image/jpeg"
    assert huisstijl.logo_type(b"<svg onload=alert(1)>") is None


@pytest.fixture
def nep_db(monkeypatch, tmp_path):
    from backend import db, engagements
    calls = []
    monkeypatch.setattr(engagements, "get", lambda eid: {"id": eid, "actief": True})
    monkeypatch.setattr(engagements, "_event", lambda *a, **k: None)
    monkeypatch.setattr(engagements, "_opslagmap", lambda eid: str(tmp_path))
    monkeypatch.setattr(db, "execute", lambda sql, p=None: calls.append((sql, p)))
    # Q9: geen echte DB: het slot per opdracht wordt een lege context.
    monkeypatch.setattr(huisstijl, "_slot", lambda eid: __import__("contextlib").nullcontext())
    return calls


def test_bewaar_weigert_foute_invoer(nep_db):
    with pytest.raises(ValueError):
        huisstijl.bewaar(1, kleur="rood")
    with pytest.raises(ValueError):
        huisstijl.bewaar(1, logo=b"<svg/>")
    with pytest.raises(ValueError):
        huisstijl.bewaar(1, logo=PNG + b"\x00" * huisstijl.MAX_LOGO_BYTES)
    assert nep_db == []


def test_bewaar_ook_bij_actieve_opdracht_en_label_opgeschoond(nep_db, tmp_path):
    huisstijl.bewaar(1, kleur="#123456", label='Vertrouwelijk"} body{x', logo=PNG)
    sql, params = nep_db[0]
    assert "rapport_logo=%s" in sql
    assert params[0] == "#123456" and params[1] == "Vertrouwelijk bodyx"
    assert str(params[3]).startswith(str(tmp_path)) and params[3].endswith(".png")


def test_rapport_toont_stijl_zonder_logopad(tmp_path):
    logo = tmp_path / "logo-abc.png"
    logo.write_bytes(PNG)
    o = rapport.normaliseer_opdracht({"id": 3, "naam": "Klant Y", "rapport_kleur": "#0a7f3f",
                                      "rapport_label": "TLP:AMBER", "rapport_opsteller": "Jonas",
                                      "rapport_logo": str(logo)})
    ctx = rapport.bouw_context(o, {"doelen": [], "bevindingen": [], "fixes": [], "hertests": [],
                                   "stats": {}}, "nl", NU)
    html = rapport.render_html(ctx)
    assert "--accent: #0a7f3f" in html and "TLP:AMBER" in html and "Jonas" in html
    assert "data:image/png;base64," in html
    assert str(tmp_path) not in html


def test_rapport_zonder_stijl_blijft_zoals_vroeger():
    o = rapport.normaliseer_opdracht({"id": 4, "naam": "Homelab"})
    ctx = rapport.bouw_context(o, {"doelen": [], "bevindingen": [], "fixes": [], "hertests": [],
                                   "stats": {}}, "en", NU)
    html = rapport.render_html(ctx)
    assert "Confidential" in html and "<img" not in html
