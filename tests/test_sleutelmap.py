# =============================================================================
# tests/test_sleutelmap.py  -  Sleutels apart van de data (SLEUTEL_DIR)
# =============================================================================
# WAT:   een nieuwe installatie maakt haar sleutels in SLEUTEL_DIR; een bestaande neemt de
#        oude over (niets opnieuw versleutelen, niemand opnieuw inloggen); zonder
#        SLEUTEL_DIR blijft alles zoals het was; een onbruikbare map breekt niets.
# WAAROM: een verkeerde stap hier maakt alle bewaarde geheimen onleesbaar.
# =============================================================================
import os

import pytest

from backend import auth, geheimkluis
from backend.config import config


@pytest.fixture
def mappen(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setattr(config, "SLEUTEL_DIR", str(tmp_path / "keys"))
    monkeypatch.setattr(config, "GEHEIM_SLEUTEL_FILE", str(tmp_path / "nergens"))
    monkeypatch.setattr(config, "AUTH_SESSION_SECRET_FILE", str(tmp_path / "ook_nergens"))
    monkeypatch.setattr(geheimkluis, "_sleutel_cache", None)
    monkeypatch.setattr(geheimkluis, "_gewaarschuwd", False)
    return tmp_path


def test_nieuwe_installatie(mappen):
    geheimkluis.bereid_voor()
    geheimkluis.schrijf(str(mappen / "results" / "g"), "x", "geheim-token", "ctx")
    sessie = auth.sessie_sleutel()
    assert len(sessie) >= 32 and sessie == auth.sessie_sleutel()
    assert sorted(os.listdir(mappen / "keys")) == ["geheim_sleutel", "session_secret"]
    assert not (mappen / "results" / "sleutel").exists()
    assert oct((mappen / "keys").stat().st_mode)[-3:] == "700"
    for f in (mappen / "keys").iterdir():
        assert oct(f.stat().st_mode)[-3:] == "600"


def test_bestaande_installatie_neemt_over(mappen, monkeypatch, caplog):
    monkeypatch.setattr(config, "SLEUTEL_DIR", "")
    geheimkluis.schrijf(str(mappen / "results" / "g"), "x", "geheim-token", "ctx")
    sessie = auth.sessie_sleutel()
    # Upgrade: dezelfde sleutels, en de oude kopie blijft staan tot de beheerder ze wist.
    monkeypatch.setattr(config, "SLEUTEL_DIR", str(mappen / "keys"))
    monkeypatch.setattr(geheimkluis, "_sleutel_cache", None)
    with caplog.at_level("INFO"):
        geheimkluis.bereid_voor()
    assert "delete the old copies" in caplog.text
    assert auth.sessie_sleutel() == sessie
    oud = mappen / "results" / "sleutel"
    assert (oud / "geheim_sleutel").read_text() == (mappen / "keys" / "geheim_sleutel").read_text()
    for f in list(oud.iterdir()):
        f.unlink()
    monkeypatch.setattr(geheimkluis, "_sleutel_cache", None)
    geheimkluis.bereid_voor()
    assert auth.sessie_sleutel() == sessie
    assert geheimkluis.lees(str(mappen / "results" / "g"), "x", "ctx") == "geheim-token"


def test_andere_sleutel_in_de_oude_map_blijft_leesbaar(mappen, monkeypatch):
    monkeypatch.setattr(config, "SLEUTEL_DIR", "")
    geheimkluis.schrijf(str(mappen / "g"), "x", "geheim-token", "ctx")
    monkeypatch.setattr(config, "SLEUTEL_DIR", str(mappen / "keys"))
    monkeypatch.setattr(geheimkluis, "_sleutel_cache", None)
    (mappen / "keys").mkdir()
    (mappen / "keys" / "geheim_sleutel").write_text("ab" * 32)
    geheimkluis.bereid_voor()
    assert (mappen / "keys" / "geheim_sleutel").read_text() == "ab" * 32      # nooit overschreven
    assert geheimkluis.lees(str(mappen / "g"), "x", "ctx") == "geheim-token"


def test_ingestelde_sessiesleutel_gaat_voor(mappen, monkeypatch):
    (mappen / "eigen").write_text("z" * 40)
    monkeypatch.setattr(config, "AUTH_SESSION_SECRET_FILE", str(mappen / "eigen"))
    geheimkluis.bereid_voor()
    assert auth.sessie_sleutel() == "z" * 40
    assert not (mappen / "keys" / "session_secret").exists()


def test_onbruikbare_map_valt_terug(mappen, monkeypatch):
    (mappen / "bestand").write_text("x")
    monkeypatch.setattr(config, "SLEUTEL_DIR", str(mappen / "bestand" / "keys"))
    geheimkluis.bereid_voor()
    assert config.SLEUTEL_DIR == ""
    assert len(geheimkluis.sleutels()) == 1 and (mappen / "results" / "sleutel" / "geheim_sleutel").exists()


def test_zelfde_map_of_leeg_doet_niets(mappen, monkeypatch):
    for w in ("", str(mappen / "results" / "sleutel")):
        monkeypatch.setattr(config, "SLEUTEL_DIR", w)
        geheimkluis.bereid_voor()
        assert not (mappen / "results").exists()


def test_afgeleide_sleutel_is_apart_en_stabiel(mappen):
    a = geheimkluis.afgeleide_sleutels("actielogboek")
    assert a == geheimkluis.afgeleide_sleutels("actielogboek")
    assert a != geheimkluis.afgeleide_sleutels("iets anders") and a[0] not in geheimkluis.sleutels()
