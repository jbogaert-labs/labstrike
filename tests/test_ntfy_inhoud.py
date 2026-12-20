# =============================================================================
# tests/test_ntfy_inhoud.py  -  Wat er in een ntfy-melding mag staan (backlog K8)
# =============================================================================
# WAT:   zonder netwerk en zonder DB:
#        (1) run-diff-melding: enkel ernst, titel en poort; nooit bewijs, waarom of
#            een wachtwoord, ook als de items die velden meedragen; het opdracht-
#            NUMMER in de titel, nooit de naam/klant;
#        (2) bugfix: de opdracht-einde-melding zette de opdrachtnaam (vaak = klant)
#            in de titel; nu het nummer, zoals de run-diff al deed;
#        (3) weekoverzicht: tellingen, scores en hostnamen, geen bewijs;
#        (4) ntfy zelf: het token gaat als header, en een fout noemt nooit de URL
#            of het topic.
# WAAROM: ntfy kan een externe server zijn (ntfy.sh); wie het topic kent, leest mee.
#        Een melding hoort kort en zonder klantgegevens of geheimen te zijn.
# =============================================================================
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from backend import ntfy, opdrachtwacht, rundiff, weekoverzicht
from backend.config import config

GEHEIM = "Zomer2024!"
KLANT = "Bakkerij Janssens BV"


def _item(**kw):
    i = {"id": "F-1", "severity": "HOOG", "title": "SSH: zwakke inloggegevens", "port": 22, "proto": "tcp",
         "evidence": f"root:{GEHEIM} - Valid credentials", "why": f"wachtwoord {GEHEIM}"}
    i.update(kw)
    return i


# ---------------------------------------------------------------- (1) run-diff
def test_run_diff_melding_zonder_bewijs():
    from backend import meldproblemen
    maak = meldproblemen.tekst_bevindingen("nas")
    titel, tekst = maak({"F-1": _item(), "F-2": _item(id="F-2", was="LAAG")}, ["F-1", "F-2"],
                        {"herhalingen": 0})
    assert "SSH: zwakke inloggegevens :22/tcp" in tekst
    assert GEHEIM not in titel + tekst and "Valid credentials" not in tekst


def test_run_diff_titel_met_nummer_niet_naam(monkeypatch):
    verstuurd = []
    monkeypatch.setattr(rundiff.ntfy, "enabled", lambda: True)
    monkeypatch.setattr(rundiff.ntfy, "verstuur", lambda titel, tekst, **k: verstuurd.append((titel, tekst)))
    monkeypatch.setattr(rundiff, "_markeer", lambda *a: None)
    monkeypatch.setattr(config, "NTFY_MIN_SEVERITY", "INFO")
    from backend import engagements
    monkeypatch.setattr(engagements, "actief", lambda: {"id": 7, "naam": KLANT, "klant": KLANT})
    rundiff._verstuur([{"target_id": 1, "doel": "10.0.250.167", "diff_id": None,
                        "verschil": {"nieuw": [_item()], "weg": [], "erger": []}}])
    titel, tekst = verstuurd[0]
    assert titel.startswith("[opdracht #7]")
    assert KLANT not in titel + tekst and GEHEIM not in titel + tekst


# ---------------------------------------------------------------- (2) opdracht-einde
@pytest.mark.parametrize("eind_over, soort", [(timedelta(hours=-1), "verlopen"), (timedelta(hours=2), "bijna-einde")])
def test_opdrachtmelding_zonder_klantnaam(monkeypatch, eind_over, soort):
    nu = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
    e = {"id": 12, "naam": KLANT, "klant": KLANT, "actief": True, "venster_eind": nu + eind_over}
    verstuurd, events = [], []
    monkeypatch.setattr(config, "OPDRACHT_WAARSCHUW_UUR", 24)
    monkeypatch.setattr(opdrachtwacht.engagements, "actief", lambda: e)
    monkeypatch.setattr(opdrachtwacht.engagements, "_event", lambda *a: events.append(a))
    monkeypatch.setattr(opdrachtwacht, "_al_gemeld", lambda *a: False)
    # R7: het slot vraagt een echte DB; hier altijd "mag".
    monkeypatch.setattr(opdrachtwacht, "_slot", lambda: __import__("contextlib").nullcontext(True))
    monkeypatch.setattr(opdrachtwacht.ntfy, "enabled", lambda: True)
    monkeypatch.setattr(opdrachtwacht.ntfy, "verstuur", lambda titel, tekst, **k: verstuurd.append((titel, tekst)))
    assert opdrachtwacht.controleer(nu) == soort
    titel, tekst = verstuurd[0]
    assert "#12" in titel and KLANT not in titel + tekst


# ---------------------------------------------------------------- (3) weekoverzicht
def test_weekoverzicht_zonder_bewijs():
    inhoud = {"periode": ["23-11", "29-11"],
              "totaal": {"gem_score": 71.5, "vorige_gem_score": 70.0, "doelen": 2, "nieuw": 1, "nieuw_hoog": 1,
                         "opgelost": 0, "open_hoog": 1, "runs": 4, "runs_fout": 0},
              "doelen": [{"ip": "10.0.250.167", "hostname": "nas", "score": 43,
                          "evidence": GEHEIM}]}
    titel, tekst = weekoverzicht.melding(inhoud)
    assert "nas 43" in tekst and GEHEIM not in titel + tekst


# ---------------------------------------------------------------- (4) ntfy
def test_token_als_header_en_fout_zonder_topic(monkeypatch, tmp_path):
    (tmp_path / "tok").write_text("tk_geheim_123\n")
    monkeypatch.setattr(config, "NTFY_URL", "https://ntfy.sh")
    monkeypatch.setattr(config, "NTFY_TOPIC", "geheim-topic-abc")
    monkeypatch.setattr(config, "NTFY_TOKEN_FILE", str(tmp_path / "tok"))
    gezien = []
    monkeypatch.setattr(ntfy.httpx, "post", lambda url, **k: gezien.append((url, k)) or httpx.Response(200))
    ntfy.verstuur("t", "x")
    url, k = gezien[0]
    assert k["headers"]["Authorization"] == "Bearer tk_geheim_123" and "tk_geheim" not in url

    def weg(url, **k):
        raise httpx.ConnectError(f"kan {url} niet bereiken")
    monkeypatch.setattr(ntfy.httpx, "post", weg)
    # Andere inhoud dan hierboven: anders zou het ontdubbelen (8/12) de fout maskeren.
    with pytest.raises(ntfy.NtfyError) as fout:
        ntfy.verstuur("t", "x2")
    assert "geheim-topic" not in str(fout.value) and "ntfy.sh" not in str(fout.value)
    monkeypatch.setattr(ntfy.httpx, "post", lambda url, **k: httpx.Response(403, text="topic geheim-topic-abc"))
    with pytest.raises(ntfy.NtfyError) as fout:
        ntfy.verstuur("t", "x3")
    assert "geheim-topic" not in str(fout.value)
