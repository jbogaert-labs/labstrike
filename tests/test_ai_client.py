# =============================================================================
# tests/test_ai_client.py  -  AI-beoordeling tegen een nep-Ollama (backlog E3)
# =============================================================================
# WAT:   backend/ai.py zonder echte Ollama: de call zelf (payload, elke foutsoort),
#        het normaliseren van rommel-antwoorden, en de remmen van de sweep: stoppen
#        bij onbereikbaar / verkeerd model / N fouten op rij, geen misleidend groen
#        "0 van X", exponentiële backoff, pauze na AI_SWEEP_MAX_FOUTEN, hervatten,
#        en dat een overgeslagen automatische sweep niet als fout telt.
# WAAROM: op 24-11 liep de CPU van de AI-box vol doordat de sweep bij fouten bleef
#        hameren. Deze remmen houden de box in leven; ze mogen niet stil verdwijnen.
# =============================================================================
import json

import httpx
import pytest

from backend import ai
from backend.config import config


@pytest.fixture(autouse=True)
def schoon(monkeypatch):
    monkeypatch.setattr(ai, "_backoff", {"fouten_op_rij": 0, "volgende_poging": None,
                                         "gepauzeerd": False, "pauze_reden": None})
    monkeypatch.setattr(ai, "_sweep_status", {"bezig": False, "gestart": None, "gevonden": 0,
                                              "beoordeeld": 0, "laatste": None})
    monkeypatch.setattr(config, "AI_ENABLED", True)
    monkeypatch.setattr(config, "OLLAMA_URL", "http://ollama.test:11434/")
    monkeypatch.setattr(config, "AI_MODEL_OORDEEL", "qwen3.5:9b")
    monkeypatch.setattr(config, "AI_SWEEP_INTERVAL_MIN", 15)
    monkeypatch.setattr(config, "AI_SWEEP_BACKOFF_MAX_MIN", 240)
    monkeypatch.setattr(config, "AI_SWEEP_MAX_FOUTEN", 5)
    monkeypatch.setattr(config, "AI_SWEEP_MAX_FOUTEN_PER_RONDE", 3)
    monkeypatch.setattr(ai, "werk_run_oordelen_bij", lambda: 0)   # DB-werk, eigen test


def _ollama(monkeypatch, handler):
    calls = []
    echt = httpx.Client

    def h(req):
        calls.append(req)
        return handler(req)

    monkeypatch.setattr(ai.httpx, "Client",
                        lambda **kw: echt(transport=httpx.MockTransport(h), **{**kw, "trust_env": False}))
    return calls


# --- de call naar Ollama ------------------------------------------------------

def test_call_payload_en_antwoord(monkeypatch):
    calls = _ollama(monkeypatch, lambda r: httpx.Response(200, json={
        "response": json.dumps({"oordeel": "kwetsbaar", "score": 8, "toelichting": "x"})}))
    assert ai._vraag_ollama("vraag")["oordeel"] == "kwetsbaar"
    req = calls[0]
    assert str(req.url) == "http://ollama.test:11434/api/generate"
    body = json.loads(req.content)
    assert body == {"model": "qwen3.5:9b", "prompt": "vraag", "stream": False, "format": "json",
                    "options": {"temperature": 0.1}}


@pytest.mark.parametrize("antwoord, fout, tekst", [
    (lambda r: httpx.Response(404, json={"error": "model not found"}), ai.AIConfigError, "qwen3.5:9b"),
    (lambda r: httpx.Response(500, text="boem"), ai.AIError, "HTTP 500"),
    (lambda r: httpx.Response(200, text="geen json"), ai.AIError, "envelope"),
    (lambda r: httpx.Response(200, json={"response": "{half"}), ai.AIError, "geen geldige JSON"),
])
def test_call_fouten(monkeypatch, antwoord, fout, tekst):
    _ollama(monkeypatch, antwoord)
    with pytest.raises(fout, match=tekst.replace(".", r"\.")) as e:
        ai._vraag_ollama("vraag")
    if fout is ai.AIError:
        assert not isinstance(e.value, (ai.AIConfigError, ai.AIConnectieError))


def test_call_onbereikbaar(monkeypatch):
    def weg(req):
        raise httpx.ConnectError("refused", request=req)
    _ollama(monkeypatch, weg)
    with pytest.raises(ai.AIConnectieError, match="niet bereikbaar"):
        ai._vraag_ollama("vraag")


def test_normaliseren_van_rommel():
    assert ai._normaliseer({"oordeel": "KWETSBAAR ", "score": "7.5", "toelichting": " ok "}) == \
        ("kwetsbaar", 7.5, "ok")
    assert ai._normaliseer({"oordeel": "misschien", "score": 42}) == ("onzeker", 10.0, "")
    assert ai._normaliseer({"score": -3})[1] == 0.0
    assert ai._normaliseer({"score": "veel"})[1] is None
    assert len(ai._normaliseer({"toelichting": "x" * 2000})[2]) == 500


def test_beoordeel_finding_schrijft_enkel_bij_succes(monkeypatch):
    geschreven = []
    monkeypatch.setattr(ai.db, "execute", lambda q, p: geschreven.append(p))
    monkeypatch.setattr(ai, "_vraag_ollama", lambda p: {"oordeel": "onzeker", "score": 3})
    assert ai.beoordeel_finding({"id": "F-1", "title": "t"})["ok"]
    assert geschreven[0][0] == "onzeker" and geschreven[0][3] == "F-1"
    for fout, vlag in ((ai.AIConfigError("x"), "config_fout"), (ai.AIConnectieError("x"), "connectie_fout"),
                       (ai.AIError("x"), None)):
        def gooi(p, f=fout):
            raise f
        monkeypatch.setattr(ai, "_vraag_ollama", gooi)
        r = ai.beoordeel_finding({"id": "F-2"})
        assert r["ok"] is False and (vlag is None or r[vlag])
    assert len(geschreven) == 1


# --- de sweep en haar remmen --------------------------------------------------

def _sweep_met(monkeypatch, uitkomsten, n=6):
    """Sweep over n nep-bevindingen; beoordeel_finding geeft de uitkomsten op rij."""
    monkeypatch.setattr(ai.db, "query", lambda q, p: [{"id": f"F-{i}"} for i in range(n)])
    rij = list(uitkomsten)
    gevraagd = []

    def nep(f):
        gevraagd.append(f["id"])
        return rij.pop(0) if rij else {"ok": True}
    monkeypatch.setattr(ai, "beoordeel_finding", nep)
    return gevraagd


@pytest.mark.parametrize("uitkomst, reden", [
    ({"ok": False, "connectie_fout": True, "fout": "weg"}, "onbereikbaar"),
    ({"ok": False, "config_fout": True, "fout": "Ollama 404: model"}, "404"),
])
def test_sweep_stopt_meteen(monkeypatch, uitkomst, reden):
    gevraagd = _sweep_met(monkeypatch, [{"ok": True}, uitkomst])
    r = ai.beoordeel_onbeoordeeld()
    assert r["ok"] is False and reden in r["reden"] and r["beoordeeld"] == 1
    assert len(gevraagd) == 2                         # niet de overige 4 er nog achteraan
    assert ai._backoff["fouten_op_rij"] == 1


def test_sweep_stopt_na_n_fouten_op_rij(monkeypatch):
    fout = {"ok": False, "fout": "time-out"}
    gevraagd = _sweep_met(monkeypatch, [fout, {"ok": True}, fout, fout, fout])
    r = ai.beoordeel_onbeoordeeld()
    assert r["ok"] is False and "3 fouten op rij" in r["reden"] and len(gevraagd) == 5


def test_nul_van_x_is_geen_groen(monkeypatch):
    monkeypatch.setattr(config, "AI_SWEEP_MAX_FOUTEN_PER_RONDE", 99)
    _sweep_met(monkeypatch, [{"ok": False, "fout": "rommel"}] * 4, n=4)
    r = ai.beoordeel_onbeoordeeld()
    assert r["ok"] is False and "geen enkele beoordeling gelukt (rommel)" in r["reden"]


def test_backoff_pauze_en_hervatten(monkeypatch):
    assert [ai.backoff_minuten(n) for n in range(6)] == [15, 30, 60, 120, 240, 240]
    for i in range(1, 5):
        ai._registreer_uitkomst({"ok": False, "reden": "time-out"})
        mag, reden = ai.automatisch_toegestaan()
        assert not mag and "backoff" in reden and not ai._backoff["gepauzeerd"]
    assert ai._wacht_seconden(15) > 15 * 60                     # lus wacht de backoff uit
    ai._registreer_uitkomst({"ok": False, "reden": "time-out"})  # 5e op rij
    mag, reden = ai.automatisch_toegestaan()
    assert not mag and "gepauzeerd" in reden and "5 sweeps op rij" in reden
    ai.hervat_sweep()
    assert ai.automatisch_toegestaan() == (True, None)
    ai._registreer_uitkomst({"ok": False})
    ai._registreer_uitkomst({"ok": True})                       # één succes = alles op nul
    assert ai._backoff["fouten_op_rij"] == 0 and ai.automatisch_toegestaan()[0]


def test_automatisch_overslaan_telt_niet_als_fout(monkeypatch):
    gevraagd = _sweep_met(monkeypatch, [])
    ai._backoff["gepauzeerd"] = True
    r = ai.beoordeel_onbeoordeeld()
    assert r.get("overgeslagen") and gevraagd == [] and ai._backoff["fouten_op_rij"] == 0
    # De UI-knop (handmatig) mag wel, en een geslaagde poging heft de pauze op.
    assert ai.beoordeel_onbeoordeeld(handmatig=True)["ok"] and not ai._backoff["gepauzeerd"]


def test_geen_dubbele_sweep_en_ai_uit(monkeypatch):
    gevraagd = _sweep_met(monkeypatch, [])
    assert ai._sweep_bezig.acquire(blocking=False)
    try:
        assert "al een beoordeling" in ai.beoordeel_onbeoordeeld()["reden"]
        assert ai.beoordeel_onbeoordeeld_async()["ok"] is False
    finally:
        ai._sweep_bezig.release()
    monkeypatch.setattr(config, "AI_ENABLED", False)
    assert "AI uit" in ai.beoordeel_onbeoordeeld()["reden"] and gevraagd == []


def test_interval_ondergrens():
    assert ai._effectief_interval(0) == 0 and ai._effectief_interval(-1) == 0
    assert ai._effectief_interval(2) == 5 and ai._effectief_interval(30) == 30
