# =============================================================================
# tests/test_ai_antwoord.py  -  Rare antwoorden van het model (backlog L2)
# =============================================================================
# WAT:   (1) een envelope of modelantwoord dat geldige JSON maar geen object is
#            ("[]", "7", '"ja"') wordt een AIError en dus een zachte fout per
#            bevinding, geen crash van de sweep;
#        (2) score: NaN/oneindig/bool worden None, "7,5" wordt 7.5;
#        (3) oordeel: "Niet kwetsbaar." en "niet_kwetsbaar" tellen als
#            niet-kwetsbaar, al de rest wordt 'onzeker';
#        (4) de Ollama-client negeert proxy-variabelen (trust_env=False).
# WAAROM: een klein model antwoordt niet altijd netjes. Vroeger gaf "[]" een
#        AttributeError buiten de AIError-vangnetten, en NaN werd stil score 10.
# =============================================================================
import json
import math

import httpx
import pytest

from backend import ai
from backend.config import config


@pytest.fixture
def ollama(monkeypatch):
    monkeypatch.setattr(config, "OLLAMA_URL", "http://ollama.test:11434")
    gezien = {}
    echt = httpx.Client

    def maak(antwoord):
        def client(**kw):
            gezien.update(kw)
            return echt(transport=httpx.MockTransport(lambda r: antwoord), **kw)
        monkeypatch.setattr(ai.httpx, "Client", client)
        return gezien
    return maak


@pytest.mark.parametrize("model_tekst", ["[]", "7", '"ja"', "null", '[{"oordeel": "kwetsbaar"}]'])
def test_modelantwoord_geen_object_is_aierror(ollama, model_tekst):
    ollama(httpx.Response(200, json={"response": model_tekst}))
    with pytest.raises(ai.AIError, match="geen JSON-object"):
        ai._vraag_ollama("x")


def test_envelope_geen_object_is_aierror(ollama):
    ollama(httpx.Response(200, json=["response"]))
    with pytest.raises(ai.AIError, match="envelope"):
        ai._vraag_ollama("x")


def test_beoordeel_finding_faalt_zacht_op_lijst(ollama):
    ollama(httpx.Response(200, json={"response": "[]"}))
    uit = ai.beoordeel_finding({"id": "F-l2", "title": "t"})
    assert uit["ok"] is False and "geen JSON-object" in uit["fout"]


def test_client_negeert_proxy(ollama, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.test:3128")
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.test:3128")
    gezien = ollama(httpx.Response(200, json={"response": json.dumps({"oordeel": "onzeker"})}))
    assert ai._vraag_ollama("x") == {"oordeel": "onzeker"}
    assert gezien["trust_env"] is False


@pytest.mark.parametrize("score, verwacht", [
    (float("nan"), None), (float("inf"), None), ("-inf", None), ("nan", None),
    (True, None), (False, None), ("7,5", 7.5), (" 8 ", 8.0), (12, 10.0), ([7], None)])
def test_score_randen(score, verwacht):
    uit = ai._normaliseer({"oordeel": "kwetsbaar", "score": score})[1]
    assert uit == verwacht and (uit is None or math.isfinite(uit))


@pytest.mark.parametrize("oordeel, verwacht", [
    ("Niet kwetsbaar.", "niet-kwetsbaar"), ("niet_kwetsbaar", "niet-kwetsbaar"),
    ("KWETSBAAR!", "kwetsbaar"), ("  onzeker ", "onzeker"), (None, "onzeker"),
    ("misschien kwetsbaar", "onzeker"), ({"x": 1}, "onzeker")])
def test_oordeel_varianten(oordeel, verwacht):
    assert ai._normaliseer({"oordeel": oordeel})[0] == verwacht
