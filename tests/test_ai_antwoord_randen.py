# =============================================================================
# tests/test_ai_antwoord_randen.py  -  Te lang of anderstalig AI-antwoord (S9)
# =============================================================================
# WAT:   (1) een modelantwoord boven MAX_ANTWOORD_TEKENS wordt een zachte fout per
#            bevinding (niets bewaard), geen crash van de sweep;
#        (2) een te lange toelichting wordt afgekapt op MAX_TOELICHTING met '…';
#        (3) stuurtekens (NUL, ANSI, bidi) gaan uit de toelichting; een lijst of
#            object als toelichting wordt leeg i.p.v. een Python-repr;
#        (4) een Engels oordeel ("Vulnerable", "not vulnerable") telt zoals bedoeld;
#            een oordeel in een andere taal of vrije tekst wordt 'onzeker';
#        (5) wat in de DB komt, heeft altijd een geldig oordeel en een korte,
#            schone toelichting.
# WAAROM: een klein lokaal model ontspoort soms (eindeloze herhaling, antwoord in
#        het Engels of Chinees). Een NUL liet de DB-update falen buiten de
#        AIError-vangnetten; een dict als toelichting werd als "{'a': 1}" bewaard.
# =============================================================================
import json

import httpx
import pytest

from backend import ai
from tests.test_ai_antwoord import ollama  # noqa: F401  (fixture hergebruiken)


def test_te_lang_antwoord_is_zachte_fout(ollama, monkeypatch):  # noqa: F811
    bewaard = []
    monkeypatch.setattr(ai.db, "execute", lambda *a, **k: bewaard.append(a))
    lang = json.dumps({"oordeel": "kwetsbaar", "toelichting": "bla " * 10_000})
    assert len(lang) > ai.MAX_ANTWOORD_TEKENS
    ollama(httpx.Response(200, json={"response": lang}))
    uit = ai.beoordeel_finding({"id": "F-s9", "title": "t"})
    assert uit["ok"] is False and "te lang" in uit["fout"] and bewaard == []


def test_net_onder_de_grens_mag(ollama):  # noqa: F811
    tekst = json.dumps({"oordeel": "onzeker", "toelichting": "x" * (ai.MAX_ANTWOORD_TEKENS - 60)})
    assert len(tekst) <= ai.MAX_ANTWOORD_TEKENS
    ollama(httpx.Response(200, json={"response": tekst}))
    assert ai._vraag_ollama("p")["oordeel"] == "onzeker"


def test_toelichting_afgekapt_met_beletselteken():
    t = ai._normaliseer({"oordeel": "kwetsbaar", "toelichting": "woord " * 500})[2]
    assert len(t) == ai.MAX_TOELICHTING and t.endswith("…")
    kort = ai._normaliseer({"oordeel": "kwetsbaar", "toelichting": "  kort  "})[2]
    assert kort == "kort"


@pytest.mark.parametrize("ruw, verwacht", [
    ("a\x00b", "ab"), ("\x1b[31mrood\x1b[0m", "rood"), ("x\u202ey", "xy"),
    ({"a": 1}, ""), (["x"], ""), (7, ""), (None, ""),
])
def test_toelichting_schoon(ruw, verwacht):
    assert ai._normaliseer({"oordeel": "onzeker", "toelichting": ruw})[2] == verwacht


@pytest.mark.parametrize("oordeel, verwacht", [
    ("Vulnerable", "kwetsbaar"), ("not vulnerable", "niet-kwetsbaar"), ("NOT_VULNERABLE.", "niet-kwetsbaar"),
    ("uncertain", "onzeker"), ("verwundbar", "onzeker"), ("易受攻击", "onzeker"),
    ("vulnerable, maybe", "onzeker"),
])
def test_oordeel_andere_taal(oordeel, verwacht):
    assert ai._normaliseer({"oordeel": oordeel})[0] == verwacht


def test_wat_in_de_db_komt_is_altijd_geldig(ollama, monkeypatch):  # noqa: F811
    bewaard = []
    monkeypatch.setattr(ai.db, "execute", lambda sql, p: bewaard.append(p))
    antwoord = {"oordeel": "易受攻击", "score": "hoog", "toelichting": "\x00" + "长" * 2000}
    ollama(httpx.Response(200, json={"response": json.dumps(antwoord)}))
    uit = ai.beoordeel_finding({"id": "F-s9b", "title": "t"})
    assert uit["ok"] is True
    oordeel, score, toelichting, fid = bewaard[0]
    assert oordeel == "onzeker" and score is None and fid == "F-s9b"
    assert len(toelichting) <= ai.MAX_TOELICHTING and "\x00" not in toelichting
