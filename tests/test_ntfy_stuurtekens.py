# =============================================================================
# tests/test_ntfy_stuurtekens.py  -  ntfy-melding zonder stuurtekens (O4)
# =============================================================================
# WAT:   (1) stuurtekens.zonder_stuurtekens(): ANSI, NUL, bel, DEL en bidi-overrides
#            weg; tab en regeleinde blijven, of worden één spatie met een_regel;
#            Unicode blijft; het type blijft (Markup);
#        (2) ntfy.verstuur(): titel en tekst gaan gefilterd de JSON in, de titel op
#            één regel, ook na afkappen nooit langer dan de grens;
#        (3) een echte run-diff-melding met een bevindingstitel vol stuurtekens.
# WAAROM: bevindingstitels komen van het doel (banners, paden). Een ESC-code of
#        bidi-override in de melding maakt die onleesbaar of misleidend; het
#        rapport filterde dat al (N8), de melding nog niet.
# =============================================================================
import json

import httpx
import pytest
from markupsafe import Markup

from backend import ntfy, rundiff, stuurtekens
from backend.config import config

VUIL = "Web: \x1b[31mpad\x1b[0m /a\x00dmin\x07 \u202egnp.exe\u202c\x7f"


@pytest.mark.parametrize("tekst, een_regel, verwacht", [
    (VUIL, False, "Web: pad /admin gnp.exe"),
    ("a\tb\nc\r\nd", False, "a\tb\nc\r\nd"),
    ("a\tb\nc\r\n\nd", True, "a b c d"),
    ("Łódź 株式会社 🔥 עברית", False, "Łódź 株式会社 🔥 עברית"),
    ("", False, ""),
])
def test_filter(tekst, een_regel, verwacht):
    assert stuurtekens.zonder_stuurtekens(tekst, een_regel=een_regel) == verwacht


def test_filter_houdt_type_en_laat_niet_tekst_door():
    m = stuurtekens.zonder_stuurtekens(Markup("<b>a\x00</b>"))
    assert isinstance(m, Markup) and m == Markup("<b>a</b>")
    assert stuurtekens.zonder_stuurtekens(None) is None
    assert stuurtekens.zonder_stuurtekens(7) == 7


@pytest.fixture
def gestuurd(monkeypatch):
    monkeypatch.setattr(config, "NTFY_URL", "https://ntfy.test")
    monkeypatch.setattr(config, "NTFY_TOPIC", "orch")
    monkeypatch.setattr(config, "NTFY_TOKEN_FILE", "/bestaat/niet")
    # ntfy 8/12: zonder token staat melden uit; een token uit de omgeving volstaat.
    monkeypatch.setattr(config, "NTFY_TOKEN", "tk_test")
    payloads = []

    def post(url, json=None, **k):
        payloads.append(json)
        return httpx.Response(200)
    monkeypatch.setattr(ntfy.httpx, "post", post)
    return payloads


def test_verstuur_filtert(gestuurd):
    ntfy.verstuur("Titel\n" + VUIL, "regel 1\n" + VUIL)
    p = gestuurd[0]
    assert p["title"] == "Titel Web: pad /admin gnp.exe"
    assert p["message"] == "regel 1\nWeb: pad /admin gnp.exe"
    tekst = json.dumps(p, ensure_ascii=False)
    assert "\\u001b" not in tekst and "\\u0000" not in tekst and "\u202e" not in tekst


def test_verstuur_grenzen_na_filter(gestuurd):
    ntfy.verstuur("\x1b[1m" * 500 + "T" * 500, "\x00" * 10 + "M" * 9000)
    # Q3: grens in bytes, met ' …' achteraan als er afgekapt is.
    assert gestuurd[0]["title"] == "T" * 196 + " \u2026"
    assert gestuurd[0]["message"] == "M" * 3796 + " \u2026"


def test_rundiff_melding_met_vuile_titel(gestuurd, monkeypatch):
    monkeypatch.setattr(config, "NTFY_MIN_SEVERITY", "INFO")
    monkeypatch.setattr(rundiff.db, "execute", lambda sql, p=(): {"id": 1})
    rundiff.verwerk_run({"id": 1, "ip": "10.0.250.178"}, 5, {},
                        [{"id": "F-1", "severity": "HOOG", "title": VUIL, "port": 80, "proto": "tcp"}], [])
    assert "Web: pad /admin gnp.exe" in gestuurd[0]["message"]
    assert "\x1b" not in gestuurd[0]["message"]
