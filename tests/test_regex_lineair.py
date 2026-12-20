# =============================================================================
# tests/test_regex_lineair.py  -  Geen trage (kwadratische) regexen (backlog Q2)
# =============================================================================
# WAT:   (1) elke regex op moduleniveau in backend/ wordt losgelaten op lange,
#            vijandige invoer (40.000 tekens: één teken of een kort stukje herhaald);
#            elke combinatie moet onder 0,5 s blijven;
#        (2) de volledige redactie van het actielogboek blijft snel op 50.000 tekens;
#        (3) de redactie vindt nog wat ze vroeger vond (sleutel met cijfer vooraan,
#            URL-schema met '+', lange sleutel, nikto 'See:', notitie-staart).
# WAAROM: de redactie liep vóór het afkappen. 50.000 keer 'a' in de details van een
#        logregel kostte 30 s CPU (sleutel=waarde-regex), 'a.' herhaald 5 s (URL-
#        regex). Scanuitvoer en bestandsnamen komen van buiten; een doel kan zo de
#        orchestrator laten vastlopen. Nieuwe regexen worden hier vanzelf mee getest.
# =============================================================================
import importlib
import pkgutil
import re
import time

import pytest

import backend
from backend import actielog, findings, rapport

N = 40_000
GRENS_S = 0.5
STUKJES = ["a", "a.", "a1", "a=", "a:", "a ", " ", "-", "--a ", "/", ".", ":", "a@", "a/", "<a",
           "a\n", "| a", "\t", "0", "A", "_", "a-", "a,", "%", "\\", '"', "'", "x;",
           "<!DOCTYPE a", "Parameter: a", "Subject: ", "See: ",
           # Deep scan 20-12 (CodeQL py/polynomial-redos): "--A" repeated without
           # whitespace made the long-option redaction quadratic (8,000 repeats = 2 s,
           # reachable without login via the path of a rejected cross-site request).
           # The remaining pieces widen the net around the same shape.
           "--a", "--A", "-a", "--", "a=\"", "a='", "a:\"", "x://", "x://a:", "a b=", "a.b:"]


def _alle_patronen():
    uit, gezien = [], set()

    def zoek(obj, pad):
        if isinstance(obj, re.Pattern):
            if id(obj) not in gezien:
                gezien.add(id(obj))
                uit.append(pytest.param(obj, id=pad))
        elif isinstance(obj, (list, tuple)):
            for i, x in enumerate(obj):
                zoek(x, f"{pad}[{i}]")
        elif isinstance(obj, dict):
            for k, x in obj.items():
                zoek(x, f"{pad}[{k}]")
    for m in pkgutil.iter_modules(backend.__path__):
        mod = importlib.import_module(f"backend.{m.name}")
        for naam, obj in vars(mod).items():
            zoek(obj, f"{m.name}.{naam}")
    return uit


PATRONEN = _alle_patronen()


def test_er_zijn_patronen():
    assert len(PATRONEN) >= 40


@pytest.mark.parametrize("patroon", PATRONEN)
def test_regex_blijft_lineair(patroon):
    traag = []
    for s in STUKJES:
        tekst = s * (N // len(s))
        t = time.perf_counter()
        for _ in patroon.finditer(tekst):
            pass
        d = time.perf_counter() - t
        if d > GRENS_S:
            traag.append(f"{s!r}: {d:.2f}s")
    assert not traag, f"{patroon.pattern[:80]} traag op {traag}"


@pytest.mark.parametrize("s", ["a", "a.", "a1", "a:", "-", " ", "x=1&", "a@", "--A"])
def test_redactie_snel(s):
    tekst = s * (50_000 // len(s))
    t = time.perf_counter()
    actielog.redigeer(tekst)
    assert time.perf_counter() - t < 2 * GRENS_S


@pytest.mark.parametrize("tekst, weg", [
    ("2fa_secret=Geheim123", "Geheim123"),
    ("db_password: Geheim123", "Geheim123"),
    ("postgresql+psycopg://user:Geheim123@db:5432/x", "Geheim123"),
    ("https://u:Geheim123@host/pad", "Geheim123"),
    ("een_heel_lange_naam_" + "x" * 90 + "_password=Geheim123", "Geheim123"),
    ("--password Geheim123", "Geheim123"),
])
def test_redactie_vindt_nog_alles(tekst, weg):
    assert weg not in actielog.redigeer(tekst)


def test_nikto_see_en_notitie_staart_ongewijzigd():
    assert findings._NIKTO_REF.split("+ /admin/: Admin gevonden.   See: http://x", 1)[0] == \
        "+ /admin/: Admin gevonden."
    assert rapport._NOTITIE_STAART.sub("", "reden   [aanvaard tot 2026-12-31] [bulk: 3]") == "reden"
    assert findings._HOSTPOORT_PAD_RE.search("zie -host.lan:8080/admin")
