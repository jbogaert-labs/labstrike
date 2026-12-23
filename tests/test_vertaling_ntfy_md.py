"""Webcheck 14-12, ronde 3: ntfy-meldingen, Markdown-downloads en vrije foutredenen
volgen de taal. WAAROM deze tests: de backend bouwde die teksten als NL-f-string; nu
zijn de NL-zinnen sleutels (w.<zin>) en moet elke zin in BEIDE locale-bestanden staan."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from backend import i18n

LOCALES = Path(__file__).resolve().parent.parent / "web" / "locales"


@pytest.fixture
def engels(monkeypatch):
    # De conftest zet nl; ntfy volgt APP_TAAL, dus hier expliciet en.
    monkeypatch.setattr(i18n.config, "APP_TAAL", "en")
    monkeypatch.setenv("APP_TAAL", "en")


def _sjablonen_in(pad: str, functie: str | None = None) -> set[str]:
    """Alle NL-zinnen die als sjabloon (z/_z/sjabloon) in een bronbestand staan."""
    s = Path(pad).read_text(encoding="utf-8")
    if functie:
        i = s.index(f"def {functie}")
        s = s[i:s.index('return "\\n".join(regels)', i)]
    # Ook impliciet aaneengeschakelde literals ("a " "b") over meerdere regels.
    pat = r'(?:\b_?z|i18n\.sjabloon|meldproblemen\._z)\(\s*((?:"(?:[^"\\]|\\.)*"\s*)+)'
    return {"".join(re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1))) for m in re.finditer(pat, s)}


@pytest.mark.parametrize("pad,functie", [
    ("backend/meldproblemen.py", None), ("backend/lichtescans.py", None),
    ("backend/opdrachtwacht.py", None), ("backend/weekoverzicht.py", None), ("backend/ntfy.py", None),
    ("backend/webpentest.py", "rapport_markdown"), ("backend/infrakern.py", "rapport_markdown"),
    ("backend/dbpentest.py", "rapport_markdown"),
])
def test_elk_sjabloon_heeft_vertaling(pad, functie):
    en = json.loads((LOCALES / "en.json").read_text(encoding="utf-8"))
    nl = json.loads((LOCALES / "nl.json").read_text(encoding="utf-8"))
    zinnen = _sjablonen_in(pad, functie)
    assert zinnen, pad
    for z in zinnen:
        assert "w." + z in en and "w." + z in nl, z
        # Zelfde velden in beide talen, anders valt sjabloon() terug op NL.
        assert set(re.findall(r"\{(\w+)\}", en["w." + z])) == set(re.findall(r"\{(\w+)\}", z)), z


def test_reden_vertaalt_ingevulde_zin(engels):
    assert i18n.waarde("opslaan mislukt (ValueError)", "en") == "saving failed (ValueError)"
    # Onbekende tekst blijft ongewijzigd.
    assert i18n.waarde("iets heel anders dat niemand kent", "en") == "iets heel anders dat niemand kent"


def test_weekoverzicht_engels(engels):
    from backend import weekoverzicht
    titel, tekst = weekoverzicht.melding({
        "totaal": {"gem_score": 80, "vorige_gem_score": 70, "doelen": 2, "nieuw": 1, "nieuw_hoog": 0,
                   "opgelost": 3, "open_hoog": 1, "runs": 4, "runs_fout": 1},
        "periode": ["2026-12-07", "2026-12-13"], "doelen": [{"hostname": "a", "ip": "", "score": 60}]})
    assert titel.startswith("Weekly hardening overview")
    assert "Average score 80 (+10.0)" in tekst and "Lowest scores: a 60." in tekst
    assert "Gemiddelde" not in tekst


def test_weekoverzicht_nederlands():
    from backend import weekoverzicht
    titel, _ = weekoverzicht.melding({
        "totaal": {"gem_score": None, "doelen": 0, "nieuw": 0, "nieuw_hoog": 0,
                   "opgelost": 0, "open_hoog": 0, "runs": 0, "runs_fout": 0},
        "periode": ["a", "b"], "doelen": []})
    assert titel == "Weekoverzicht hardening a – b"


def test_ntfy_bevindingentekst_engels(engels):
    from backend import meldproblemen
    assert meldproblemen._z("LabStrike: {n} scans mislukt", n=2) == "LabStrike: 2 scans failed"
    assert meldproblemen._z("Opgelost: bevindingen op {doel}", doel="x") == "Resolved: findings on x"


def test_markdown_webpentest_engels():
    from backend import webpentest as wp
    run = {"id": 7, "host": "h", "basis_url": "https://h", "profiel": "licht", "status": "klaar",
           "oordeel": {"cijfer": "B", "klaar_voor_online": True}, "bevindingen": [
               {"prioriteit": 1, "ernst": "hoog", "titel": "t", "categorie": "c", "pad": "/",
                "advies": "a"}]}
    md = wp.rapport_markdown(run, "en")
    assert "# Web pentest #7: h" in md and "ready to go online: **yes**" in md
    assert "## Findings (by priority)" in md and "- Fix advice: a" in md
    # Zonder taal: de standaardtaal (in de tests nl) -> ongewijzigde NL-tekst.
    assert "klaar om online te zetten: **ja**" in wp.rapport_markdown(run)


def test_oude_naam_staat_niet_meer_in_meldingen_en_installers():
    """The app is called LabStrike: no notification title or settings file starts with the old name."""
    root = Path(__file__).resolve().parent.parent
    oud = re.compile(r"^Pentest(:| licht| light| orchestrator)")
    for taal in ("nl", "en"):
        teksten = json.loads((root / "web" / "locales" / f"{taal}.json").read_text(encoding="utf-8"))
        assert not [k for k, v in teksten.items() if oud.match(v) or oud.match(k.removeprefix("w."))]
    for bestand in ("install.sh", "install.ps1"):
        tekst = (root / "docs" / bestand).read_text(encoding="utf-8-sig")
        assert "# LabStrike settings. Created by " + bestand in tekst
        assert "Pentest orchestrator" not in tekst
