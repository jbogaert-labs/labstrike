# =============================================================================
# tests/test_rapport_vreemde_tekst.py  -  Rapport met lange en vreemde tekst (N8)
# =============================================================================
# WAT:   het rapport (HTML en PDF) met 5.000 tekens bewijs, Unicode (Łódź, 株式会社,
#        emoji, rechts-naar-links), HTML-tekens in elk vrij veld (titel, waarom,
#        bewijs, klantnaam, regels, hostnaam), regeleindes en NUL/stuurtekens, en een
#        opdracht zonder doelen of bevindingen. Telkens: geen crash, alles ge-escaped,
#        bewijs afgekapt, beide talen.
# WAAROM: het rapport gaat naar een klant. Tekst uit scans en uit formulieren is
#        niet te vertrouwen: één '<script>' of een stuurteken mag het rapport niet
#        breken of er code in zetten.
# =============================================================================
import re

import pytest

from backend import rapport
from tests.test_rapport import NU, OPDRACHT, _bev, _gegevens

HTML_GEVAAR = '<img src=x onerror=alert(1)>"\'&<script>alert(2)</script>'
UNICODE = "Łódź Bakkerij 株式会社 🔥 עברית \u202egnp.exe"
STUUR = "regel1\r\nregel2\x00\x07\x1b[31mrood\x1b[0m\x0b\x0c"


def _html(bevindingen, taal="nl", **opdracht):
    o = rapport.normaliseer_opdracht({**OPDRACHT, **opdracht}) if opdracht else OPDRACHT
    ctx = rapport.bouw_context(o, _gegevens(bevindingen), taal, NU)
    return rapport.render_html(ctx), rapport.render_html(ctx, voor_pdf=True)


@pytest.mark.parametrize("taal", ["nl", "en"])
def test_lang_bewijs_afgekapt(taal):
    lang = "A" * 5000
    html, _ = _html([_bev(evidence=lang, title="Lange output")], taal)
    assert "A" * 501 not in html and "A" * 400 in html


@pytest.mark.parametrize("veld", ["title", "why", "evidence", "hostname", "service",
                                  "exploit_naam", "eerst_commando"])
def test_html_tekens_in_elk_veld_geescaped(veld):
    html, pdf_html = _html([_bev(**{veld: HTML_GEVAAR})])
    for h in (html, pdf_html):
        assert "<img src=x" not in h and "<script>alert(2)" not in h


def test_html_tekens_in_opdrachtvelden():
    html, _ = _html([_bev()], naam=HTML_GEVAAR, klant=HTML_GEVAAR, regels=HTML_GEVAAR,
                    contact_naam=HTML_GEVAAR, toestemming_naam=HTML_GEVAAR)
    assert "<img src=x" not in html and "<script>alert(2)" not in html


@pytest.mark.parametrize("taal", ["nl", "en"])
def test_unicode_en_stuurtekens(taal):
    html, _ = _html([_bev(title=UNICODE, why=STUUR, evidence=STUUR, hostname=UNICODE)],
                    taal, naam=UNICODE, klant=UNICODE)
    assert "Łódź" in html and "株式会社" in html and "🔥" in html
    assert "\x00" not in html and "\x1b" not in html and "\x07" not in html
    assert "[31m" not in html and "\u202e" not in html
    assert "rood" in html


def test_lege_opdracht():
    for taal in ("nl", "en"):
        ctx = rapport.bouw_context(OPDRACHT, {"doelen": [], "bevindingen": [], "fixes": [],
                                              "hertests": [], "stats": {}}, taal, NU)
        html = rapport.render_html(ctx)
        assert "<html" in html.lower()


def test_pdf_met_alles_vreemd():
    pytest.importorskip("weasyprint")
    _, pdf_html = _html([_bev(title=UNICODE + HTML_GEVAAR, why=STUUR, evidence="B" * 5000),
                         _bev(id="F-00000002", title="x" * 3000, evidence="")],
                        naam=UNICODE, regels=STUUR * 50)
    pdf = rapport.render_pdf(pdf_html)
    assert pdf[:5] == b"%PDF-"


def test_geen_ruwe_tag_uit_invoer():
    html, _ = _html([_bev(title=HTML_GEVAAR, why=HTML_GEVAAR, evidence=HTML_GEVAAR)],
                    naam=HTML_GEVAAR)
    assert not re.search(r"<(img|script)\b", html)
