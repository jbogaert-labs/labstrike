# =============================================================================
# tests/test_externescores.py  -  Eigen TLS- en header-score (Jonas 14-12)
# =============================================================================
# WAT:   de regels van backend/externescores.py (SSL-Labs-/Observatory-achtig) en dat
#        een web-run de scores in oordeel['scores'] zet; elke reden is vertaald (EN/NL).
# WAAROM: de box meet deze scores wekelijks zelf voor de README's; een stille
#        regelwijziging zou de gepubliceerde cijfers ongemerkt veranderen.
# =============================================================================
import json
import re
from pathlib import Path

from backend import externescores as es

ROOT = Path(__file__).resolve().parent.parent
GOED = {"content-security-policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
        "strict-transport-security": "max-age=31536000", "x-frame-options": "DENY",
        "x-content-type-options": "nosniff", "referrer-policy": "same-origin"}
TLS_OK = {"verify_fout": "", "protocol": "TLSv1.3", "dagen_geldig": 60, "oude_protocollen": []}


def test_tls_cijfers():
    assert es.tls_score(None) is None
    assert es.tls_score({"fout": "x"})["cijfer"] == "F"
    assert es.tls_score({**TLS_OK, "dagen_geldig": -1})["cijfer"] == "F"
    assert es.tls_score({**TLS_OK, "protocol": "TLSv1"})["cijfer"] == "F"
    assert es.tls_score({**TLS_OK, "verify_fout": "self signed"})["cijfer"] == "T"
    assert es.tls_score({**TLS_OK, "oude_protocollen": ["TLSv1"]}, "max-age=31536000")["cijfer"] == "B"
    assert es.tls_score(TLS_OK)["cijfer"] == "A"
    assert es.tls_score(TLS_OK, "max-age=31536000")["cijfer"] == "A+"
    assert es.tls_score(TLS_OK, "max-age=31536000", op_ip=True)["cijfer"] == "A"


def test_header_score():
    goed = es.headers_score(GOED, https=True)
    assert goed["score"] >= 100 and goed["cijfer"] == "A+"
    leeg = es.headers_score({}, https=True)
    # -25 CSP, -20 HSTS, -20 framing, -5 nosniff
    assert leeg["score"] == 30 and leeg["cijfer"] == "D"
    zwak = es.headers_score({**GOED, "content-security-policy": "script-src 'self' 'unsafe-inline'"}, True)
    assert zwak["score"] < goed["score"]
    koek = es.headers_score(GOED, True, cookies=[("sid", {"httponly"}, "")])
    assert koek["score"] == goed["score"] - 20
    # Op een IP telt HSTS niet (browsers negeren het daar).
    assert es.headers_score({k: v for k, v in GOED.items() if k != "strict-transport-security"},
                            True, op_ip=True)["score"] == goed["score"]


def test_alle_redenen_vertaald():
    bron = (ROOT / "backend" / "externescores.py").read_text()
    teksten = [t for groep in re.findall(
        r'"redenen": \["([^"]+)"\]|redenen\.append\("([^"]+)"\)|pas\(-?\d+, "([^"]+)"\)', bron)
        for t in groep if t]
    assert len(teksten) >= 15
    for taal in ("en", "nl"):
        d = json.loads((ROOT / "web" / "locales" / f"{taal}.json").read_text())
        assert all(f"w.{t}" in d for t in teksten), taal


def test_run_zet_scores_in_oordeel():
    import httpx
    from backend import webpentest as wp

    class C:
        basis = "https://app.example.org"
        via = None
        verzoeken = 1

        def gecontroleerd_adres(self, host):   # PT-11: al vastgezet adres
            return "10.0.250.70"

    r = wp.Run(C(), "app.example.org", tls=lambda *a, **k: dict(TLS_OK))
    r.basis_antw = wp.Antwoord(200, httpx.Headers(GOED), b"", "https://app.example.org/")
    wp.check_tls(r)
    sc = wp.resultaat(r)["oordeel"]["scores"]
    assert sc["tls"]["cijfer"] == "A+" and sc["headers"]["cijfer"] == "A+"
    md = wp.rapport_markdown({"id": 1, "host": "h", "basis_url": "https://h", "profiel": "licht",
                              "status": "klaar", "oordeel": wp.resultaat(r)["oordeel"], "bevindingen": []})
    assert "TLS-score" in md and "Header-score" in md
