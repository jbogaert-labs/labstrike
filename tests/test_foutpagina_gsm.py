# =============================================================================
# tests/test_foutpagina_gsm.py  -  Sign-in, locked and error pages on a phone
# =============================================================================
# WHAT:  every page without a template has the viewport line and 16 px fields (iOS zooms
#        in on smaller ones), in Dutch and English, and the locked page links to the
#        published documentation instead of a file in the repository.
# =============================================================================
import pytest
from fastapi.testclient import TestClient

from backend import auth, main, webbeveiliging

VIEWPORT = '<meta name="viewport" content="width=device-width, initial-scale=1">'


def _verzoek(taal: str) -> dict:
    return {"type": "http", "method": "GET", "path": "/", "query_string": b"",
            "headers": [(b"cookie", f"taal={taal}".encode())]}


@pytest.mark.parametrize("taal", ["nl", "en"])
def test_alle_pagina_zonder_sjabloon(taal):
    from starlette.requests import Request
    paginas = {
        "aanmelden": auth._lokaal_pagina("/", taal=taal),
        "beveiliging": webbeveiliging._foutpagina(_verzoek(taal), "crosssite", 403),
        "fout": main._fout_html(Request(_verzoek(taal)), "ongeldig IP {v0}", 400, terug=True, v0="<b>x"),
    }
    for naam, r in paginas.items():
        tekst = r.body.decode()
        assert VIEWPORT in tekst and f'<html lang="{taal}" ' in tekst, naam
        assert "input,select,button{font:inherit;font-size:16px" in tekst, naam
    fout = paginas["fout"].body.decode()
    assert paginas["fout"].status_code == 400 and "&lt;b&gt;x" in fout and "<b>x" not in fout
    assert ("Dat lukte niet" if taal == "nl" else "That did not work") in fout


@pytest.mark.parametrize("taal,link", [
    ("en", "https://docs.jbogaert.be/labstrike/install/#first-steps"),
    ("nl", "https://docs.jbogaert.be/labstrike/nl/install/#eerste-stappen")])
def test_vergrendeld_linkt_naar_de_documentatie(monkeypatch, taal, link):
    monkeypatch.setattr(auth, "vergrendeld", lambda *a, **k: True)
    c = TestClient(main.app)
    c.cookies.set("taal", taal)
    r = c.get("/", headers={"accept": "text/html"})
    assert link in r.text and VIEWPORT in r.text and "docs/runbook.md" not in r.text
