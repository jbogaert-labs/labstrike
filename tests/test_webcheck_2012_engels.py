# =============================================================================
# tests/test_webcheck_2012_engels.py  -  English UI walk-through (webcheck 20-12 point 5)
# =============================================================================
# WHAT:  (1) no template sends HTML comments to the browser: the developer notes
#            at the top of each template (Dutch, with names and dates) are Jinja
#            comments now and never reach the page;
#        (2) the engagement report without ?taal= follows the visitor's language;
#        (3) the reason why an engagement cannot be activated is translated.
# WHY:   walking through the app in English showed Dutch report text, a Dutch
#        reason on the engagements page and internal notes in the page source.
# =============================================================================
import glob
import os

import pytest

from backend import i18n

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


@pytest.mark.parametrize("pad", sorted(glob.glob("web/templates/*.html")))
def test_geen_html_commentaar_in_templates(pad):
    assert "<!--" not in open(pad, encoding="utf-8").read()


def test_scope_reden_vertaald():
    zin = ("10.0.0.0/8 valt buiten de globale scope (SCOPE_ALLOWED_SUBNETS); "
           "een opdracht kan de scope alleen beperken")
    assert i18n.reden(zin, "en") == ("10.0.0.0/8 is outside the global scope (SCOPE_ALLOWED_SUBNETS); "
                                     "an engagement can only narrow the scope")
    assert i18n.reden(zin, "nl") == zin


@db_nodig
@pytest.mark.parametrize("cookie,query,verwacht", [
    ("en", "", "en"), ("nl", "", "nl"), ("en", "?taal=nl", "nl"), ("nl", "?taal=en", "en"),
])
def test_rapport_volgt_de_taal_van_de_bezoeker(monkeypatch, cookie, query, verwacht):
    from fastapi.testclient import TestClient
    from backend import actielog, rapport
    from backend.main import app
    # PT-01: zonder login is er niets te lezen. Op het config-object dat de
    # middleware gebruikt (een andere test kan backend.config herladen).
    from backend import auth as _auth
    monkeypatch.setattr(_auth.config, "AUTH_ENABLED", False)
    monkeypatch.setattr(actielog, "log_actie", lambda *a, **k: None)
    gezien = {}
    monkeypatch.setattr(rapport, "laad_opdracht", lambda oid: {"id": oid, "naam": "x"})

    def genereer(oid, taal, formaat):
        gezien["taal"] = taal
        return "<p>ok</p>", "rapport.html"
    monkeypatch.setattr(rapport, "genereer", genereer)
    c = TestClient(app)
    c.cookies.set("taal", cookie)
    c.get(f"/opdrachten/1/rapport{query}")
    assert gezien.get("taal") == verwacht
