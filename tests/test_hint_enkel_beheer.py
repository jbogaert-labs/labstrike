# =============================================================================
# tests/test_hint_enkel_beheer.py  -  The hint of a stored secret is for administrators
# =============================================================================
# WHAT:  the pages of the database tests and of an infrastructure module show the last
#        characters of a stored password or secret to an administrator. A read-only user
#        sees only that one is stored, in the list and in the edit form.
# WHY:   the hint lets the administrator recognise which secret is stored. A read-only
#        user does not need it, and should not see part of a password.
# =============================================================================
import os
import uuid
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from backend import dbpentest, geheimkluis, infrakern as k, lokale_accounts as la
from backend.config import config
from tests.test_lokale_login import _weg, client  # noqa: F401 (fixture)

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
W = "correct-paard-batterij-niet"
DB_WACHTWOORD = "Sup3rGeheimWachtwoord!Zq9x"
NPM_LOGIN = "alice@voorbeeld.be:NpmWachtwoordGeheimKp3w"


def test_verberg_hints():
    doelen = [{"hint": "••••Zq9x"}, {"hint": "•••• (kort)"}, {"hint": ""}, {"naam": "x"}, None]
    geheimkluis.verberg_hints(doelen)
    assert doelen == [{"hint": "••••"}, {"hint": "••••"}, {"hint": ""}, {"naam": "x"}, None]


@pytest.fixture
def opzet(client, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(config, "DBPENTEST_ALLOWLIST", ["10.0.20.0/24"])
    monkeypatch.setattr(config, "NPM_ALLOWLIST", ["10.0.20.40"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [])
    monkeypatch.setattr(config, "OLLAMA_URL", "http://10.0.10.151:11434")
    staart = uuid.uuid4().hex[:8]
    beheer, lezer = la.aanmaken("hb" + staart, W, "beheer"), la.aanmaken("hl" + staart, W, "lezen")
    db_id = dbpentest.bewaar_doel(naam="pg-" + staart, engine="postgresql", hosts="10.0.20.11",
                                  gebruiker="audit", wachtwoord=DB_WACHTWOORD)
    npm_id = k.bewaar_doel("npm", "npm-" + staart, {"host": "10.0.20.40", "domeinen": "media.voorbeeld.be",
                                                    "login": NPM_LOGIN})

    def als(info):
        c = TestClient(client.app, follow_redirects=False)
        r = c.post("/auth/lokaal", data={"gebruiker": info["naam"], "wachtwoord": W,
                                         "mfa_token": la.totp_code(info["totp_geheim"])})
        assert r.status_code == 303, r.text[:200]
        return c
    yield SimpleNamespace(beheer=als(beheer), lezer=als(lezer), staart=staart,
                          paginas=("/dbpentest", f"/dbpentest?bewerk={db_id}",
                                   "/infra/npm", f"/infra/npm?bewerk={npm_id}"))
    dbpentest.verwijder_doel(db_id)
    k.verwijder_doel(npm_id)
    for info in (beheer, lezer):
        _weg(info["naam"])


@db_nodig
def test_beheerder_ziet_de_laatste_tekens(opzet):
    for pad, staart in zip(opzet.paginas, ("Zq9x", "Zq9x", "Kp3w", "Kp3w")):
        r = opzet.beheer.get(pad)
        assert r.status_code == 200 and opzet.staart in r.text, pad
        assert "••••" + staart in r.text, pad
        assert DB_WACHTWOORD not in r.text and NPM_LOGIN not in r.text


@db_nodig
def test_alleen_lezen_ziet_enkel_dat_er_een_geheim_is(opzet):
    for pad in opzet.paginas:
        r = opzet.lezer.get(pad)
        assert r.status_code == 200 and opzet.staart in r.text, pad
        assert "Zq9x" not in r.text and "Kp3w" not in r.text, pad
        assert "••••" in r.text, pad                      # still shown as stored
    # In the edit form too: "(huidig ••••; ...)", and the account is not listed as without password.
    bewerk = opzet.lezer.get(opzet.paginas[1]).text
    assert "(huidig ••••;" in bewerk and "geen wachtwoord" not in bewerk
    assert "(huidig ••••;" in opzet.lezer.get(opzet.paginas[3]).text
