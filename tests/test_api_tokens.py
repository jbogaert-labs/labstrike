# =============================================================================
# tests/test_api_tokens.py  -  API-tokens per lokaal account (V5)
# =============================================================================
# WAT:   met test-DB:
#        (1) een token wordt enkel als sha256 bewaard, begint met orl_ en werkt als
#            'Authorization: Bearer'; de rol volgt het account (lezen = POST 403);
#        (2) een vals, ingetrokken of uitgeschakeld token = 401, nooit doorvallen
#            naar een andere login; laatst gebruikt wordt bijgewerkt;
#        (3) een browser-extensie (Origin chrome-extension://) met token wordt niet
#            als cross-site geweigerd; zonder token wel. Die uitzondering geldt enkel
#            voor wat de login ook als token leest, en niet op de open paden. Staat de
#            login uit, dan geldt ze enkel voor een token dat echt bestaat;
#        (4) in "Wie ben ik": aanmaken vraagt wachtwoord + code en toont het token
#            één keer (no-store); een token kan zelf geen token maken; intrekken;
#            het token komt niet in het actielogboek;
#        (5) het beheerscript: token-maken, tokens, token-intrekken.
# WAAROM: principe 1-12: extensies en API-clients moeten werken zonder
#        Authentik, met een eigen, intrekbaar token per lokaal account.
# =============================================================================
import os
import time
import uuid

import pytest

from backend import actielog, db, lokale_accounts as la
from backend.config import config
from tests.test_lokale_login import _weg, client  # noqa: F401 (fixture)

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
W = "correct-paard-batterij-niet"


@pytest.fixture
def maak():
    namen = []

    def _maak(rol="beheer"):
        info = la.aanmaken("a" + uuid.uuid4().hex[:10], W, rol)
        namen.append(info["naam"])
        return info
    yield _maak
    for n in namen:
        _weg(n)
    la._token_cache.clear()


def _h(token, **extra):
    return {"Authorization": f"Bearer {token}", **extra}


def test_token_werkt_en_rol_telt(client, maak):  # noqa: F811
    beheer, lezer = maak(), maak("lezen")
    tb = la.token_maken(beheer["naam"], "extensie")
    tl = la.token_maken(lezer["naam"])["token"]
    assert tb["token"].startswith("orl_") and len(tb["token"]) > 40
    rij = db.query("SELECT * FROM lokale_api_tokens WHERE id = %s", (tb["id"],))[0]
    assert tb["token"] not in repr(rij) and rij["token_hash"] != tb["token"]
    r = client.get("/ik", headers=_h(tb["token"]))
    assert r.status_code == 200 and f"api:lokaal:{beheer['naam']}" in r.text
    assert client.post("/x-bestaat-niet", headers=_h(tb["token"])).status_code == 404
    r = client.post("/x-bestaat-niet", headers=_h(tl))
    assert r.status_code == 403 and "Alleen-lezen" in r.text
    assert client.get("/ik", headers=_h(tl)).status_code == 200
    assert la.tokens(beheer["naam"])[0]["laatst_gebruikt"] is not None
    # Geen cookie: het token geldt enkel voor die ene request.
    assert "pentest_sessie" not in client.cookies


@pytest.mark.parametrize("vals", ["orl_" + "x" * 43, "orl_kort", "orl_" + "!" * 43])
def test_vals_token_401(client, vals):  # noqa: F811
    r = client.get("/ik", headers=_h(vals))
    assert r.status_code == 401 and r.json()["fout"].startswith("ongeldig")


def test_intrekken_en_uitschakelen(client, maak):  # noqa: F811
    acc = maak()
    t1 = la.token_maken(acc["naam"])
    t2 = la.token_maken(acc["naam"])
    assert client.get("/ik", headers=_h(t1["token"])).status_code == 200
    assert la.token_intrekken(acc["naam"], t1["id"]) is True
    assert la.token_intrekken(acc["naam"], t1["id"]) is False       # al ingetrokken
    assert client.get("/ik", headers=_h(t1["token"])).status_code == 401
    ander = maak()
    assert la.token_intrekken(ander["naam"], t2["id"]) is False     # niet van jou
    la.zet_uitgeschakeld(acc["naam"], True)
    la._token_cache.clear()
    assert client.get("/ik", headers=_h(t2["token"])).status_code == 401


def test_extensie_origin_met_token(client, maak):  # noqa: F811
    tk = la.token_maken(maak()["naam"])["token"]
    ext = {"Origin": "chrome-extension://abcdef"}
    assert client.post("/x-bestaat-niet", headers=_h(tk, **ext)).status_code == 404
    r = client.post("/x-bestaat-niet", headers=ext)
    assert r.status_code == 403 and "andere website" in r.text


def _aangemeld(client, acc):  # noqa: F811
    r = client.post("/auth/lokaal", data={"gebruiker": acc["naam"], "wachtwoord": W,
                                          "mfa_token": la.totp_code(acc["totp_geheim"])})
    assert r.status_code == 303 and client.get("/ik").status_code == 200


ANDERE_SITE = {"Origin": "https://andere-site.example"}


@pytest.mark.parametrize("kop", ["Bearer ORL_" + "x" * 43, "bearer Orl_" + "x" * 43,
                                 "Bearer orl-" + "x" * 43, "Basic b3JsXzp4"])
def test_andere_site_met_sessie_en_kop_die_geen_token_is(client, maak, kop):  # noqa: F811
    """De cross-site controle leest het token zoals de login: wat de login niet als token
    leest (en dus met de sessiecookie zou uitvoeren), blijft een verzoek van een andere site."""
    _aangemeld(client, maak())
    assert client.post("/x-bestaat-niet").status_code == 404              # de sessie werkt
    r = client.post("/x-bestaat-niet", headers={**ANDERE_SITE, "Authorization": kop})
    assert r.status_code == 403 and "andere website" in r.text


def test_andere_site_met_sessie_en_token(client, maak):  # noqa: F811
    """Met een echt of vals token beslist het token, nooit de sessiecookie."""
    acc, lezer = maak(), maak("lezen")
    _aangemeld(client, acc)
    vals = client.post("/x-bestaat-niet", headers=_h("orl_" + "x" * 43, **ANDERE_SITE))
    assert vals.status_code == 401
    tl = la.token_maken(lezer["naam"])["token"]
    r = client.post("/x-bestaat-niet", headers=_h(tl, **ANDERE_SITE))
    assert r.status_code == 403 and "Alleen-lezen" in r.text              # rol van het token
    # Twee spaties na Bearer leest de login ook als token: dan hier ook.
    r = client.post("/x-bestaat-niet", headers={**ANDERE_SITE, "Authorization": "Bearer  " + tl})
    assert r.status_code == 403 and "Alleen-lezen" in r.text


def test_andere_site_met_token_op_open_pad(client, maak):  # noqa: F811
    """Op een open pad kijkt de login niet naar het token; daar geldt de uitzondering niet."""
    acc = maak()
    _aangemeld(client, acc)
    tk = la.token_maken(acc["naam"])["token"]
    for kop in (tk, "orl_" + "x" * 43):
        r = client.post("/auth/logout", headers=_h(kop, **ANDERE_SITE))
        assert r.status_code == 403 and "andere website" in r.text
    assert client.get("/ik").status_code == 200                           # niet uitgelogd


def test_andere_site_met_token_als_de_login_uit_staat(client, maak, monkeypatch):  # noqa: F811
    """Met de login uit kijkt de login niet naar het token. De uitzondering geldt dan enkel
    voor een token dat echt bestaat, niet voor elke header die erop lijkt."""
    acc = maak()
    tk = la.token_maken(acc["naam"])
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    for kop in ("orl_" + "x" * 43, "orl_kort"):
        r = client.post("/x-bestaat-niet", headers=_h(kop, **ANDERE_SITE))
        assert r.status_code == 403 and "andere website" in r.text
    assert client.post("/x-bestaat-niet", headers=_h(tk["token"], **ANDERE_SITE)).status_code == 404
    assert la.token_intrekken(acc["naam"], tk["id"]) is True
    r = client.post("/x-bestaat-niet", headers=_h(tk["token"], **ANDERE_SITE))
    assert r.status_code == 403 and "andere website" in r.text
    # Zonder Origin (een script) verandert er niets: de login staat uit.
    assert client.post("/x-bestaat-niet", headers=_h("orl_" + "x" * 43)).status_code == 404


def _code(info, delta=0):
    return la.totp_code(info["totp_geheim"], time.time() + delta)


def test_aanmaken_in_wie_ben_ik(client, maak, monkeypatch):  # noqa: F811
    logs = []
    echt = actielog.log_actie
    monkeypatch.setattr(actielog, "log_actie", lambda a, **k: logs.append((a, k)) or echt(a, **k))
    acc = maak("lezen")                    # ook alleen-lezen mag een (alleen-lezen) token
    r = client.post("/auth/lokaal", data={"gebruiker": acc["naam"], "wachtwoord": W,
                                          "mfa_token": _code(acc), "next": "/ik"})
    assert r.status_code == 303
    assert "Nieuw token" in client.get("/ik").text
    r = client.post("/ik/tokens", data={"label": "x", "wachtwoord": W, "mfa_token": "000000"})
    assert r.headers["location"] == "/ik?token=fout" and la.tokens(acc["naam"]) == []
    r = client.post("/ik/tokens", data={"label": "extensie", "wachtwoord": W, "mfa_token": _code(acc, 30)})
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    token = r.text.split("<code style")[1].split(">", 1)[1].split("<", 1)[0]
    assert token.startswith("orl_")
    lijst = la.tokens(acc["naam"])
    assert len(lijst) == 1 and lijst[0]["label"] == "extensie" and token.startswith(lijst[0]["prefix"])
    assert lijst[0]["prefix"] + "…" in client.get("/ik").text and token not in client.get("/ik").text
    # Een token kan zelf geen token maken.
    r = client.post("/ik/tokens", headers=_h(token),
                    data={"wachtwoord": W, "mfa_token": _code(acc, 60)})
    assert r.headers["location"] == "/ik?token=niet-mogelijk"
    r = client.post("/ik/tokens/intrekken", data={"id": str(lijst[0]["id"])})
    assert r.headers["location"] == "/ik?token=ingetrokken"
    assert client.get("/x", headers=_h(token)).status_code == 401
    assert token not in repr(logs) and W not in repr(logs)
    assert any(a == "account.token_gemaakt" for a, _ in logs)


def test_script(maak, monkeypatch, capsys):
    monkeypatch.setattr(actielog, "log_actie", lambda *a, **k: None)
    naam = maak()["naam"]
    assert la.hoofd(["token-maken", naam, "--label", "ci"]) == 0
    uit = capsys.readouterr().out
    assert "orl_" in uit and "niet opnieuw getoond" in uit
    tid = la.tokens(naam)[0]["id"]
    assert la.hoofd(["tokens", naam]) == 0 and "actief" in capsys.readouterr().out
    assert la.hoofd(["token-intrekken", naam, str(tid)]) == 0
    assert la.hoofd(["token-intrekken", naam, str(tid)]) == 2
