# =============================================================================
# tests/test_login_belasting.py  -  Lokale login onder belasting
# =============================================================================
# WAT:   (1) een poging per client-adres telt vóór de wachtwoordcontrole, ook terwijl
#            ze nog loopt; boven de grens wordt er niets meer gerekend;
#        (2) een geslaagde login of een storing geeft de poging terug;
#        (3) IPv6 telt per /64, en het geheugen blijft begrensd zonder de tellers van
#            actieve adressen te wissen;
#        (4) hooguit LOKAAL_MAX_HASHES scrypt-berekeningen tegelijk, met een grens op
#            het aantal wachtenden; "bezet" is geen mislukte poging;
#        (5) elke compose-stack begrenst geheugen en processen per dienst.
# VEILIG: geen DB of netwerk; scrypt is waar nodig vervangen door een nepfunctie.
# =============================================================================
import asyncio
import re
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from backend import auth, lokale_accounts as la

config = auth.config
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _schoon(monkeypatch):
    monkeypatch.setattr(config, "LOKAAL_IP_POGINGEN", 3)
    monkeypatch.setattr(config, "LOKAAL_SLOT_MIN", 15)
    auth._ip_pogingen.clear()
    yield
    auth._ip_pogingen.clear()


def _req(ip="10.0.20.9"):
    return SimpleNamespace(scope={"client": (ip, 1), "headers": []})


def _fout(*a):
    raise la.LoginFout()


def test_grens_per_adres():
    for _ in range(3):
        assert auth._poging_boeken("10.0.20.9")
    assert auth._poging_boeken("10.0.20.9") is None
    assert auth._poging_boeken("10.0.20.10")


def test_lopende_pogingen_tellen_mee():
    """Twaalf gelijktijdige pogingen: er worden er maar drie echt gecontroleerd."""
    gerekend, open_ = [], threading.Event()

    def traag(*a):
        gerekend.append(1)
        open_.wait(5)
        raise la.LoginFout()

    async def alles():
        taken = [asyncio.create_task(auth._met_rem(_req(), traag)) for _ in range(12)]
        await asyncio.sleep(0.2)
        open_.set()
        return await asyncio.gather(*taken, return_exceptions=True)
    uit = asyncio.run(alles())
    assert len(gerekend) == 3
    assert sum(isinstance(u, auth.TeVeelPogingen) for u in uit) == 9


@pytest.mark.parametrize("fout", [None, RuntimeError, la.LoginBezet])
def test_geslaagd_of_storing_telt_niet(fout):
    def f(*a):
        if fout:
            raise fout()
        return "ok"
    for _ in range(10):
        if fout:
            with pytest.raises(fout):
                asyncio.run(auth._met_rem(_req(), f))
        else:
            assert asyncio.run(auth._met_rem(_req(), f)) == "ok"
    assert auth._ip_pogingen == {}


def test_geslaagde_login_wist_eerdere_fouten_niet():
    for _ in range(2):
        with pytest.raises(la.LoginFout):
            asyncio.run(auth._met_rem(_req(), _fout))
    asyncio.run(auth._met_rem(_req(), lambda *a: "ok"))
    assert len(auth._ip_pogingen["10.0.20.9"]) == 2


def test_ipv6_per_64_en_vreemd_adres():
    assert auth._adres_sleutel("2001:db8:1:2::5") == auth._adres_sleutel("2001:db8:1:2:9::1")
    assert auth._adres_sleutel("2001:db8:1:2::5") != auth._adres_sleutel("2001:db8:1:3::5")
    assert auth._adres_sleutel("::ffff:10.0.20.9") == "10.0.20.9"
    assert auth._adres_sleutel("testclient") == "testclient"


def test_geheugen_begrensd_zonder_actieve_adressen_te_wissen(monkeypatch):
    monkeypatch.setattr(auth, "_MAX_ADRESSEN", 20)
    for i in range(60):
        auth._poging_boeken(f"10.0.30.{i}")
        for _ in range(3):
            auth._poging_boeken("10.0.20.9") if i % 5 == 0 else None
    assert len(auth._ip_pogingen) <= 21


def test_hashes_tegelijk_begrensd(monkeypatch):
    monkeypatch.setattr(config, "LOKAAL_MAX_HASHES", 2)
    monkeypatch.setattr(la, "_MAX_WACHTENDEN", 3)
    opgeslagen = la.hash_wachtwoord("correct-paard-batterij")
    teller, piek, slot = [0], [0], threading.Lock()

    def nep(*a, **k):
        with slot:
            teller[0] += 1
            piek[0] = max(piek[0], teller[0])
        time.sleep(0.15)
        with slot:
            teller[0] -= 1
        return b"x" * 32
    monkeypatch.setattr(la.hashlib, "scrypt", nep)
    uit = []

    def poging():
        try:
            uit.append(la.controleer_wachtwoord("fout", opgeslagen))
        except la.LoginBezet:
            uit.append("bezet")
    draden = [threading.Thread(target=poging) for _ in range(12)]
    for d in draden:
        d.start()
    for d in draden:
        d.join()
    assert piek[0] == 2
    assert uit.count("bezet") >= 1 and uit.count(False) >= 5 and len(uit) == 12
    assert la._hash_bezig == 0 and la._hash_wachtend == 0


def test_bezet_na_wachttijd(monkeypatch):
    monkeypatch.setattr(config, "LOKAAL_MAX_HASHES", 1)
    monkeypatch.setattr(la, "_HASH_WACHT_SEC", 0.05)
    with la._hash_plaats():
        with pytest.raises(la.LoginBezet):
            la.hash_wachtwoord("correct-paard-batterij")
    assert la._hash_bezig == 0 and la._hash_wachtend == 0


@pytest.mark.parametrize("pad", ["docker-compose.yml", "deploy/compose.yaml", "deploy/plugin/compose.yml",
                                 "deploy/plugin/lokale-ai/pentest/compose.yml"])
def test_compose_begrensd(pad):
    diensten = yaml.safe_load((ROOT / pad).read_text())["services"]
    for naam in ("db", "orchestrator"):
        d = diensten[naam]
        assert re.search(r"\d+[mg]\}?$", str(d["mem_limit"])), naam
        assert 0 < int(re.search(r"(\d+)\}?$", str(d["pids_limit"])).group(1)) <= 1024, naam


def test_route_429_en_503(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    aangeroepen = []
    monkeypatch.setattr(la, "inloggen", lambda *a: aangeroepen.append(1) or _fout())
    c = TestClient(app, follow_redirects=False)
    velden = {"gebruiker": "x", "wachtwoord": "y", "mfa_token": "123456"}
    codes = [c.post("/auth/lokaal", data=velden).status_code for _ in range(5)]
    assert codes == [401, 401, 401, 429, 429] and len(aangeroepen) == 3
    auth._ip_pogingen.clear()

    def bezet(*a):
        raise la.LoginBezet()
    monkeypatch.setattr(la, "inloggen", bezet)
    r = c.post("/auth/lokaal", data=velden)
    assert r.status_code == 503 and r.headers["retry-after"] == "5"
