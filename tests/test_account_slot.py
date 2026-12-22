# =============================================================================
# tests/test_account_slot.py  -  Slot op een lokaal account + versleutelde MFA-geheimen
# =============================================================================
# WAT:   met test-DB:
#        (1) na LOKAAL_SLOT_POGINGEN fouten gaat het account op slot; daarna wordt nog
#            een vast aantal pogingen gecontroleerd (per adres en in totaal), en dan
#            niets meer, ook geen juiste gegevens;
#        (2) juist wachtwoord + juiste code (binnen die controles) of het beheerscript
#            ('ontgrendelen', 'wachtwoord') heft het slot op; enkel een juist wachtwoord
#            niet; een verlopen slot begint opnieuw te tellen;
#        (3) het MFA-geheim staat versleuteld in de DB, gebonden aan de accountnaam;
#            een oude waarde in klare tekst blijft werken en wordt herschreven;
#        (4) een verkeerde sleutel is een storing (geen mislukte poging) en overschrijft
#            niets.
# =============================================================================
import os
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest

from backend import actielog, db, geheimkluis, lokale_accounts as la

config = la.config
pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
W = "correct-paard-batterij-niet"


@pytest.fixture
def acc(monkeypatch):
    monkeypatch.setattr(config, "LOKAAL_SLOT_POGINGEN", 3)
    la._slot_adressen.clear()
    info = la.aanmaken("s" + uuid.uuid4().hex[:10], W, "beheer")
    yield info
    db.execute("DELETE FROM lokale_gebruikers WHERE naam = %s", (info["naam"],))
    la._vergeet_aantal()


def _code(info):
    return la.totp_code(info["totp_geheim"])


def _fout(info, adres="", w="fout-fout-fout-fout", code="123456"):
    with pytest.raises(la.LoginFout):
        la.inloggen(info["naam"], w, code, adres)


def _op_slot(info):
    for _ in range(3):
        _fout(info)
    rij = la.zoek(info["naam"])
    assert rij["slot_tot"] is not None and rij["mislukt"] == 0
    return rij


def _teller(monkeypatch):
    echt, gerekend = la.controleer_wachtwoord, []

    def tel(w, h):
        if h != la._dummy_hash:
            gerekend.append(1)
        return echt(w, h)
    monkeypatch.setattr(la, "controleer_wachtwoord", tel)
    return gerekend


def test_slot_per_adres(acc, monkeypatch):
    slot = _op_slot(acc)["slot_tot"]
    gerekend = _teller(monkeypatch)
    for _ in range(6):
        _fout(acc, "10.0.20.9")
    assert len(gerekend) == 2                              # daarna niets meer gecontroleerd
    _fout(acc, "10.0.20.9", W, _code(acc))                 # ook juiste gegevens niet
    assert la.zoek(acc["naam"])["slot_tot"] == slot        # en het slot wordt niet verlengd
    # De eigenaar op een ander adres heft het wel op.
    assert la.inloggen(acc["naam"], W, _code(acc), "10.0.20.10")["naam"] == acc["naam"]
    rij = la.zoek(acc["naam"])
    assert rij["slot_tot"] is None and rij["mislukt"] == 0


def test_slot_totaal_over_alle_adressen(acc, monkeypatch):
    _op_slot(acc)
    gerekend = _teller(monkeypatch)
    with ThreadPoolExecutor(2) as pool:                    # gelijktijdig: samen binnen de grens
        list(pool.map(lambda i: _fout(acc, f"10.0.21.{i}"), range(20)))
    assert len(gerekend) == 4 * 3
    _fout(acc, "10.0.22.1", W, _code(acc))
    la.ontgrendel(acc["naam"])
    assert la.inloggen(acc["naam"], W, _code(acc), "10.0.22.1")["rol"] == "beheer"


def test_enkel_wachtwoord_of_code_is_niet_genoeg(acc):
    _op_slot(acc)
    code = "000000" if _code(acc) != "000000" else "111111"
    _fout(acc, "10.0.20.1", W, code)
    _fout(acc, "10.0.20.1", "fout-fout-fout-fout", _code(acc))
    assert la.zoek(acc["naam"])["slot_tot"] is not None


def test_verlopen_slot_telt_opnieuw(acc):
    _op_slot(acc)
    db.execute("UPDATE lokale_gebruikers SET slot_tot = now() - interval '1 second', mislukt = 9 "
               "WHERE naam = %s", (acc["naam"],))
    _fout(acc)
    rij = la.zoek(acc["naam"])
    assert rij["mislukt"] == 1 and rij["slot_tot"] is None


def test_bezet_tijdens_slot_kost_geen_controle(acc, monkeypatch):
    _op_slot(acc)

    def bezet(*a):
        raise la.LoginBezet()
    with monkeypatch.context() as m:
        m.setattr(la, "controleer_wachtwoord", bezet)
        for _ in range(5):
            with pytest.raises(la.LoginBezet):
                la.inloggen(acc["naam"], W, "123456", "10.0.20.9")
    assert la.zoek(acc["naam"])["mislukt"] == 0
    assert la.inloggen(acc["naam"], W, _code(acc), "10.0.20.9")


def test_slot_in_logboek_en_beheerscript(acc, monkeypatch, capsys):
    logs = []
    monkeypatch.setattr(actielog, "log_actie", lambda actie, **k: logs.append((actie, k["resultaat"])))
    _op_slot(acc)
    assert logs == [("account.op_slot", acc["naam"])]
    assert la.hoofd(["lijst"]) == 0
    assert "SLOT" in next(r for r in capsys.readouterr().out.splitlines() if acc["naam"] in r)
    assert la.hoofd(["ontgrendelen", acc["naam"]]) == 0
    assert "ontgrendeld" in capsys.readouterr().out
    assert logs[-1] == ("account.ontgrendeld", acc["naam"])
    assert la.zoek(acc["naam"])["slot_tot"] is None


# ------------------------------------------------------------------ MFA-geheim
def _ruw(info):
    return la.zoek(info["naam"])["totp_geheim"]


def _zet_ruw(info, waarde):
    db.execute("UPDATE lokale_gebruikers SET totp_geheim = %s WHERE naam = %s", (waarde, info["naam"]))


def test_geheim_versleuteld_en_gebonden_aan_naam(acc):
    assert _ruw(acc).startswith("v1:") and acc["totp_geheim"] not in _ruw(acc)
    with pytest.raises(geheimkluis.GeheimFout):
        la._lees_totp({"naam": "iemand-anders", "totp_geheim": _ruw(acc)})


@pytest.mark.parametrize("via", ["opstart", "login"])
def test_bestaande_rij_wordt_versleuteld(acc, via):
    _zet_ruw(acc, acc["totp_geheim"])
    if via == "opstart":
        assert la.versleutel_bestaande() >= 1
        assert la.versleutel_bestaande() == 0              # idempotent
    else:
        assert la.inloggen(acc["naam"], W, _code(acc))
    assert _ruw(acc).startswith("v1:")
    assert la._lees_totp(la.zoek(acc["naam"])) == (acc["totp_geheim"], False)
    if via == "opstart":
        assert la.inloggen(acc["naam"], W, _code(acc))


def test_verkeerde_sleutel(acc, monkeypatch):
    ruw = _ruw(acc)
    with monkeypatch.context() as m:
        m.setattr(geheimkluis, "sleutels", lambda: [bytes.fromhex("ab" * 32)])
        with pytest.raises(geheimkluis.GeheimFout):
            la.inloggen(acc["naam"], W, _code(acc))
        la.versleutel_bestaande()
    assert _ruw(acc) == ruw and la.zoek(acc["naam"])["mislukt"] == 0

    def kapot():
        raise geheimkluis.GeheimFout("x")
    with monkeypatch.context() as m:
        m.setattr(geheimkluis, "sleutels", kapot)
        with pytest.raises(la.AccountFout, match="geheimkluis"):
            la.nieuwe_mfa(acc["naam"])
        # Een nog niet versleutelde waarde blijft werken als de sleutel ontbreekt.
        _zet_ruw(acc, acc["totp_geheim"])
        assert la.inloggen(acc["naam"], W, _code(acc))
    assert _ruw(acc) == acc["totp_geheim"]
