# =============================================================================
# tests/test_lokale_accounts.py  -  Lokale accounts: hash, MFA, beheerscript (V1)
# =============================================================================
# WAT:   (1) wachtwoordhash: scrypt met eigen zout, te kort wordt geweigerd, een
#            beschadigde of vreemde hash telt als "fout" (nooit een uitzondering);
#        (2) TOTP volgens de testvectoren van RFC 6238 (SHA1, 8 cijfers ingekort tot
#            6 = de laatste 6), venster ±1 stap, rommel = ongeldig;
#        (3) namen: enkel kleine letters/cijfers/._-;
#        (4) met test-DB: aanmaken, dubbel weigeren, wachtwoord wijzigen heft het
#            slot op, MFA opnieuw maakt de oude code ongeldig, lijst toont geen
#            hash of geheim, het script logt zonder wachtwoord in het actielogboek.
# WAAROM: Jonas (1-12): lokale login met MFA moet altijd blijven werken naast
#        Authentik. Dit is de basis; de loginpagina zelf komt in V2.
# =============================================================================
import io
import os
import uuid

import pytest

from backend import lokale_accounts as la

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
GOED = "correct-paard-batterij-niet"


def test_hash_en_controle():
    h = la.hash_wachtwoord(GOED)
    assert h.startswith("scrypt$") and GOED not in h
    assert la.controleer_wachtwoord(GOED, h)
    assert not la.controleer_wachtwoord(GOED + "x", h)
    assert la.hash_wachtwoord(GOED) != h          # eigen zout per hash


@pytest.mark.parametrize("w", ["", "kort", "x" * 11, None])
def test_te_kort_geweigerd(w):
    with pytest.raises(la.AccountFout):
        la.hash_wachtwoord(w)


@pytest.mark.parametrize("h", [None, "", "md5$abc", "scrypt$1$2$3", "scrypt$x$8$1$a$b",
                               "scrypt$1073741824$8$1$AAAA$AAAA",   # absurde kosten
                               "scrypt$32768$8$1$!!$!!"])
def test_vreemde_hash_is_gewoon_fout(h):
    assert la.controleer_wachtwoord(GOED, h) is False


# RFC 6238, bijlage B: geheim "12345678901234567890" (ASCII), SHA1, 8 cijfers.
RFC = [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
       (1234567890, "89005924"), (2000000000, "69279037")]


@pytest.mark.parametrize("t,acht", RFC)
def test_totp_rfc6238(t, acht):
    import base64
    geheim = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
    assert la.totp_code(geheim, t) == acht[-6:]
    assert la.totp_stap_van(geheim, acht[-6:], t) == t // 30


def test_totp_venster_en_rommel():
    g = la.nieuw_totp_geheim()
    t = 1_700_000_000
    vorige = la.totp_code(g, t - 30)
    assert la.totp_stap_van(g, vorige, t) == t // 30 - 1     # klok 30 s achter: ok
    assert la.totp_stap_van(g, la.totp_code(g, t - 90), t) is None
    for rommel in ("", "12345", "1234567", "abcdef", None, "12 34 5x"):
        assert la.totp_stap_van(g, rommel, t) is None
    assert la.totp_stap_van("", "123456", t) is None
    assert la.totp_stap_van(g, " ".join(la.totp_code(g, t)), t) == t // 30   # spaties mogen


def test_otpauth_uri():
    u = la.otpauth_uri("jonas", "ABC")
    assert u.startswith("otpauth://totp/Pentest-orchestrator%3Ajonas?secret=ABC&")
    assert "digits=6" in u and "period=30" in u


@pytest.mark.parametrize("n", ["", "a", "Jonas Bogaert", "../x", "x" * 65, "ü", "-x"])
def test_ongeldige_naam(n):
    with pytest.raises(la.AccountFout):
        la.normaliseer_naam(n)


def test_naam_kleine_letters():
    assert la.normaliseer_naam("  Jonas ") == "jonas"


# ------------------------------------------------------------------ met DB
@pytest.fixture
def naam():
    n = "t" + uuid.uuid4().hex[:10]
    yield n
    # V3: een achtergebleven actief account verandert de login-stand voor andere tests.
    if os.environ.get("ORCH_TEST_DB") == "1":
        from backend import db
        db.execute("DELETE FROM lokale_gebruikers WHERE naam = %s", (n,))
        la._vergeet_aantal()


@db_nodig
def test_aanmaken_en_beheer(naam):
    info = la.aanmaken(naam, GOED, "lezen")
    assert info["rol"] == "lezen" and info["otpauth"].startswith("otpauth://")
    rij = la.zoek(naam.upper())
    assert rij["rol"] == "lezen" and la.controleer_wachtwoord(GOED, rij["wachtwoord_hash"])
    with pytest.raises(la.AccountFout, match="bestaat al"):
        la.aanmaken(naam, GOED)
    # Slot (V2) wordt opgeheven door een nieuw wachtwoord van de beheerder.
    from backend import db
    db.execute("UPDATE lokale_gebruikers SET mislukt = 9, slot_tot = now() + interval '1 hour' WHERE naam = %s",
               (naam,))
    la.zet_wachtwoord(naam, GOED + "-2")
    rij = la.zoek(naam)
    assert rij["mislukt"] == 0 and rij["slot_tot"] is None
    assert la.controleer_wachtwoord(GOED + "-2", rij["wachtwoord_hash"])
    oud = rij["totp_geheim"]
    nieuw = la.nieuwe_mfa(naam)["totp_geheim"]
    opgeslagen = la.zoek(naam)["totp_geheim"]
    assert opgeslagen != oud and opgeslagen.startswith("v1:") and nieuw not in opgeslagen
    assert la._lees_totp(la.zoek(naam)) == (nieuw, False)
    la.zet_uitgeschakeld(naam, True)
    assert la.zoek(naam)["uitgeschakeld"] is True
    rij = next(r for r in la.lijst() if r["naam"] == naam)
    assert "wachtwoord_hash" not in rij and "totp_geheim" not in rij and rij["gekoppeld"] is False
    with pytest.raises(la.AccountFout, match="bestaat niet"):
        la.zet_wachtwoord(naam + "zz", GOED)


@db_nodig
def test_script_logt_zonder_wachtwoord(naam, monkeypatch, capsys):
    logs = []
    from backend import actielog
    monkeypatch.setattr(actielog, "log_actie", lambda actie, **k: logs.append((actie, k)))
    monkeypatch.setattr("sys.stdin", io.StringIO(GOED + "\n"))
    assert la.hoofd(["aanmaken", naam, "--rol", "beheer"]) == 0
    uit = capsys.readouterr().out
    assert "otpauth://" in uit and GOED not in uit
    assert logs == [("account.aangemaakt", {"actor": "cli", "resultaat": f"{naam} (beheer)"})]
    assert GOED not in repr(logs)
    monkeypatch.setattr("sys.stdin", io.StringIO("kort\n"))
    assert la.hoofd(["wachtwoord", naam]) == 2
    assert "minstens 12" in capsys.readouterr().err
    assert la.hoofd(["uitschakelen", naam]) == 0
    assert "uitgeschakeld" in capsys.readouterr().out
    assert la.hoofd(["ontkoppelen", naam]) == 0          # V4: beheerscript haalt koppeling weg
    assert "weggehaald" in capsys.readouterr().out
    assert la.hoofd(["lijst"]) == 0
    assert naam in capsys.readouterr().out
