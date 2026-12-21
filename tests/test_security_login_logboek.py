# =============================================================================
# tests/test_security_login_logboek.py  -  PT-13, PT-14, PT-16, PT-18, PT-22
# =============================================================================
# WAT:   (PT-13) rem per client-IP op de lokale login, en juiste gegevens heffen het
#        slot van een account op; (PT-14) anonieme POST's komen zonder velden en
#        hooguit één keer per minuut per (IP, pad) in het logboek; (PT-16) de NPM-
#        login gaat niet over http zonder bewuste keuze, PG-audit standaard met TLS;
#        (PT-18) SSO-gebruikers zonder beheergroep zijn alleen-lezen; (PT-22) de
#        PDF-motor haalt geen netwerk- of bestandsadressen op.
# VEILIG: nep-DB/nep-netwerk; geen echte login-server of doel.
# =============================================================================
import asyncio

import pytest

from backend import actielog, auth, infra_npm, lokale_accounts, rapport

config = auth.config  # het object dat de middleware leest (zie test_sessiecookie: reload)


# ----------------------------------------------------------------------- PT-13
def test_ip_rem(monkeypatch):
    monkeypatch.setattr(config, "LOKAAL_IP_POGINGEN", 3)
    monkeypatch.setattr(config, "LOKAAL_SLOT_MIN", 15)
    auth._ip_mislukt.clear()
    for _ in range(3):
        assert not auth._ip_geremd("10.0.20.9")
        auth._ip_fout("10.0.20.9")
    assert auth._ip_geremd("10.0.20.9") and not auth._ip_geremd("10.0.20.10")
    auth._ip_mislukt.clear()


class NepDB:
    def __init__(self, op_slot):
        self.op_slot, self.mislukt = op_slot, 0

    def query(self, sql, args=()):
        return [{"id": 1, "naam": "beheer", "rol": "beheer", "wachtwoord_hash": "h",
                 "totp_geheim": "g", "uitgeschakeld": False, "op_slot": self.op_slot}]

    def execute(self, sql, args=()):
        if "SET mislukt" in sql or "mislukt =" in sql and "slot_tot = CASE" in sql:
            self.mislukt += 1
            return None
        return {"naam": "beheer", "rol": "beheer"}


@pytest.mark.parametrize("ww_ok, code_ok, verwacht", [(True, True, "ok"), (False, True, "fout"),
                                                      (True, False, "fout")])
def test_slot_opgeheven_door_juiste_gegevens(monkeypatch, ww_ok, code_ok, verwacht):
    nep = NepDB(op_slot=True)
    monkeypatch.setattr(lokale_accounts, "db", nep)
    monkeypatch.setattr(lokale_accounts, "controleer_wachtwoord", lambda w, h: ww_ok)
    monkeypatch.setattr(lokale_accounts, "totp_stap_van", lambda g, c: 123 if code_ok else None)
    if verwacht == "ok":
        assert lokale_accounts.inloggen("beheer", "pw", "000000")["rol"] == "beheer"
    else:
        with pytest.raises(lokale_accounts.LoginFout):
            lokale_accounts.inloggen("beheer", "pw", "000000")
        assert nep.mislukt == 0           # op slot: een foute poging verlengt het slot niet


# ----------------------------------------------------------------------- PT-14
def _post(app_mw, pad, body, ip="10.0.20.7"):
    gestuurd = []

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(b):
        gestuurd.append(b)
    scope = {"type": "http", "method": "POST", "path": pad, "client": (ip, 1234),
             "headers": [(b"content-type", b"application/x-www-form-urlencoded")], "session": {}}
    asyncio.run(app_mw(scope, receive, send))


def test_anoniem_zonder_velden_en_begrensd(monkeypatch):
    rijen = []
    monkeypatch.setattr(actielog, "log_actie", lambda actie, **k: rijen.append(k))
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    actielog._anoniem.clear()

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 303, "headers": []})
        await send({"type": "http.response.body", "body": b""})
    mw = actielog.ActieLogMiddleware(app)
    for _ in range(5):
        _post(mw, "/taal", b"taal=nl&rommel=" + b"x" * 300)
    assert len(rijen) == 1
    assert rijen[0]["actor"] == "anoniem" and rijen[0]["details"]["velden"] is None
    assert rijen[0]["details"]["client_ip"] == "10.0.20.7"
    _post(mw, "/taal", b"taal=en", ip="10.0.20.8")         # ander IP: eigen venster
    assert len(rijen) == 2
    actielog._anoniem.clear()


# ----------------------------------------------------------------------- PT-16
def test_npm_login_niet_over_http(monkeypatch):
    monkeypatch.setattr(config, "INFRA_NPM_HTTP_LOGIN", False)

    class R:
        geheim = "viewer@lab.example:S3cret"
        notities = []
        doel = {"host": "10.0.250.5", "beheerpoort": 81}

        class net:
            @staticmethod
            def http(*a, **k):
                pytest.fail("wachtwoord mocht niet verstuurd worden")
    api = infra_npm.Api(R())
    assert api.login() is False and any("INFRA_NPM_HTTP_LOGIN" in n for n in R.notities)


def test_pg_audit_standaard_met_tls():
    assert config.DBPENTEST_PG_SSLMODE == "require"


# ----------------------------------------------------------------------- PT-18
def test_sso_zonder_beheergroep_is_alleen_lezen(monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    monkeypatch.setattr(config, "AUTH_BEHEER_GROUPS", [])
    assert auth.mag_beheren({"sub": "x", "groepen": ["admins"]}) is False
    assert auth.mag_beheren({"via": "lokaal", "rol": "beheer"}) is True      # lokaal blijft
    monkeypatch.setattr(config, "AUTH_BEHEER_GROUPS", ["admins"])
    assert auth.mag_beheren({"sub": "x", "groepen": ["admins"]}) is True


# ----------------------------------------------------------------------- PT-22
def test_pdf_haalt_niets_van_buiten(monkeypatch):
    pytest.importorskip("weasyprint")
    import urllib.request
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: pytest.fail("netwerk"))
    pdf = rapport.render_pdf('<img src="http://10.20.30.7/x.png"><img src="file:///etc/passwd">')
    assert pdf.startswith(b"%PDF")
