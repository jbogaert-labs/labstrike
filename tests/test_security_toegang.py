# =============================================================================
# tests/test_security_toegang.py  -  PT-01 + PT-03 (security review 21-12)
# =============================================================================
# WAT:   (1) De vergrendelde stand (login 'auto', geen OIDC, geen lokaal account)
#        toont geen gegevens meer: elke GET buiten /health, /static en de
#        loginpaden krijgt enkel de instelpagina; STOP en de taalkeuze werken wel.
#        (2) Een bezoeker zonder sessie is nooit beheerder (mag_beheren(None)).
#        (3) /proxmox/test (gebruikt het Proxmox-token) enkel voor beheerders.
#        (4) Geheime formuliervelden van elke infra-module (ook NPM 'login',
#        inhoud e-mail:wachtwoord) komen nooit leesbaar in het actielogboek.
# WAAROM: het review vond dat "vergrendeld" alle bevindingen, rapporten, het
#        archief, het logboek en een live Proxmox-call zonder login serveerde, en
#        dat het NPM-wachtwoord leesbaar in het append-only logboek belandde.
# VEILIG: echte app via TestClient, geen netwerk; Proxmox nagebootst.
# =============================================================================
import pytest
from fastapi.testclient import TestClient

from backend import actielog, auth, infrakern
config = auth.config  # het object dat de middleware leest (zie test_sessiecookie: reload)


@pytest.fixture
def vergrendeld(monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    monkeypatch.setattr(config, "AUTH_MODUS", "auto")
    monkeypatch.setattr(config, "AUTH_OIDC_ISSUER", "")
    monkeypatch.setattr(config, "AUTH_OIDC_CLIENT_ID", "")
    monkeypatch.setattr(config, "AUTH_REDIRECT_URL", "")
    monkeypatch.setattr(config, "AUTH_OIDC_CLIENT_SECRET_FILE", "/bestaat/niet")
    monkeypatch.setattr(config, "AUTH_PROXY_IPS", [])
    monkeypatch.setattr(auth, "_log_vergrendeld", lambda scope: None)
    from backend import lokale_accounts
    monkeypatch.setattr(lokale_accounts, "aantal_actief", lambda: 0)
    from backend.main import app
    return TestClient(app, follow_redirects=False)


# Een greep uit de routes die het review zonder login kon lezen.
GEHEIME_GETS = ["/", "/runs", "/logboek", "/logboek/export.jsonl", "/api/opdrachten",
                "/opdrachten/1/archief.zip", "/opdrachten/1/bevindingen.csv",
                "/opdrachten/1/rapport", "/proxmox/test?node=pve1", "/webpentest",
                "/dbpentest", "/infra", "/codescan", "/api/over/updatelog",
                "/beheer/crashrapport/export?maskeren=0", "/targets/1", "/ik"]


@pytest.mark.parametrize("pad", GEHEIME_GETS)
def test_vergrendeld_toont_enkel_instelpagina(vergrendeld, monkeypatch, pad):
    from backend import proxmox
    geroepen = []
    monkeypatch.setattr(proxmox, "test_connection", lambda: geroepen.append(1) or {})
    r = vergrendeld.get(pad)
    assert r.status_code == 403
    assert "lokale_accounts aanmaken" in r.text
    assert "/scheduler/stop" in r.text          # STOP blijft bereikbaar
    assert geroepen == []                       # geen Proxmox-call zonder login


def test_vergrendeld_laat_health_static_en_stop_door(vergrendeld, monkeypatch):
    assert vergrendeld.get("/static/app.js").status_code == 200
    assert vergrendeld.get("/health").status_code in (200, 503)
    from backend import scheduler
    monkeypatch.setattr(scheduler, "set_killswitch", lambda aan, door="": None)
    r = vergrendeld.post("/scheduler/stop")
    assert r.status_code in (200, 303)


def test_bezoeker_zonder_sessie_is_geen_beheerder(monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    monkeypatch.setattr(config, "AUTH_BEHEER_GROUPS", [])
    assert auth.mag_beheren(None) is False
    # Met een sessie en zonder beheergroepen blijft het gedrag zoals het was.
    assert auth.mag_beheren({"sub": "x", "groepen": []}) is True
    assert auth.mag_beheren({"via": "lokaal", "rol": "lezen"}) is False
    # Login bewust uit: alles open, zoals gedocumenteerd.
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    assert auth.mag_beheren(None) is True


def test_proxmox_test_enkel_voor_beheerders(monkeypatch):
    from backend import main, proxmox
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    monkeypatch.setattr(proxmox, "test_connection", lambda: pytest.fail("Proxmox geroepen"))
    monkeypatch.setattr(auth, "huidige_gebruiker", lambda r: {"via": "lokaal", "rol": "lezen"})

    class R:  # minimale Request: de route leest enkel de gebruiker
        scope = {}
    r = main.proxmox_test(R(), node="pve1")
    assert r.status_code == 403


def _alle_geheime_velden():
    return sorted({v.sleutel for m in infrakern.registreer_alle().values()
                   for v in m.velden if v.soort == "geheim"})


def test_npm_login_veld_is_geheim():
    assert "login" in _alle_geheime_velden()


@pytest.mark.parametrize("veld", _alle_geheime_velden() + ["wachtwoord", "login"])
def test_geheim_formulierveld_nooit_in_logboek(veld):
    merk = "viewer@lab.example:S3cret-MARKER-Passw0rd!"
    body = f"naam=npm1&{veld}={merk}".encode()
    velden = actielog._formvelden(body, "application/x-www-form-urlencoded")
    assert velden[veld] == "***" and velden["naam"] == "npm1"
    velden = actielog._formvelden(('{"%s": "%s"}' % (veld, merk)).encode(), "application/json")
    assert velden[veld] == "***"
