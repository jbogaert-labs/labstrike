# =============================================================================
# tests/test_proxmox_token_lekt_niet.py  -  Proxmox-token lekt nergens (U3)
# =============================================================================
# WAT:   een Proxmox die het token in zijn foutmelding terugstuurt (een proxy of
#        foutpagina die de Authorization-header echoot). Daarna:
#        (1) de ProxmoxError zelf bevat het token niet meer;
#        (2) /proxmox/test, /health, /metrics, het dashboard (Proxmox-status) en de
#            reden van een geblokkeerde run bevatten het niet;
#        (3) de containerlog (orchestrator-logger, ook DEBUG) bevat het niet;
#        (4) rotatie zonder herstart: het NIEUWE token wordt meteen geredigeerd,
#            in de log én in een foutmelding.
# WAAROM: de client-tests checkten enkel de gewone foutwegen, waar het token toch
#        nooit in zit. Vroeger ging str(e) ongefilterd naar /proxmox/test en de
#        dashboardstatus, en de redactie-cache kende een gewisseld token pas na een
#        herstart, terwijl proxmox.py het nieuwe token al bij de volgende call las.
# =============================================================================
import io
import logging
import os

import httpx
import pytest
from fastapi.testclient import TestClient

from backend import actielog, logging_setup, proxmox, runner
from backend.config import config

OUD = "oud-proxmox-geheim-0001"
NIEUW = "nieuw-proxmox-geheim-0002-langer"


@pytest.fixture
def echo(tmp_path, monkeypatch):
    tok = tmp_path / "proxmox_token"
    tok.write_text(OUD + "\n")
    monkeypatch.setattr(config, "PROXMOX_TOKEN_SECRET_FILE", str(tok))
    monkeypatch.setattr(config, "PROXMOX_TOKEN_ID", "orch@pve!snap")
    monkeypatch.setattr(config, "PROXMOX_HOST", "pve.test")
    monkeypatch.setattr(config, "PROXMOX_NODE", "I9")
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(actielog, "_bekende_geheimen", None)
    monkeypatch.setattr(actielog, "_laatste_stempel", actielog._NOG_NIET)
    monkeypatch.setattr(proxmox, "_doel_voor_vm", lambda n, v: (None, None))
    monkeypatch.setattr(actielog, "log_actie", lambda *a, **k: 1)

    def api(req: httpx.Request) -> httpx.Response:
        # De "proxy" echoot de header in zijn foutmelding.
        raise httpx.ConnectError(f"proxy weigert: Authorization={req.headers['authorization']}")

    def client():
        return httpx.Client(base_url=proxmox._base_url(), headers=proxmox._auth_header(),
                            transport=httpx.MockTransport(api), trust_env=False)
    monkeypatch.setattr(proxmox, "_client", client)

    # Containerlog: eigen handler met de echte filter op de orchestrator-logger.
    buf = io.StringIO()
    h = logging.StreamHandler(buf)
    h.addFilter(logging_setup.RedactieFilter())
    h.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
    lg = logging.getLogger("orchestrator")
    oud_niveau = lg.level
    lg.addHandler(h)
    lg.setLevel(logging.DEBUG)
    yield tok, buf
    lg.removeHandler(h)
    lg.setLevel(oud_niveau)


def _geen(tekst, *tokens):
    for t in tokens or (OUD, NIEUW):
        assert t not in tekst, f"token gelekt: ...{tekst[max(0, tekst.find(t) - 60):tekst.find(t) + 10]}"


def test_de_fout_zelf_is_al_geredigeerd(echo):
    with pytest.raises(proxmox.ProxmoxError) as e:
        proxmox.test_connection()
    assert "Testcall naar Proxmox mislukt" in str(e.value)
    _geen(str(e.value))


def test_routes_en_dashboard(echo, monkeypatch):
    from backend.main import app
    c = TestClient(app, raise_server_exceptions=False)
    r = c.get("/proxmox/test")
    assert r.json()["ok"] is False
    _geen(r.text)
    proxmox._refresh_health()
    assert proxmox._health_cache["ok"] is False
    _geen(proxmox._health_cache["info"])
    for pad in ("/health", "/metrics"):
        _geen(c.get(pad).text)


def test_reden_van_een_geblokkeerde_run(echo, monkeypatch):
    blok = []
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [])
    monkeypatch.setattr(runner.engagements, "check_run", lambda t, d: {"id": 1})
    monkeypatch.setattr(runner, "_blokkeer", lambda tid, eid, reden: blok.append(reden) or {"status": "geblokkeerd"})
    doel = {"id": 7, "ip": "10.0.250.20", "in_scope": True, "doeltype": "wegwerp",
            "pentest_allowed": True, "vm_id": 9103, "proxmox_node": "I9", "vm_type": "lxc"}
    runner.execute_run(doel, {"id": "EXP-x", "destructiveness": "exploit", "tool_template": "x"})
    assert blok and "snapshot mislukt" in blok[0]
    _geen(blok[0])


def test_containerlog(echo):
    tok, buf = echo
    proxmox._refresh_health()
    with pytest.raises(proxmox.ProxmoxError):
        proxmox.list_vms("I9")
    logging.getLogger("orchestrator.proxmox").warning("ruwe fout: Authorization=PVEAPIToken=x=%s", OUD)
    assert buf.getvalue()
    _geen(buf.getvalue())


def test_rotatie_zonder_herstart(echo):
    tok, buf = echo
    assert NIEUW not in actielog.redigeer(f"x {OUD} y") and OUD not in actielog.redigeer(f"x {OUD} y")
    # Token wisselen zoals in runbook §5, maar (nog) zonder herstart.
    tok.write_text(NIEUW + "\n")
    st = os.stat(tok)
    os.utime(tok, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
    assert NIEUW not in actielog.redigeer(f"fout met {NIEUW}")
    logging.getLogger("orchestrator.proxmox").error("na rotatie: %s", NIEUW)
    with pytest.raises(proxmox.ProxmoxError) as e:
        proxmox.test_connection()   # gebruikt nu het nieuwe token (wordt bij elke call gelezen)
    _geen(str(e.value) + buf.getvalue(), NIEUW)


def test_ongewijzigde_bestanden_lezen_niet_opnieuw(echo, monkeypatch):
    actielog.redigeer("opwarmen")
    gelezen = []
    echt = actielog.Path.read_text
    monkeypatch.setattr(actielog.Path, "read_text", lambda self, *a, **k: gelezen.append(self) or echt(self, *a, **k))
    for _ in range(50):
        actielog.redigeer("niets geheims")
    assert gelezen == []
