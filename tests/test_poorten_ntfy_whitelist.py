# =============================================================================
# tests/test_poorten_ntfy_whitelist.py  -  Blok 4 van 'dieper scannen' (13-12)
# =============================================================================
# WAT:   (1) Zabbix-agent (10050) in de poortlijsten + één read-only 'agent.version'-
#            vraag: antwoord = agent luistert naar meer dan de Zabbix-server;
#        (2) ntfy: herkend via /v1/health, anoniem lezen op een willekeurig leeg topic
#            en open inschrijving gemeld, enkel met GET;
#        (3) lichte scans: extra web-doelen buiten het manifest (bv. de ntfy-server);
#        (4) whitelist-advies (CrowdSec/fail2ban) naast elke zware/diepe bevestiging.
# WAAROM: Jonas' logreview 13-12: Zabbix/ntfy ontbraken in de lijsten, de ntfy-VIP
#        stond in geen enkele inventaris, en een zware run liep vast op een ban.
# =============================================================================
import os
import socket

import httpx
import pytest

from backend import i18n, infra_segmentatie, infra_ssh as ss, lichtescans, webpentest
from backend import infrakern as k
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
H1 = "10.0.20.11"


@pytest.fixture(autouse=True)
def _cfg(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "OLLAMA_URL", "http://10.0.10.151:11434")
    monkeypatch.setattr(config, "SSH_ALLOWLIST", ["10.0.20.0/24"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [])
    monkeypatch.setattr(config, "INFRA_PAUZE_MS", 0)
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(config, "WEBPENTEST_ALLOWLIST", ["*.example.com"])
    monkeypatch.setattr(config, "WEBPENTEST_LAN_VIPS", ["10.0.250.0/24"])
    monkeypatch.setattr(config, "WEBPENTEST_PAUZE_MS", 0)


class NepNet(k.Net):
    """Per (host, poort): antwoord (bytes) of None = open zonder data."""
    def __init__(self, diensten):
        super().__init__(config.SSH_ALLOWLIST)
        self.diensten, self.bewaar = diensten, []

    def _socket(self, host, poort, timeout):
        if (host, poort) not in self.diensten:
            raise ConnectionRefusedError()
        a, b = socket.socketpair()
        a.settimeout(1)
        b.settimeout(1)
        data = self.diensten[(host, poort)]
        if data:
            b.sendall(data)
            b.shutdown(socket.SHUT_WR)
        self.bewaar.append(b)
        return a


# --- (1) Zabbix ---------------------------------------------------------------------------
def test_poortlijsten_hebben_zabbix_en_ntfy():
    assert 10050 in ss.LICHT_POORTEN and {10051, 2586} <= set(ss.ZWARE_EXTRA)
    assert 10050 in infra_segmentatie.LICHT_POORTEN and 10050 in infra_segmentatie.BEHEERPOORTEN
    assert {10051, 2586} <= set(infra_segmentatie.ZWARE_EXTRA)


def _zbx(versie: bytes):
    def antwoord(verzoek):
        assert verzoek == b"ZBXD\x01" + (13).to_bytes(8, "little") + b"agent.version"
        return b"ZBXD\x01" + len(versie).to_bytes(8, "little") + versie
    return antwoord


@pytest.fixture
def zbx_net():
    def maak(antwoord):
        class Net(NepNet):
            def _socket(self, host, poort, timeout):
                if (host, poort) != (H1, 10050):
                    return super()._socket(host, poort, timeout)
                a, b = socket.socketpair()
                a.settimeout(1)
                b.settimeout(1)
                self.bewaar.append(b)

                class Wrap:
                    def sendall(_, verzoek):
                        a.sendall(verzoek)
                        ontvangen = b.recv(256)
                        if antwoord:
                            b.sendall(antwoord(ontvangen))
                        b.shutdown(socket.SHUT_WR)

                    def __getattr__(_, n):
                        return getattr(a, n)
                return Wrap()
        return Net({(H1, 10050): None})
    return maak


def test_zabbix_agent_antwoordt_aan_iedereen(zbx_net):
    r = k.Run(ss.MODULE, zbx_net(_zbx(b"6.0.30")), {"hosts": [H1], "ssh_poort": 22, "inventaris": []})
    assert 10050 in ss.check_poorten(r, H1)
    f = [b for b in r.bevindingen if b["check"] == "zabbix-agent-open"]
    assert f and f[0]["ernst"] == "middel" and "6.0.30" in f[0]["detail"]
    assert r.software[0]["cpe"] == "cpe:2.3:a:zabbix:zabbix:6.0.30:*:*:*:*:*:*:*"


def test_zabbix_agent_notsupported_telt_ook_maar_zonder_versie(zbx_net):
    r = k.Run(ss.MODULE, zbx_net(_zbx(b"ZBX_NOTSUPPORTED")), {"hosts": [H1], "ssh_poort": 22, "inventaris": []})
    ss.check_poorten(r, H1)
    assert any(b["check"] == "zabbix-agent-open" for b in r.bevindingen) and not r.software


def test_zabbix_agent_weigert(zbx_net):
    r = k.Run(ss.MODULE, zbx_net(None), {"hosts": [H1], "ssh_poort": 22, "inventaris": []})
    ss.check_poorten(r, H1)
    assert not r.bevindingen and any("weigert de orchestrator" in n for n in r.notities)


# --- (2) ntfy --------------------------------------------------------------------------------
def _ntfy(health=b'{"healthy":true}', topic_status=403, signup=False):
    gezien = []

    def backend(req):
        gezien.append((req.method, req.url.path))
        if req.url.path == "/v1/health":
            return httpx.Response(200, content=health, headers={"content-type": "application/json"})
        if req.url.path == "/v1/config":
            return httpx.Response(200, json={"enable_login": True, "enable_signup": signup})
        if req.url.path.startswith("/pentest-proef-"):
            return httpx.Response(topic_status, text="")
        return httpx.Response(404, text="nope")
    c = webpentest.Client("http://ntfy.example.com", transport=httpx.MockTransport(backend),
                          oplosser=lambda h: ["10.0.250.10"], slaap=lambda s: None)
    return webpentest.Run(c, "ntfy.example.com", "licht"), gezien


def test_ntfy_deny_all_geen_bevinding():
    r, gezien = _ntfy()
    webpentest.check_ntfy(r)
    assert not r.bevindingen and any("ntfy-server herkend" in n for n in r.notities)
    assert {m for m, _ in gezien} == {"GET"}                 # enkel lezen, nooit publiceren
    assert any(p.startswith("/pentest-proef-") for _, p in gezien)


def test_ntfy_anoniem_lezen_en_inschrijven_open():
    r, _ = _ntfy(topic_status=200, signup=True)
    webpentest.check_ntfy(r)
    assert {b["check"] for b in r.bevindingen} == {"ntfy-anoniem-lezen", "ntfy-inschrijven-open"}


@pytest.mark.parametrize("health", [b'{"healthy":false}', b"kapot", b"[]"])
def test_geen_ntfy_geen_verdere_verzoeken(health):
    r, gezien = _ntfy(health=health)
    webpentest.check_ntfy(r)
    assert gezien == [("GET", "/v1/health")] and not r.notities


def test_ntfy_config_kapot():
    def backend(req):
        if req.url.path == "/v1/health":
            return httpx.Response(200, json={"healthy": True})
        if req.url.path == "/v1/config":
            return httpx.Response(200, text="{kapot")
        return httpx.Response(401)
    c = webpentest.Client("http://ntfy.example.com", transport=httpx.MockTransport(backend),
                          oplosser=lambda h: ["10.0.250.10"], slaap=lambda s: None)
    r = webpentest.Run(c, "ntfy.example.com", "licht")
    webpentest.check_ntfy(r)
    assert not r.bevindingen


# --- (3) extra web-doelen voor de lichte scans ----------------------------------------------
def test_extra_web_doelen(monkeypatch):
    from backend import eigenprojecten
    monkeypatch.setattr(eigenprojecten, "lijst", lambda: [
        {"slug": "media", "web_url": "https://media.example.com", "nooit_aanvallen": False}])
    monkeypatch.setattr(config, "LICHTE_SCANS_EXTRA_WEB",
                        ["http://ntfy.example.com", "https://media.example.com"])
    d = lichtescans.doelen("web")
    assert [x["url"] for x in d] == ["https://media.example.com", "http://ntfy.example.com"]
    extra = d[1]
    assert extra["sleutel"].startswith("web:extra:") and extra["app"] == "" and "ntfy" not in extra["sleutel"]


def test_extra_web_doel_start_zonder_app(monkeypatch):
    gestart = {}

    def nep_start(url, **kw):
        gestart.update(kw, url=url)
        raise webpentest.WebPentestError("stop hier")
    monkeypatch.setattr(lichtescans.db, "execute", lambda *a, **k: {"id": 1})
    monkeypatch.setattr(lichtescans.db, "query", lambda *a, **k: [])
    monkeypatch.setattr(lichtescans.webscope, "controleer_url",
                        lambda url, **k: (url, "ntfy.example.com"))
    doel = {"sleutel": "web:extra:abc", "naam": "extra-abc", "url": "http://ntfy.example.com", "app": ""}
    lichtescans.scan_doel("web", doel, trigger="cli", _web_start=nep_start)
    assert gestart["app"] == "" and gestart["profiel"] == "licht"


# --- (4) whitelist-advies --------------------------------------------------------------------
def test_whitelist_advies_teksten_en_ip(monkeypatch):
    for taal in ("nl", "en"):
        tekst = i18n.t("alg.whitelist_advies_ip", taal, ip="10.0.10.151")
        assert "10.0.10.151" in tekst and "CrowdSec" in tekst and "fail2ban" in tekst
    monkeypatch.setattr(config, "ORCHESTRATOR_BRON_IP", "10.0.10.151")
    assert i18n._bron_ip() == "10.0.10.151"


@pytest.mark.parametrize("pad", ["web/templates/webpentest.html", "web/templates/infra_module.html",
                                 "web/templates/dbpentest.html"])
def test_whitelist_advies_naast_elke_zware_bevestiging(pad):
    tekst = open(pad, encoding="utf-8").read()
    i = tekst.index('name="zwaar_bevestigd"')
    assert "{% include '_whitelist_advies.html' %}" in tekst[i:i + 300]


@db_nodig
def test_whitelist_advies_op_pagina(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(config, "ORCHESTRATOR_BRON_IP", "10.0.10.151")
    c = TestClient(app)
    html = c.get("/webpentest").text
    assert "whitelist-advies" in html and "10.0.10.151" in html
    monkeypatch.setattr(config, "ORCHESTRATOR_BRON_IP", "<script>")
    assert "<script>" not in c.get("/webpentest").text.split("whitelist-advies", 1)[1][:400]


# --- aanvulling 3 (13-12) -------------------------------------------------------------------
def test_ntfy_cors_reflectie_wordt_info():
    r, _ = _ntfy()
    r.vind("cors-reflectie", "CORS spiegelt elke Origin", "middel", "owasp", "x")
    r.vind("cors-reflectie-credentials", "CORS met credentials", "hoog", "owasp", "x", pad="/a")
    webpentest.check_ntfy(r)
    ernst = {b["check"]: b["ernst"] for b in r.bevindingen}
    assert ernst["cors-reflectie"] == "info" and ernst["cors-reflectie-credentials"] == "hoog"


def test_self_signed_op_interne_vip_is_info():
    c = webpentest.Client("https://10.0.250.60", oplosser=lambda h: ["10.0.250.60"])
    r = webpentest.Run(c, "10.0.250.60", tls=lambda h, p, adres=None: {"verify_fout": "self signed", "zelfondertekend": True})
    webpentest.check_tls(r)
    assert r.bevindingen[0]["check"] == "tls-cert-ongeldig" and r.bevindingen[0]["ernst"] == "info"
    c2 = webpentest.Client("https://app.example.com", oplosser=lambda h: ["104.21.1.1"])
    r2 = webpentest.Run(c2, "app.example.com", tls=lambda h, p, adres=None: {"verify_fout": "self signed", "zelfondertekend": True})
    webpentest.check_tls(r2)
    assert r2.bevindingen[0]["ernst"] == "middel"


def test_regresshion_op_banner_is_info():
    assert ss.CATALOGUS["ssh-regresshion"]["e"] == "info"


def _seg_run(metingen, beleid=None):
    zones = [{"naam": "beheer", "cidr": "10.0.20.0/24", "proefhosts": ["10.0.20.1"]},
             {"naam": "lan", "cidr": "10.0.30.0/24", "proefhosts": ["10.0.30.5", "10.0.30.6"]},
             {"naam": "dmz", "cidr": "10.0.40.0/24", "proefhosts": ["10.0.40.5"]}]
    doel = {"zones": zones, "beleid": beleid if beleid is not None else [{"van": "beheer", "naar": "*", "poorten": [22]}],
            "eigen_zone": "beheer", "poorten": [22, 53]}
    r = k.Run(infra_segmentatie.MODULE, k.Net(config.SSH_ALLOWLIST), doel)
    infra_segmentatie.beoordeel(r, "beheer", metingen)
    return r


def test_dns_redirect_herkend():
    hosts = [("lan", "10.0.30.5"), ("lan", "10.0.30.6"), ("dmz", "10.0.40.5")]
    r = _seg_run([{"zone": z, "host": h, "poort": 53, "open": True} for z, h in hosts])
    assert not [b for b in r.bevindingen if b["check"] == "segmentatie-lek"]
    assert any("DNS-redirect" in n for n in r.notities)
    # Eén host dicht op 53 = geen redirect: dan wél gemeld.
    r2 = _seg_run([{"zone": z, "host": h, "poort": 53, "open": h != "10.0.40.5"} for z, h in hosts])
    assert len([b for b in r2.bevindingen if b["check"] == "segmentatie-lek"]) == 2
