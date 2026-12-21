# =============================================================================
# tests/test_security_scope_config.py  -  PT-09, PT-10, PT-11, PT-12, PT-20
# =============================================================================
# WAT:   (PT-09) een nieuwe installatie start met een lege scope en zonder actieve
#        opdracht op naam van iemand anders; (PT-10) een veiligheidsschakelaar met
#        een onleesbare waarde laat de app niet starten; (PT-11) de ingebouwde
#        HTTP-client verbindt met het gecontroleerde adres, ook als DNS daarna
#        wisselt; (PT-12) het verkeer-interfaceveld weigert 'TCP@host:poort';
#        (PT-20) loopback/link-local/multicast zijn nooit een doel.
# VEILIG: subprocess voor de config, MockTransport voor HTTP; geen netwerk.
# =============================================================================
import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from backend import infra_verkeer, scope, webpentest
from backend.config import config

ROOT = Path(__file__).resolve().parent.parent


def _config(env_extra: dict) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in ("SCOPE_ALLOWED_SUBNETS",)}
    env.update(env_extra)
    code = ("from backend.config import config; "
            "print(repr(config.SCOPE_ALLOWED_SUBNETS), config.ONLY_PRIVATE_RANGES, config.WEB_CSRF_CHECK)")
    return subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True)


def test_lege_scope_als_niets_ingesteld():
    uit = _config({})
    assert uit.stdout.strip() == "[] True True", uit.stderr


def test_voorbeeldconfig_is_dicht():
    tekst = (ROOT / "config" / "config.env.example").read_text()
    assert 'SCOPE_ALLOWED_SUBNETS=""' in tekst and 'SCOPE_CONFIRMED_BY=""' in tekst
    assert "\nWEBPENTEST_ALLOWLIST=\n" in tekst
    assert "Jonas" not in tekst.split("SCOPE_CONFIRMED_BY")[1].splitlines()[0]


@pytest.mark.parametrize("waarde", ["ture", "", "on-ish", "2"])
def test_onleesbare_veiligheidsschakelaar_start_niet(waarde):
    for naam in ("ONLY_PRIVATE_RANGES", "WEB_CSRF_CHECK"):
        uit = _config({naam: waarde})
        assert uit.returncode != 0 and naam in uit.stderr


def test_leesbare_waarden_werken():
    assert _config({"ONLY_PRIVATE_RANGES": "off", "WEB_CSRF_CHECK": "ja"}).stdout.strip() == "[] False True"


def test_dns_wissel_raakt_geen_ander_adres(monkeypatch):
    monkeypatch.setattr(config, "WEBPENTEST_ALLOWLIST", ["*.example.com"])
    monkeypatch.setattr(config, "WEBPENTEST_LAN_VIPS", ["10.0.250.0/24"])
    monkeypatch.setattr(config, "WEBPENTEST_PAUZE_MS", 0)
    antwoorden = iter([["10.0.250.10"], ["127.0.0.1"], ["127.0.0.1"]])
    gezien = []

    def backend(req):
        gezien.append((req.url.host, req.headers.get("host"), req.extensions.get("sni_hostname")))
        return httpx.Response(200, html="ok")
    c = webpentest.Client("https://app.example.com", transport=httpx.MockTransport(backend),
                          oplosser=lambda h: next(antwoorden), slaap=lambda s: None, stop=lambda: False)
    c.get("/")
    c.get("/probe")                  # binnen 30 s: geen nieuwe lookup, zelfde vast adres
    assert [g[0] for g in gezien] == ["10.0.250.10", "10.0.250.10"]
    assert gezien[0][1] == "app.example.com" and gezien[0][2] == "app.example.com"


@pytest.mark.parametrize("iface", ["TCP@10.20.30.151:5432", "eth0:1", "a" * 16, "x@y"])
def test_interface_enkel_lokale_naam(iface):
    assert not infra_verkeer._INTERFACE.fullmatch(iface)


@pytest.mark.parametrize("iface", ["eth0", "eth0.250", "br-0123456789ab", "vmbr0", "any"])
def test_interface_geldige_namen(iface):
    assert infra_verkeer._INTERFACE.fullmatch(iface)


@pytest.mark.parametrize("ip", ["127.0.0.1", "169.254.169.254", "224.0.0.1", "0.0.0.0", "::1", "fe80::1"])
def test_speciale_klassen_nooit_doel(monkeypatch, ip):
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["0.0.0.0/0", "::/0"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [])
    monkeypatch.setattr(config, "ONLY_PRIVATE_RANGES", False)
    with pytest.raises(scope.ScopeError):
        scope.check_in_scope(ip)
