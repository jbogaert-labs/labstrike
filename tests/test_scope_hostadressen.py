# =============================================================================
# tests/test_scope_hostadressen.py  -  De host zelf is nooit een doel
# =============================================================================
# WAT:   (1) SCOPE_HOST_ADDRESSES telt in elke scope-poort (catalogus, web, db, infra);
#        (2) een foute regel blokkeert alles;
#        (3) kent de app geen adres van de host binnen de toegelaten subnetten, dan staat
#            er een waarschuwing op het dashboard en in het opstartlog;
#        (4) de installer vult de adressen van de host in, zonder Docker-bruggen.
# =============================================================================
import os
import subprocess
from pathlib import Path

import pytest

from backend import dbscope, infrakern, scope, webscope

config = webscope.config
ROOT = Path(__file__).resolve().parent.parent
HOST = "10.0.20.5"


@pytest.fixture(autouse=True)
def _stand(monkeypatch):
    webscope._cache.clear()
    for k, v in {"OLLAMA_URL": "", "SCOPE_ALLOWED_SUBNETS": ["10.0.0.0/16"], "SCOPE_NEVER_TOUCH": [],
                 "SCOPE_HOST_ADDRESSES": [HOST, "10.0.21.0/30"], "WEBPENTEST_LAN_VIPS": ["10.0.0.0/16"],
                 "DBPENTEST_ALLOWLIST": ["10.0.0.0/16"]}.items():
        monkeypatch.setattr(config, k, v)
    monkeypatch.setattr(webscope, "_eigen_adressen", lambda: ["10.0.99.2/32"])
    yield
    webscope._cache.clear()


def test_elke_poort_weigert_de_host():
    for ip in (HOST, "10.0.21.2", "10.0.99.2", "::ffff:10.0.20.5"):
        with pytest.raises(scope.ScopeError, match="harde nooit"):
            scope.check_in_scope(ip)
        with pytest.raises(webscope.WebScopeError):
            webscope.controleer_adres(ip)
    with pytest.raises(ValueError, match="nooit"):
        dbscope.controleer_host(HOST)
    assert infrakern._ALTIJD_NOOIT is webscope._ALTIJD_NOOIT and HOST + "/32" in infrakern._ALTIJD_NOOIT
    scope.check_in_scope("10.0.20.6")
    webscope.controleer_adres("10.0.20.6")


def test_foute_regel_blokkeert_alles(monkeypatch):
    monkeypatch.setattr(config, "SCOPE_HOST_ADDRESSES", ["10.0.20.999"])
    with pytest.raises(scope.ScopeError, match="SCOPE_HOST_ADDRESSES"):
        scope.check_in_scope("10.0.20.6")
    with pytest.raises(webscope.WebScopeError):
        webscope.controleer_adres("10.0.20.6")
    assert webscope.host_onbeschermd() is True


@pytest.mark.parametrize("host, subnetten, verwacht", [
    ([HOST], ["10.0.20.0/24"], False),
    ([HOST], ["10.0.30.0/24"], True),
    ([], ["10.0.20.0/24"], True),
    ([], [], False),                       # niets in scope: geen waarschuwing nodig
    (["2001:db8::1"], ["10.0.20.0/24"], True),
])
def test_onbeschermd(monkeypatch, host, subnetten, verwacht):
    monkeypatch.setattr(config, "SCOPE_HOST_ADDRESSES", host)
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", subnetten)
    assert webscope.host_onbeschermd() is verwacht


@pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="wegwerp-DB nodig")
def test_dashboard_en_opstartlog(monkeypatch):
    from fastapi.testclient import TestClient
    from backend import main
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    c = TestClient(main.app)
    monkeypatch.setattr(webscope, "_eigen_adressen", lambda: [])
    assert 'id="host-onbeschermd"' not in c.get("/").text
    monkeypatch.setattr(config, "SCOPE_HOST_ADDRESSES", [])
    assert "SCOPE_HOST_ADDRESSES" in c.get("/").text
    fouten = []
    monkeypatch.setattr(main._log, "error", lambda m, *a: fouten.append(m))
    with TestClient(main.app):
        pass
    assert any("SCOPE_HOST_ADDRESSES" in f for f in fouten)


def test_installer_vult_hostadressen(tmp_path):
    ip = tmp_path / "ip"
    ip.write_text("""#!/bin/sh
echo '2: eth0    inet 10.0.20.5/24 brd 10.0.20.255 scope global eth0'
echo '3: docker0    inet 10.0.77.1/16 scope global docker0'
echo '4: br-abc    inet 10.0.78.1/16 scope global br-abc'
echo '5: eth1    inet 10.0.30.5/24 scope global eth1'
""")
    ip.chmod(0o755)
    bron = (ROOT / "docs/install.sh").read_text()
    functie = bron[bron.index("host_addresses() {"):bron.index("start_stack() {")]
    r = subprocess.run(["bash", "-euo", "pipefail", "-c", functie + "\nhost_addresses"], text=True,
                       capture_output=True, env={"PATH": f"{tmp_path}:{os.environ['PATH']}"})
    assert r.returncode == 0 and r.stdout.strip() == "10.0.20.5,10.0.30.5"
    assert "SCOPE_HOST_ADDRESSES=$(host_addresses)" in bron
    assert "SCOPE_HOST_ADDRESSES=$hostAddresses" in (ROOT / "docs/install.ps1").read_text()
