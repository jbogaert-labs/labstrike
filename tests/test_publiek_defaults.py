"""Publieke release: geen installatiespecifieke standaardwaarden, AI-server altijd geweigerd.

WAT:   (1) de standaardwaarden voor ntfy, ClusterForge-runstatus, web-allowlist en het
       destructieve subnet zijn leeg; (2) de host van OLLAMA_URL (als IP) staat op de harde
       nooit-lijst van de web/db-modules, een hostnaam niet; (3) LICENSE is AGPL-3.0 en de
       broncode-link (AGPL §13) staat in de balk.
WAAROM: de repo wordt publiek; een eigen adres als standaard zou bij anderen naar een
       vreemd toestel wijzen, en de AI-server mag nooit een doel zijn.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest

from backend import webscope
from backend.config import config

ROOT = Path(__file__).resolve().parent.parent


def test_standaarden_leeg():
    code = ("from backend.config import config as c; "
            "print(repr(c.NTFY_URL), repr(c.CLUSTERFORGE_RUN_STATUS_URL), c.WEBPENTEST_ALLOWLIST, "
            "c.SCHEDULER_DESTRUCTIVE_SUBNETS)")
    env = {k: v for k, v in os.environ.items()
           if k not in ("NTFY_URL", "CLUSTERFORGE_RUN_STATUS_URL", "WEBPENTEST_ALLOWLIST",
                        "SCHEDULER_DESTRUCTIVE_SUBNETS")}
    uit = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True)
    assert uit.stdout.strip() == "'' '' [] []", uit.stderr


def test_ai_server_uit_ollama_url(monkeypatch):
    # PT-08: de harde lijst bevat ook de eigen adressen; hier enkel de AI-server.
    monkeypatch.setattr(webscope, "_eigen_adressen", lambda: [])
    webscope._cache.clear()
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [])
    monkeypatch.setattr(config, "WEBPENTEST_LAN_VIPS", ["10.20.30.0/24"])
    monkeypatch.setattr(config, "OLLAMA_URL", "http://10.20.30.7:11434")
    assert list(webscope._ALTIJD_NOOIT) == ["10.20.30.7/32"] and "10.20.30.7/32" in webscope._ALTIJD_NOOIT
    with pytest.raises(webscope.WebScopeError, match="nooit-aanraken"):
        webscope.controleer_host("10.20.30.7")
    # PT-08: een hostnaam wordt nu opgelost; onoplosbaar = leeg (geen fout).
    monkeypatch.setattr(config, "OLLAMA_URL", "http://bestaat-niet.invalid:11434")
    assert len(webscope._ALTIJD_NOOIT) == 0


def test_licentie_en_broncodelink():
    assert "GNU AFFERO GENERAL PUBLIC LICENSE" in (ROOT / "LICENSE").read_text(encoding="utf-8")
    balk = (ROOT / "web" / "templates" / "_gebruiker.html").read_text(encoding="utf-8")
    assert "broncode_url()" in balk and "balk.broncode" in balk
