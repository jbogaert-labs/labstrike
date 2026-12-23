# =============================================================================
# tests/test_taalkeuze_en_labels.py  -  Taalkiezer, labels, gsm en uvicorn-opties
# =============================================================================
import re
from pathlib import Path

import pytest
import yaml
from starlette.requests import Request

from backend import i18n

ROOT = Path(__file__).resolve().parents[1]
SJABLONEN = ROOT / "web" / "templates"


def _ctx(methode, pad, zoek=b""):
    return {"request": Request({"type": "http", "method": methode, "path": pad, "query_string": zoek,
                                "headers": [(b"host", b"x")], "scheme": "http", "server": ("x", 80)})}


def test_taalkeuze_keert_terug_naar_dezelfde_weergave():
    assert i18n._terug_template(_ctx("GET", "/logboek", b"q=a%26b&run_id=4")) == "/logboek?q=a%26b&run_id=4"
    assert i18n._terug_template(_ctx("GET", "/runs")) == "/runs"
    # Het voorbeeld van een CSV-import is het antwoord op een POST: geen adres om te openen.
    assert i18n._terug_template(_ctx("POST", "/opdrachten/1/doelen-import")) == "/"


def test_elke_keuzelijst_heeft_een_naam():
    """Een <select> zonder label, aria-label of id met label-for heeft voor een
    schermlezer geen naam."""
    fout = []
    for p in SJABLONEN.glob("*.html"):
        s = p.read_text(encoding="utf-8")
        for m in re.finditer(r"<select\b(?:\"[^\"]*\"|[^>\"])*>", s):
            tag, voor = m.group(), s[:m.start()]
            in_label = voor.rfind("<label") > voor.rfind("</label>")
            pid = re.search(r'\bid="([^"]+)"', tag)
            if not (in_label or "aria-label=" in tag or (pid and f'for="{pid[1]}"' in s)):
                fout.append(f"{p.name}: {tag}")
    assert not fout


@pytest.mark.parametrize("bestand", ["deploy/compose.yaml", "deploy/plugin/compose.yml",
                                     "deploy/plugin/lokale-ai/pentest/compose.yml"])
def test_uvicorn_opties(bestand):
    d = yaml.safe_load((ROOT / bestand).read_text(encoding="utf-8"))
    opdracht = next(c for s in d["services"].values() for c in map(str, s.get("command") or []) if "uvicorn" in c)
    image = (ROOT / "Dockerfile.orchestrator").read_text(encoding="utf-8").replace('", "', " ").replace('", \\\n     "', " ")
    for optie in ("--no-proxy-headers", "--no-server-header", "--timeout-keep-alive 75",
                  "--timeout-graceful-shutdown 5"):
        assert optie in opdracht and optie in image, optie
