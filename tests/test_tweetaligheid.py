# =============================================================================
# tests/test_tweetaligheid.py  -  Volledig NL/EN waar de UI backendtekst toont (14-12)
# =============================================================================
# WAT:   (1) elke titel/advies uit de module-catalogi (infra, database, TLS) en elke vaste
#            titel/advies van de web-pentest heeft een Engelse vertaling (w.<NL-tekst>);
#        (2) de dashboardmeldingen en de foutpagina's volgen de taalkeuze;
#        (3) beide taalbestanden hebben dezelfde sleutels.
# WAAROM: webcheck 14-12 vroeg "is de app volledig tweetalig?". Een nieuwe check zonder
#        vertaling moet hier rood kleuren in plaats van ongemerkt Nederlands te tonen.
# =============================================================================
import ast
import importlib
import json
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

from backend import i18n, main
from backend.config import config

ROOT = Path(__file__).resolve().parent.parent
EN = json.loads((ROOT / "web" / "locales" / "en.json").read_text())
NL = json.loads((ROOT / "web" / "locales" / "nl.json").read_text())


def _moduleteksten() -> set[str]:
    uit = set()
    for mod in ("dbpentest", "infra_proxmox", "infra_npm", "infra_authentik", "infra_docker",
                "infra_segmentatie", "infra_ssh", "infrakern"):
        m = importlib.import_module(f"backend.{mod}")
        for naam in ("CATALOGUS", "TLS_CATALOGUS"):
            for v in (getattr(m, naam, None) or {}).values():
                uit |= {v[k] for k in ("t", "a") if v.get(k)}
    for f in ("webpentest.py", "scanner.py"):
        for n in ast.walk(ast.parse((ROOT / "backend" / f).read_text())):
            if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "vind":
                for i in (1, 4):
                    if len(n.args) > i and isinstance(n.args[i], ast.Constant):
                        uit.add(n.args[i].value)
    return uit


def test_elke_bevindingstekst_vertaald():
    teksten = _moduleteksten()
    assert len(teksten) > 350
    ontbreekt = sorted(t for t in teksten if f"w.{t}" not in EN)
    assert not ontbreekt, ontbreekt[:5]
    # Een Engelse vertaling gelijk aan de NL-tekst is vergeten, tenzij de tekst taalloos
    # is (enkel configuratie, zoals 'KexAlgorithms ... in sshd_config.').
    nl_woorden = (" de ", " het ", " een ", " niet ", " zet ", " met ", " voor ", " naar ")
    gelijk = [t for t in teksten if EN[f"w.{t}"] == t
              and any(w in f" {t.lower()} " for w in nl_woorden)]
    assert not gelijk, gelijk[:3]


def test_zelfde_sleutels_in_beide_talen():
    assert set(EN) == set(NL)


def test_dashboardmelding_volgt_taal():
    def req(q, taal):
        return SimpleNamespace(query_params=q, cookies={"taal": taal})
    assert main._dashboard_melding(req({"cyclus": "klaar"}, "en"))["tekst"] == "Cycle done."
    assert main._dashboard_melding(req({"cyclus": "klaar"}, "nl"))["tekst"] == "Cyclus klaar."
    en = main._dashboard_melding(req({"hertest": "klaar:3|1|2|killswitch=1"}, "en"))["tekst"]
    assert en == "Retest done: 3 check(s) run, 2 finding(s) resolved. 1 check(s) skipped (kill switch is on: 1)."
    fout = main._dashboard_melding(req({"doeltype": "fout:onbekend doel"}, "en"))["tekst"]
    # Ronde 3: ook de vrije reden zelf wordt vertaald (i18n.reden).
    assert fout == "Target type not changed: unknown target"


def test_sjabloon_valt_veilig_terug():
    assert i18n.sjabloon("Hertest {id}: {resultaat}.", "en", id=4, resultaat="x") == "Retest 4: x."
    assert i18n.sjabloon("onbekende zin {a}", "en", a=1) == "onbekende zin 1"
    assert i18n.sjabloon("onbekende zin {a}", "en") == "onbekende zin {a}"


def test_foutpagina_in_taal_van_bezoeker(monkeypatch):
    monkeypatch.setattr(config, "WEB_MAX_BODY_BYTES", 10)
    c = TestClient(main.app)
    c.cookies.set("taal", "en")
    r = c.post("/scheduler/stop", content=b"x" * 100,
               headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413 and "Too large" in r.text
    c.cookies.set("taal", "nl")
    r = c.post("/scheduler/stop", content=b"x" * 100,
               headers={"content-type": "application/x-www-form-urlencoded"})
    assert "Te groot" in r.text
