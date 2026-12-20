# =============================================================================
# tests/test_config_rare_getallen.py  -  Rare getallen in config.env (U8)
# =============================================================================
# WAT:   in een apart Python-proces (config wordt bij het importeren gelezen):
#        (1) ELK getal in config.py op tekst ("dertig"), "30min", "1,5" of leeg:
#            de import lukt en elke waarde is de standaardwaarde;
#        (2) een ongeldige waarde komt in ONGELDIGE_WAARDEN met de sleutelnaam, maar
#            zonder de ruwe waarde (kan een verkeerd geplakt geheim zijn); leeg en
#            spaties rond een getal zijn geen fout;
#        (3) een geldige waarde wordt gewoon gebruikt (ook met spaties errond);
#        (4) het opstarten logt elke ongeldige waarde als waarschuwing;
#        (5) geen enkel getal leest config.env nog met een kale int()/float().
# WAAROM: "RUN_WATCHDOG_MIN=" of "PROXMOX_TIMEOUT=30s" in config.env gaf een
#        ValueError bij het importeren: de container kwam niet op, en dan werkt
#        ook de STOP-knop niet.
# =============================================================================
import ast
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = (ROOT / "backend" / "config.py").read_text(encoding="utf-8")


def _getallen() -> dict[str, str]:
    """{sleutel: default-tekst} van elke _int/_float-aanroep in config.py."""
    uit = {}
    for node in ast.walk(ast.parse(CONFIG)):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in ("_int", "_float") and isinstance(node.args[0], ast.Constant)):
            uit[node.args[0].value] = ast.get_source_segment(CONFIG, node.args[1])
    return uit


def _laad(env: dict) -> dict:
    code = ("import json; from backend import config as c; "
            "print(json.dumps({'ongeldig': c.ONGELDIGE_WAARDEN, "
            "'waarden': {k: getattr(c.config, k) for k in dir(c.config) if k.isupper()}}, default=str))")
    schoon = {k: v for k, v in os.environ.items() if k not in _getallen()}
    r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env={**schoon, **env},
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_er_zijn_genoeg_getallen():
    assert len(_getallen()) >= 35 and "RUN_WATCHDOG_MIN" in _getallen()


def test_alles_rommel_dan_alles_standaard():
    standaard = _laad({})["waarden"]
    for rommel in ("dertig", "30min", "1,5", "0x1F"):
        uit = _laad({k: rommel for k in _getallen()})
        assert uit["waarden"] == standaard, rommel
        assert len(uit["ongeldig"]) == len(_getallen())
        for melding in uit["ongeldig"]:
            assert rommel not in melding and "standaard" in melding
    leeg = _laad({k: "  " for k in _getallen()})
    assert leeg["waarden"] == standaard and leeg["ongeldig"] == []


def test_geldige_waarde_telt():
    uit = _laad({"RUN_WATCHDOG_MIN": " 45 ", "SCHIJF_MIN_VRIJ_PROCENT": "7.5", "RESULTS_BEWAAR_DAGEN": "-3"})
    assert uit["waarden"]["RUN_WATCHDOG_MIN"] == 45
    assert uit["waarden"]["SCHIJF_MIN_VRIJ_PROCENT"] == 7.5
    assert uit["waarden"]["RESULTS_BEWAAR_DAGEN"] == 0      # max(0, …) blijft gelden
    assert uit["ongeldig"] == []


def test_opstart_waarschuwt(monkeypatch):
    from backend import main
    from backend import config as cfg
    monkeypatch.setattr(cfg, "ONGELDIGE_WAARDEN", ["PROXMOX_TIMEOUT: geen geheel getal, standaard 30 gebruikt"])
    gelogd = []
    monkeypatch.setattr(main._log, "warning", lambda *a: gelogd.append(a[0] % a[1:]))
    main._meld_ongeldige_config()
    assert gelogd == ["config.env: PROXMOX_TIMEOUT: geen geheel getal, standaard 30 gebruikt"]
    assert "_meld_ongeldige_config()" in __import__("inspect").getsource(main._startup)


def test_geen_kale_int_meer():
    assert "int(os.environ" not in CONFIG and "float(os.environ" not in CONFIG
