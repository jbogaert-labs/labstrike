# =============================================================================
# tests/test_catalogus.py  -  Regels voor de exploit-catalogus (backlog F9)
# =============================================================================
# WAT:   elke exploit uit de seed-bestanden (db/seed*.sql, in CI geladen) volgt de
#        regels uit runbook §11 "Nieuwe exploit toevoegen":
#          1. het sjabloon gebruikt enkel {ip} (en moet het gebruiken);
#          2. geen shell-trucs (; && || | ` $( > <): één commando per exploit;
#          3. geen -oX in het sjabloon (de engine voegt die zelf toe);
#          4. READ-ONLY is ook echt read-only: geen brute/vuln/exploit/dos-scripts
#             en geen nikto/sqlmap/hydra. WAAROM het belangrijkste: read-only slaat
#             doeltype, toestemming en snapshot over en draait dus ook op productie;
#          5. nikto/sqlmap zitten in categorie 'web' (anders vindt de tekst-parser
#             met redactie ze niet) en sqlmap dumpt nooit iets;
#          6. id begint met EXP-, score tussen 0 en 10.
# WAAROM: de poorten vertrouwen op de destructiviteit die in de catalogus staat.
#        Een verkeerd gelabelde exploit is een gat dat geen poort ziet.
# =============================================================================
import os
import re
import string
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB (met seeds)")

ROOT = Path(__file__).resolve().parent.parent
SEED_IDS = sorted({m for f in (ROOT / "db").glob("seed*.sql")
                   for m in re.findall(r"\(\s*'(EXP-[\w-]+)'", f.read_text(encoding="utf-8"))})
# NSE-scriptnamen of -categorieën die per definitie NIET read-only zijn.
NIET_READONLY_NSE = re.compile(r"brute|vuln|exploit|dos|intrusive|malware|fuzz", re.I)
NIET_READONLY_TOOL = re.compile(r"^\s*(nikto|sqlmap|hydra|medusa|msfconsole|crackmapexec|ncrack)\b")


@pytest.fixture(scope="module")
def catalogus():
    from backend import db
    rijen = {r["id"]: r for r in db.query("SELECT * FROM exploit_catalog WHERE id = ANY(%s)", (SEED_IDS,))}
    assert len(SEED_IDS) >= 20 and set(rijen) == set(SEED_IDS), "seeds niet (volledig) geladen"
    return rijen


def _scripts(t: str) -> list[str]:
    return [s for m in re.findall(r"--script[= ]+\"?([^\s\"]+)", t) for s in m.split(",")]


def test_enkel_ip_als_plaatshouder(catalogus):
    for eid, r in catalogus.items():
        velden = {v for _, v, _, _ in string.Formatter().parse(r["tool_template"]) if v is not None}
        # {port} krijgt in de runner het VLAN mee, niet een poort: nooit gebruiken.
        assert velden == {"ip"}, f"{eid}: plaatshouders {velden}"


def test_geen_shell_trucs_en_geen_oX(catalogus):
    for eid, r in catalogus.items():
        t = r["tool_template"]
        assert not re.search(r";|&&|\|\||\||`|\$\(|>|<", t), f"{eid}: shell-truc in {t!r}"
        assert "-oX" not in t, f"{eid}: -oX zet de engine zelf"


def test_read_only_is_echt_read_only(catalogus):
    for eid, r in catalogus.items():
        if r["destructiveness"] != "read-only":
            continue
        t = r["tool_template"]
        assert not NIET_READONLY_TOOL.search(t), f"{eid}: aanvalstool als read-only"
        slecht = [s for s in _scripts(t) if NIET_READONLY_NSE.search(s)]
        assert not slecht, f"{eid}: read-only met {slecht}"


def test_web_tools_en_sqlmap(catalogus):
    for eid, r in catalogus.items():
        t = r["tool_template"]
        if re.match(r"\s*(nikto|sqlmap)\b", t):
            assert r["categorie"] == "web", f"{eid}: nikto/sqlmap buiten categorie web (geen redactie)"
            assert r["destructiveness"] != "read-only", eid
        if t.lstrip().startswith("sqlmap"):
            verboden = re.findall(r"--(dump\S*|os-\w+|file-\w+|sql-shell|passwords|priv-esc|reg-\w+)", t)
            assert not verboden, f"{eid}: sqlmap mag niets ophalen of uitvoeren: {verboden}"


def test_id_en_score(catalogus):
    for eid, r in catalogus.items():
        assert re.fullmatch(r"EXP-[a-z0-9-]+", eid), eid
        assert r["default_score"] is None or 0 <= float(r["default_score"]) <= 10, eid
        assert r["naam"] and r["beschrijving"], f"{eid}: naam en beschrijving verplicht"


@pytest.mark.parametrize("template, destr, fout", [
    ("nmap -Pn -p22 --script ssh-brute {ip}", "read-only", "read-only"),
    ("nmap -Pn -p80 --script \"http-vuln-*\" {ip}", "read-only", "read-only"),
    ("sqlmap -u http://{ip}/ --batch", "read-only", "aanvalstool"),
    ("nmap -Pn {ip}; rm -rf /", "read-only", "shell-truc"),
    ("nmap -Pn -p{port} {ip}", "read-only", "plaatshouders"),
])
def test_regels_vangen_fouten(monkeypatch, template, destr, fout):
    """De regels zelf: een verkeerd gelabelde exploit moet een test laten falen."""
    nep = {"EXP-nep": {"tool_template": template, "destructiveness": destr, "categorie": "recon",
                       "naam": "n", "beschrijving": "b", "default_score": 1}}
    for regel in (test_enkel_ip_als_plaatshouder, test_geen_shell_trucs_en_geen_oX,
                  test_read_only_is_echt_read_only):
        try:
            regel(nep)
        except AssertionError as e:
            assert fout in str(e)
            return
    pytest.fail(f"geen regel ving {template!r}")
