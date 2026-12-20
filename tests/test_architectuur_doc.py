# =============================================================================
# tests/test_architectuur_doc.py  -  docs/architectuur.md mag niet verouderen (D9)
# =============================================================================
# WAT:   (1) elk bestand dat het document tussen backticks noemt, bestaat;
#        (2) elke config-sleutel die het noemt, bestaat in backend/config.py;
#        (3) elke DB-trigger die het noemt, bestaat in db/schema.sql;
#        (4) elk secret-bestand (*_FILE) uit config.py staat in de secrets-tabel;
#        (5) elke `module.functie` die het noemt, bestaat in backend/ (N9).
# WAAROM: een architectuurdocument dat liegt is erger dan geen. Verhuist een
#        bestand, verdwijnt een poort-trigger of komt er een secret bij, dan faalt
#        dit en weet je dat het document mee moet.
# =============================================================================
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "architectuur.md").read_text(encoding="utf-8")
CONFIG = (ROOT / "backend" / "config.py").read_text(encoding="utf-8")
SCHEMA = (ROOT / "db" / "schema.sql").read_text(encoding="utf-8")
CODE = re.findall(r"`([^`\n]+)`", DOC)


def test_genoemde_bestanden_bestaan():
    paden = [c for c in CODE if re.fullmatch(r"[\w./-]+\.(py|sql|yml|md|sh)", c)]
    assert len(paden) >= 10
    weg = [p for p in paden if not (ROOT / p).exists()]
    assert not weg, f"architectuur.md noemt bestanden die niet bestaan: {weg}"


def test_genoemde_configsleutels_bestaan():
    # Hoofdletters met underscore = config-sleutel. WEB_PORT/POSTGRES_PASSWORD leven
    # op compose-niveau, niet in config.py.
    buiten = {"WEB_PORT", "POSTGRES_PASSWORD", "NET_RAW", "NET_ADMIN", "SCHEDULER_STOP"}
    sleutels = {c for c in CODE if re.fullmatch(r"[A-Z][A-Z0-9_]+", c)} - buiten
    weg = [k for k in sleutels if not re.search(rf"\b{k}\s*=", CONFIG)]
    assert not weg, f"architectuur.md noemt onbekende config-sleutels: {weg}"


def test_genoemde_triggers_bestaan():
    triggers = {c for c in CODE if c.startswith("trg_")}
    assert triggers
    weg = [t for t in triggers if f"TRIGGER {t}" not in SCHEMA]
    assert not weg, f"architectuur.md noemt triggers die niet in schema.sql staan: {weg}"


def test_elk_secretbestand_staat_in_de_tabel():
    # SCHEDULER_KILLSWITCH_FILE is een sentinel-bestand (bestaat = STOP), geen secret.
    secrets = set(re.findall(r"^\s+(\w+_FILE)\s*=", CONFIG, re.M)) - {"SCHEDULER_KILLSWITCH_FILE"}
    assert secrets
    ontbreekt = sorted(s for s in secrets if f"`{s}`" not in DOC)
    assert not ontbreekt, f"secret-bestanden ontbreken in architectuur.md §5: {ontbreekt}"


def test_genoemde_functies_bestaan():
    # Backlog N9: 'module.functie' tussen backticks (bv. `findings.veilig_xml`) moet in
    # backend/<module>.py bestaan. WAAROM: de invoertabel wijst naar de controle; een
    # hernoemde functie zou de tabel stil laten liegen.
    genoemd = [c for c in CODE if re.fullmatch(r"[a-z_]+\.[A-Za-z_]+", c)
               and (ROOT / "backend" / f"{c.split('.')[0]}.py").exists()
               and c.split(".")[1] not in ("env", "py", "md", "sql", "sh", "yml")]
    assert len(genoemd) >= 8
    weg = [c for c in genoemd
           if not re.search(rf"^\s*(def|class)\s+{c.split('.')[1]}\b|^{c.split('.')[1]}\s*=",
                            (ROOT / "backend" / f"{c.split('.')[0]}.py").read_text(encoding="utf-8"),
                            re.M)]
    assert not weg, f"architectuur.md noemt functies die niet bestaan: {weg}"


def test_invoertabel_noemt_waar_elke_controle_zit():
    # Vroeger kruiste deze test de Security-punten uit BACKLOG.md met dit document. Sinds
    # 20-12 staat het werk in GitHub Issues en is die lijst weg. Wat blijft: de tabel met
    # invoer van buiten moet voor elke rij zeggen in welk bestand/welke functie de controle
    # zit, en elk genoemd backend-bestand moet bestaan.
    kop = re.search(r"^### (Invoer die van buiten komt|Input from outside)[^\n]*\n", DOC, re.M)
    assert kop, "tabel met invoer van buiten ontbreekt"
    blok = DOC[kop.end():].split("\n### ", 1)[0]
    rijen = [r for r in blok.splitlines() if r.startswith("| ") and not r.startswith("| Invoer")
             and not r.startswith("| Input") and not r.startswith("|---")]
    assert len(rijen) >= 15
    # Bijna elke rij wijst de plaats van de controle aan (een regel als "altijd als
    # SQL-parameter" heeft geen eigen functie); minstens 90 %.
    met_plaats = [r for r in rijen if "`" in r.rsplit("|", 2)[-2]]
    assert len(met_plaats) >= 0.9 * len(rijen), [r[:60] for r in rijen if r not in met_plaats]
    for pad in re.findall(r"`(backend/[\w/]+\.py)`", blok):
        assert (ROOT / pad).exists(), pad