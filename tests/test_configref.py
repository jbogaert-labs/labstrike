# =============================================================================
# tests/test_configref.py  -  configuratiereferentie up-to-date (backlog B12)
# =============================================================================
# WAT:   docs/configuratie.md moet exact overeenkomen met wat scripts/configref.py
#        uit de code genereert, en config.env.example mag geen sleutels noemen die
#        de code niet (meer) leest. Elke sleutel moet een uitleg hebben.
# WAAROM: zo kan een nieuwe sleutel niet zonder documentatie binnenkomen, en een
#        verwijderde sleutel niet blijven rondslingeren in het voorbeeldbestand.
# =============================================================================
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import configref  # noqa: E402


def test_doc_actueel_en_voorbeeld_zonder_spooksleutels(capsys):
    assert configref.main(["--controle"]) == 0, capsys.readouterr().out


def test_elke_sleutel_heeft_uitleg():
    zonder = [k for k, v in configref.verzamel().items() if not v["uitleg"]]
    assert not zonder, "voeg een commentaarregel boven deze sleutel(s) toe: " + ", ".join(zonder)


def test_vindt_ook_meerregelige_en_externe_sleutels():
    s = configref.verzamel()
    # meerregelig os.environ.get( ... ) en sleutels buiten config.py
    assert {"CLUSTERFORGE_RUN_STATUS_URL", "SCHEDULER_KILLSWITCH_FILE",
            "ACTIELOG_STRENG", "LOG_LEVEL"} <= set(s)
