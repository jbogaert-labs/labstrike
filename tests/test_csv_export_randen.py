# =============================================================================
# tests/test_csv_export_randen.py  -  CSV-export: randen (O5)
# =============================================================================
# WAT:   export._cel() en naar_csv() met stuurtekens, ANSI-codes, bidi-overrides,
#        regeleindes in een cel, Unicode, getallen, booleans en None; een formule
#        achter een stuurteken of Unicode-witruimte; een lege opdracht en een lege
#        cel (kreeg een losse "'"). De CSV
#        blijft één rij per bevinding (regeleindes binnen aanhalingstekens), met BOM.
# WAAROM: bug: "\x00=HYPERLINK(…)" en "U+202E=cmd|…" ontsnapten aan de formule-
#        controle (K7): een spreadsheet knipt dat stuurteken weg en leest daarna
#        een formule. Ook "U+00A0=1+1" (vaste spatie) ontsnapte.
# =============================================================================
import csv
import io

import pytest

from backend import export


@pytest.mark.parametrize("waarde", [
    "\x00=HYPERLINK(\"http://x\")", "\u202e=cmd|' /C calc'!A0", "\x1b[31m=1+1",
    "\u00a0=1+1", "\u3000+1", "\x07@SUM(A1)", "\u2066=1+1",
])
def test_formule_achter_stuurteken_of_spatie(waarde):
    assert export._cel(waarde).startswith("'")


@pytest.mark.parametrize("waarde, verwacht", [
    (None, ""), (443, "443"), (9.8, "9.8"), (True, "True"), ("", ""),
    ("Łódź 株式会社 🔥", "Łódź 株式会社 🔥"),
    ("pad\x00 /admin\x1b[0m", "pad /admin"),
    ("regel 1\nregel 2", "regel 1\nregel 2"),
    ("-5 is geen getal hier", "'-5 is geen getal hier"),
])
def test_gewone_waarden(waarde, verwacht):
    assert export._cel(waarde) == verwacht


def test_csv_blijft_een_rij_per_bevinding():
    rijen = [{"id": "F-1", "titel": "a;b\n\"c\"\r\nd", "bewijs": "x\x00y", "poort": 80},
             {"id": "F-2", "titel": "=1+1", "bewijs": None, "poort": None}]
    tekst = export.naar_csv(rijen)
    assert tekst.startswith("\ufeff") and "\x00" not in tekst
    gelezen = list(csv.reader(io.StringIO(tekst[1:]), delimiter=";"))
    assert len(gelezen) == 3
    kop = gelezen[0]
    r1 = dict(zip(kop, gelezen[1]))
    r2 = dict(zip(kop, gelezen[2]))
    assert r1["titel"] == "a;b\n\"c\"\r\nd" and r1["bewijs"] == "xy" and r1["poort"] == "80"
    assert r2["titel"] == "'=1+1" and r2["bewijs"] == "" and r2["poort"] == ""


def test_lege_opdracht():
    tekst = export.naar_csv([])
    assert tekst.count("\r\n") == 1 and tekst.startswith("\ufeffid;ernst")
    j = export.naar_json({"id": 7, "naam": "Łódź\x00"}, [])
    assert '"bevindingen": []' in j
