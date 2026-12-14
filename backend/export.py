# =============================================================================
# backend/export.py  -  Bevindingen exporteren als CSV of JSON (backlog B5)
# =============================================================================
# WAT:   Per opdracht alle rapporteerbare bevindingen als CSV (Excel/LibreOffice)
#        of JSON (andere tools, bv. een ticketsysteem). Dezelfde bron en dezelfde
#        redactie als het klantrapport (rapport.bouw_context): bewijs is geredigeerd,
#        web-bewijs enkel 'type + pad', vals positief/buiten scope tellen niet mee.
# WAAROM: vergelijkbare tools (OpenVAS, Faraday, DefectDojo) laten bevindingen
#        exporteren om ze elders op te volgen. Eén bron = geen tweede plek waar de
#        redactie kan ontbreken.
# VEILIG: CSV-cellen die met = + - @ (of tab/CR) beginnen krijgen een ' ervoor,
#        zodat een titel uit een scan geen formule wordt in Excel (CSV-injectie).
# =============================================================================
from __future__ import annotations

import csv
import io

from . import jsonveilig, rapport, stuurtekens

KOLOMMEN = [
    ("id", "id"), ("ernst", "ernst"), ("cvss", "cvss"), ("titel", "titel"),
    ("host", "host"), ("hostname", "hostname"), ("poort", "poort"), ("status", "status"),
    ("open", "open"), ("module", "module"), ("eerst_gezien", "eerst"), ("laatst_gezien", "laatst"),
    ("prioriteit", None), ("herstel", "herstel"), ("cve_aantal", None), ("cve_max_cvss", None),
    ("cve_kev", None), ("bewijs", "bewijs"),
]


def items(opdracht_id: int, taal: str = "nl") -> tuple[dict, list[dict]]:
    """(opdracht, rijen) met vaste sleutels (zie KOLOMMEN)."""
    opdracht = rapport.laad_opdracht(opdracht_id)
    ctx = rapport.bouw_context(opdracht, rapport.laad_gegevens(opdracht), taal)
    rijen = []
    for i in ctx["bevindingen"]:
        cve = i.get("cve") or {}
        rij = {naam: i.get(bron) for naam, bron in KOLOMMEN if bron}
        rij.update(prioriteit=(i.get("herstel_vs") or {}).get("prioriteit_label"),
                   cve_aantal=cve.get("aantal"), cve_max_cvss=cve.get("max_cvss"),
                   cve_kev=cve.get("kev"))
        rijen.append(rij)
    return opdracht, rijen


# Backlog K7: tekens waarmee een spreadsheet een cel als formule leest. Ook de
# volbreedte-varianten (Excel in o.a. Japanse/Chinese instelling leest '＝' als '=').
_FORMULE_START = "=+-@\uff1d\uff0b\uff0d\uff20"


def _cel(waarde) -> str:
    """Celwaarde voor de CSV, zonder dat een spreadsheet ze als formule uitvoert.
    WAAROM: titel, hostname en bewijs komen uit scans; het doel bepaalt wat erin
    staat. Een '=HYPERLINK(...)' of '=cmd|...' mag bij de klant niets uitvoeren."""
    if waarde is None:
        return ""
    if isinstance(waarde, (int, float)) and not isinstance(waarde, bool):
        return str(waarde)              # getallen (poort, CVSS) blijven getallen
    # O5: eerst stuurtekens, ANSI-codes en bidi-overrides weg (zelfde filter als het
    # rapport en ntfy). WAAROM eerst: "\x00=cmd|…" of "\u202e=…" ontsnapte aan de
    # formulecontrole hieronder, terwijl een spreadsheet die tekens wegknipt en dan
    # alsnog een formule leest.
    tekst = stuurtekens.zonder_stuurtekens(str(waarde))
    # K7: ook na witruimte of een regeleinde vooraan ("  =1+1", "\n=cmd|..."); sommige
    # spreadsheets knippen die eerst weg en lezen dan alsnog een formule. O5: alle
    # Unicode-witruimte (vaste spatie, ideografische spatie), niet enkel de vier.
    kern = tekst.lstrip()
    # O5: '' in "…" is altijd True in Python, dus een lege cel kreeg een losse "'".
    if not tekst:
        return ""
    if tekst[0] in "\t\r\n" or (kern and kern[0] in _FORMULE_START):
        return "'" + tekst
    return tekst


def naar_csv(rijen: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
    w.writerow([naam for naam, _ in KOLOMMEN])
    for r in rijen:
        w.writerow([_cel(r.get(naam)) for naam, _ in KOLOMMEN])
    # BOM: dan opent Excel de UTF-8 (é, ë, –) meteen correct.
    return "\ufeff" + buf.getvalue()


def naar_json(opdracht: dict, rijen: list[dict]) -> str:
    # Q1: jsonveilig i.p.v. json.dumps(default=str): een NaN of oneindig werd anders
    # `NaN`/`Infinity` in het bestand, en dat is geen geldige JSON.
    return jsonveilig.dumps({"opdracht": {"id": opdracht["id"], "naam": opdracht["naam"],
                                          "klant": opdracht.get("klant")},
                             "bevindingen": rijen}, indent=2)
