# =============================================================================
# tests/test_export_groot.py  -  Export van 10.000 bevindingen (backlog S5)
# =============================================================================
# WAT:   10.000 bevindingen (met lastige titels: ; " regeleinde, formule, é, emoji)
#        exporteren als CSV en JSON, en terug inlezen:
#        - CSV: kop + precies 10.000 rijen, elke id één keer, elke rij evenveel
#          kolommen, titels komen ongeschonden terug (op de formule-' na);
#        - JSON: geldige JSON (ook strikt: geen NaN), 10.000 bevindingen, uniek;
#        - beide samen binnen een ruime tijdslimiet.
# WAAROM: een export die bij veel rijen afkapt of één kapotte rij heeft, valt pas
#        bij de klant op (Excel schuift dan kolommen op). Gemeten: zie de PR.
# =============================================================================
import csv
import io
import json
import time
from datetime import datetime, timezone

from backend import export, rapport

N = 10_000
LASTIG = ['puntkomma ; erin', 'aanhaling " erin', "regel\neinde", "=1+1", "é ë – 🙂", "  -spatie"]


def _gegevens():
    bev = [{"id": f"F-{i:05d}", "title": f"{LASTIG[i % len(LASTIG)]} #{i}",
            "severity_txt": ["KRITIEK", "HOOG", "MIDDEL", "LAAG", "INFO"][i % 5],
            "status_txt": ["Bevestigd", "Opgelost", "Te verifiëren"][i % 3],
            "host_txt": f"10.0.{i // 250 % 250}.{i % 250}", "port": 1 + i % 65000, "proto": "tcp",
            "exploit_id": f"EXP-{i % 40}", "exploit_naam": f"mod{i % 40}", "target_id": i % 200,
            "cvss": float("nan") if i == 7 else None,
            "created_at": datetime(2026, 11, 1, tzinfo=timezone.utc)} for i in range(N)]
    return {"doelen": [], "bevindingen": bev, "fixes": [], "hertests": [], "stats": {},
            "cve_per_bevinding": {}}


def _patch(monkeypatch):
    monkeypatch.setattr(rapport, "laad_opdracht", lambda oid: {"id": oid, "naam": "groot", "klant": "k"})
    monkeypatch.setattr(rapport, "laad_gegevens", lambda o: _gegevens())


def test_csv_en_json_volledig_en_geldig(monkeypatch):
    _patch(monkeypatch)
    t = time.perf_counter()
    opdracht, rijen = export.items(1)
    tekst_csv = export.naar_csv(rijen)
    tekst_json = export.naar_json(opdracht, rijen)
    duur = time.perf_counter() - t
    assert len(rijen) == N
    assert duur < 30, f"export van {N} bevindingen duurde {duur:.1f}s"

    # CSV terug inlezen zoals een spreadsheet dat doet.
    assert tekst_csv.startswith("\ufeff")
    lijst = list(csv.reader(io.StringIO(tekst_csv[1:], newline=""), delimiter=";"))
    kop, data = lijst[0], lijst[1:]
    assert kop == [k for k, _ in export.KOLOMMEN] and len(data) == N
    assert all(len(r) == len(kop) for r in data)
    ids = [r[0] for r in data]
    assert len(set(ids)) == N and set(ids) == {f"F-{i:05d}" for i in range(N)}
    titels = {r[0]: r[kop.index("titel")] for r in data}
    for i in (0, 1, 2, 3, 4, 5, 9999):
        verwacht = f"{LASTIG[i % len(LASTIG)]} #{i}"
        if verwacht.lstrip()[0] in "=+-@":
            verwacht = "'" + verwacht  # CSV-injectie-bescherming
        assert titels[f"F-{i:05d}"] == verwacht

    # JSON: strikt geldig (NaN/Infinity zouden hier falen) en volledig.
    data_json = json.loads(tekst_json, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
    assert len(data_json["bevindingen"]) == N
    assert len({b["id"] for b in data_json["bevindingen"]}) == N
    assert {b["titel"] for b in data_json["bevindingen"]} >= {"regel\neinde #2", "é ë – 🙂 #4"}
