# =============================================================================
# tests/test_rapport_groot.py  -  Rapport met 2.000 bevindingen (backlog S4)
# =============================================================================
# WAT:   (1) de opbouw + HTML-render van een rapport groeit lineair: 8x zoveel
#            bevindingen mag hooguit ~8x zo lang duren (ruime marge: 24x), een
#            kwadratische lus zou 64x geven;
#        (2) het herstelvoorstel wordt één keer per bevinding berekend;
#        (3) elke bevinding staat er precies één keer in, genummerd 1..N.
# WAAROM: een klant met 200 doelen haalt makkelijk 2.000 bevindingen. Gemeten op
#        deze machine: 2.000 bevindingen = 0,25 s opbouw + 0,19 s render (lineair).
# =============================================================================
import time
from datetime import datetime, timezone

from backend import herstel, rapport

ERNST = ["KRITIEK", "HOOG", "MIDDEL", "LAAG", "INFO"]
STATUS = ["Bevestigd", "Opgelost", "Te verifiëren"]


def _gegevens(n):
    doelen = [{"id": d, "ip": f"10.0.0.{d}", "hostname": f"h{d}", "rol": None, "doeltype": "wegwerp"}
              for d in range(200)]
    bev = [{"id": f"F-{i}", "title": f"titel {i}", "severity_txt": ERNST[i % 5],
            "status_txt": STATUS[i % 3], "host_txt": f"10.0.0.{i % 200}", "port": 80 + i % 30,
            "proto": "tcp", "service": "http", "why": "w", "evidence": "bewijs",
            "exploit_id": f"EXP-{i % 40}", "exploit_naam": f"mod{i % 40}", "target_id": i % 200,
            "first_run_id": i, "eerst_commando": "nmap -p 80 x",
            "created_at": datetime(2026, 11, 1, tzinfo=timezone.utc)} for i in range(n)]
    fixes = [{"finding_id": f"F-{i}", "beschrijving": "b", "resultaat": "ok", "verified_run_id": None}
             for i in range(0, n, 4)]
    return {"doelen": doelen, "bevindingen": bev, "fixes": fixes, "hertests": [], "stats": {},
            "cve_per_bevinding": {}}


OPDRACHT = {"id": 1, "naam": "groot", "klant": "k"}
NU = datetime(2026, 11, 30, tzinfo=timezone.utc)


def _duur(n):
    g = _gegevens(n)
    beste = None
    for _ in range(2):  # beste van twee: minder last van een toevallig trage run
        t = time.perf_counter()
        rapport.render_html(rapport.bouw_context(OPDRACHT, g, nu=NU))
        d = time.perf_counter() - t
        beste = d if beste is None else min(beste, d)
    return beste


def test_groeit_lineair():
    klein, groot = _duur(250), _duur(2000)
    assert groot < 24 * klein + 0.5, f"250: {klein:.3f}s, 2000: {groot:.3f}s"


def test_herstelvoorstel_een_keer_per_bevinding(monkeypatch):
    echt = herstel.voorstel
    teller = {"n": 0}

    def tel(*a, **k):
        teller["n"] += 1
        return echt(*a, **k)
    monkeypatch.setattr(herstel, "voorstel", tel)
    ctx = rapport.bouw_context(OPDRACHT, _gegevens(300), nu=NU)
    assert teller["n"] == len(ctx["bevindingen"]) == 300


def test_elke_bevinding_een_keer():
    ctx = rapport.bouw_context(OPDRACHT, _gegevens(2000), nu=NU)
    assert sorted(i["id"] for i in ctx["bevindingen"]) == sorted(f"F-{i}" for i in range(2000))
    assert [i["nr"] for i in ctx["bevindingen"]] == list(range(1, 2001))
    assert sum(t["open"] + t["dicht"] for t in ctx["telling"]) == 2000
    html = rapport.render_html(ctx)
    assert html.count("titel 1999<") + html.count("titel 1999 ") >= 1
