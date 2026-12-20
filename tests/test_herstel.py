# =============================================================================
# tests/test_herstel.py  -  CVE + herstelvoorstel per bevinding (backlog A3)
# =============================================================================
# WAT:   prioriteit (KEV/CVSS/EPSS/ernst), de tekst van het voorstel in NL/EN, de
#        koppeling bevinding -> softwareversie via host+poort+proto (DB), en dat het
#        rapport het voorstel en de CVE's toont.
# WAAROM: een herstelvoorstel moet concreet en juist geprioriteerd zijn, en een
#        CVE mag enkel aan de bevinding hangen van de dienst waar die versie draait.
# =============================================================================
import json
import os
from datetime import datetime, timezone

import pytest

from backend import herstel, rapport

CVE = {"product": "MariaDB", "version": "10.4.2", "aantal": 4, "kev": 1, "max_cvss": 9.8,
       "max_epss": 0.4, "top": [{"id": "CVE-2023-0001", "cvss": 9.8, "kev": True}]}


def test_prioriteit():
    assert herstel.prioriteit({"severity": "LAAG"}, CVE) == "nu"                       # KEV
    assert herstel.prioriteit({"severity": "LAAG"}, {"max_cvss": 7.5}) == "week"
    assert herstel.prioriteit({"severity": "LAAG"}, {"max_cvss": 5, "max_epss": 0.2}) == "week"
    assert herstel.prioriteit({"severity": "HOOG"}, None) == "week"
    assert herstel.prioriteit({"severity": "INFO"}, None) == "gepland"


def test_voorstel_tekst():
    v = herstel.voorstel({"severity": "MIDDEL", "exploit_id": "onbekend"}, CVE, "nl")
    assert v["prioriteit_label"] == "Nu"
    assert v["tekst"].startswith("Werk MariaDB 10.4.2 bij") and "CISA-KEV" in v["tekst"]
    assert "CVE-2023-0001" in v["tekst"]
    en = herstel.voorstel({"severity": "MIDDEL"}, None, "en")
    assert en["prioriteit_label"] == "Planned" and "Update" not in en["tekst"]


def test_rapport_toont_cve_en_voorstel():
    o = rapport.normaliseer_opdracht({"id": 1, "naam": "X"})
    b = {"id": "F-1", "target_id": 1, "host_txt": "10.0.0.5", "port": 3306, "proto": "tcp",
         "severity_txt": "MIDDEL", "title": "MariaDB blootgesteld", "status_txt": "Bevestigd",
         "exploit_id": "EXP-x", "categorie": "network", "evidence": "open"}
    g = {"doelen": [], "bevindingen": [b], "fixes": [], "hertests": [], "stats": {},
         "cve_per_bevinding": {"F-1": CVE}}
    html = rapport.render_html(rapport.bouw_context(o, g, "nl", datetime.now(timezone.utc)))
    assert "CVE-2023-0001" in html and "Prioriteit: Nu" in html and "Werk MariaDB" in html


@pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="wegwerp-DB nodig")
def test_koppeling_via_host_poort():
    from backend import cve, db
    ip = "10.0.250.95"
    tid = db.execute("""INSERT INTO targets (ip, hostname, in_scope) VALUES (%s, 'cvet', FALSE)
                        ON CONFLICT (ip) DO UPDATE SET hostname='cvet' RETURNING id""", (ip,))["id"]
    cpe = "cpe:2.3:a:mariadb:mariadb:10.4.2:*:*:*:*:*:*:*"
    db.execute("""INSERT INTO software_inventory (target_id, host, port, proto, product, version, cpe)
                  VALUES (%s, %s, 3306, 'tcp', 'MariaDB', '10.4.2', %s) ON CONFLICT DO NOTHING""",
               (tid, ip, cpe))
    db.execute("""INSERT INTO cve_cache (cpe, status, cves, totaal) VALUES (%s, 'ok', %s, 1)
                  ON CONFLICT (cpe) DO UPDATE SET status='ok', cves=EXCLUDED.cves""",
               (cpe, json.dumps([{"id": "CVE-2023-0002", "cvss": 7.5, "kev": False}])))
    uit = cve.voor_bevindingen([{"id": "A", "host": ip, "port": 3306, "proto": "tcp"},
                                {"id": "B", "host": ip, "port": 22, "proto": "tcp"}])
    assert uit["A"]["aantal"] == 1 and uit["A"]["max_cvss"] == 7.5
    assert "B" not in uit
