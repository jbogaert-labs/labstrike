# =============================================================================
# tests/test_cf_verdwenen.py  -  Doelen die ClusterForge niet meer kent (B2)
# =============================================================================
# WAT:   (1) markeer_verdwenen() markeert CF-doelen die niet meer in de inventaris
#        staan, wist de markering als ze terugkomen, laat handmatige en
#        gearchiveerde doelen met rust en verandert scope/toestemmingen NIET;
#        (2) geen hostnaam in een JS-confirm (stored XSS via een CF-hostnaam).
# WAAROM: Plex-media2 bleef in de lijst staan nadat het weg was. Voorstellen mag,
#        automatisch weghalen nooit.
# =============================================================================
import os
import re
from pathlib import Path

import pytest

from backend import clusterforge, db

SJABLONEN = Path(__file__).resolve().parent.parent / "web" / "templates"


def test_geen_inline_scripts_of_event_handlers():
    # Sinds B6 (CSP zonder 'unsafe-inline') mag er nergens nog inline JavaScript
    # staan: geen on*-attributen en geen <script> zonder src.
    for p in SJABLONEN.glob("*.html"):
        tekst = p.read_text()
        assert not re.search(r"\son[a-z]+\s*=", tekst), f"{p.name}: on*-attribuut"
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", tekst), f"{p.name}: inline <script>"


@pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="wegwerp-DB nodig")
def test_markeer_verdwenen():
    def doel(ip, cf, scope=True, archief=False):
        return db.execute("""INSERT INTO targets (ip, hostname, in_scope, cf_node_id, gearchiveerd)
                             VALUES (%s, 'v', %s, %s, %s)
                             ON CONFLICT (ip) DO UPDATE SET in_scope = EXCLUDED.in_scope,
                               cf_node_id = EXCLUDED.cf_node_id, gearchiveerd = EXCLUDED.gearchiveerd,
                               cf_verdwenen_sinds = NULL
                             RETURNING id""", (ip, scope, cf, archief))["id"]
    weg = doel("10.0.250.101", "cf-1")
    blijft = doel("10.0.250.102", "cf-2")
    handmatig = doel("10.0.250.103", None)
    archief = doel("10.0.250.104", "cf-4", archief=True)

    clusterforge.markeer_verdwenen(["10.0.250.102"])
    stand = {r["id"]: r for r in db.query(
        "SELECT id, cf_verdwenen_sinds, in_scope FROM targets WHERE id = ANY(%s)",
        ([weg, blijft, handmatig, archief],))}
    assert stand[weg]["cf_verdwenen_sinds"] is not None and stand[weg]["in_scope"]  # scope ongemoeid
    assert stand[blijft]["cf_verdwenen_sinds"] is None
    assert stand[handmatig]["cf_verdwenen_sinds"] is None
    assert stand[archief]["cf_verdwenen_sinds"] is None

    clusterforge.markeer_verdwenen(["10.0.250.101", "10.0.250.102"])   # terug in CF
    assert db.query("SELECT cf_verdwenen_sinds FROM targets WHERE id = %s", (weg,))[0]["cf_verdwenen_sinds"] is None
    db.execute("UPDATE targets SET in_scope = FALSE WHERE id = ANY(%s)", ([weg, blijft, handmatig, archief],))
