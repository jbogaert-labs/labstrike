# =============================================================================
# tests/test_main_hulpjes.py  -  Hulpfuncties van het dashboard (backlog J9)
# =============================================================================
# WAT:   zonder DB, rechtstreeks op de functies in backend/main.py:
#        (1) opstart: elke achtergronddienst wordt gestart, een mislukte migratie
#            of rechtencontrole stopt het opstarten niet; afsluiten stopt ze
#            allemaal (ook de CF-sync, E5);
#        (2) logboek-anker bij opstart (intact, gebroken, DB weg) en de
#            scope-waarschuwing (DB weg, doel dat de poort toch weigert);
#        (3) elke flash-melding na een redirect: juiste soort (ok/info/fout);
#        (4) de poortketen per doel in elke uitkomst (geblokkeerd/scans/
#            aanvalbaar), in de volgorde van de runner;
#        (5) nooit-fataal: CF-paneel, rapportknoppen, dubbel-groepen; datum- en
#            VLAN-weergave.
# WAAROM: deze functies bepalen wat de operator ziet. Een fout label ("aanvalbaar"
#        waar enkel scans mogen) misleidt; een DB-hik mag het dashboard niet
#        breken. main.py stond op 81 %.
# =============================================================================
import logging
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from backend import main
from backend.config import config


def _weg(*a, **k):
    raise RuntimeError("DB weg")


# ---------------------------------------------------------------- (1) opstart
def test_opstart_en_afsluiten(monkeypatch):
    gestart, gestopt = [], []
    for mod, naam in [("ai", "start_periodieke_sweep"), ("clusterforge", "start_periodieke_sync")] + [
            (m, "start") for m in ("scheduler", "watchdog", "cve", "weekoverzicht", "opruimen", "risico")]:
        monkeypatch.setattr(getattr(main, mod), naam, lambda m=mod: gestart.append(m))
    for mod, naam in [("ai", "stop_periodieke_sweep"), ("clusterforge", "stop_periodieke_sync")] + [
            (m, "stop") for m in ("scheduler", "watchdog", "cve", "weekoverzicht", "opruimen", "risico")]:
        monkeypatch.setattr(getattr(main, mod), naam, lambda m=mod: gestopt.append(m))
    monkeypatch.setattr(main, "_log_setup", lambda: None)
    monkeypatch.setattr(main.db, "wait_until_ready", lambda: None)
    monkeypatch.setattr(main.engagements, "migreer_homelab", _weg)
    monkeypatch.setattr(main.engagements, "beveilig_opslag", _weg)
    monkeypatch.setattr(main, "_waarschuw_scope_mismatch", lambda: None)
    monkeypatch.setattr(main, "_actielog_bij_start", lambda: None)
    main._startup()
    alle = {"ai", "clusterforge", "scheduler", "watchdog", "cve", "weekoverzicht", "opruimen", "risico"}
    assert set(gestart) == alle
    main._shutdown()
    assert set(gestopt) == alle


# ---------------------------------------------------------------- (2) anker + scope
@pytest.mark.parametrize("v, niveau, tekst", [
    ({"ok": True, "aantal": 3, "laatste_id": 9, "laatste_hash": "ab"}, logging.INFO, "keten intact"),
    ({"ok": False, "aantal": 3, "laatste_id": 2, "laatste_hash": "ab", "breuk_id": 3, "reden": "x"},
     logging.ERROR, "KETEN GEBROKEN"),
])
def test_actielog_anker_bij_start(monkeypatch, caplog, v, niveau, tekst):
    regels = []
    monkeypatch.setattr(main.actielog, "verifieer_keten", lambda: v)
    monkeypatch.setattr(main.actielog, "log_actie", lambda actie, **k: regels.append(k["resultaat"]))
    with caplog.at_level(logging.INFO):
        main._actielog_bij_start()
    assert any(r.levelno == niveau for r in caplog.records)
    assert tekst in regels[0]


def test_actielog_anker_db_weg(monkeypatch, caplog):
    monkeypatch.setattr(main.actielog, "verifieer_keten", _weg)
    main._actielog_bij_start()
    assert "overgeslagen" in caplog.text


def test_scope_waarschuwing(monkeypatch, caplog):
    monkeypatch.setattr(main.db, "query", lambda q, p=(): [{"ip": "10.0.10.151"}, {"ip": "10.0.250.161"}])
    monkeypatch.setattr(main.scope, "waarom_geblokkeerd",
                        lambda ip: "nooit-aanraken" if ip.endswith(".151") else None)
    main._waarschuw_scope_mismatch()
    assert "SCOPE-MISMATCH: target 10.0.10.151" in caplog.text
    assert "10.0.250.161" not in caplog.text
    monkeypatch.setattr(main.db, "query", _weg)
    main._waarschuw_scope_mismatch()
    assert "overgeslagen" in caplog.text


# ---------------------------------------------------------------- (3) meldingen
def _melding(**q):
    return main._dashboard_melding(SimpleNamespace(query_params=q))


@pytest.mark.parametrize("q, soort, stukje", [
    ({"fout": "GEBLOKKEERD x"}, "fout", "GEBLOKKEERD x"),
    ({"cyclus": "klaar"}, "ok", "Cyclus klaar"),
    ({"cyclus": "killswitch"}, "fout", "kill-switch"),
    ({"cyclus": "geen-vlan250"}, "fout", "geen in-scope wegwerp-doel in"),
    ({"killswitch": "aan"}, "fout", "KILL-SWITCH AAN"),
    ({"killswitch": "uit"}, "ok", "Kill-switch uit"),
    ({"hertest": "klaar"}, "ok", "Hertest klaar"),
    ({"beoordeel": "gestart"}, "info", "gestart"),
    ({"beoordeel": "bezig"}, "info", "loopt al"),
    ({"bulk": "3|1|Gefixt"}, "ok", "1 overgeslagen"),
    ({"bulk": "0|2|Gefixt"}, "info", "0 bevinding"),
    ({"cfpatch": "fout:HTTP 500"}, "fout", "HTTP 500"),
    ({"cfpatch": "2"}, "info", "2 item(s)"),
    ({"opgeruimd": "4"}, "info", "4 verlaten"),
    ({"triage": "fout:onbekend"}, "fout", "Triage mislukt"),
    ({"triage": "Gefixt|afsluitend"}, "ok", "afgesloten"),
    ({"triage": "In behandeling"}, "info", "blijft open"),
    ({"opvolging": "fout:datum"}, "fout", "datum"),
    ({"opvolging": "ok"}, "ok", "opgeslagen"),
    ({"opvolging": "niets"}, "info", "Niets gewijzigd"),
    ({"dubbel": "fout:zelfde"}, "fout", "Niet samengevoegd"),
    ({"dubbel": "ok:3"}, "ok", "3 identieke"),
    ({"dubbel": "ok"}, "ok", "hoofdbevinding"),
    ({"archief": "weg"}, "ok", "buiten scope"),
    ({"archief": "terug"}, "ok", "teruggezet"),
    ({"hertest_f": "fout:geen"}, "fout", "niet gestart"),
    ({"hertest_f": "opgelost|F-1"}, "ok", "F-1: opgelost"),
    ({"hertest_f": "nog aanwezig|F-1"}, "fout", "nog aanwezig"),
    ({"hertest_f": "onbeslist|F-1"}, "info", "onbeslist"),
    ({"doeltype": "wegwerp"}, "info", "wegwerp"),
    ({"doeltype": "productie"}, "ok", "productie"),
    ({"pentest": "aan"}, "info", "AAN"),
    ({"pentest": "uit"}, "ok", "uit"),
    ({"rollback": "aan"}, "info", "Rollback AAN"),
    ({"rollback": "uit"}, "info", "Rollback uit"),
    ({"cve": "gestart"}, "info", "gestart"),
    ({"cve": "uit"}, "fout", "staat uit"),
    ({"cf_sync": "uit"}, "info", "staat uit"),
    ({"cf_sync": "fout:403"}, "fout", "403"),
    ({"cf_sync": "3 nieuw"}, "ok", "3 nieuw"),
])
def test_elke_melding(q, soort, stukje):
    m = _melding(**q)
    assert m["soort"] == soort and stukje in m["tekst"], m


def test_geen_of_onleesbare_melding():
    assert _melding() is None
    assert _melding(bulk="geen|getal|x") is None


# ---------------------------------------------------------------- (4) poortketen
OPDRACHT = {"id": 1, "naam": "Homelab", "max_destructiveness": "exploit"}


def _doel(**kw):
    d = {"ip": "10.0.250.161", "in_scope": True, "doeltype": "wegwerp", "pentest_allowed": True,
         "vm_id": 9103, "proxmox_node": "I9", "vm_type": "lxc", "rollback_allowed": True}
    d.update(kw)
    return d


@pytest.fixture
def poorten(monkeypatch):
    staat = SimpleNamespace(scope=None, opdracht=dict(OPDRACHT), opdracht_reden=None)
    monkeypatch.setattr(main.scope, "waarom_geblokkeerd", lambda ip: staat.scope)
    monkeypatch.setattr(main.engagements, "actief", lambda: staat.opdracht)
    monkeypatch.setattr(main.engagements, "waarom_niet", lambda o, t, d: staat.opdracht_reden)
    monkeypatch.setattr(config, "PROXMOX_NODE", "")
    return staat


@pytest.mark.parametrize("wijziging, doel, niveau, stukje", [
    ({"scope": "nooit-aanraken"}, {}, "geblokkeerd", "nooit-aanraken"),
    ({}, {"in_scope": False, "bevestiging_vereist": True}, "geblokkeerd", "twijfeldoel"),
    ({"opdracht_reden": "buiten venster"}, {}, "geblokkeerd", "buiten venster"),
    ({}, {"doeltype": "productie"}, "scans", "productie-doel"),
    ({}, {"doeltype": None}, "scans", "productie-doel"),
    ({}, {"pentest_allowed": False}, "scans", "toestemming staat uit"),
    ({}, {"vm_id": None}, "scans", "geen VMID"),
    ({}, {"proxmox_node": None}, "scans", "geen VMID"),
    ({"opdracht": dict(OPDRACHT, max_destructiveness="read-only")}, {}, "scans", "enkel read-only"),
    ({}, {"rollback_allowed": False}, "aanvalbaar", "geen auto-rollback"),
    ({}, {"pentest_venster": "za 10-12"}, "aanvalbaar", "automatische rollback"),
])
def test_poortketen(poorten, wijziging, doel, niveau, stukje):
    for k, v in wijziging.items():
        setattr(poorten, k, v)
    p = main._poort_status(_doel(**doel))
    assert p["niveau"] == niveau and stukje in p["uitleg"], p


# ---------------------------------------------------------------- (5) nooit-fataal
def test_panelen_bij_db_fout(monkeypatch):
    monkeypatch.setattr(main.db, "query", _weg)
    assert main._cf_sync_status() == {"beschikbaar": False, "laatste": {}, "recent": []}
    monkeypatch.setattr(main.rapport, "lijst_opdrachten", _weg)
    assert main._rapport_opdrachten() == []
    monkeypatch.setattr(main.ontdubbel, "groepen", _weg)
    assert main._dubbel_groepen(1) == []


def test_datum_en_vlan_weergave():
    assert main._fmt_be(None) == "—"
    assert main._fmt_be(datetime(2026, 7, 1, 10, 0)) == "01-07 12:00"          # zomertijd
    assert main._fmt_be(datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)) == "01-12 11:00"
    assert main._fmt_be("geen datum") == "geen datum"
    assert main._vlan_toon({"vlan": 30}) == "30"
    assert main._vlan_toon({"vlan": None, "ip": "10.0.250.10"}) == "250"
    assert main._vlan_toon({"vlan": None, "ip": "fe80::1"}) == "—"
