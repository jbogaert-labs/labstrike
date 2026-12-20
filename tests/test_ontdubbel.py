# =============================================================================
# tests/test_ontdubbel.py  -  Normalisatie en weigerregels van het ontdubbelen
# =============================================================================
# WAT:   Zonder database: de titel-normalisatie (wat telt als 'identiek') en de
#        fail-safe weigeringen van ontdubbel.markeer (nooit iets half wijzigen).
# WAAROM: een te ruime normalisatie zou verschillende problemen samenvoegen (risico
#        verdwijnt uit het rapport); een te strenge laat dubbels staan.
# =============================================================================
from backend import ontdubbel


def test_norm_titel():
    assert ontdubbel.norm_titel("MariaDB/MySQL  blootgesteld op het netwerk.") == \
        ontdubbel.norm_titel("mariadb/mysql blootgesteld op het netwerk")
    # Echt andere woorden blijven verschillend.
    assert ontdubbel.norm_titel("MariaDB/MySQL: leeg root-wachtwoord") != \
        ontdubbel.norm_titel("MariaDB/MySQL: zwakke inloggegevens")


def test_markeer_weigert_zelfde_id_en_andere_host(monkeypatch):
    assert not ontdubbel.markeer("F-1", "F-1")["ok"]
    gewijzigd = []
    monkeypatch.setattr(ontdubbel.db, "execute", lambda *a, **k: gewijzigd.append(a))
    monkeypatch.setattr(ontdubbel.db, "query", lambda sql, p=(): [
        {"id": "F-1", "host": "10.0.0.1", "status": "Bevestigd", "severity": "HOOG",
         "last_seen_run": 1, "dubbel_van": None},
        {"id": "F-2", "host": "10.0.0.2", "status": "Bevestigd", "severity": "HOOG",
         "last_seen_run": 2, "dubbel_van": None},
    ])
    res = ontdubbel.markeer("F-1", "F-2")
    assert not res["ok"] and "host" in res["fout"]
    assert gewijzigd == []   # niets aangeraakt


def test_hoofd_mag_geen_dubbel_zijn(monkeypatch):
    monkeypatch.setattr(ontdubbel.db, "query", lambda sql, p=(): [
        {"id": "F-1", "host": "10.0.0.1", "status": "Bevestigd", "severity": "HOOG",
         "last_seen_run": 1, "dubbel_van": None},
        {"id": "F-2", "host": "10.0.0.1", "status": "Dubbel", "severity": "HOOG",
         "last_seen_run": 2, "dubbel_van": "F-9"},
    ])
    assert not ontdubbel.markeer("F-1", "F-2")["ok"]
