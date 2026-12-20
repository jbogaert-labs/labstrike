# =============================================================================
# tests/test_cfpatch_randen.py  -  CF-patchstatus met rare antwoorden (backlog R8)
# =============================================================================
# WAT:   (1) een antwoord dat geen object is, of een lijst die geen lijst is: ok=False
#            of een lege lijst, geen crash;
#        (2) items zonder host/poort/titel/CVE koppelen aan niets;
#        (3) dubbele items tellen één keer; een enorme lijst wordt afgekapt op
#            MAX_CF_ITEMS, een enorm veld op MAX_CF_VELD tekens;
#        (4) een CF-titel van 1-3 tekens ("a", "ssh") kleurt niet elke bevinding;
#        (5) velden die geen tekst zijn (lijst, object, getal) worden korte tekst.
# WAAROM: CF is context, geen bewijs. Een vaag of enorm antwoord mocht de
#        doelpagina niet traag maken of alles "CF: gefixt" kleuren.
# =============================================================================
import pytest

from backend import cfpatch, clusterforge as cf


@pytest.mark.parametrize("raw", [None, [], "x", 5, {"ok": False}, {"ok": True, "fixed": "geen lijst"}])
def test_geen_bruikbaar_antwoord(raw):
    n = cf.normaliseer_cf_status(raw)
    assert n["gefixt"] == [] and n["aantal_gefixt"] == 0


def test_dubbel_en_enorm():
    items = [{"host": "10.0.0.1", "port": 22, "title": "SSH zwak"}] * 3
    items += [{"host": "10.0.0.1", "port": i, "title": f"x{i}"} for i in range(cf.MAX_CF_ITEMS + 50)]
    n = cf.normaliseer_cf_status({"ok": True, "fixed": items})
    assert n["aantal_gefixt"] == cf.MAX_CF_ITEMS and n["afgekapt"] == 51
    assert sum(1 for i in n["gefixt"] if i["titel"] == "SSH zwak") == 1


def test_rare_velden_worden_korte_tekst():
    n = cf.normaliseer_cf_status({"ok": True, "fixed": [
        {"host": ["10.0.0.1"], "port": {"p": 1}, "title": "t" * 5000, "cve": 2024, "status": ["fixed"]},
        "rommel", None]})
    [i] = n["gefixt"]
    assert all(isinstance(v, str) for v in i.values()) and len(i["titel"]) == cf.MAX_CF_VELD


BEVINDINGEN = [{"id": "F1", "host": "10.0.0.1", "port": 22, "title": "OpenSSH zwakke sleutels"},
               {"id": "F2", "host": "10.0.0.1", "port": 80, "title": "Apache traversal", "refs": "CVE-2021-41773"}]


@pytest.mark.parametrize("item, verwacht", [
    ({"host": "10.0.0.1", "titel": "a", "port": ""}, []),
    ({"host": "10.0.0.1", "titel": "ssh", "port": ""}, []),
    ({"host": "10.0.0.1", "titel": "", "port": "", "cve": ""}, []),
    ({"host": "", "titel": "", "port": "", "cve": "CVE-2021-41773"}, ["F2"]),
    ({"host": "10.0.0.1", "titel": "openssh zwakke sleutels", "port": ""}, ["F1"]),
    ({"host": "10.0.0.1", "titel": "", "port": "22/tcp"}, ["F1"]),
    ({"host": "10.0.0.2", "titel": "", "port": "22"}, []),
])
def test_koppel(item, verwacht):
    per, los = cfpatch.koppel(BEVINDINGEN, {"ok": True, "gefixt": [item]})
    assert sorted(per) == verwacht and (los == ([] if verwacht else [item]))
