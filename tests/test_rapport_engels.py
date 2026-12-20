# =============================================================================
# tests/test_rapport_engels.py  -  Engels rapport zonder Nederlands (backlog T8)
# =============================================================================
# WAT:   (1) elke teksttabel (labels, ernst, risico-zin, hertest, doeltype,
#            herstel per module/categorie) heeft dezelfde sleutels in nl en en;
#        (2) elke bevindingstatus uit het DB-schema (finding_status_t) heeft een
#            Engelse vertaling;
#        (3) een Engels rapport met alles erin (aanvaard risico, hertest, fix, CVE,
#            trend, logboek-anker, beide doeltypes, elke status) bevat geen enkel
#            woord dat enkel in de Nederlandse teksten voorkomt. Uitzondering: de
#            taalknop "Nederlandse versie".
# WAAROM: bug: het doeltype stond als 'wegwerp'/'productie' in het Engelse rapport.
#        Een nieuw label dat enkel in het Nederlands toegevoegd wordt, valt hiermee
#        meteen op.
# =============================================================================
import html as H
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from backend import rapport
from backend import rapport_teksten as T

ROOT = Path(__file__).resolve().parent.parent
NU = datetime(2026, 11, 30, tzinfo=timezone.utc)
TOEGELATEN = {"nederlandse", "versie"}  # de taalknop naar de Nederlandse versie


def _woorden(tekst: str) -> set[str]:
    return {w.lower() for w in re.findall(r"[A-Za-zÀ-ÿ]{4,}", tekst)}


def _alle_teksten(taal: str) -> str:
    delen = []
    for tabel in (T.LABELS, T.ERNST, T.RISICO_ZIN, T.HERTEST, T.DOELTYPE, T.HERSTEL_ALGEMEEN):
        v = tabel[taal]
        delen += list(v.values()) if isinstance(v, dict) else [v]
    for tabel in (T.HERSTEL_PER_MODULE, T.HERSTEL_PER_CATEGORIE):
        delen += [x[taal] for x in tabel.values()]
    delen += list(T.STATUS["en"].values()) if taal == "en" else list(T.STATUS["en"].keys())
    return " ".join(str(d) for d in delen)


@pytest.mark.parametrize("tabel", ["LABELS", "ERNST", "RISICO_ZIN", "HERTEST", "DOELTYPE"])
def test_zelfde_sleutels(tabel):
    t = getattr(T, tabel)
    assert set(t["nl"]) == set(t["en"]), set(t["nl"]) ^ set(t["en"])


def test_herstel_in_beide_talen():
    for tabel in (T.HERSTEL_PER_MODULE, T.HERSTEL_PER_CATEGORIE):
        for sleutel, v in tabel.items():
            assert set(v) == {"nl", "en"} and all(v.values()), sleutel


def test_elke_dbstatus_heeft_engels():
    schema = (ROOT / "db" / "schema.sql").read_text(encoding="utf-8")
    enum = re.search(r"CREATE TYPE finding_status_t AS ENUM\s*\(([^)]*)\)", schema).group(1)
    statussen = set(re.findall(r"'([^']+)'", enum)) | set(
        re.findall(r"ALTER TYPE finding_status_t ADD VALUE IF NOT EXISTS '([^']+)'", schema))
    assert statussen and statussen <= set(T.STATUS["en"]), statussen - set(T.STATUS["en"])


def _rijk_rapport(taal):
    statussen = ["Bevestigd", "Te verifiëren", "Opgelost", "Geaccepteerd risico", "In behandeling",
                 "Gefixt", "Vals positief", "Buiten scope", "Dubbel"]
    ernsten = list(T.ERNST_VOLGORDE)
    bev = [{"id": f"F-{i}", "title": "Open port", "severity_txt": ernsten[i % 5], "status_txt": st,
            "host_txt": "10.0.0.1", "port": 22, "proto": "tcp", "service": "ssh", "why": "because",
            "evidence": "ev", "exploit_id": mod, "exploit_naam": "ssh", "categorie": "web", "target_id": 1,
            "first_run_id": 3, "eerst_commando": "nmap", "created_at": NU, "deadline": None,
            "risico_tot": NU if "risico" in st else None}
           for i, (st, mod) in enumerate(zip(statussen, list(T.HERSTEL_PER_MODULE) * 3))]
    gegevens = {
        "doelen": [{"id": 1, "ip": "10.0.0.1", "hostname": "h", "rol": "web", "doeltype": "wegwerp"},
                   {"id": 2, "ip": "10.0.0.2", "hostname": "p", "rol": "db", "doeltype": "productie"}],
        "bevindingen": bev,
        "fixes": [{"finding_id": "F-2", "beschrijving": "patched", "resultaat": "ok", "verified_run_id": 9,
                   "verified_op": NU}],
        "hertests": [{"target_id": 1, "exploit_id": bev[0]["exploit_id"], "id": 9, "finished_at": NU}],
        "stats": {"runs": 3, "modules": 2, "eerste": NU, "laatste": NU},
        "acceptaties": {"F-3": "business decision"},
        "cve_per_bevinding": {"F-0": {"product": "openssh", "version": "7.4", "aantal": 3, "kev": 1,
                                      "max_cvss": 9.8, "max_epss": 0.5,
                                      "top": [{"id": "CVE-2023-1234", "cvss": 9.8, "kev": True}]}},
    }
    o = {"id": 1, "naam": "Acme", "klant": "Acme Ltd", "contact_naam": "Jane",
         "toestemming_naam": "consent.pdf", "toestemming_sha256": "ab" * 32, "toestemming_op": NU,
         "start_op": NU, "einde_op": NU, "regels": "rules"}
    ctx = rapport.bouw_context(o, gegevens, taal, nu=NU)
    ctx["integriteit"] = {"ok": True, "kop_id": 5, "kop_hash": "c" * 64, "regels": 5, "max": False}
    ctx["trend"] = rapport.bereken_trend(ctx["telling"], {"open_per_ernst": {"KRITIEK": 2}, "aantal_open": 2,
                                                          "gemaakt_op": NU}, taal)
    html = rapport.render_html(ctx)
    zichtbaar = re.sub(r"<style.*?</style>|<script.*?</script>", " ", html, flags=re.S)
    return H.unescape(re.sub(r"<[^>]+>", " ", zichtbaar))


def test_engels_rapport_zonder_nederlands():
    nl_eigen = _woorden(_alle_teksten("nl")) - _woorden(_alle_teksten("en"))
    assert "bevinding" in nl_eigen and "wegwerp" in nl_eigen  # de lijst zelf werkt
    tekst = _rijk_rapport("en")
    over = (_woorden(tekst) & nl_eigen) - TOEGELATEN
    assert not over, f"Nederlands in het Engelse rapport: {sorted(over)}"
    assert "disposable (clone)" in tekst and "production" in tekst


def test_nederlands_rapport_toont_doeltype_in_het_nederlands():
    tekst = _rijk_rapport("nl")
    assert "wegwerp (kloon)" in tekst and "productie" in tekst
