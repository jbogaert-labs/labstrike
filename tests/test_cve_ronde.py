# =============================================================================
# tests/test_cve_ronde.py  -  CVE-verrijking: ronde, paginering, sleutel, thread (G5)
# =============================================================================
# WAT:   aanvulling op test_cve.py (die de parsers en de privacy-poort dekt):
#        (1) NVD-paginering en de rate-limit-pauze tussen twee calls; de API-sleutel
#            gaat enkel als header mee, nooit in de URL, en verkort de pauze;
#            onbruikbare EPSS-regels worden overgeslagen;
#        (2) met test-DB: één ronde zet per CPE de juiste stand (ok / ongeldig /
#            fout met backoff), bewaart EPSS (ook "geen score" als NULL zodat we
#            niet elke ronde opnieuw vragen), stopt na N fouten op rij, en
#            voor_target() toont het resultaat gesorteerd;
#        (3) de thread: uit = niets, een kapotte ronde doodt de lus niet.
# WAAROM: de verrijking is het enige onderdeel dat naar internet gaat; de randen
#        (429/5xx, sleutel, paginering) bepalen of we NVD overbelasten of iets
#        lekken. cve.py stond op 64 %.
# =============================================================================
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from backend import cve
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
CPE = "cpe:2.3:a:openbsd:openssh:9.0:*:*:*:*:*:*:*"


def _item(cid, score=7.5):
    return {"cve": {"id": cid, "vulnStatus": "Analyzed", "metrics": {"cvssMetricV31": [
        {"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": "HIGH",
                                         "vectorString": "CVSS:3.1/AV:N"}}]}}}


# ---------------------------------------------------------------- (1) extern
def test_paginering_en_rate_limit(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "NVD_API_KEY_FILE", str(tmp_path / "geen"))
    verzoeken, slaap = [], []

    def handler(req):
        verzoeken.append(req)
        start = int(req.url.params["startIndex"])
        items = [_item("CVE-2024-0001"), _item("CVE-2024-0002")] if start == 0 else [_item("CVE-2024-0003")]
        return httpx.Response(200, json={"totalResults": 3, "resultsPerPage": len(items),
                                         "vulnerabilities": items})
    ext = cve._Extern(transport=httpx.MockTransport(handler), slaap=slaap.append)
    status, cves, totaal = ext.cves_voor_cpe(CPE)
    assert status == "ok" and totaal == 3 and len(cves) == 3
    assert [r.url.params["startIndex"] for r in verzoeken] == ["0", "2"]
    # Tussen de twee calls: de pauze zonder sleutel (NVD: 5 calls / 30 s).
    assert len(slaap) == 1 and 6.0 < slaap[0] <= cve._NVD_PAUZE_ZONDER_SLEUTEL
    assert "apiKey" not in verzoeken[0].headers


def test_sleutel_enkel_als_header(monkeypatch, tmp_path):
    sleutel = tmp_path / "nvd_api_key"
    sleutel.write_text("geheime-nvd-sleutel\n")
    monkeypatch.setattr(config, "NVD_API_KEY_FILE", str(sleutel))
    gezien = []
    ext = cve._Extern(transport=httpx.MockTransport(
        lambda r: gezien.append(r) or httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})),
        slaap=lambda s: None)
    assert ext.pauze == cve._NVD_PAUZE_MET_SLEUTEL
    ext.cves_voor_cpe(CPE)
    assert gezien[0].headers["apiKey"] == "geheime-nvd-sleutel"
    assert "geheime" not in str(gezien[0].url)


def test_epss_slaat_rommel_over():
    ext = cve._Extern(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"data": [
        {"cve": "CVE-2024-0001", "epss": "0.5", "percentile": "0.9", "date": "2026-11-30"},
        {"cve": "CVE-2024-0002", "epss": "geen-getal", "percentile": "0.1"},
        {"epss": "0.3"},
    ]})), slaap=lambda s: None)
    assert list(ext.epss(["CVE-2024-0001", "CVE-2024-0002", "rommel"])) == ["CVE-2024-0001"]
    assert ext.epss(["geen-cve"]) == {}


# ---------------------------------------------------------------- (2) ronde
class NepExtern:
    """Bootst NVD/FIRST na per CPE, zonder netwerk."""
    def __init__(self, gedrag):
        self.gedrag, self.gevraagd, self.epss_gevraagd = gedrag, [], []

    def cves_voor_cpe(self, cpe):
        self.gevraagd.append(cpe)
        g = self.gedrag.get(cpe, ("ok", [], 0))
        if isinstance(g, Exception):
            raise g
        return g

    def epss(self, ids):
        self.epss_gevraagd.extend(ids)
        return {"CVE-2099-1001": {"epss": 0.42, "percentile": 0.97, "datum": "2026-11-30"}}

    def sluit(self):
        pass


@pytest.fixture
def cpes():
    """Drie verse CPE's in de inventaris van een eigen doel; geeft (tid, ok, ongeldig, fout)."""
    from backend import db
    tag = uuid.uuid4().hex[:6]
    ok, ongeldig, fout = (f"cpe:2.3:a:g5{tag}:{n}:1.0:*:*:*:*:*:*:*" for n in ("ok", "ongeldig", "fout"))
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES ('10.0.250.147', 'g5') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = 'g5' RETURNING id")["id"]
    for poort, c in enumerate((ok, ongeldig, fout), start=1):
        db.execute("INSERT INTO software_inventory (target_id, host, port, product, version, cpe) "
                   "VALUES (%s, '10.0.250.147', %s, %s, '1.0', %s) RETURNING id", (tid, poort, c, c))
        db.execute("INSERT INTO cve_cache (cpe) VALUES (%s) RETURNING cpe", (c,))
    return tid, ok, ongeldig, fout


@db_nodig
def test_ronde_zet_per_cpe_de_juiste_stand(cpes, monkeypatch):
    from backend import db
    tid, ok, ongeldig, fout = cpes
    monkeypatch.setattr(config, "CVE_MAX_FOUTEN_PER_RONDE", 3)
    monkeypatch.setattr(config, "CVE_MAX_CPE_PER_RONDE", 500)
    nep = NepExtern({
        ok: ("ok", [{"id": "CVE-2099-1001", "cvss": 9.8, "kev": True}, {"id": "CVE-2099-1002", "cvss": 5.0}], 2),
        ongeldig: ("ongeldig", [], 0),
        fout: httpx.ConnectTimeout("time-out"),
    })
    voor = datetime.now(timezone.utc)
    sam = cve.ronde(nep)
    assert {ok, ongeldig, fout} <= set(nep.gevraagd)
    assert sam["cpe_fout"] >= 1 and sam["cpe_ok"] >= 2

    rij = {r["cpe"]: r for r in db.query("SELECT * FROM cve_cache WHERE cpe = ANY(%s)", ([ok, ongeldig, fout],))}
    assert rij[ok]["status"] == "ok" and rij[ok]["totaal"] == 2 and rij[ok]["fouten"] == 0
    assert rij[ongeldig]["status"] == "ongeldig"
    assert rij[ongeldig]["volgende_poging_at"] > voor + timedelta(days=6)     # 7 dagen niet opnieuw
    assert rij[fout]["status"] == "fout" and rij[fout]["fouten"] == 1 and "time-out" in rij[fout]["laatste_fout"]
    assert voor + timedelta(minutes=55) < rij[fout]["volgende_poging_at"] < voor + timedelta(minutes=65)

    # EPSS: één met score, één zonder (NULL), allebei bewaard.
    e = {r["cve_id"]: r for r in db.query("SELECT * FROM epss_cache WHERE cve_id LIKE 'CVE-2099-100%%'")}
    assert float(e["CVE-2099-1001"]["epss"]) == 0.42 and e["CVE-2099-1002"]["epss"] is None

    # Tweede ronde meteen erna: niets meer te vragen (cache + backoff).
    nep2 = NepExtern({})
    cve.ronde(nep2)
    assert not {ok, ongeldig, fout} & set(nep2.gevraagd)
    assert "CVE-2099-1001" not in nep2.epss_gevraagd

    # voor_target: KEV eerst, aantal en max-waarden kloppen.
    versie = next(v for v in cve.voor_target(tid) if v["cpe"] == ok)
    assert versie["aantal"] == 2 and versie["kev"] == 1 and versie["max_cvss"] == 9.8
    assert versie["max_epss"] == 0.42 and versie["cves"][0]["id"] == "CVE-2099-1001"


@db_nodig
def test_ronde_stopt_na_te_veel_fouten(cpes, monkeypatch):
    monkeypatch.setattr(config, "CVE_MAX_FOUTEN_PER_RONDE", 1)
    monkeypatch.setattr(config, "CVE_MAX_CPE_PER_RONDE", 500)

    class AllesStuk(NepExtern):
        def cves_voor_cpe(self, cpe):
            self.gevraagd.append(cpe)
            raise httpx.HTTPStatusError("429", request=None, response=None)
    nep = AllesStuk({})
    sam = cve.ronde(nep)
    assert len(nep.gevraagd) == 1 and sam["cpe_fout"] == 1
    assert "NVD onbereikbaar" in sam["gestopt"]


# ---------------------------------------------------------------- (3) thread
def test_uit_start_niets(monkeypatch):
    monkeypatch.setattr(config, "CVE_ENRICH_ENABLED", False)
    monkeypatch.setattr(cve, "_thread", None)
    cve.start()
    assert cve._thread is None and cve.wek() is False
    assert cve.status()["actief"] is False


def test_kapotte_ronde_doodt_de_lus_niet(monkeypatch):
    uitkomsten = iter([RuntimeError("DB weg"), {"cpe_ok": 1}])

    def ronde():
        u = next(uitkomsten)
        if isinstance(u, Exception):
            raise u
        return u
    monkeypatch.setattr(cve, "ronde", ronde)
    monkeypatch.setattr(cve._wek, "wait", lambda timeout=None: True)
    gezien = []
    teller = iter(range(5))   # is_set wordt 2x per ronde gevraagd
    monkeypatch.setattr(cve._stop, "is_set", lambda: next(teller, None) is None)
    origineel = cve._status.copy()
    try:
        cve._loop(5)
        gezien.append(cve._status["samenvatting"])
    finally:
        cve._status.clear()
        cve._status.update(origineel)
    assert gezien == [{"cpe_ok": 1}]


@db_nodig
def test_ronde_neemt_ook_versies_uit_infra_scans(monkeypatch):
    """Een infra-scan (SSH, Docker, NPM, ...) zet zijn versies in cve_cache; zonder deze bron
    vroeg geen enkele ronde ze op en bleef het rapport op 'nog niet opgezocht' staan."""
    from backend import db
    cpe = f"cpe:2.3:a:infra{uuid.uuid4().hex[:6]}:openssh:9.6:*:*:*:*:*:*:*"
    monkeypatch.setattr(config, "CVE_MAX_CPE_PER_RONDE", 500)
    run = db.execute("INSERT INTO infra_runs (module, doel_naam, profiel, status, bevestigd_naam, software) "
                     "VALUES ('ssh', 'nep', 'licht', 'klaar', 'nep', %s::jsonb) RETURNING id",
                     (json.dumps([{"product": "OpenSSH", "versie": "9.6", "cpe": cpe},
                                  {"product": "zonder", "versie": "1", "cpe": None}]),))["id"]
    db.execute("INSERT INTO cve_cache (cpe) VALUES (%s) RETURNING cpe", (cpe,))
    try:
        nep = NepExtern({})
        cve.ronde(nep)
        assert cpe in nep.gevraagd
        assert db.query("SELECT status FROM cve_cache WHERE cpe = %s", (cpe,))[0]["status"] == "ok"
    finally:
        db.execute("DELETE FROM infra_runs WHERE id = %s RETURNING id", (run,))
        db.execute("DELETE FROM cve_cache WHERE cpe = %s RETURNING cpe", (cpe,))
