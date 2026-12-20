# =============================================================================
# tests/test_cve_randen.py  -  Randen van de CVE-/EPSS-verrijking (backlog J10)
# =============================================================================
# WAT:   zonder netwerk (httpx.MockTransport) en zonder DB (nep-db):
#        (1) NVD 403 (rate-limit zonder sleutel) en 503 gooien een fout (-> backoff
#            per CPE), 404 is 'ongeldig'; een CPE buiten de whitelist gaat nooit
#            naar buiten; FIRST 500 gooit een fout;
#        (2) bugfix: een NVD-antwoord zonder resultsPerPage vroeg dezelfde pagina
#            opnieuw tot het maximum en zette elke CVE dubbel in de cache;
#        (3) CPE-omzetting: IP van de host, vreemde tekens, geen versie (ook niet
#            uit nmap) -> None; versie aangevuld uit nmap's versie-attribuut;
#        (4) XML-randen: host down, geen IP, geen poorten, gesloten poort, geen
#            dienst of product;
#        (5) ronde: FIRST onbereikbaar stopt de EPSS-stap na N fouten; de thread
#            overleeft een kapotte ronde; start is idempotent met 5 min minimum.
# WAAROM: dit is het enige onderdeel dat naar internet gaat. De randen bepalen of
#        we NVD overbelasten of iets van het LAN lekken. cve.py stond op 89 %.
# =============================================================================

import httpx
import pytest

from backend import cve
from backend.config import config

CPE = "cpe:2.3:a:openbsd:openssh:9.0:*:*:*:*:*:*:*"
IP = "10.0.250.162"


def _ext(handler):
    return cve._Extern(transport=httpx.MockTransport(handler), slaap=lambda s: None)


def _item(cid):
    return {"cve": {"id": cid, "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
        "baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N"}}]}}}


# ---------------------------------------------------------------- (1) HTTP-randen
@pytest.mark.parametrize("code", [403, 429, 500, 503])
def test_nvd_serverfout_gooit(monkeypatch, tmp_path, code):
    monkeypatch.setattr(config, "NVD_API_KEY_FILE", str(tmp_path / "geen"))
    with pytest.raises(httpx.HTTPStatusError):
        _ext(lambda r: httpx.Response(code)).cves_voor_cpe(CPE)


def test_nvd_404_is_ongeldig():
    assert _ext(lambda r: httpx.Response(404)).cves_voor_cpe(CPE) == ("ongeldig", [], 0)


def test_cpe_buiten_whitelist_gaat_niet_weg():
    gezien = []
    ext = _ext(lambda r: gezien.append(r) or httpx.Response(200, json={}))
    for slecht in ("", "cpe:2.3:a:x:y:1.0 OR 1=1:*:*:*:*:*:*:*", f"cpe:2.3:a:{IP}:x:1:*:*:*:*:*:*:*/.."):
        with pytest.raises(ValueError):
            ext.cves_voor_cpe(slecht)
    assert gezien == []


def test_first_500_gooit():
    with pytest.raises(httpx.HTTPStatusError):
        _ext(lambda r: httpx.Response(500)).epss(["CVE-2024-0001"])


# ---------------------------------------------------------------- (2) bugfix
def test_zonder_results_per_page_geen_dubbele_paginas():
    vragen = []

    def handler(r):
        vragen.append(int(r.url.params["startIndex"]))
        start = vragen[-1]
        items = [_item(f"CVE-2024-{start + i:04d}") for i in range(2)] if start < 4 else []
        return httpx.Response(200, json={"totalResults": 4, "vulnerabilities": items})
    status, cves, totaal = _ext(handler).cves_voor_cpe(CPE)
    assert status == "ok" and totaal == 4
    assert vragen == [0, 2]
    assert len({c["id"] for c in cves}) == len(cves) == 4


# ---------------------------------------------------------------- (3) CPE
@pytest.mark.parametrize("cpe22, attr, verwacht", [
    ("cpe:/a:openbsd:openssh", "9.0p1 Debian 1", "cpe:2.3:a:openbsd:openssh:9.0p1:*:*:*:*:*:*:*"),
    ("cpe:/a:openbsd:openssh", "", None),                  # geen versie: NVD gaf alles ooit
    ("cpe:/o:linux:linux_kernel", "5.15", None),           # OS: geen aanvulling uit nmap
    ("cpe:/a:vendor:prod%20uct:1.0", "", None),            # percent-encoding: niet in whitelist
    ("cpe:/x:a:b:1", "", None),                            # onbekend part
    ("geen-cpe", "1.0", None),
])
def test_cpe_omzetting(cpe22, attr, verwacht):
    assert cve.normaliseer_cpe(cpe22, attr) == verwacht


def test_cpe_met_host_ip_gaat_nooit_weg():
    assert cve.normaliseer_cpe(f"cpe:/a:acme:web:{IP}", "", host_ip=IP) is None


# ---------------------------------------------------------------- (4) XML
def test_xml_randen():
    def host(inhoud, state="up", adres=f'<address addr="{IP}" addrtype="ipv4"/>'):
        return f'<host><status state="{state}"/>{adres}{inhoud}</host>'
    poort = ('<port protocol="tcp" portid="{p}"><state state="{s}"/>{svc}</port>')
    svc = '<service name="ssh" product="OpenSSH" version="9.0"><cpe>cpe:/a:openbsd:openssh:9.0</cpe></service>'
    xml = ("<nmaprun>"
           + host("<ports>" + poort.format(p=22, s="open", svc=svc) + "</ports>", state="down")
           + host("<ports>" + poort.format(p=22, s="open", svc=svc) + "</ports>",
                  adres='<address addr="aa:bb" addrtype="mac"/>')
           + host("")
           + host("<ports>" + poort.format(p=21, s="closed", svc=svc)
                  + poort.format(p=23, s="open", svc="")
                  + poort.format(p=25, s="open", svc='<service name="smtp"/>')
                  + poort.format(p=22, s="open", svc=svc) + "</ports>")
           + "</nmaprun>")
    uit = cve.versies_uit_xml(xml)
    assert [(v["port"], v["product"]) for v in uit] == [(22, "OpenSSH")]
    assert cve.versies_uit_xml("") == [] and cve.versies_uit_xml("<kapot") == []


# ---------------------------------------------------------------- (5) ronde + thread
def test_epss_stopt_na_te_veel_fouten(monkeypatch):
    monkeypatch.setattr(config, "CVE_MAX_FOUTEN_PER_RONDE", 2)
    ids = [{"cve_id": f"CVE-2024-{i:04d}"} for i in range(cve._EPSS_BATCH * 4)]
    monkeypatch.setattr(cve.db, "query", lambda q, p=(): ids if "epss_cache" in q else [])
    monkeypatch.setattr(cve.db, "execute", lambda *a: pytest.fail("niets schrijven zonder antwoord"))
    gevraagd = []

    class Nep:
        def cves_voor_cpe(self, cpe):
            raise AssertionError("geen CPE te doen")

        def epss(self, batch):
            gevraagd.append(batch)
            raise httpx.ConnectError("FIRST weg")
    sam = cve.ronde(Nep())
    assert len(gevraagd) == 2 and "FIRST onbereikbaar" in sam["gestopt"]


def test_thread_start_idempotent(monkeypatch):
    gestart = []

    class NepThread:
        def __init__(self, target, args, name, daemon):
            self.args = args

        def start(self):
            gestart.append(self.args)

        def is_alive(self):
            return True
    monkeypatch.setattr(cve.threading, "Thread", NepThread)
    monkeypatch.setattr(cve, "_thread", None)
    monkeypatch.setattr(cve, "_nvd_sleutel", lambda: "")
    monkeypatch.setattr(config, "CVE_ENRICH_ENABLED", True)
    monkeypatch.setattr(config, "CVE_ENRICH_INTERVAL_MIN", 1)
    cve.start()
    cve.start()
    assert gestart == [(5,)]
    assert cve.wek() is True
    cve._wek.clear()


def test_lus_overleeft_kapotte_ronde_en_lock(monkeypatch):
    monkeypatch.setattr(cve, "ronde", lambda: (_ for _ in ()).throw(RuntimeError("DB weg")))
    monkeypatch.setattr(cve._wek, "wait", lambda timeout=None: True)
    stappen = iter([False, False, True])
    monkeypatch.setattr(cve._stop, "is_set", lambda: next(stappen))
    origineel = cve._status.copy()
    try:
        cve._loop(5)
        assert cve._status["samenvatting"] == {"fout": "DB weg"} and cve._status["laatste"]
    finally:
        cve._status.clear()
        cve._status.update(origineel)


def test_voor_bevindingen_db_fout(monkeypatch):
    monkeypatch.setattr(cve.db, "query", lambda *a: (_ for _ in ()).throw(RuntimeError("weg")))
    assert cve.voor_bevindingen([{"id": "F-1", "host": IP, "port": 22, "proto": "tcp"}]) == {}
