# =============================================================================
# tests/test_cve.py  -  Tests voor de CVE-/EPSS-verrijking (backend/cve.py)
# =============================================================================
# WAT:   Test de pure delen zonder database of internet: CPE-normalisatie, het
#        uitlezen van versies uit nmap-XML, het parsen van NVD/FIRST-antwoorden,
#        en vooral de PRIVACY-poort: wat er naar buiten zou gaan, bevat nooit een
#        IP of hostname. NVD/FIRST worden nagebootst met httpx.MockTransport.
# Draaien:  pip install pytest httpx && python -m pytest tests/ -q
# =============================================================================
import json

import httpx
import pytest

from backend import cve

NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host><status state="up"/>
    <address addr="10.0.250.10" addrtype="ipv4"/>
    <hostnames><hostname name="klant-db01.example.be"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9p1 Ubuntu 3ubuntu0.6">
          <cpe>cpe:/a:openbsd:openssh:8.9p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe>
        </service></port>
      <port protocol="tcp" portid="80"><state state="open"/>
        <service name="http" product="nginx" version="1.18.0"><cpe>cpe:/a:igor_sysoev:nginx</cpe></service></port>
      <port protocol="tcp" portid="3306"><state state="open"/>
        <service name="mysql" product="MariaDB" version="10.42"/></port>
      <port protocol="tcp" portid="8080"><state state="closed"/>
        <service name="http" product="Jetty" version="9"><cpe>cpe:/a:eclipse:jetty:9</cpe></service></port>
      <port protocol="tcp" portid="9100"><state state="open"/><service name="jetdirect"/></port>
    </ports>
  </host>
</nmaprun>"""


def test_cpe_22_naar_23():
    assert cve.normaliseer_cpe("cpe:/a:openbsd:openssh:8.9p1") == \
        "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"


def test_cpe_versie_aangevuld_uit_nmap_versie():
    # nginx-CPE zonder versie: we vullen aan met het eerste woord van service@version.
    assert cve.normaliseer_cpe("cpe:/a:igor_sysoev:nginx", "1.18.0 (Ubuntu)") == \
        "cpe:2.3:a:igor_sysoev:nginx:1.18.0:*:*:*:*:*:*:*"


@pytest.mark.parametrize("cpe22, versie", [
    ("cpe:/o:linux:linux_kernel", ""),            # OS zonder versie: alles-matchend -> nee
    ("cpe:/a:openbsd:openssh", ""),               # geen versie -> niet opzoeken
    ("cpe:/a:vendor:pro%20duct:1.0", ""),         # percent-encoding -> buiten whitelist
    ("cpe:/a:vendor:product:1.0 beta", ""),       # spatie -> buiten whitelist
    ("cpe:/x:vendor:product:1.0", ""),            # onbekend part
    ("niet-een-cpe", "1.0"),
])
def test_cpe_onbruikbaar_wordt_none(cpe22, versie):
    assert cve.normaliseer_cpe(cpe22, versie) is None


def test_cpe_met_host_ip_wordt_geweigerd():
    # Privacy-vangnet: zou er ooit een IP in een CPE belanden, dan gaat er niets weg.
    assert cve.normaliseer_cpe("cpe:/a:acme:agent:10.0.0.5", "", host_ip="10.0.0.5") is None


def test_versies_uit_xml():
    items = {i["port"]: i for i in cve.versies_uit_xml(NMAP_XML)}
    # Enkel open poorten mét product: 22, 80, 3306 (8080 dicht, 9100 zonder product).
    assert sorted(items) == [22, 80, 3306]
    assert items[22]["cpe"] == "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"
    assert items[22]["version"] == "8.9p1 Ubuntu 3ubuntu0.6"
    assert items[80]["cpe"].startswith("cpe:2.3:a:igor_sysoev:nginx:1.18.0:")
    assert items[3306]["cpe"] is None       # geen CPE van nmap -> niet opzoeken
    assert cve.versies_uit_xml("<kapot") == []


NVD_ANTWOORD = {
    "resultsPerPage": 3, "startIndex": 0, "totalResults": 3,
    "vulnerabilities": [
        {"cve": {"id": "CVE-2023-38408", "published": "2023-07-20T03:15:10.170",
                 "vulnStatus": "Analyzed", "cisaExploitAdd": "2023-08-01",
                 "descriptions": [{"lang": "en", "value": "PKCS#11 feature in ssh-agent ..."}],
                 "metrics": {"cvssMetricV31": [
                     {"source": "cna", "type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 7.0, "baseSeverity": "HIGH"}},
                     {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}}},
        {"cve": {"id": "CVE-2008-0001", "vulnStatus": "Analyzed", "descriptions": [],
                 "metrics": {"cvssMetricV2": [{"type": "Primary", "baseSeverity": "MEDIUM", "cvssData": {"version": "2.0", "baseScore": 5.0}}]}}},
        {"cve": {"id": "CVE-2099-0001", "vulnStatus": "Rejected", "metrics": {}}},
    ],
}


def test_parse_nvd_kiest_primary_v31_en_kev():
    c = cve.parse_nvd_cve(NVD_ANTWOORD["vulnerabilities"][0])
    assert c["cvss"] == 9.8 and c["severity"] == "CRITICAL" and c["kev"] is True
    assert c["gepubliceerd"] == "2023-07-20"
    v2 = cve.parse_nvd_cve(NVD_ANTWOORD["vulnerabilities"][1])
    assert v2["cvss"] == 5.0 and v2["severity"] == "MEDIUM" and v2["kev"] is False
    assert cve.parse_nvd_cve(NVD_ANTWOORD["vulnerabilities"][2]) is None   # Rejected


def _extern(handler):
    """_Extern met nagebootst netwerk en zonder echte wachttijd."""
    return cve._Extern(transport=httpx.MockTransport(handler), slaap=lambda s: None)


def test_extern_stuurt_enkel_cpe_en_cve_ids_naar_buiten():
    verzoeken: list[httpx.Request] = []

    def handler(req: httpx.Request):
        verzoeken.append(req)
        if "nvd" in req.url.host:
            return httpx.Response(200, json=NVD_ANTWOORD)
        return httpx.Response(200, json={"status": "OK", "data": [
            {"cve": "CVE-2023-38408", "epss": "0.42", "percentile": "0.97", "date": "2026-11-29"}]})

    ext = _extern(handler)
    item = cve.versies_uit_xml(NMAP_XML)[0]
    status, cves, totaal = ext.cves_voor_cpe(item["cpe"])
    assert status == "ok" and totaal == 3 and [c["id"] for c in cves] == ["CVE-2023-38408", "CVE-2008-0001"]
    scores = ext.epss([c["id"] for c in cves] + ["10.0.250.10"])  # rommel wordt gefilterd
    assert scores["CVE-2023-38408"]["epss"] == 0.42

    # PRIVACY: in geen enkel uitgaand verzoek (URL of headers) staat het IP of de hostname.
    for r in verzoeken:
        ruw = str(r.url) + json.dumps(dict(r.headers))
        assert "10.0.250.10" not in ruw and "klant-db01" not in ruw
    assert verzoeken[0].url.params["virtualMatchString"] == item["cpe"]
    assert verzoeken[1].url.params["cve"] == "CVE-2023-38408,CVE-2008-0001"


def test_extern_weigert_cpe_buiten_whitelist():
    ext = _extern(lambda req: pytest.fail("er mocht niets verstuurd worden"))
    with pytest.raises(ValueError):
        ext.cves_voor_cpe("cpe:2.3:a:acme:agent 10.0.1.1:*:*:*:*:*:*:*")


def test_nvd_404_is_ongeldig_en_500_gooit():
    assert _extern(lambda r: httpx.Response(404)).cves_voor_cpe(
        "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*")[0] == "ongeldig"
    with pytest.raises(httpx.HTTPStatusError):
        _extern(lambda r: httpx.Response(503)).cves_voor_cpe("cpe:2.3:a:x:y:1:*:*:*:*:*:*:*")


def test_backoff_en_sortering():
    assert [cve._backoff(n).total_seconds() / 3600 for n in (1, 2, 3, 6, 10)] == [1, 2, 4, 24, 24]
    lijst = [{"id": "a", "cvss": 9.8, "epss": 0.01}, {"id": "b", "cvss": 5.0, "epss": 0.6},
             {"id": "c", "cvss": 4.0, "epss": 0.001, "kev": True}]
    assert [c["id"] for c in sorted(lijst, key=cve.sorteer_sleutel, reverse=True)] == ["c", "b", "a"]
