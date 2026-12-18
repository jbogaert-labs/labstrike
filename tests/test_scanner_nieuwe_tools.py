"""Tests voor de nieuwe niet-destructieve tools van het diepe profiel (v0.10.0):
dns (SPF/DMARC/CAA/DNSSEC via dig) en whatweb (aggression 1). Geen netwerk, geen
docker: de tool-uitvoer is vast (geredigeerd, voorbeelddomeinen)."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from backend import i18n, scanner, webpentest

# --- dns -----------------------------------------------------------------------


@pytest.mark.parametrize("host,domein", [
    ("app.example.com", "example.com"),
    ("example.com", "example.com"),
    ("a.b.example.co.uk", "example.co.uk"),
    ("Shop.Example.BE.", "example.be"),
    ("vault.lan", None),
    ("nas.home.arpa", None),
    ("svc.internal", None),
    ("10.20.30.5", None),
    ("::1", None),
    ("bad_name.example.com", None),
    ("", None),
])
def test_domein_van(host, domein):
    assert scanner.domein_van(host) == domein


def test_cmd_dns_enkel_lookups_geen_axfr():
    argv = scanner.cmd_dns("example.com", 60)
    assert argv[:3] == ["timeout", "60", "dig"]
    assert "AXFR" not in argv and "IXFR" not in argv and "ANY" not in argv
    assert "_dmarc.example.com" in argv
    with pytest.raises(ValueError):
        scanner.cmd_dns("example.com; rm -rf /", 60)


DIG_GOED = """\
example.com.		300	IN	TXT	"v=spf1 include:_spf.example.net " "-all"
example.com.		300	IN	TXT	"google-site-verification=geheim-token"
example.com.		300	IN	MX	10 mail.example.com.
example.com.		300	IN	CAA	0 issue "letsencrypt.org"
example.com.		300	IN	DS	2371 13 2 ABCDEF
_dmarc.example.com.	300	IN	TXT	"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
"""


def test_parse_dns_alles_in_orde():
    assert scanner.parse_dns(DIG_GOED, "example.com") == []


def test_parse_dns_niets_gepubliceerd_met_mail():
    uit = {b["check"]: b for b in scanner.parse_dns("example.com. 300 IN MX 10 mx.example.com.\n", "example.com")}
    assert set(uit) == {"dns-spf-ontbreekt", "dns-dmarc-ontbreekt", "dns-caa-ontbreekt", "dns-dnssec-uit"}
    assert uit["dns-spf-ontbreekt"]["ernst"] == "middel"
    assert uit["dns-caa-ontbreekt"]["ernst"] == "info"
    assert all(b["categorie"] == "dns" for b in uit.values())


def test_parse_dns_zonder_mail_is_laag():
    uit = {b["check"]: b["ernst"] for b in scanner.parse_dns("", "example.com")}
    assert uit["dns-spf-ontbreekt"] == "laag" and uit["dns-dmarc-ontbreekt"] == "laag"


@pytest.mark.parametrize("spf,ernst", [("v=spf1 +all", "hoog"), ("v=spf1 a mx all", "hoog"),
                                       ("v=spf1 mx ?all", "laag")])
def test_parse_dns_zwakke_spf(spf, ernst):
    uitvoer = DIG_GOED.replace('"v=spf1 include:_spf.example.net " "-all"', f'"{spf}"')
    uit = scanner.parse_dns(uitvoer, "example.com")
    assert [(b["check"], b["ernst"]) for b in uit] == [("dns-spf-zwak", ernst)]


def test_parse_dns_dubbele_spf_en_dmarc_none():
    uitvoer = DIG_GOED + 'example.com. 300 IN TXT "v=spf1 -all"\n'
    uitvoer = uitvoer.replace("p=reject", "p=none")
    checks = {b["check"] for b in scanner.parse_dns(uitvoer, "example.com")}
    assert checks == {"dns-spf-dubbel", "dns-dmarc-none"}


def test_parse_dns_lekt_geen_txt_inhoud():
    uit = scanner.parse_dns(DIG_GOED.replace("v=DMARC1; p=reject", "v=DMARC1; p=none"), "example.com")
    assert uit and all("geheim-token" not in json.dumps(b) for b in uit)


# --- whatweb -------------------------------------------------------------------

WHATWEB_LOG = json.dumps([{
    "target": "https://app.example.com/", "http_status": 200,
    "plugins": {
        "nginx": {"version": ["1.24.0"]},
        "PHP": {"version": ["8.1.2-1ubuntu2.14"]},
        "WordPress": {"version": ["6.4.3"]},
        "Title": {"string": ["Mijn geheime app"]},
        "Email": {"string": ["admin@example.com"]},
        "Country": {"string": ["RESERVED"]},
        "Bootstrap": {},
        "JQuery": {"version": ["<script>"]},
    },
}])


def test_cmd_whatweb_aggression_1():
    argv = scanner.cmd_whatweb("https://app.example.com", "/tmp/x.json", 120)
    assert argv[:3] == ["timeout", "120", "whatweb"]
    i = argv.index("--aggression")
    assert argv[i + 1] == "1"
    assert "--log-json=/tmp/x.json" in argv and argv[-1] == "https://app.example.com"


def test_parse_whatweb_tech_en_cpe():
    tech, software = scanner.parse_whatweb(WHATWEB_LOG)
    assert "nginx 1.24.0" in tech and "WordPress 6.4.3" in tech and "Bootstrap" in tech
    # Strings uit plugins (titel, e-mail) komen nooit mee; ongeldige versie geen CPE.
    assert not any("geheime" in t or "@" in t for t in tech)
    assert "JQuery" in tech
    cpes = {s["cpe"] for s in software}
    assert "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*" in cpes
    assert "cpe:2.3:a:wordpress:wordpress:6.4.3:*:*:*:*:*:*:*" in cpes
    assert not any("jquery" in c for c in cpes)


def test_parse_whatweb_kapot_of_leeg():
    assert scanner.parse_whatweb("") == ([], [])
    assert scanner.parse_whatweb("[\n{\"plugins\": {\"Apache\": {\"version\": [\"2.4.57\"]}}},\n") == \
        (["Apache 2.4.57"], [{"product": "Apache", "versie": "2.4.57",
                              "cpe": "cpe:2.3:a:apache:http_server:2.4.57:*:*:*:*:*:*:*",
                              "bron": "whatweb (aggression 1)"}])


# --- integratie in check_diep -------------------------------------------------


def _run(monkeypatch, host="app.example.com", via=None):
    client = SimpleNamespace(basis=f"https://{host}", via=via, _stop=lambda: False, _oplosser=None)
    r = webpentest.Run(client, host, profiel="diep")
    monkeypatch.setattr(webpentest.webscope, "controleer_host", lambda h, oplosser=None: ["10.20.30.5"])
    monkeypatch.setattr(webpentest, "_interne_vip", lambda r: False)
    return r


def test_check_diep_dns_en_whatweb(monkeypatch):
    r = _run(monkeypatch)
    monkeypatch.setattr(webpentest.config, "DIEP_TOOLS", ["dns", "whatweb"])
    gezien = []

    def voer_uit(container, argv, **kw):
        gezien.append(argv[2])
        return 0, ("example.com. 300 IN MX 10 mx.example.com.\n" if argv[2] == "dig" else "")
    monkeypatch.setattr(scanner, "voer_uit", voer_uit)
    monkeypatch.setattr(scanner, "lees_bestand", lambda c, p: WHATWEB_LOG)
    webpentest.check_diep(r)
    assert gezien == ["dig", "whatweb"]
    checks = {b["check"] for b in r.bevindingen}
    assert {"dns-spf-ontbreekt", "dns-dmarc-ontbreekt", "diep-techniek"} <= checks
    assert any(s["cpe"].startswith("cpe:2.3:a:f5:nginx") for s in r.software)


def test_check_diep_slaat_intern_domein_en_via_over(monkeypatch):
    r = _run(monkeypatch, host="vault.lan", via="10.20.30.9")
    monkeypatch.setattr(webpentest.config, "DIEP_TOOLS", ["dns", "whatweb"])
    monkeypatch.setattr(scanner, "voer_uit", lambda *a, **k: pytest.fail("mag niet draaien"))
    webpentest.check_diep(r)
    assert r.bevindingen == []
    assert len(r.notities) == 2


# --- vertalingen ---------------------------------------------------------------


def test_nieuwe_teksten_vertaald():
    for titel, advies in scanner._DNS.values():
        assert i18n.waarde(titel, "en") != titel
        assert i18n.waarde(advies, "en") != advies
    assert i18n.reden("example.com: het domein ontvangt mail (MX)", "en") == "example.com: the domain receives mail (MX)"
    assert i18n.waarde("Diep: dns overgeslagen (geen publieke DNS-naam).", "en").startswith("Deep:")


def test_locales_zelfde_sleutels():
    from pathlib import Path
    en = json.loads(Path("web/locales/en.json").read_text(encoding="utf-8"))
    nl = json.loads(Path("web/locales/nl.json").read_text(encoding="utf-8"))
    assert set(en) == set(nl)
