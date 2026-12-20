"""Demodata en waarde-vertalingen.

WAT:   (1) db/seed_demo.sql bevat enkel demo-adressen (10.20.30.0/24) en hostnamen onder
       .demo.example, en heeft zijn veiligheidsgrendels; (2) i18n.waarde() vertaalt
       DB-waarden voor de weergave en valt terug op de waarde zelf; (3) js_teksten()
       levert de app.js-teksten in de gekozen taal.
WAAROM: screenshots en de demo-GIF komen uit deze seed; een echt IP of een echte
       hostnaam mag er nooit in sluipen. En de DB-waarden blijven Nederlands, dus de
       vertaling moet op weergaveniveau kloppen.
"""
import ipaddress
import re
from pathlib import Path

from backend import i18n

SEED = (Path(__file__).resolve().parent.parent / "db" / "seed_demo.sql").read_text(encoding="utf-8")


def test_seed_enkel_demo_adressen_en_hostnamen():
    demo = ipaddress.ip_network("10.20.30.0/24")
    ips = re.findall(r"'(\d+\.\d+\.\d+\.\d+)'", SEED)
    assert ips and all(ipaddress.ip_address(ip) in demo for ip in ips)
    hosts = re.findall(r"'([a-z0-9.-]+\.[a-z]{2,})'", SEED)
    namen = [h for h in hosts if not re.match(r"^\d", h) and "." in h and "@" not in h]
    assert all(h.endswith((".demo.example", "example.com")) for h in namen if not h.startswith("EXP"))


def test_seed_heeft_grendels():
    assert "\\set ON_ERROR_STOP on" in SEED
    assert "NOT (ip << inet '10.20.30.0/24')" in SEED
    assert "demodata is al geladen" in SEED


def test_waarde_vertaling_en_terugval():
    assert i18n.waarde("KRITIEK", "en") == "CRITICAL"
    assert i18n.waarde("KRITIEK", "nl") == "KRITIEK"
    assert i18n.waarde("Te verifiëren", "en") == "To verify"
    assert i18n.waarde("iets onbekends", "en") == "iets onbekends"
    assert i18n.waarde(None, "en") is None and i18n.waarde("", "en") == ""


def test_js_teksten_per_taal():
    en, nl = i18n.js_teksten("en"), i18n.js_teksten("nl")
    assert en["alle_ernst"] == "all severities" and nl["alle_ernst"] == "alle ernst"
    assert set(en) == set(nl) and not any(k.startswith("js.") for k in en)
