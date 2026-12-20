# =============================================================================
# tests/test_ssl_cert_randen.py  -  Grenzen van de ssl-cert-regels (backlog L6)
# =============================================================================
# WAT:   (1) vervaldatum met tijd en tijdzone: verloopt vandaag om 00:00 = verlopen
#            (bugfix: telde vroeger de hele dag nog als geldig), 'Z' en '+02:00'
#            worden omgerekend, zonder tijd telt het einde van de dag;
#        (2) sleutel: RSA/DSA < 2048 en EC < 224 zijn zwak (bugfix: DSA 1024 en
#            EC 192 bleven stil), EC 256 en ed25519 niet;
#        (3) zelfondertekend: onderwerp met extra velden ≠ uitgever geeft niets;
#            'Subject Alternative Name' wordt niet als onderwerp gelezen;
#        (4) echte nmap-uitvoer zoals in de XML (met 'Subject Alternative Name').
# WAAROM: een certificaat dat vandaag verliep, of een zwakke DSA-sleutel, hoort
#        in het rapport. Een vals 'zelfondertekend' leert de klant het te negeren.
# =============================================================================
from datetime import date, datetime, timezone

import pytest

from backend import findings


def _titels(out, nu):
    return [t for t, _, _ in findings._hardening_regels("ssl-cert", out, nu)]


VERLOPEN = "TLS: certificaat verlopen"


@pytest.mark.parametrize("einde, nu, verlopen", [
    # verloopt vandaag om middernacht (UTC), nu is het 10:00 UTC
    ("2026-11-30T00:00:00", datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc), True),
    # verloopt vandaag om 23:00, het is pas 10:00
    ("2026-11-30T23:00:00", datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc), False),
    # exact op het tijdstip = verlopen
    ("2026-11-30T10:00:00", datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc), True),
    # met 'Z' en zonder seconden
    ("2026-11-30T09:59Z", datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc), True),
    # +02:00: 11:00 lokaal = 09:00 UTC, dus verlopen om 10:00 UTC
    ("2026-11-30T11:00:00+02:00", datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc), True),
    ("2026-11-30T13:00:00+0200", datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc), False),
    # zonder tijd: einde van die dag
    ("2026-11-30", datetime(2026, 11, 30, 23, 0, tzinfo=timezone.utc), False),
    ("2026-11-29", datetime(2026, 11, 30, 0, 1, tzinfo=timezone.utc), True),
    # naïeve datetime = UTC; enkel een datum = dagvergelijking (bestaand gedrag)
    ("2026-11-30T00:00:00", datetime(2026, 11, 30, 0, 0, 1), True),
    ("2026-11-30T00:00:00", date(2026, 11, 30), False),
    ("2026-11-29T23:59:59", date(2026, 11, 30), True),
    # onmogelijk tijdstip: stil
    ("2026-11-30T25:00:00", datetime(2026, 12, 30, tzinfo=timezone.utc), False),
])
def test_vervaldatum(einde, nu, verlopen):
    assert (VERLOPEN in _titels(f"Not valid after:  {einde}", nu)) is verlopen


def test_standaard_is_nu():
    assert _titels("Not valid after:  2000-01-01T00:00:00", None) == [VERLOPEN]
    assert _titels("Not valid after:  2999-01-01T00:00:00", None) == []


@pytest.mark.parametrize("soort, bits, zwak", [
    ("rsa", 1024, True), ("rsa", 2048, False), ("dsa", 1024, True), ("dsa", 2048, False),
    ("ec", 192, True), ("ec", 224, False), ("ec", 256, False), ("ed25519", 256, False),
    ("RSA", 512, True)])
def test_sleutel(soort, bits, zwak):
    out = f"Public Key type: {soort}\nPublic Key bits: {bits}"
    t = _titels(out, date(2026, 11, 30))
    assert (f"TLS: zwakke sleutel ({bits} bit)" in t) is zwak


def test_zwakke_dsa_uitleg_noemt_het_type():
    (_, _, waarom), = findings._hardening_regels(
        "ssl-cert", "Public Key type: dsa\nPublic Key bits: 1024", date(2026, 11, 30))
    assert "DSA-sleutel" in waarom and "2048" in waarom


ECHT = """Subject: commonName=pve.lan/organizationName=Homelab/countryName=BE
Subject Alternative Name: DNS:pve.lan, IP Address:10.0.250.10
Issuer: commonName=pve.lan/organizationName=Homelab/countryName=BE
Public Key type: rsa
Public Key bits: 2048
Signature Algorithm: sha256WithRSAEncryption
Not valid before: 2025-11-30T08:00:00
Not valid after:  2027-11-30T08:00:00
MD5:   0123 4567 89ab cdef 0123 4567 89ab cdef
SHA-1: 0123 4567 89ab cdef 0123 4567 89ab cdef 0123 4567"""


def test_echte_uitvoer_zelfondertekend():
    assert _titels(ECHT, date(2026, 11, 30)) == ["TLS: zelfondertekend certificaat"]


def test_onderwerp_met_extra_velden_is_niet_zelfondertekend():
    out = ECHT.replace("Issuer: commonName=pve.lan/organizationName=Homelab/countryName=BE",
                       "Issuer: commonName=pve.lan/organizationName=Homelab")
    assert _titels(out, date(2026, 11, 30)) == []
    # Enkel een SAN-regel, geen 'Subject:' -> geen vergelijking.
    out = "Subject Alternative Name: DNS:x\nIssuer: commonName=x"
    assert _titels(out, date(2026, 11, 30)) == []


def test_via_de_parser():
    xml = ('<?xml version="1.0"?><nmaprun><host><status state="up"/>'
           '<address addr="10.0.250.168" addrtype="ipv4"/><ports>'
           '<port protocol="tcp" portid="8006"><state state="open"/><service name="https"/>'
           '<script id="ssl-cert" output="Subject: commonName=a&#xa;Issuer: commonName=CA&#xa;'
           'Public Key type: dsa&#xa;Public Key bits: 1024&#xa;'
           'Not valid after:  2001-01-01T00:00:00Z"/></port></ports></host></nmaprun>')
    titels = sorted(f.title for f in findings.parse_findings(xml, {"id": "EXP-recon-tls"}))
    assert titels == ["TLS: certificaat verlopen", "TLS: zwakke sleutel (1024 bit)"]
