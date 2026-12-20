# =============================================================================
# tests/test_infra_verkeer.py  -  Infra-module Verkeer (Wireshark) + wireshark/pentest.lua
# =============================================================================
# WAT:   - plugin, catalogus en vertalingen lopen gelijk (zelfde check-id's);
#        - scope (allowlist, privé, nooit-aanraken), interface en capture-filter;
#        - commando's (argv, begrenzingen), parsers en samenvatting (hosts buiten scope
#          zonder IP, ernst van de plugin);
#        - de run met een nep-container: vangst altijd gewist, STOP, container weg;
#        - echt: tshark + de plugin op tests/data/verkeer.pcap (enkel als tshark er is).
# =============================================================================
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from backend import infra_verkeer as v
from backend import infrakern as k
from backend import scanner
from backend.config import config

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "wireshark" / "pentest.lua"
PCAP = ROOT / "tests" / "data" / "verkeer.pcap"
# Regels zonder voorbeeldpakket in de testvangst (scapy maakt ze niet makkelijk na).
ZONDER_VOORBEELD = {"rsh-rlogin", "ntlmv1", "kerberos-rc4", "cdp-lldp", "db-zonder-tls",
                    "rdp-standaard-beveiliging", "ntlm-anoniem"}


@pytest.fixture(autouse=True)
def _scope(monkeypatch):
    monkeypatch.setattr(config, "VERKEER_ALLOWLIST", ["10.20.30.0/24"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.20.30.99/32"])
    monkeypatch.setattr(config, "VERKEER_INTERFACE", "any")


def _lua_ids() -> list[str]:
    return re.findall(r'\{ id = "([a-z0-9-]+)"', PLUGIN.read_text(encoding="utf-8"))


# --- plugin, catalogus, vertalingen ------------------------------------------
def test_plugin_en_catalogus_hebben_dezelfde_checks():
    ids = _lua_ids()
    assert len(ids) == len(set(ids)), "dubbele id in pentest.lua"
    assert set(ids) == set(v.CATALOGUS)


def test_ernst_in_plugin_gelijk_aan_catalogus():
    tekst = PLUGIN.read_text(encoding="utf-8")
    for cid, ernst in re.findall(r'\{ id = "([a-z0-9-]+)", ernst = "([a-z]+)"', tekst):
        assert v.CATALOGUS[cid]["e"] == ernst, cid


def test_catalogus_vertaald():
    for taal in ("en", "nl"):
        d = json.loads((ROOT / "web" / "locales" / f"{taal}.json").read_text(encoding="utf-8"))
        for cid, c in v.CATALOGUS.items():
            assert "w." + c["t"] in d, (taal, cid)
            assert "w." + c["a"] in d, (taal, cid)
        m = v.MODULE
        for tekst in (m.naam, m.beschrijving, m.licht_uitleg, m.zwaar_uitleg,
                      *[x for veld in m.velden for x in (veld.label, veld.hulp)]):
            assert "w." + tekst in d, (taal, tekst)


def test_plugin_zet_nooit_inhoud_in_een_veld():
    """De plugin mag enkel vaste tekst teruggeven, nooit de waarde van een
    wachtwoord-, community- of cookieveld (vangnet op de broncode)."""
    tekst = PLUGIN.read_text(encoding="utf-8")
    geheim = r"(http\.authorization|ldap\.simple|pgsql\.password|snmp\.community|http\.set_cookie|urlencoded-form)"
    for regel in tekst.splitlines():
        if re.search(r"return\b[^\n]*(eerste|alle)\(\"" + geheim, regel):
            pytest.fail(f"mogelijke inhoud in een return-waarde: {regel.strip()}")


def test_module_geregistreerd_en_lichte_scan():
    from backend import lichtescans
    assert k.module("verkeer") is v.MODULE
    assert "infra_verkeer" in k.INFRA_MODULES
    assert lichtescans.normaliseer_soort("wireshark") == "verkeer"


# --- scope en invoer ---------------------------------------------------------
def test_valideer_ok():
    schoon, ips = v.valideer({"hosts": "10.20.30.10, 10.20.30.11 10.20.30.10", "interface": ""})
    assert schoon == {"hosts": ["10.20.30.10", "10.20.30.11"], "interface": "any"}
    assert ips == ["10.20.30.10", "10.20.30.11"]


@pytest.mark.parametrize("hosts", ["8.8.8.8", "10.20.30.99", "10.20.30.99", "fileserver", "127.0.0.1", ""])
def test_valideer_weigert_buiten_scope(hosts):
    with pytest.raises((k.ScopeFout, k.InfraError)):
        v.valideer({"hosts": hosts})


def test_valideer_lege_allowlist_weigert_alles(monkeypatch):
    monkeypatch.setattr(config, "VERKEER_ALLOWLIST", [])
    with pytest.raises(k.ScopeFout):
        v.valideer({"hosts": "10.20.30.10"})


@pytest.mark.parametrize("iface", ["eth0 or host 1.2.3.4", "-w/etc/x", "a" * 40, "eth0;id"])
def test_valideer_interface(iface):
    with pytest.raises(k.InfraError):
        v.valideer({"hosts": "10.20.30.10", "interface": iface})


def test_capture_filter():
    assert v.capture_filter(["10.20.30.10", "10.20.30.11"], False) == "host 10.20.30.10 or host 10.20.30.11"
    z = v.capture_filter(["10.20.30.10"], True)
    assert z.startswith("(host 10.20.30.10) or arp") and "udp port 67" in z and "icmp6" in z
    with pytest.raises(ValueError):
        v.capture_filter(["10.20.30.10 or net 0.0.0.0/0"], False)


# --- commando's ---------------------------------------------------------------
def test_cmd_vang_begrensd(monkeypatch):
    monkeypatch.setattr(config, "VERKEER_MAX_MB", 50)
    a = v.cmd_vang("eth1", "host 10.20.30.10", "/tmp/x.pcapng", 60)
    assert a[:3] == ["timeout", "90", "dumpcap"]
    assert a[a.index("-i") + 1] == "eth1" and a[a.index("-f") + 1] == "host 10.20.30.10"
    assert "duration:60" in a and "filesize:51200" in a and "-c" in a and "-s" in a
    assert a[-2:] == ["-w", "/tmp/x.pcapng"]


def test_cmd_tshark_zonder_dns_en_met_plugin():
    a = v.cmd_plugin("/tmp/x.pcapng")
    assert a[2] == "tshark" and "-n" in a and f"lua_script:{v.PLUGIN}" in a
    assert a[a.index("-Y") + 1] == "pentest"
    assert "-n" in v.cmd_protocollen("/tmp/x.pcapng")


# --- parsers -------------------------------------------------------------------
def test_parse_plugin_meerdere_per_pakket():
    uit = v.parse_plugin(
        "tls-oud-protocol|tls-zwakke-cipher\tmiddel|middel\t10.20.30.10|10.20.30.10\t443|443\t"
        "Server Hello: TLS 1.0|TLS_RSA_WITH_RC4_128_SHA (0x0005)\n"
        "llmnr\tmiddel\t10.20.30.50\t5355\tLLMNR-vraag\n"
        "kapot\n")
    assert [t["check"] for t in uit] == ["tls-oud-protocol", "tls-zwakke-cipher", "llmnr"]
    assert uit[1]["detail"].startswith("TLS_RSA_WITH_RC4") and uit[2]["poort"] == 5355


PHS = """
===================================================================
Protocol Hierarchy Statistics
Filter:

eth                                      frames:33 bytes:2475
  ip                                     frames:29 bytes:2161
    tcp                                  frames:20 bytes:1600
      telnet                             frames:1 bytes:67
===================================================================
"""


def test_parse_protocollen():
    rijen = v.parse_protocollen(PHS)
    assert rijen[0] == ["eth", "33", "2475"]
    assert rijen[3] == ["› › › telnet", "1", "67"]


def _run(profiel="licht", stop=lambda: False):
    net = k.Net(config.VERKEER_ALLOWLIST, stop=stop)
    return k.Run(v.MODULE, net, {"hosts": ["10.20.30.10"], "interface": "any"}, profiel)


def test_verwerk_vat_samen_en_verbergt_hosts_buiten_scope():
    r = _run()
    treffers = (
        [{"check": "telnet-klaretekst", "ernst": "hoog", "host": "10.20.30.10", "poort": 23, "detail": "Telnet-verkeer"}] * 3
        # Voorbeeldadres uit 10.0.0.0/16 (20-12): 10.0.1.x faalde de lekscan van de publicatie.
        + [{"check": "dhcp-meerdere-servers", "ernst": "hoog", "host": "10.0.250.1", "poort": 0, "detail": "naast x"}]
        + [{"check": "snmp-v1v2c", "ernst": "hoog", "host": "10.20.30.10", "poort": 161, "detail": "standaardcommunity in gebruik"}]
        + [{"check": "ipv6-ra-meerdere", "ernst": "middel", "host": "fe80::99", "poort": 0, "detail": "naast fe80::10"}]
        + [{"check": "nieuw-in-plugin", "ernst": "laag", "host": "10.20.30.10", "poort": 1, "detail": ""}])
    v.verwerk(r, treffers)
    per = {b["check"]: b for b in r.bevindingen}
    assert per["telnet-klaretekst"]["host"] == "10.20.30.10"
    assert per["telnet-klaretekst"]["detail"] == "poort 23: Telnet-verkeer (3 pakketten)"
    assert per["dhcp-meerdere-servers"]["host"] == ""
    assert "10.0." not in json.dumps(per["dhcp-meerdere-servers"])
    assert "host buiten scope" in per["dhcp-meerdere-servers"]["detail"]
    assert per["snmp-v1v2c"]["ernst"] == "hoog"          # plugin verhoogt (standaardcommunity)
    assert per["ipv6-ra-meerdere"]["host"] == "fe80::99"  # link-local blijft zichtbaar
    assert "nieuw-in-plugin" in r.notities[0]


def test_verwerk_detail_is_vertaalbaar():
    from backend import i18n
    r = _run()
    v.verwerk(r, [{"check": "llmnr", "ernst": "middel", "host": "10.20.30.50", "poort": 5355, "detail": "LLMNR-vraag"}])
    assert i18n.reden(r.bevindingen[0]["detail"], "en") == "port 5355: LLMNR query (1 packets)"


# --- de run met een nep-container --------------------------------------------
class _NepContainer:
    def __init__(self):
        self.gewist = []

    def exec_run(self, cmd, **kw):
        if cmd[:2] == ["rm", "-f"]:
            self.gewist.append(cmd[2])


class _NepDocker:
    def __init__(self, c):
        self.containers = self
        self.c = c

    def get(self, naam):
        return self.c


@pytest.fixture
def nep(monkeypatch):
    c = _NepContainer()
    monkeypatch.setattr(scanner, "_docker", lambda: _NepDocker(c))
    monkeypatch.setattr(scanner, "container_status", lambda naam: "running")
    calls = []

    def voer_uit(container, argv, *, doel, stop=lambda: False, run_id=None):
        calls.append(argv)
        if argv[2] == "dumpcap":
            return 0, ""
        if "-z" in argv:
            return 0, PHS
        return 0, "telnet-klaretekst\thoog\t10.20.30.10\t23\tTelnet-verkeer\n"
    monkeypatch.setattr(scanner, "voer_uit", voer_uit)
    return c, calls


def test_checks_happy_path(nep):
    c, calls = nep
    r = _run()
    v.checks(r)
    assert [a[2] for a in calls] == ["dumpcap", "tshark", "tshark"]
    vang = calls[0]
    assert vang[vang.index("-f") + 1] == "host 10.20.30.10"
    assert c.gewist == [vang[-1]]                       # vangst gewist
    assert r.bevindingen[0]["check"] == "telnet-klaretekst"
    assert r.waarnemingen["tabel"]["rijen"][0][0] == "eth"
    assert "60 s geluisterd" in r.notities[0]


def test_checks_zwaar_langer_en_segment(nep, monkeypatch):
    _, calls = nep
    monkeypatch.setattr(config, "VERKEER_DUUR_ZWAAR_SEC", 600)
    v.checks(_run("zwaar"))
    assert "duration:600" in calls[0] and "arp" in calls[0][calls[0].index("-f") + 1]


def test_checks_stop_wist_vangst(nep, monkeypatch):
    c, _ = nep

    def gestopt(*a, **kw):
        raise scanner.ScannerGestopt("STOP")
    monkeypatch.setattr(scanner, "voer_uit", gestopt)
    with pytest.raises(k.Gestopt):
        v.checks(_run())
    assert len(c.gewist) == 1


def test_checks_container_weg(nep, monkeypatch):
    monkeypatch.setattr(scanner, "container_status", lambda naam: "ontbreekt")
    with pytest.raises(k.Mislukt):
        v.checks(_run())


def test_checks_dumpcap_fout(nep, monkeypatch):
    c, _ = nep
    monkeypatch.setattr(scanner, "voer_uit", lambda *a, **kw: (1, ""))
    with pytest.raises(k.Mislukt):
        v.checks(_run())
    assert len(c.gewist) == 1


def test_checks_scope_opnieuw(nep, monkeypatch):
    r = _run()
    monkeypatch.setattr(config, "VERKEER_ALLOWLIST", ["10.0.0.0/24"])
    with pytest.raises(k.ScopeFout):
        v.checks(r)


def test_checks_al_gestopt(nep):
    with pytest.raises(k.Gestopt):
        v.checks(_run(stop=lambda: True))


# --- echt: tshark + plugin op de testvangst ----------------------------------
def _tshark_cmd(tmp_path) -> tuple[list[str], Path, Path]:
    """tshark laadt geen Lua als root: dan via setpriv als 'nobody' (kopieën in een map
    die 'nobody' kan lezen; pytests tmp_path ligt onder een 0700-map van root)."""
    if os.geteuid() == 0:
        tmp_path = Path(tempfile.mkdtemp(prefix="verkeer-"))
    lua, pcap = tmp_path / "pentest.lua", tmp_path / "verkeer.pcap"
    shutil.copy(PLUGIN, lua)
    shutil.copy(PCAP, pcap)
    os.chmod(tmp_path, 0o755)
    for f in (lua, pcap):
        os.chmod(f, 0o644)
    voor: list[str] = []
    if os.geteuid() == 0:
        if not shutil.which("setpriv"):
            pytest.skip("root zonder setpriv: tshark laadt dan geen Lua")
        voor = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "env", f"HOME={tmp_path}"]
    return voor, lua, pcap


@pytest.mark.skipif(not shutil.which("tshark"), reason="tshark niet geïnstalleerd")
def test_plugin_echt_op_testvangst(tmp_path):
    voor, lua, pcap = _tshark_cmd(tmp_path)
    tmp_path = lua.parent
    argv = v.cmd_plugin(str(pcap))[2:]
    argv[argv.index(f"lua_script:{v.PLUGIN}")] = f"lua_script:{lua}"
    uit = subprocess.run(voor + argv, capture_output=True, text=True, timeout=120, cwd=tmp_path)
    assert uit.returncode == 0, uit.stderr
    treffers = v.parse_plugin(uit.stdout)
    gezien = {t["check"] for t in treffers}
    assert gezien == set(v.CATALOGUS) - ZONDER_VOORBEELD
    # Nooit de demo-wachtwoorden of de base64 van de Basic-login in de uitvoer.
    assert "ZGVtbzpkZW1v" not in uit.stdout and "password=demo" not in uit.stdout
    assert "demo" not in uit.stdout.lower()     # geen wachtwoord, community of gebruikersnaam
    assert "geheim" not in uit.stdout           # SNMP SET-community
    r = _run()
    v.verwerk(r, treffers)
    assert {b["check"] for b in r.bevindingen} == gezien
    assert all(b["host"] in ("", "10.20.30.10", "10.20.30.11", "10.20.30.50") or b["host"].startswith("fe80")
               for b in r.bevindingen)


@pytest.mark.skipif(not shutil.which("tshark"), reason="tshark niet geïnstalleerd")
def test_plugin_regellijst(tmp_path):
    voor, lua, pcap = _tshark_cmd(tmp_path)
    tmp_path = lua.parent
    uit = subprocess.run(voor + ["tshark", "-X", f"lua_script:{lua}", "-X", "lua_script1:--regels", "-r", str(pcap),
                                 "-c", "1", "-q"], capture_output=True, text=True, timeout=60, cwd=tmp_path)
    regels = [r.split("\t")[0] for r in uit.stdout.splitlines() if "\t" in r]
    assert regels == _lua_ids()
