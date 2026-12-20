# =============================================================================
# tests/test_infra_segmentatie.py  -  Infra-kern + module netwerksegmentatie (13-12)
# =============================================================================
# WAT:   (1) kern: scope (allowlist leeg = alles weg, enkel privé, AI-box hard),
#            netwerklaag met vangnetten, TLS-beoordeling, geheimen (600 + laatste 4),
#            oordeel A-F;
#        (2) segmentatie: invoer (zones/beleid), beleid (meest specifieke regel wint),
#            een run met een NAGEBOOTST netwerk (geen echt verkeer), extern meetpunt
#            (enkel hosts/poorten uit het plan) en het meetpuntscript;
#        (3) met test-DB: doelen, start() met alle poorten, opslag, rapport, routes.
# WAAROM: de kern draagt de veiligheidsregels van zes modules; die mogen nooit stil
#        wegvallen.
# =============================================================================
import importlib.util
import json
import os
import socket
import ssl
import stat
import threading
from pathlib import Path

import httpx
import pytest

from backend import infra_segmentatie as seg
from backend import infrakern as k
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
GEHEIM = "Sup3rGeheimToken!abcd"

ZONES = ("beheer 10.0.10.0/24 10.0.10.1\n"
         "iot 10.0.30.0/24 10.0.30.1, 10.0.30.20  # camera's\n"
         "dmz 10.0.40.0/24 10.0.40.10\n")
BELEID = "beheer -> * : alles\niot -> beheer : geen\n* -> dmz : 80,443\nbeheer -> iot : 22\n"


@pytest.fixture(autouse=True)
def _cfg(monkeypatch, tmp_path):
    # De AI-server komt uit OLLAMA_URL (geen vast adres in de code): expliciet zetten.
    monkeypatch.setattr(config, "OLLAMA_URL", "http://10.0.10.151:11434")
    monkeypatch.setattr(config, "SEGMENT_ALLOWLIST", ["10.0.0.0/16"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.0.40.254"])
    monkeypatch.setattr(config, "INFRA_PAUZE_MS", 0)
    monkeypatch.setattr(config, "INFRA_TIMEOUT", 3)
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    # Geen hard AI-box-IP meer in de code (publieke release): de nooit-lijst komt uit OLLAMA_URL.
    monkeypatch.setattr(config, "OLLAMA_URL", "http://10.0.10.151:11434")


class NepNet(k.Net):
    """Net met een tabel van open poorten i.p.v. echte sockets. De scope-poort blijft echt."""

    def __init__(self, open_=(), http=None, tls=None, **kw):
        super().__init__(config.SEGMENT_ALLOWLIST, **kw)
        self.open = set(open_)
        self.http_tabel = http or {}
        self.tls_tabel = tls or {}
        self.gevraagd = []

    def _socket(self, host, poort, timeout):
        self.gevraagd.append((host, poort))
        if (host, poort) not in self.open:
            raise ConnectionRefusedError()
        a, b = socket.socketpair()
        b.close()
        return a

    def _http(self, methode, url, headers, content):
        if url in self.http_tabel:
            return self.http_tabel[url]
        raise httpx.ConnectError("dicht")

    def _tls(self, host, poort, timeout, sni):
        if (host, poort) in self.tls_tabel:
            return self.tls_tabel[(host, poort)]
        raise ConnectionRefusedError()


# --- 1. kern -----------------------------------------------------------------
def test_scope():
    al = ["10.0.0.0/16"]
    assert k.controleer_ip("10.0.30.1", al) == "10.0.30.1"
    for slecht, fout in [("8.8.8.8", "privé"), ("10.20.30.1", "allowlist"), ("host.lan", "IP"),
                         ("127.0.0.1", "geen geldig"), ("10.0.10.151", "nooit-aanraken"),
                         ("10.0.40.254", "nooit-aanraken"), ("::ffff:10.0.10.151", "nooit-aanraken")]:
        with pytest.raises(k.ScopeFout, match=fout):
            k.controleer_ip(slecht, al)
    with pytest.raises(k.ScopeFout, match="allowlist"):
        k.controleer_ip("10.0.30.1", [])
    assert k.ip_lijst("10.0.1.1, 10.0.1.2 10.0.1.1", al) == ["10.0.1.1", "10.0.1.2"]
    with pytest.raises(k.ScopeFout, match="hooguit"):
        k.ip_lijst([f"10.0.1.{i}" for i in range(1, 6)], al, maximum=4)
    assert k.poortlijst("22, 443 22") == [22, 443]
    for slecht in ("0", "70000", "ssh"):
        with pytest.raises(k.InfraError):
            k.poortlijst(slecht)
    with pytest.raises(k.InfraError, match="hooguit"):
        k.poortlijst(" ".join(str(p) for p in range(1, 70)))


def test_module_onbekend():
    with pytest.raises(k.InfraError, match="onbekende module"):
        k.module("bestaat-niet")
    assert k.module("segmentatie") is seg.MODULE


def test_net_vangnetten(monkeypatch):
    stop = {"aan": False}
    net = NepNet(open_={("10.0.30.1", 22)}, stop=lambda: stop["aan"], max_verbindingen=4)
    assert net.tcp_open("10.0.30.1", 22) and not net.tcp_open("10.0.30.1", 23)
    with pytest.raises(k.ScopeFout):
        net.tcp_open("10.20.30.11", 22)
    assert net.banner("10.0.30.1", 23) is None
    assert net.banner("10.0.30.1", 22) == b""
    stop["aan"] = True
    with pytest.raises(k.Gestopt, match="STOP"):
        net.tcp_open("10.0.30.1", 22)
    stop["aan"] = False
    with pytest.raises(k.Gestopt, match="limiet"):
        net.tcp_open("10.0.30.1", 22)
    monkeypatch.setattr(config, "INFRA_PAUZE_MS", 20)
    geslapen = []
    n2 = NepNet(slaap=geslapen.append)
    n2.tcp_open("10.0.30.1", 1)
    n2.tcp_open("10.0.30.1", 2)
    assert geslapen == [0.02]
    with pytest.raises(AssertionError):
        n2.http("10.0.30.1", 80, "/", methode="DELETE")
    assert n2.http("10.0.30.1", 80, "/") is None
    assert n2.tls("10.0.30.1", 443) == {"fout": "ConnectionRefusedError"}


def test_antwoord():
    a = k.Antwoord(200, {"Content-Type": "application/json"}, b'{"a": 1}')
    assert a.json() == {"a": 1} and a.header("content-type") == "application/json" and a.header("x") == ""
    assert k.Antwoord(200, {}, b"<html>").json() is None


def _cert(tmp_path, dagen=200, naam="host.lan"):
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    sl = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, naam)])
    nu = datetime.now(timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(sl.public_key()).serial_number(3)
         .not_valid_before(nu - timedelta(days=1)).not_valid_after(nu + timedelta(days=dagen))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(naam)]), critical=False)
         .sign(sl, hashes.SHA256()))
    cp, kp = tmp_path / "c.pem", tmp_path / "k.pem"
    cp.write_bytes(c.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(sl.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cp, kp)
    return ctx


class Server:
    def __init__(self, handler):
        self.s = socket.socket()
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(8)
        self.s.settimeout(0.2)
        self.poort = self.s.getsockname()[1]
        self._stop = threading.Event()
        self.handler = handler
        self.t = threading.Thread(target=self._loop, daemon=True)
        self.t.start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                c, _ = self.s.accept()
            except OSError:
                continue
            try:
                c.settimeout(3)
                self.handler(c)
            except (OSError, ssl.SSLError):
                pass
            finally:
                c.close()

    def sluit(self):
        self._stop.set()
        self.t.join(2)
        self.s.close()


def test_echte_transport_tls_http_socket(tmp_path):
    """De echte _tls/_http/_socket van de kern tegen lokale servers (scope overgeslagen:
    enkel de transportlaag)."""
    ctx = _cert(tmp_path)

    def tls_h(c):
        with ctx.wrap_socket(c, server_side=True) as t:
            t.recv(1)
    srv = Server(tls_h)

    def http_h(c):
        c.recv(64)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n" + b"a" * 100000)
    srv2 = Server(http_h)
    try:
        net = k.Net([])
        t = net._tls("127.0.0.1", srv.poort, 3, "host.lan")
        assert t["protocol"] in ("TLSv1.2", "TLSv1.3") and t["zelfondertekend"] and t["namen"] == ["host.lan"]
        assert t["handtekening"] == "sha256" and t["sleutel_bits"] == 256
        a = net._http("GET", f"http://127.0.0.1:{srv2.poort}/", {}, None)
        assert a.status == 200 and len(a.body) == k._MAX_BODY
        net._socket("127.0.0.1", srv2.poort, 2).close()
    finally:
        srv.sluit()
        srv2.sluit()


def test_beoordeel_tls_en_naam():
    r = k.Run(seg.MODULE, NepNet(), {}, "licht")
    r.mod = k.Module("x", "x", "", lambda: [], [], {**k.TLS_CATALOGUS}, lambda r: ({}, []), lambda r: None)
    k.beoordeel_tls(r, "h", {"protocol": "TLSv1", "cipher": "RC4-MD5", "dagen_geldig": -2, "zelfondertekend": True,
                             "sleutel_bits": 1024, "handtekening": "sha1", "namen": ["a.lan"]}, "443", "b.lan")
    k.beoordeel_tls(r, "h2", {"protocol": "TLSv1.3", "cipher": "x", "dagen_geldig": 3, "namen": ["*.lan"]},
                    "443", "b.lan")
    k.beoordeel_tls(r, "h3", {"fout": "Timeout"}, "443")
    c = {b["check"] for b in r.bevindingen}
    assert c == {"tls-oud-protocol", "tls-zwakke-cipher", "tls-cert-verlopen", "tls-zelfondertekend",
                 "tls-zwakke-sleutel", "tls-zwakke-handtekening", "tls-naam-klopt-niet", "tls-cert-bijna-verlopen"}
    assert r.notities and k.naam_past("b.lan", ["*.lan"]) and not k.naam_past("a.b.lan", ["*.lan"])


def test_vind_redigeert_geheim():
    r = k.Run(seg.MODULE, NepNet(), {}, "licht", geheim=GEHEIM)
    r.vind("beleid-alles", "", f"x{GEHEIM}", f"detail {GEHEIM}")
    r.vind("beleid-alles", "", f"x{GEHEIM}", "dubbel")   # ontdubbeld (zelfde onderwerp na redactie)
    assert GEHEIM not in json.dumps(r.bevindingen)
    r.software_toevoegen("p", "1", None, "b")
    r.software_toevoegen("p", "1", None, "b")
    assert len(r.software) == 1


def test_oordeel_en_resultaat():
    o = k.oordeel
    assert [o(x)["cijfer"] for x in ([], [{"ernst": "middel"}], [{"ernst": "middel"}] * 4,
                                     [{"ernst": "hoog"}], [{"ernst": "kritiek"}])] == list("ABCDF")


def test_geheimen(tmp_path):
    k.zet_geheim(3, GEHEIM)
    pad = tmp_path / "infra" / "geheimen" / "doel-3"
    assert stat.S_IMODE(pad.stat().st_mode) == 0o600 and stat.S_IMODE(pad.parent.stat().st_mode) == 0o700
    assert k.lees_geheim(3) == GEHEIM and k.geheim_hint(3) == "••••abcd"
    k.zet_geheim(3, "kort")
    assert k.geheim_hint(3) == "•••• (kort)"
    k.wis_geheim(3)
    k.wis_geheim(3)
    assert k.lees_geheim(3) is None and k.geheim_hint(3) == ""
    for slecht in ("", "a\nb", "x" * 4097, "a\0"):
        with pytest.raises(k.InfraError):
            k.zet_geheim(3, slecht)


def test_killswitch(monkeypatch):
    from backend import webpentest
    monkeypatch.setattr(webpentest, "_killswitch", lambda: True)
    assert k._killswitch() is True


# --- 2. segmentatie ----------------------------------------------------------
def _schoon(**kw):
    ruw = {"zones": ZONES, "beleid": BELEID, "eigen_zone": "iot", "poorten": ""}
    ruw.update(kw)
    return seg.valideer(ruw)[0]


def test_valideer_en_fouten():
    s, ips = seg.valideer({"zones": ZONES, "beleid": BELEID, "eigen_zone": "IOT", "poorten": "22 443"})
    assert [z["naam"] for z in s["zones"]] == ["beheer", "iot", "dmz"] and s["poorten"] == [22, 443]
    assert ips == ["10.0.10.1", "10.0.30.1", "10.0.30.20", "10.0.40.10"]
    assert s["beleid"][2] == {"van": "*", "naar": "dmz", "poorten": [80, 443]}
    assert _schoon()["poorten"] == seg.LICHT_POORTEN
    for zones, fout in [("a 10.0.1.0/24", "verwacht"), ("A! 10.0.1.0/24 10.0.1.1", "zonenaam"),
                        ("a x 10.0.1.1\nb 10.0.2.0/24 10.0.2.1", "CIDR"),
                        ("a 8.8.8.0/24 8.8.8.8\nb 10.0.2.0/24 10.0.2.1", "privé-net"),
                        ("a 10.0.1.0/24 10.0.2.1\nb 10.0.2.0/24 10.0.2.1", "ligt niet"),
                        ("a 10.0.1.0/24 10.0.1.1\na 10.0.2.0/24 10.0.2.1", "dubbel"),
                        ("a 10.0.1.0/24 10.0.1.1", "minstens twee"),
                        ("\n".join(f"z{i} 10.0.{i}.0/24 10.0.{i}.1" for i in range(1, 18)), "hooguit 16")]:
        with pytest.raises(k.InfraError, match=fout):
            seg.valideer({"zones": zones, "beleid": "", "eigen_zone": "a"})
    with pytest.raises(k.ScopeFout):
        seg.valideer({"zones": "a 10.0.10.0/24 10.0.10.151\nb 10.0.2.0/24 10.0.2.1",
                      "eigen_zone": "a"})
    for beleid, fout in [("iot beheer geen", "verwacht"), ("iot -> x : geen", "onbekende zone"),
                         ("iot -> dmz : ssh", "ongeldige poort")]:
        with pytest.raises(k.InfraError, match=fout):
            seg.valideer({"zones": ZONES, "beleid": beleid, "eigen_zone": "iot"})
    with pytest.raises(k.InfraError, match="eigen zone"):
        seg.valideer({"zones": ZONES, "beleid": "", "eigen_zone": "lan"})


def test_toegestaan_meest_specifiek():
    b = _schoon()["beleid"]
    t = seg.toegestaan
    assert t(b, "beheer", "iot", 22) and not t(b, "beheer", "iot", 80)   # specifiek wint van beheer -> *
    assert t(b, "beheer", "dmz", 3306) is True                          # beheer -> * : alles (gelijke score met * -> dmz)
    assert t(b, "iot", "beheer", 22) is False and t(b, "iot", "dmz", 443) and not t(b, "iot", "dmz", 22)
    assert t(b, "dmz", "iot", 22) is None


def test_run_vanaf_iot():
    open_ = {("10.0.10.1", 22), ("10.0.10.1", 443), ("10.0.40.10", 443), ("10.0.40.10", 8080)}
    net = NepNet(open_)
    r = k.Run(seg.MODULE, net, _schoon(beleid=BELEID + "iot -> iot : alles"), "licht")
    seg.checks(r)
    res = k.resultaat(r)
    lek = {(b["host"], b["onderwerp"], b["ernst"]) for b in res["bevindingen"] if b["check"] == "segmentatie-lek"}
    assert lek == {("10.0.10.1", "iot->beheer:22", "hoog"), ("10.0.10.1", "iot->beheer:443", "middel"),
                   ("10.0.40.10", "iot->dmz:8080", "middel")}
    assert any(b["check"] == "zone-bereikbaar" and b["onderwerp"] == "iot->beheer" for b in res["bevindingen"])
    assert any(b["check"] == "beleid-alles" for b in res["bevindingen"])
    assert res["oordeel"]["cijfer"] == "D"
    assert "80" in " ".join(res["notities"])   # dmz:80 mag maar is dicht
    tabel = res["waarnemingen"]["tabel"]
    assert ["dmz", "10.0.40.10", "443, 8080", "8080"] in tabel["rijen"]
    # Nooit de eigen zone of iets buiten de proefhosts aangesproken.
    assert {h for h, _ in net.gevraagd} == {"10.0.10.1", "10.0.40.10"}
    assert len(net.gevraagd) == 2 * len(seg.LICHT_POORTEN)


def test_run_zwaar_en_beleid_checks():
    net = NepNet()
    r = k.Run(seg.MODULE, net, _schoon(beleid="iot -> beheer : alles", eigen_zone="beheer",
                                       zones=ZONES + "dubbel 10.0.30.128/25 10.0.30.200"), "zwaar")
    seg.checks(r)
    c = {b["check"] for b in r.bevindingen}
    assert c == {"beleid-te-ruim", "zones-overlappen"}
    assert len(net.gevraagd) == 4 * (len(seg.LICHT_POORTEN) + len(seg.ZWARE_EXTRA))


def test_extern_meetpunt_en_plan(monkeypatch):
    # De AI-server komt uit OLLAMA_URL, de rest uit SCOPE_NEVER_TOUCH (enkel losse IP's).
    monkeypatch.setattr(seg.config, "OLLAMA_URL", "http://10.0.10.151:11434")
    monkeypatch.setattr(seg.config, "SCOPE_NEVER_TOUCH", ["10.0.1.1/32", "172.16.0.0/12"])
    s = _schoon()
    p = seg.plan(s)
    assert p["poorten"] == seg.LICHT_POORTEN and "10.0.10.151/32" in p["nooit"]
    assert len(seg.plan(s, zwaar=True)["poorten"]) == len(seg.LICHT_POORTEN) + len(seg.ZWARE_EXTRA)
    data = {"zone": "dmz", "metingen": [
        {"host": "10.0.10.1", "poort": 22, "open": True},
        {"host": "10.0.40.10", "poort": 22, "open": True},      # eigen zone: genegeerd
        {"host": "10.20.30.99", "poort": 22, "open": True},           # niet in het plan: genegeerd
        {"host": "10.0.30.1", "poort": 99999, "open": True},    # poort niet in het plan
        "rommel"]}
    bron, r = seg.verwerk_extern(s, json.dumps(data))
    assert bron == "dmz"
    assert {(b["host"], b["onderwerp"]) for b in r.bevindingen if b["check"] == "segmentatie-lek"} == {
        ("10.0.10.1", "dmz->beheer:22")}
    for tekst, fout in [("{", "JSON"), ("[]", "verwacht"), (json.dumps({"zone": "x", "metingen": []}), "meetpuntzone"),
                        (json.dumps({"zone": "dmz", "metingen": [{"host": "1.1.1.1", "poort": 22}]}), "bruikbare")]:
        with pytest.raises(k.InfraError, match=fout):
            seg.verwerk_extern(s, tekst)


def _script():
    pad = Path(__file__).resolve().parent.parent / "scripts" / "segmentatie-meetpunt.py"
    spec = importlib.util.spec_from_file_location("segmentatie_meetpunt", pad)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_meetpuntscript():
    mod = _script()
    plan = {"zones": [{"naam": "iot", "proefhosts": ["10.0.30.1"]},
                      {"naam": "beheer", "proefhosts": ["10.0.10.1", "10.0.10.151", "8.8.8.8"]}],
            "poorten": [22, 443], "nooit": ["10.0.10.151/32", "rommel"]}
    gezien = []
    uit = mod.meet(plan, "iot", pauze=0, verbind=lambda h, p, t: gezien.append((h, p)) or p == 22)
    assert gezien == [("10.0.10.1", 22), ("10.0.10.1", 443)]   # nooit AI-box, nooit publiek, niet de eigen zone
    assert uit == {"zone": "iot", "metingen": [{"host": "10.0.10.1", "poort": 22, "open": True},
                                               {"host": "10.0.10.1", "poort": 443, "open": False}]}
    mod.MAX_VERBINDINGEN = 1
    assert mod.meet(plan, "iot", pauze=0, verbind=lambda h, p, t: False)["afgekapt"] is True
    # En het resultaat is meteen bruikbaar voor de orchestrator.
    s = _schoon()
    bron, r = seg.verwerk_extern(s, json.dumps({"zone": "iot", "metingen": uit["metingen"]}))
    assert bron == "iot" and any(b["check"] == "segmentatie-lek" for b in r.bevindingen)


def test_start_poorten_zonder_db(monkeypatch):
    doel = {"id": 1, "module": "segmentatie", "naam": "thuis",
            "instellingen": {"zones": ZONES, "beleid": BELEID, "eigen_zone": "iot", "poorten": ""}}
    monkeypatch.setattr(k, "get_doel", lambda i: doel if i == 1 else None)
    kw = dict(profiel="licht", door="t", bevestig_naam="thuis", eigen_doel=True, zwaar_bevestigd=False)
    for wijz, fout in [({"profiel": "x"}, "onbekend profiel"), ({"eigen_doel": False}, "eigen infrastructuur"),
                       ({"bevestig_naam": "th"}, "klopt niet"), ({"profiel": "zwaar"}, "extra bevestiging")]:
        with pytest.raises(k.InfraError, match=fout):
            k.start(1, **{**kw, **wijz})
    with pytest.raises(k.InfraError, match="onbekend doel"):
        k.start(2, **kw)
    monkeypatch.setattr(config, "SEGMENT_ALLOWLIST", [])
    with pytest.raises(k.InfraError, match="buiten scope"):
        k.start(1, **kw)
    monkeypatch.setattr(config, "SEGMENT_ALLOWLIST", ["10.0.0.0/16"])
    assert k._lock.acquire(blocking=False)
    try:
        with pytest.raises(k.InfraError, match="al een infra-run"):
            k.start(1, **kw)
    finally:
        k._lock.release()
    monkeypatch.setattr(k.db, "execute", lambda *a: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        k.start(1, **kw)
    assert not k.bezig()


def test_bewaar_doel_validatie_zonder_db():
    with pytest.raises(k.InfraError, match="naam"):
        k.bewaar_doel("segmentatie", "X", {})
    with pytest.raises(k.InfraError, match="verplicht"):
        k.bewaar_doel("segmentatie", "thuis", {"zones": "", "eigen_zone": "iot"})
    with pytest.raises(k.InfraError, match="buiten scope"):
        k.bewaar_doel("segmentatie", "thuis", {"zones": "a 10.0.10.0/24 10.0.10.151\n"
                                                         "b 10.0.2.0/24 10.0.2.1", "eigen_zone": "a"})


# --- 3. test-DB --------------------------------------------------------------
def _uniek():
    import secrets
    return f"seg-{secrets.token_hex(3)}"


def _doel(naam=None):
    naam = naam or _uniek()
    return naam, k.bewaar_doel("segmentatie", naam, {"zones": ZONES, "beleid": BELEID, "eigen_zone": "iot"})


@db_nodig
def test_doelen_en_run(monkeypatch):
    from backend import db
    naam, did = _doel()
    d = k.get_doel(did)
    assert d["module"] == "segmentatie" and d["instellingen"]["eigen_zone"] == "iot" and d["hint"] == ""
    k.bewaar_doel("segmentatie", naam, {"zones": ZONES, "beleid": BELEID, "eigen_zone": "dmz"}, doel_id=did)
    assert k.get_doel(did)["instellingen"]["eigen_zone"] == "dmz"
    assert any(x["id"] == did for x in k.doelen("segmentatie"))
    run_id = k.start(did, profiel="licht", door="test", bevestig_naam=naam.upper(), eigen_doel=True,
                     zwaar_bevestigd=False, net=NepNet({("10.0.10.1", 22)}), synchroon=True)
    run = k.get_run(run_id)
    assert run["status"] == "klaar" and run["module"] == "segmentatie" and run["bevestigd_naam"] == naam
    assert run["oordeel"]["cijfer"] in ("D", "F") and run["waarnemingen"]["meetpunt"] == "dmz"
    md = k.rapport_markdown(run)
    assert "Fixadvies" in md and naam in md
    assert any(p["id"] == did and p["laatste"]["id"] == run_id for p in k.per_doel("segmentatie"))
    assert k.runs("segmentatie", 5)[0]["id"] == run_id and k.get_run(10 ** 9) is None
    ov = {m["slug"]: m for m in k.overzicht()}
    assert ov["segmentatie"]["doelen"] >= 1 and ov["segmentatie"]["slechtste"] in ("D", "F")
    # extern meetpunt
    bron, r = seg.verwerk_extern(seg.valideer(d["instellingen"])[0],
                                 json.dumps({"zone": "dmz", "metingen": [{"host": "10.0.10.1", "poort": 22, "open": True}]}))
    rid = k.bewaar_extern(did, bron, "test", k.resultaat(r))
    assert k.get_run(rid)["meetpunt"] == "dmz" and "meetpunt dmz" in k.rapport_markdown(k.get_run(rid))
    with pytest.raises(k.InfraError):
        k.bewaar_extern(10 ** 9, "x", "t", k.resultaat(r))
    k.verwijder_doel(did)
    assert k.get_doel(did) is None
    assert db.query("SELECT doel_id FROM infra_runs WHERE id = %s", (run_id,))[0]["doel_id"] is None


@db_nodig
def test_run_gestopt_mislukt_crash_cpe(monkeypatch):
    naam, did = _doel()
    kw = dict(profiel="licht", door="t", bevestig_naam=naam, eigen_doel=True, zwaar_bevestigd=False, synchroon=True)
    run = k.get_run(k.start(did, net=NepNet(max_verbindingen=3), **kw))
    assert run["status"] == "gestopt" and "limiet" in run["fout"]

    class ScopeNet(NepNet):
        def poort(self, host):
            raise k.ScopeFout("plots buiten scope")
    run = k.get_run(k.start(did, net=ScopeNet(), **kw))
    assert run["status"] == "mislukt" and "buiten scope" in run["fout"]
    echte = seg.MODULE.checks
    monkeypatch.setattr(seg.MODULE, "checks", lambda r: (r.software_toevoegen(
        "nginx", "1.18.0", "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*", "t"), echte(r)))
    from backend import cve
    gewekt = []
    monkeypatch.setattr(cve, "wek", lambda: gewekt.append(1))
    run = k.get_run(k.start(did, net=NepNet(), **kw))
    assert run["status"] == "klaar" and run["software"][0]["product"] == "nginx"
    echte_exec = k.db.execute

    def soms(sql, params=()):
        if "cve_cache" in sql:
            raise RuntimeError("weg")
        return echte_exec(sql, params)
    monkeypatch.setattr(k.db, "execute", soms)
    assert k.get_run(k.start(did, net=NepNet(), **kw))["status"] == "klaar"
    monkeypatch.setattr(k.db, "execute", echte_exec)
    monkeypatch.setattr(seg.MODULE, "checks", lambda r: 1 / 0)
    run = k.get_run(k.start(did, net=NepNet(), **kw))
    assert run["status"] == "mislukt" and "ZeroDivisionError" in run["fout"] and not k.bezig()


@db_nodig
def test_achtergrond_en_db_vangnetten():
    import psycopg
    from backend import db
    naam, did = _doel()
    run_id = k.start(did, profiel="zwaar", door="t", bevestig_naam=naam, eigen_doel=True, zwaar_bevestigd=True,
                     net=NepNet())
    k._thread.join(60)
    assert k.get_run(run_id)["status"] == "klaar"
    with pytest.raises(psycopg.errors.CheckViolation):
        db.execute("""INSERT INTO infra_runs (module, doel_naam, profiel, bevestigd_naam)
                      VALUES ('segmentatie', 'x', 'zwaar', 'x')""")
    # 13-12 ronde 2: enkel een run zonder recente hartslag is een wees (hier: een uur oud).
    rij = db.execute("""INSERT INTO infra_runs (module, doel_naam, profiel, status, bevestigd_naam, aangemaakt_op)
                        VALUES ('segmentatie', 'x', 'licht', 'bezig', 'x', now() - interval '1 hour') RETURNING id""")
    k.ruim_wezen_op()
    assert k.get_run(rij["id"])["status"] == "mislukt"


@pytest.fixture
def c(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    return TestClient(app, follow_redirects=False)


@db_nodig
def test_routes(c, monkeypatch):
    echte = k.start
    monkeypatch.setattr(k, "start", lambda did, **kw: echte(did, **kw, net=NepNet({("10.0.10.1", 22)}),
                                                            synchroon=True))
    naam = _uniek()
    assert c.get("/infra").status_code == 200 and "Netwerksegmentatie" in c.get("/infra").text
    assert c.get("/infra/bestaat-niet").status_code == 404
    r = c.post("/infra/segmentatie/doelen", data={"naam": naam, "zones": ZONES, "beleid": BELEID,
                                                   "eigen_zone": "iot"})
    assert "opgeslagen" in r.headers["location"]
    did = next(d["id"] for d in k.doelen("segmentatie") if d["naam"] == naam)
    pagina = c.get("/infra/segmentatie").text
    assert naam in pagina and "Doelbevestiging" in pagina and "Extern meetpunt" in pagina
    assert "10.0.30.20" in c.get(f"/infra/segmentatie?bewerk={did}").text
    r = c.post("/infra/segmentatie/doelen", data={"naam": naam, "zones": ZONES, "eigen_zone": "iot"})
    assert "opslaan+mislukt" in r.headers["location"]
    assert "naam" in c.post("/infra/segmentatie/doelen", data={"naam": "X"}).headers["location"]
    assert "kies" in c.post("/infra/start", data={"doel_id": ""}).headers["location"]
    r = c.post("/infra/start", data={"doel_id": did, "profiel": "licht", "bevestig_naam": "fout", "eigen_doel": "aan"})
    assert "klopt" in r.headers["location"] and r.headers["location"].startswith("/infra/segmentatie")
    r = c.post("/infra/start", data={"doel_id": did, "profiel": "licht", "bevestig_naam": naam, "eigen_doel": "aan"})
    run_id = int(r.headers["location"].rsplit("/", 1)[1])
    r = c.get(f"/infra/runs/{run_id}")
    assert r.status_code == 200 and "Fixadvies" in r.text and "Bereikbaarheid vanaf iot" in r.text
    assert "attachment" in c.get(f"/infra/runs/{run_id}.md").headers["content-disposition"]
    assert c.get(f"/api/infra/runs/{run_id}").json()["id"] == run_id
    assert c.get("/api/infra/runs").json()[0]["id"] == run_id
    for pad in ("/infra/runs/999999999", "/infra/runs/999999999.md", "/api/infra/runs/999999999",
                "/api/infra/segmentatie/doelen/999999999/plan"):
        assert c.get(pad).status_code == 404
    plan = c.get(f"/api/infra/segmentatie/doelen/{did}/plan").json()
    assert plan["zones"][0]["naam"] == "beheer"
    assert len(c.get(f"/api/infra/segmentatie/doelen/{did}/plan?zwaar=1").json()["poorten"]) > len(plan["poorten"])
    r = c.post(f"/infra/segmentatie/doelen/{did}/meetpunt", data={"resultaat": json.dumps(
        {"zone": "dmz", "metingen": [{"host": "10.0.10.1", "poort": 22, "open": True}]})})
    assert r.headers["location"].startswith("/infra/runs/")
    assert "JSON" in c.post(f"/infra/segmentatie/doelen/{did}/meetpunt", data={"resultaat": "{"}).headers["location"]
    assert "ongeldig" in c.post("/infra/segmentatie/doelen/999999999/meetpunt", data={"resultaat": "{}"}).headers["location"]
    k.zet_geheim(did, GEHEIM)
    assert "••••abcd" in c.get("/infra/segmentatie").text and GEHEIM not in c.get("/infra/segmentatie").text
    assert "gewist" in c.post(f"/infra/doelen/{did}/geheim-wissen").headers["location"]
    assert "stop" in c.post("/infra/stop").headers["location"]
    assert "verwijderd" in c.post(f"/infra/doelen/{did}/verwijder").headers["location"]


@db_nodig
def test_seg_doel_ongeldig_geworden(c, monkeypatch):
    naam, did = _doel()
    monkeypatch.setattr(config, "SEGMENT_ALLOWLIST", [])
    assert c.get(f"/api/infra/segmentatie/doelen/{did}/plan").status_code == 404
    k.verwijder_doel(did)


def test_routes_zonder_beheerrechten(monkeypatch):
    import asyncio
    from backend import auth, infra_web
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    monkeypatch.setattr(auth, "mag_beheren_request", lambda req: False)
    monkeypatch.setattr(k, "get_doel", lambda i: {"module": "segmentatie"})

    class Req:
        pass
    for antw in (asyncio.run(infra_web.doel_opslaan(Req(), "segmentatie")),
                 infra_web.doel_verwijderen(Req(), 1), infra_web.geheim_wissen(Req(), 1),
                 infra_web.start(Req(), doel_id="1", profiel="licht", bevestig_naam="", eigen_doel="",
                                 zwaar_bevestigd=""),
                 infra_web.seg_meetpunt(Req(), 1, resultaat="")):
        assert "beheerrechten" in antw.headers["location"]
