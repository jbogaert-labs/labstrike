# =============================================================================
# tests/test_certpin.py  -  Auditlogins gaan enkel naar het vastgelegde certificaat
# =============================================================================
# WAT:   tegen een echte TLS-server op loopback:
#        (1) de eerste login legt het certificaat vast, een volgende gaat gewoon door;
#        (2) toont de server een ander certificaat, dan krijgt hij de login NIET te zien
#            en staat de reden bij de notities; na 'vergeet' werkt het weer;
#        (3) een vernieuwd certificaat van een publieke CA wordt overgenomen;
#        (4) zonder login verandert er niets (ook een onbekend certificaat is leesbaar);
#        (5) PyMySQL gebruikt dezelfde controle en weigert een server zonder TLS.
# =============================================================================
import datetime as dt
import os
import socket
import ssl
import threading

import pytest

from backend import certpin, dbpentest, infrakern

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="wegwerp-DB nodig")
AUTH = {"Authorization": "Bearer geheim-token"}


def _cert(map_, naam):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    sleutel = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, naam)])
    nu = dt.datetime.now(dt.timezone.utc)
    # Al verlopen: een audit moet ook zo'n server kunnen lezen.
    cert = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(sleutel.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(nu - dt.timedelta(9))
            .not_valid_after(nu - dt.timedelta(1)).sign(sleutel, hashes.SHA256()))
    pad = map_ / f"{naam}.pem"
    pad.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + sleutel.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return pad


class Server:
    """HTTPS op loopback; .gelezen = alles wat na de handshake binnenkwam."""
    def __init__(self, pem):
        self.gelezen, self.pem = b"", pem
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.poort = self.sock.getsockname()[1]
        threading.Thread(target=self._lus, daemon=True).start()

    def _lus(self):
        while True:
            try:
                s, _ = self.sock.accept()
            except OSError:
                return
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(self.pem)
            try:
                s.settimeout(5)
                with ctx.wrap_socket(s, server_side=True) as t:
                    self.gelezen += t.recv(4096)
                    t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            except OSError:
                pass


@pytest.fixture
def server(tmp_path, monkeypatch):
    from backend import db
    monkeypatch.setattr(infrakern, "controleer_ip", lambda h, a: h)      # loopback, enkel in de test
    s = Server(_cert(tmp_path, "een"))
    s.ander = _cert(tmp_path, "twee")
    yield s
    s.sock.close()
    db.execute("DELETE FROM cert_vastgelegd WHERE adres = %s", (f"127.0.0.1:{s.poort}",))


def _haal(s, headers=AUTH):
    net = infrakern.Net([], slaap=lambda x: None)
    return net.http("127.0.0.1", s.poort, "/", headers=headers), net.meldingen


def test_gewijzigd_certificaat_krijgt_geen_login(server, capsys):
    for _ in range(2):
        a, meldingen = _haal(server)
        assert a.status == 200 and meldingen == []
    assert b"geheim-token" in server.gelezen
    server.gelezen, server.pem = b"", server.ander
    a, meldingen = _haal(server)
    assert a is None and server.gelezen == b""
    assert len(meldingen) == 1 and f"127.0.0.1:{server.poort}" in meldingen[0]
    from backend import i18n
    assert i18n.reden(meldingen[0], "en").startswith("The certificate of 127.0.0.1")
    assert _haal(server, {})[0].status == 200                            # zonder login: lezen mag
    assert certpin.main(["lijst"]) == 0 and f"127.0.0.1:{server.poort}" in capsys.readouterr().out
    assert certpin.main(["vergeet", f"127.0.0.1:{server.poort}"]) == 0
    assert certpin.main(["vergeet", f"127.0.0.1:{server.poort}"]) == 1
    assert _haal(server)[0].status == 200


def test_vernieuwd_via_publieke_ca(server, monkeypatch):
    gezien = []
    monkeypatch.setattr(certpin, "_publiek_geldig", lambda h, p, naam, der: gezien.append(naam) or True)
    headers = {**AUTH, "Host": "auth.example.com"}
    assert _haal(server, headers)[0].status == 200
    server.pem = server.ander
    assert _haal(server, headers)[0].status == 200 and gezien == ["auth.example.com"]
    assert _haal(server)[0].status == 200                                # nu vastgelegd, ook zonder naam


def test_publieke_controle_weigert_zelfondertekend(server):
    der = ssl.PEM_cert_to_DER_cert(ssl.get_server_certificate(("127.0.0.1", server.poort)))
    assert certpin._publiek_geldig("127.0.0.1", server.poort, "een", der) is False


def test_geen_login_als_de_database_wegvalt(server, monkeypatch):
    def stuk(*a):
        raise RuntimeError("db weg")
    with monkeypatch.context() as m:
        m.setattr(certpin.db, "execute", stuk)
        with pytest.raises(RuntimeError):
            _haal(server)
    assert server.gelezen == b""


class _MySQL(Server):
    """Net genoeg van het MySQL-protocol: begroeting, SSLRequest, en dan TLS."""
    tls = True

    def _lus(self):
        s, _ = self.sock.accept()
        vlaggen = 0xF7FF if not self.tls else 0xFFFF                     # bit 11 = CLIENT_SSL
        groet = (b"\x0a8.0.0\x00" + b"\x01\x00\x00\x00" + b"a" * 8 + b"\x00" + (vlaggen).to_bytes(2, "little")
                 + b"\x2d\x02\x00" + b"\x08\x00" + b"\x15" + b"\x00" * 10 + b"b" * 12 + b"\x00"
                 + b"mysql_native_password\x00")
        s.settimeout(3)
        s.sendall(len(groet).to_bytes(3, "little") + b"\x00" + groet)
        try:
            self.gelezen += s.recv(36)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(self.pem)
            with ctx.wrap_socket(s, server_side=True) as t:
                self.gelezen += t.recv(4096)
        except OSError:
            pass


@pytest.mark.parametrize("tls", [True, False])
def test_mysql(server, tls, monkeypatch):
    monkeypatch.setattr(_MySQL, "tls", tls)
    s = _MySQL(server.pem)
    from backend import db
    db.execute("INSERT INTO cert_vastgelegd (adres, vingerafdruk) VALUES (%s, 'ander')", (f"127.0.0.1:{s.poort}",))
    try:
        with pytest.raises(Exception) as e:
            dbpentest.MariaSessie("127.0.0.1", s.poort, "audit-naam", "ww", "")
        assert isinstance(e.value, certpin.CertGewijzigd) is tls
        assert b"audit-naam" not in s.gelezen
    finally:
        s.sock.close()
        db.execute("DELETE FROM cert_vastgelegd WHERE adres = %s", (f"127.0.0.1:{s.poort}",))
