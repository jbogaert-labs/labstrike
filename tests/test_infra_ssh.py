# =============================================================================
# tests/test_infra_ssh.py  -  Module SSH/hosts (13-12)
# =============================================================================
# WAT:   banner + KEXINIT tegen een NAGEBOOTSTE SSH-server (socketpair), zwakke
#        algoritmes/Terrapin/versies, poorten + Redis/memcached-probe (enkel zwaar),
#        inventaris (sshd -T, sudo, ss, updates) + het script, validatie en een run
#        via de test-DB.
# WAAROM: de module mag nooit inloggen of wachtwoorden proberen; alles wat ze over
#        login weet komt uit de geplakte sshd -T-inventaris.
# =============================================================================
import importlib.util
import json
import os
import socket
import struct
from pathlib import Path

import pytest

from backend import infra_ssh as ss
from backend import infrakern as k
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
H1, H2 = "10.0.20.11", "10.0.20.12"


@pytest.fixture(autouse=True)
def _cfg(monkeypatch, tmp_path):
    # De AI-server komt uit OLLAMA_URL (geen vast adres in de code): expliciet zetten.
    monkeypatch.setattr(config, "OLLAMA_URL", "http://10.0.10.151:11434")
    monkeypatch.setattr(config, "SSH_ALLOWLIST", ["10.0.20.0/24"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [])
    monkeypatch.setattr(config, "INFRA_PAUZE_MS", 0)
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))


def kexinit(kex, hostkey, cipher, mac) -> bytes:
    """Bouwt een onversleuteld SSH binary packet met SSH_MSG_KEXINIT."""
    def lijst(x):
        b = ",".join(x).encode()
        return struct.pack(">I", len(b)) + b
    payload = bytes([20]) + b"\0" * 16 + lijst(kex) + lijst(hostkey) + lijst(cipher) + lijst(cipher) \
        + lijst(mac) + lijst(mac) + lijst(["none"]) * 2 + lijst([]) * 2 + b"\0" + b"\0\0\0\0"
    pad = 8 - (len(payload) + 5) % 8 + 8
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\0" * pad


OUD_KEX = kexinit(["diffie-hellman-group1-sha1", "curve25519-sha256"], ["ssh-rsa", "ssh-ed25519"],
                  ["aes128-cbc", "chacha20-poly1305@openssh.com", "arcfour256"], ["hmac-md5", "hmac-sha2-256"])
NIEUW_KEX = kexinit(["curve25519-sha256", "kex-strict-s-v00@openssh.com"], ["ssh-ed25519"],
                    ["chacha20-poly1305@openssh.com"], ["hmac-sha2-256-etm@openssh.com"])


class NepNet(k.Net):
    """Per (host, poort): bytes die de 'server' meteen stuurt (None = open zonder data)."""
    def __init__(self, diensten, **kw):
        super().__init__(config.SSH_ALLOWLIST, **kw)
        self.diensten, self.bewaar, self.verzonden = diensten, [], []

    def _socket(self, host, poort, timeout):
        if (host, poort) not in self.diensten:
            raise ConnectionRefusedError()
        a, b = socket.socketpair()
        a.settimeout(1)
        data = self.diensten[(host, poort)]
        if callable(data):
            data = data()
        if data:
            b.sendall(data)
        self.bewaar.append(b)
        b.shutdown(socket.SHUT_WR) if data is not None else None
        return a


def _run(doel, profiel="licht", net=None):
    return k.Run(ss.MODULE, net or NepNet({}), doel, profiel)


def test_parse_kexinit_en_kapot():
    alg = ss.parse_kexinit(OUD_KEX)
    assert alg["kex"][0] == "diffie-hellman-group1-sha1" and "ssh-rsa" in alg["hostkey"]
    assert "aes128-cbc" in alg["cipher"] and "hmac-md5" in alg["mac"]
    assert ss.parse_kexinit(b"\0\0") is None
    assert ss.parse_kexinit(struct.pack(">IB", 8, 2) + b"\x15xxxxx") is None   # geen KEXINIT
    assert ss.parse_kexinit(struct.pack(">IB", 30, 2) + bytes([20]) + b"\0" * 20) is None   # te kort


def test_openssh_versie():
    assert ss.openssh_versie("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3") == ("9.2", "p1")
    assert ss.openssh_versie("SSH-2.0-OpenSSH_9.9") == ("9.9", "")
    assert ss.openssh_versie("SSH-2.0-dropbear_2022.83") is None


def test_handshake_en_beoordeling_oud():
    net = NepNet({(H1, 22): b"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4\r\n" + OUD_KEX})
    r = _run({"hosts": [H1], "ssh_poort": 22, "inventaris": []}, net=net)
    hs = ss.ssh_handshake(net, H1, 22)
    assert hs["banner"].startswith("SSH-2.0-OpenSSH_7.2") and hs["algoritmes"]
    ss.beoordeel_ssh(r, H1, hs)
    ids = {f["check"] for f in r.bevindingen}
    assert {"ssh-versie-oud", "ssh-zwakke-kex", "ssh-zwakke-hostkey", "ssh-zwakke-cipher",
            "ssh-zwakke-mac", "ssh-terrapin"} <= ids
    assert any(s["cpe"].startswith("cpe:2.3:a:openbsd:openssh:7.2:p2") for s in r.software)


def test_handshake_nieuw_regresshion_geen_terrapin():
    net = NepNet({(H1, 22): b"SSH-2.0-OpenSSH_9.2p1 Debian\r\n" + NIEUW_KEX})
    r = _run({"hosts": [H1], "ssh_poort": 22, "inventaris": []}, net=net)
    ss.beoordeel_ssh(r, H1, ss.ssh_handshake(net, H1, 22))
    assert {f["check"] for f in r.bevindingen} == {"ssh-regresshion"}


def test_handshake_fouten():
    net = NepNet({(H1, 22): b"HTTP/1.1 400 nee\r\n", (H1, 2222): None,
                  (H2, 22): b"SSH-2.0-OpenSSH_9.9\r\n"})
    assert ss.ssh_handshake(net, H1, 22) == {"fout": "geen SSH-banner"}
    assert ss.ssh_handshake(net, H1, 23) == {"fout": "poort dicht"}
    assert "fout" in ss.ssh_handshake(net, H1, 2222)          # time-out zonder data
    hs = ss.ssh_handshake(net, H2, 22)                         # banner, geen KEXINIT
    assert hs["banner"] and hs["algoritmes"] is None
    r = _run({"hosts": [H2], "ssh_poort": 22, "inventaris": []}, net=net)
    ss.beoordeel_ssh(r, H2, hs)
    assert any("niet te lezen" in n for n in r.notities)


def test_poorten_licht_en_zwaar():
    diensten = {(H1, 23): None, (H1, 445): None, (H1, 6379): b"+PONG\r\n", (H1, 11211): b"VERSION 1.6\r\n",
                (H1, 9200): None}
    r = _run({"hosts": [H1], "ssh_poort": 22, "inventaris": []}, net=NepNet(diensten))
    open_ = ss.check_poorten(r, H1)
    assert 9200 not in open_ and {23, 445, 6379, 11211} <= set(open_)
    assert not any(f["check"] == "dienst-zonder-auth" for f in r.bevindingen)    # licht: geen probe
    smb = [f for f in r.bevindingen if f["onderwerp"] == "445"][0]
    assert smb["ernst"] == "middel"
    r2 = _run({"hosts": [H1], "ssh_poort": 22, "inventaris": []}, "zwaar", NepNet(diensten))
    assert 9200 in ss.check_poorten(r2, H1)
    assert len([f for f in r2.bevindingen if f["check"] == "dienst-zonder-auth"]) == 2


def test_vraag_fouten():
    class Kapot(NepNet):
        def _socket(self, host, poort, timeout):
            s = super()._socket(host, poort, timeout)
            s.close()
            return s
    r = _run({"hosts": [H1]}, net=Kapot({(H1, 6379): None}))
    assert ss._vraag(r, H1, 6379, b"PING\r\n") == b""
    assert ss._vraag(r, H1, 6380, b"PING\r\n") == b""


INV = {"ip": H1, "sshd": {"PermitRootLogin": "yes", "PasswordAuthentication": "yes", "PermitEmptyPasswords": "yes",
                          "X11Forwarding": "yes", "MaxAuthTries": "6", "Ciphers": "aes256-ctr,3des-cbc",
                          "KexAlgorithms": "curve25519-sha256", "MACs": "hmac-sha2-256", "HostKeyAlgorithms": ""},
       "sudo_nopasswd": ["jonas ALL=(ALL) NOPASSWD: ALL", "root ALL=(ALL) NOPASSWD: ALL",
                         "backup ALL=(root) NOPASSWD: /usr/bin/rsync"],
       "luistert": ["0.0.0.0:22", "127.0.0.1:5432", "[::]:80", "*:9100"], "auto_updates": False}


def test_valideer_en_inventaris():
    doel, hosts = ss.MODULE.valideer({"hosts": f"{H1}, {H2}", "ssh_poort": "", "inventaris": json.dumps([INV])})
    assert hosts == [H1, H2] and doel["ssh_poort"] == 22
    inv = doel["inventaris"][0]
    assert inv["sshd"]["permitrootlogin"] == "yes" and inv["auto_updates"] is False
    for slecht, fout in [({"hosts": ""}, "minstens"), ({"hosts": H1, "ssh_poort": "22,2222"}, "één SSH"),
                         ({"hosts": H1, "inventaris": "{kapot"}, "JSON"),
                         ({"hosts": H1, "inventaris": json.dumps({"ip": "10.0.20.99"})}, "staat niet"),
                         ({"hosts": "10.0.10.151"}, "nooit"), ({"hosts": "8.8.8.8"}, "")]:
        with pytest.raises((k.InfraError, k.ScopeFout), match=fout or None):
            ss.MODULE.valideer(slecht)
    # rommel in de lijst wordt overgeslagen, vreemde types genegeerd
    doel, _ = ss.MODULE.valideer({"hosts": H1, "inventaris": json.dumps(
        ["rommel", {"ip": H1, "sshd": "geen dict", "sudo_nopasswd": [1, "x"], "auto_updates": "ja"}])})
    assert doel["inventaris"] == [{"ip": H1, "sshd": {}, "sudo_nopasswd": ["x"], "luistert": [], "auto_updates": None}]


def test_beoordeel_inventaris():
    doel, _ = ss.MODULE.valideer({"hosts": H1, "inventaris": json.dumps(INV)})
    r = _run(doel)
    ss.beoordeel_inventaris(r, doel["inventaris"][0])
    per = {f["check"]: f for f in r.bevindingen}
    assert per["root-login"]["ernst"] == "hoog"
    assert {"wachtwoordlogin", "lege-wachtwoorden", "x11-forwarding", "maxauthtries", "ssh-zwakke-cipher",
            "sudo-nopasswd", "luistert-overal", "geen-auto-updates"} <= set(per)
    assert len([f for f in r.bevindingen if f["check"] == "sudo-nopasswd"]) == 1    # root + specifiek cmd niet
    assert "127.0.0.1:5432" not in per["luistert-overal"]["detail"]
    # root met sleutel-only: middel; lege sshd: niets
    r2 = _run(doel)
    ss.beoordeel_inventaris(r2, {"ip": H1, "sshd": {"permitrootlogin": "yes", "passwordauthentication": "no"},
                                 "sudo_nopasswd": [], "luistert": [], "auto_updates": True})
    assert [(f["check"], f["ernst"]) for f in r2.bevindingen] == [("root-login", "middel")]
    r3 = _run(doel)
    ss.beoordeel_inventaris(r3, {"ip": H1, "sshd": {}, "sudo_nopasswd": [], "luistert": [], "auto_updates": None})
    assert r3.bevindingen == []


def test_checks_volledig():
    net = NepNet({(H1, 22): b"SSH-2.0-OpenSSH_9.2p1\r\n" + NIEUW_KEX, (H1, 23): None,
                  (H2, 2222): b"SSH-2.0-OpenSSH_9.9\r\n" + NIEUW_KEX})
    r = _run({"hosts": [H1, H2], "ssh_poort": 22, "inventaris": []}, net=net)
    ss.checks(r)
    assert r.waarnemingen["tabel"]["rijen"][0][2] == "22, 23"
    assert any("Geen host-inventaris" in n for n in r.notities)
    # afwijkende SSH-poort die niet in de lijsten staat wordt toch gelezen
    r2 = _run({"hosts": [H2], "ssh_poort": 2222, "inventaris": [ss.lees_inventaris(json.dumps(INV | {"ip": H2}),
                                                                                    [H2])[0]]}, net=net)
    ss.checks(r2)
    assert r2.waarnemingen["tabel"]["rijen"][0][1].startswith("SSH-2.0-OpenSSH_9.9")
    assert not any("Geen host-inventaris" in n for n in r2.notities)
    # SSH open maar geen SSH-banner -> notitie
    r3 = _run({"hosts": [H1], "ssh_poort": 23, "inventaris": []}, net=net)
    ss.checks(r3)
    assert any("SSH niet te lezen" in n for n in r3.notities)


def test_module_geregistreerd():
    assert k.module("ssh") is ss.MODULE
    assert set(ss.CATALOGUS) >= {"root-login", "ssh-terrapin"}
    for c in ss.CATALOGUS.values():
        assert c["a"] and c["e"] in ("kritiek", "hoog", "middel", "laag", "info")


# --- script ------------------------------------------------------------------
def _script():
    pad = Path(__file__).resolve().parents[1] / "scripts" / "host-inventaris.py"
    spec = importlib.util.spec_from_file_location("host_inventaris", pad)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_script(tmp_path, monkeypatch, capsys):
    hi = _script()
    cfg = hi.sshd_config("port 22\nport 2222\npermitrootlogin no\nbanner none\nPasswordAuthentication yes\n\n")
    assert cfg == {"port": "22,2222", "permitrootlogin": "no", "passwordauthentication": "yes"}
    sud = tmp_path / "sudoers"
    sud.write_text("# jonas NOPASSWD: ALL\njonas ALL=(ALL) NOPASSWD: ALL\nroot ALL=(ALL) ALL\n")
    assert hi.sudo_nopasswd([str(sud), str(tmp_path / "weg")]) == ["jonas ALL=(ALL) NOPASSWD: ALL"]
    assert hi.luisterende_adressen("LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 1 [::]:80 [::]:*\nkort\n") \
        == ["0.0.0.0:22", "[::]:80"]
    apt = tmp_path / "20auto-upgrades"
    apt.write_text('APT::Periodic::Unattended-Upgrade "1";\n')
    assert hi.auto_updates([str(tmp_path / "weg"), str(apt)]) is True
    assert hi.auto_updates([str(sud)]) is False
    assert hi._draai(["/bestaat/niet"]) == ""
    monkeypatch.setattr(hi, "_draai", lambda cmd: "permitrootlogin yes\n" if cmd[0] == "sshd" else "")
    assert hi.main(["--ip", H1]) == 0
    uit = json.loads(capsys.readouterr().out)
    assert uit["ip"] == H1 and uit["sshd"] == {"permitrootlogin": "yes"}
    # de uitvoer is meteen bruikbaar als inventaris
    assert ss.lees_inventaris(json.dumps(uit), [H1])[0]["sshd"]["permitrootlogin"] == "yes"


@db_nodig
def test_run_via_db():
    import secrets
    naam = f"ssh-{secrets.token_hex(3)}"
    net = NepNet({(H1, 22): b"SSH-2.0-OpenSSH_7.2p2\r\n" + OUD_KEX})
    did = k.bewaar_doel("ssh", naam, {"hosts": H1, "inventaris": json.dumps(INV)})
    run = k.get_run(k.start(did, profiel="licht", door="t", bevestig_naam=naam, eigen_doel=True,
                            zwaar_bevestigd=False, net=net, synchroon=True))
    assert run["status"] == "klaar" and run["oordeel"]["cijfer"] == "F"
    assert "root-login" in {b["check"] for b in run["bevindingen"]}
    assert "SSH/hosts" in k.rapport_markdown(run)
    k.verwijder_doel(did)
