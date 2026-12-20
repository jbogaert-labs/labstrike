# =============================================================================
# tests/test_infra_docker.py  -  Module Docker/containers (13-12)
# =============================================================================
# WAT:   netwerkchecks (2375/2376/registry/Portainer/kubelet) tegen een NAGEBOOTST
#        netwerk, containerbeoordeling (privileged, caps, docker.sock, host-paden,
#        namespaces, root, seccomp, poorten, latest, CPE), inventaris + script,
#        redactie van omgevingsvariabelen, en een run via de test-DB.
# WAAROM: een open Docker-API of privileged container geeft de hele host; de module
#        mag zelf nooit iets anders doen dan lezen.
# =============================================================================
import importlib.util
import json
import os
from pathlib import Path

import pytest

from backend import infra_docker as dk
from backend import infrakern as k
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
H1, H2 = "10.0.20.21", "10.0.20.22"
GEHEIM_ENV = "POSTGRES_PASSWORD=ZeerGeheim123"

INSPECT = {
    "Id": "a" * 64, "Name": "/beheer",
    "Config": {"Image": "portainer/portainer-ce:latest", "User": "", "Env": [GEHEIM_ENV]},
    "HostConfig": {"Privileged": True, "CapAdd": ["CAP_SYS_ADMIN", "CHOWN"], "NetworkMode": "host",
                   "PidMode": "host", "IpcMode": "", "SecurityOpt": ["seccomp=unconfined"],
                   "PortBindings": {"9000/tcp": [{"HostIp": "", "HostPort": "9000"}]}},
    "Mounts": [{"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": True},
               {"Source": "/etc", "Destination": "/host/etc", "RW": False}],
}
NETJES = {"naam": "web", "image": "nginx:1.25.3-alpine", "privileged": False, "cap_add": [], "network_mode": "bridge",
          "pid_mode": "", "ipc_mode": "", "user": "101", "security_opt": [],
          "mounts": [{"bron": "/srv/web", "doel": "/usr/share/nginx/html", "rw": False}],
          "poorten": [{"ip": "10.0.20.21", "poort": "8080"}]}


@pytest.fixture(autouse=True)
def _cfg(monkeypatch, tmp_path):
    # De AI-server komt uit OLLAMA_URL (geen vast adres in de code): expliciet zetten.
    monkeypatch.setattr(config, "OLLAMA_URL", "http://10.0.10.151:11434")
    monkeypatch.setattr(config, "DOCKER_ALLOWLIST", ["10.0.20.0/24"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [])
    monkeypatch.setattr(config, "INFRA_PAUZE_MS", 0)
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))


class NepNet(k.Net):
    def __init__(self, open_=(), http=None, **kw):
        super().__init__(config.DOCKER_ALLOWLIST, **kw)
        self.open, self.http_tabel, self.urls = set(open_), http or {}, []

    def _socket(self, host, poort, timeout):
        if (host, poort) not in self.open:
            raise ConnectionRefusedError()
        import socket
        a, b = socket.socketpair()
        b.close()
        return a

    def _http(self, methode, url, headers, content):
        self.urls.append((methode, url))
        if url in self.http_tabel:
            st, body = self.http_tabel[url]
            return k.Antwoord(st, {"content-type": "application/json"}, json.dumps(body).encode())
        import httpx
        raise httpx.ConnectError("dicht")


def _netwerk():
    open_ = {(H1, 2375), (H1, 5000), (H1, 9443), (H1, 10255), (H2, 2376), (H2, 10250)}
    http = {
        f"http://{H1}:2375/version": (200, {"Version": "24.0.7", "ApiVersion": "1.43"}),
        f"http://{H1}:2375/containers/json": (200, [{"Id": "a" * 64}, {"Id": "../../x"}, "rommel"]),
        f"http://{H1}:2375/containers/{'a' * 64}/json": (200, INSPECT),
        f"http://{H1}:5000/v2/_catalog": (200, {"repositories": ["app", "geheim-project"]}),
        f"https://{H1}:9443/api/status": (200, {"Version": "2.19.4"}),
        f"http://{H1}:10255/pods": (200, {"items": [{}, {}]}),
        f"https://{H2}:2376/version": (401, {"message": "client cert required"}),
        f"https://{H2}:10250/pods": (401, {}),
    }
    return NepNet(open_, http)


def test_zwaar_met_open_api():
    net = _netwerk()
    r = k.Run(dk.MODULE, net, dk.valideer({"hosts": f"{H1} {H2}"})[0], "zwaar")
    dk.checks(r)
    res = k.resultaat(r)
    c = {(b["check"], b["host"]) for b in res["bevindingen"]}
    assert {("api-open", H1), ("registry-open", H1), ("portainer-bereikbaar", H1), ("kubelet-open", H1),
            ("privileged", H1), ("cap-gevaarlijk", H1), ("docker-sock", H1), ("host-pad", H1),
            ("host-namespace", H1), ("root-gebruiker", H1), ("beveiliging-uit", H1),
            ("poort-alle-interfaces", H1), ("image-latest", H1)} <= c
    assert not any(h == H2 for _, h in c)   # 2376 met clientcert-verplichting + kubelet met auth = goed
    assert res["oordeel"]["cijfer"] == "F"
    tekst = json.dumps(res)
    assert GEHEIM_ENV not in tekst and "geheim-project" not in tekst
    assert all(m == "GET" for m, _ in net.urls)
    assert not any("../" in u for _, u in net.urls)
    host_pad = next(b for b in res["bevindingen"] if b["check"] == "host-pad")
    assert host_pad["ernst"] == "middel" and "(ro)" in host_pad["detail"]
    assert res["waarnemingen"]["tabel"]["rijen"][0][:2] == [H1, "beheer"]


def test_licht_leest_geen_containers_en_tls_zonder_clientcert():
    net = NepNet({(H2, 2376)}, {f"https://{H2}:2376/version": (200, {"Version": "25.0", "ApiVersion": "1.44"})})
    r = k.Run(dk.MODULE, net, dk.valideer({"hosts": H2})[0], "licht")
    dk.checks(r)
    assert [b["check"] for b in r.bevindingen] == ["api-tls-zonder-clientcert"]
    assert not any("containers" in u for _, u in net.urls)
    assert "inventaris" in r.notities[0]


def test_inventaris_netjes_en_cpe():
    inv = json.dumps([NETJES, {**NETJES, "naam": "db", "image": "postgres:16.4", "user": "postgres",
                               "env": [GEHEIM_ENV]}, "rommel"])
    schoon, _ = dk.valideer({"hosts": H1, "inventaris": inv})
    assert GEHEIM_ENV not in json.dumps(schoon)
    r = k.Run(dk.MODULE, NepNet(), schoon, "licht")
    dk.checks(r)
    assert r.bevindingen == []
    assert {s["cpe"] for s in r.software} == {"cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*",
                                              "cpe:2.3:a:postgresql:postgresql:16.4:*:*:*:*:*:*:*"}
    assert not r.notities


def test_inventaris_fouten_en_varianten():
    for tekst, fout in [("{", "JSON"), ("{}", "lijst")]:
        with pytest.raises(k.InfraError, match=fout):
            dk.valideer({"hosts": H1, "inventaris": tekst})
    with pytest.raises(k.InfraError, match="minstens"):
        dk.valideer({"hosts": ""})
    with pytest.raises(k.ScopeFout):
        dk.valideer({"hosts": "10.0.10.151"})
    assert dk.image_versie("ghcr.io/org/nginx:1.25@sha256:abc") == ("nginx", "1.25")
    assert dk.image_versie("localhost:5000/app") == ("app", "")
    r = k.Run(dk.MODULE, NepNet(), {}, "licht")
    dk.beoordeel_container(r, "h", dk.normaliseer({"naam": "x", "image": "redis", "network_mode": "host",
                                                   "user": "1000", "mounts": [{"bron": "/", "doel": "/h", "rw": True}]}))
    c = {b["check"]: b["ernst"] for b in r.bevindingen}
    assert c == {"host-namespace": "middel", "host-pad": "hoog", "image-latest": "laag"}


def test_script_compact():
    pad = Path(__file__).resolve().parent.parent / "scripts" / "docker-inventaris.py"
    spec = importlib.util.spec_from_file_location("docker_inventaris", pad)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    uit = mod.compact(INSPECT)
    assert "Env" not in json.dumps(uit) and GEHEIM_ENV not in json.dumps(uit)
    assert uit["privileged"] and uit["mounts"][0]["bron"] == "/var/run/docker.sock"
    # De compacte vorm wordt door de module hetzelfde beoordeeld als een inspect.
    assert dk.normaliseer(uit) == dk.normaliseer(INSPECT)


@db_nodig
def test_run_via_db():
    import secrets
    naam = f"dock-{secrets.token_hex(3)}"
    did = k.bewaar_doel("docker", naam, {"hosts": H1, "inventaris": json.dumps([NETJES])})
    run = k.get_run(k.start(did, profiel="zwaar", door="t", bevestig_naam=naam, eigen_doel=True,
                            zwaar_bevestigd=True, net=_netwerk(), synchroon=True))
    assert run["status"] == "klaar" and run["oordeel"]["cijfer"] == "F"
    assert GEHEIM_ENV not in json.dumps(run, default=str)
    k.verwijder_doel(did)
