# =============================================================================
# tests/test_dockerproxy.py  -  Restricted proxy in front of the Docker socket
# =============================================================================
# WHAT:  runs the proxy against a fake Docker daemon on a Unix socket and talks to it with
#        the real Docker client library: the calls the app needs work, everything that
#        would give more than "run a command in a tool container" is refused and never
#        reaches the daemon.
# WHY:   this proxy is the boundary between a bug in the web app and root on the host.
# =============================================================================
import json
import socketserver
import threading
from http.server import BaseHTTPRequestHandler

import docker
import pytest

from backend import dockerproxy

TOOL, DB, EXEC = "a" * 64, "b" * 64, "e" * 64
NAMES = {TOOL: "/pentest-scanner", "pentest-scanner": "/pentest-scanner", TOOL[:12]: "/pentest-scanner",
         DB: "/pentest-db", "pentest-db": "/pentest-db"}


class FakeDocker(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def address_string(self):
        return "unix"

    def _json(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.seen.append((self.command, self.path, body))
        path = self.path.split("/", 2)[2] if self.path.startswith("/v1.") else self.path.lstrip("/")
        if path == "version":
            return self._json(200, {"ApiVersion": "1.44", "Version": "x"})
        if path.startswith("containers/") and path.endswith("/json") and self.command == "GET":
            ref = path.split("/")[1]
            if ref not in NAMES:
                return self._json(404, {"message": "No such container"})
            cid = TOOL if NAMES[ref] == "/pentest-scanner" else DB
            return self._json(200, {"Id": cid, "Name": NAMES[ref], "State": {"Status": "running"}, "Config": {}})
        if path.endswith("/exec"):
            return self._json(201, {"Id": EXEC})
        if path == f"exec/{EXEC}/start":
            self.wfile.write(b"HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\n"
                             b"Connection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
            for stream, text in ((1, b"out"), (2, b"err")):
                self.wfile.write(bytes([stream, 0, 0, 0]) + len(text).to_bytes(4, "big") + text)
            self.close_connection = True
            return None
        if path == f"exec/{EXEC}/json":
            return self._json(200, {"ID": EXEC, "ExitCode": 3, "Running": False})
        return self._json(200, {})

    do_GET = do_POST = do_DELETE = do_PUT = _handle


@pytest.fixture
def proxy(tmp_path):
    class S(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True
    fake = S(str(tmp_path / "docker.sock"), FakeDocker)
    fake.seen = []
    p = dockerproxy.Proxy(str(tmp_path / "proxy.sock"), str(tmp_path / "docker.sock"), {"pentest-scanner"})
    for s in (fake, p):
        threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    client = docker.DockerClient(base_url=f"unix://{tmp_path}/proxy.sock", version="auto", timeout=10)
    yield client, fake, p
    client.close()
    for s in (p, fake):
        s.shutdown()
        s.server_close()


def test_the_calls_of_the_app_work(proxy):
    client, fake, _ = proxy
    c = client.containers.get("pentest-scanner")
    assert c.status == "running"
    r = c.exec_run(cmd=["nmap", "10.0.0.5"], demux=True, environment={"A": "b"})
    assert r.exit_code == 3 and r.output == (b"out", b"err")
    sent = [json.loads(b) for m, p, b in fake.seen if p.endswith("/exec")]
    assert sent[0]["Cmd"] == ["nmap", "10.0.0.5"] and sent[0]["Env"] == ["A=b"] and not sent[0]["Privileged"]


@pytest.mark.parametrize("call", [
    lambda d: d.containers.get("pentest-db"),
    lambda d: d.containers.get(DB),
    lambda d: d.containers.list(),
    lambda d: d.containers.create("alpine"),
    lambda d: d.images.list(),
    lambda d: d.volumes.list(),
    lambda d: d.info(),
    lambda d: d.containers.get("pentest-scanner").stop(),
    lambda d: d.containers.get("pentest-scanner").remove(force=True),
    lambda d: d.containers.get("pentest-scanner").put_archive("/", b"x"),
    lambda d: d.containers.get("pentest-scanner").exec_run("id", privileged=True),
    lambda d: d.containers.get("pentest-scanner").exec_run("id", user="root"),
    lambda d: d.containers.get("pentest-scanner").exec_run("id", stdin=True),
    lambda d: d.api.exec_create(DB, "id"),
    lambda d: d.api.exec_inspect("f" * 64),
    lambda d: d.api.exec_start("f" * 64),
])
def test_everything_else_is_refused(proxy, call):
    client, fake, _ = proxy
    with pytest.raises(docker.errors.APIError) as e:
        call(client)
    assert e.value.response.status_code == 403
    # Nothing but reading a container by name ever reached the daemon.
    assert all(m == "GET" and (p.endswith("/json") or p.endswith("/version")) for m, p, _ in fake.seen)


@pytest.mark.parametrize("body, reason", [
    (b"no json", "not JSON"), (b"[]", "not an object"),
    (b'{"Cmd":["id"],"privileged":true}', "not allowed"),
    (b'{"Cmd":["id"],"Privileged":false,"Privileged":true}', "privileged"),
    (b'{"Cmd":["id"],"Mounts":[]}', "Mounts"),
])
def test_exec_body(body, reason):
    with pytest.raises(dockerproxy.Refused, match=reason):
        dockerproxy.check_exec_body(body)


def test_duplicate_keys_never_reach_docker():
    uit = dockerproxy.check_exec_body(b'{"Cmd":["id"],"Privileged":true,"Privileged":false,"Container":"x"}')
    assert json.loads(uit) == {"Cmd": ["id"], "Privileged": False} and uit.count(b"Privileged") == 1


def test_odd_requests(proxy):
    client, fake, p = proxy
    s = client.api
    for path in ("/containers/../containers/json", f"/containers/{TOOL}/json/../../json",
                 "/v1.44/containers/pentest-scanner/json?size=1", "//containers/json", "/build"):
        assert s.get("http+docker://localhost" + path).status_code in (403, 404), path
    r = s.post(f"http+docker://localhost/containers/{TOOL}/exec", data=iter([b"{}"]))    # chunked
    assert r.status_code == 403
    assert not any(m == "POST" for m, *_ in fake.seen)
    # A tool container that does not exist (not built yet) stays a normal 404.
    p.allowed.add("pentest-zap")
    with pytest.raises(docker.errors.NotFound):
        client.containers.get("pentest-zap")


def test_docker_gone_and_id_memory(tmp_path):
    p = dockerproxy.Proxy(str(tmp_path / "p.sock"), str(tmp_path / "gone.sock"), {"pentest-scanner"})
    threading.Thread(target=p.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    try:
        assert oct((tmp_path / "p.sock").stat().st_mode)[-3:] == "600"
        c = docker.DockerClient(base_url=f"unix://{tmp_path}/p.sock", version="1.44", timeout=5)
        with pytest.raises(docker.errors.APIError) as e:
            c.containers.get("pentest-scanner")
        assert e.value.response.status_code == 502
        for i in range(10001):
            p.remember(str(i))
        assert not p.knows("0") and p.knows("10000")
    finally:
        p.shutdown()
        p.server_close()


def test_names_from_the_settings(monkeypatch):
    monkeypatch.setattr(dockerproxy.config, "SCANNER_CONTAINER", "own-scanner")
    assert "own-scanner" in dockerproxy.allowed_containers()
    assert "pentest-db" not in dockerproxy.allowed_containers()
