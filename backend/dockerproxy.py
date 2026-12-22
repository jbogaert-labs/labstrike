# =============================================================================
# backend/dockerproxy.py  -  Restricted proxy in front of the Docker socket
# =============================================================================
# WHAT:  The only process of the source stack that mounts /var/run/docker.sock. It
#        listens on a second Unix socket (shared volume) and passes on exactly what
#        the orchestrator needs to run tools in its tool containers:
#          GET  /version, /_ping
#          GET  /containers/<tool container>/json
#          POST /containers/<tool container>/exec     (never privileged, no other user)
#          POST /exec/<id>/start|resize, GET /exec/<id>/json   (own exec ids only)
#        Everything else is answered with 403: creating, starting or removing
#        containers, images, volumes, networks and any other container.
# WHY:   full access to the Docker socket equals root on the host. A bug in the web app
#        must not give more than running a command in a tool container, which is what
#        the app can do anyway.
# WHY OUR OWN: a generic socket proxy filters on the path only. It cannot refuse
#        "Privileged": true in the body of an exec, and that flag alone is enough to
#        reach the host from a container.
# RUN:   python -m backend.dockerproxy   (see docker-compose.yml, service docker-proxy)
# =============================================================================
from __future__ import annotations

import fcntl
import http.client
import json
import os
import re
import socket
import socketserver
import struct
import termios
import threading
import time
from http.server import BaseHTTPRequestHandler

from .config import config
from .logging_setup import log

_log = log("dockerproxy")

# The real Docker socket, mounted in the proxy container only.
UPSTREAM = os.environ.get("DOCKER_PROXY_UPSTREAM", "/var/run/docker.sock")
# The restricted socket in the volume the orchestrator shares with the proxy.
LISTEN = os.environ.get("DOCKER_PROXY_LISTEN", "/run/docker-proxy/docker.sock")
MAX_BODY = 1024 * 1024

_V = r"(?:/v1\.[0-9]{1,3})?"
_REF = r"([A-Za-z0-9][A-Za-z0-9_.-]{0,127})"
_INFO = re.compile(rf"{_V}/(?:version|_ping)")
_INSPECT = re.compile(rf"{_V}/containers/{_REF}/json")
_EXEC = re.compile(rf"{_V}/containers/{_REF}/exec")
_EXEC_ID = re.compile(rf"{_V}/exec/([0-9a-f]{{64}})/(start|resize|json)(?:\?[hw0-9=&]*)?")

# Fields of an exec request the app uses. An unknown field is refused, so a new Docker
# option never passes unnoticed.
_EXEC_FIELDS = {"Cmd", "AttachStdin", "AttachStdout", "AttachStderr", "Tty", "Env",
                "WorkingDir", "User", "Privileged", "Container"}


def allowed_containers() -> set[str]:
    """Names of the tool containers, from the same settings as the orchestrator."""
    return {n for n in (config.ATTACKER_CONTAINER, config.SCANNER_CONTAINER, config.ZAP_CONTAINER,
                        config.CODESCAN_CONTAINER, config.VERKEER_CONTAINER) if n}


class Refused(Exception):
    """The request is outside the allowlist (the text goes to the client and the log)."""


class _NoContainer(Exception):
    """A tool container that is not there (not built or removed): a normal 404."""


def check_exec_body(raw: bytes) -> bytes:
    """Validates an exec request and returns it re-encoded. WHY re-encoded: Docker then
    sees exactly what was checked here (no duplicate keys, no other letter case)."""
    try:
        body = json.loads(raw)
    except ValueError:
        raise Refused("exec body is not JSON")
    if not isinstance(body, dict):
        raise Refused("exec body is not an object")
    unknown = set(body) - _EXEC_FIELDS
    if unknown:
        raise Refused("exec option not allowed: " + ", ".join(sorted(map(str, unknown)))[:100])
    if body.get("Privileged"):
        raise Refused("privileged exec is not allowed")
    if body.get("User"):
        raise Refused("exec as another user is not allowed")
    if body.get("AttachStdin"):
        raise Refused("exec with stdin is not allowed")
    body.pop("Container", None)
    return json.dumps(body).encode()


class _Upstream(http.client.HTTPConnection):
    def __init__(self, path: str):
        super().__init__("docker", timeout=30)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: "Proxy"

    def log_message(self, *_a):          # no access log: the action log has the commands
        pass

    def address_string(self):            # a Unix socket has no client address
        return "unix"

    # --- helpers ---------------------------------------------------------------
    def _answer(self, status: int, data: bytes, ctype: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def _body(self) -> bytes:
        if self.headers.get("Transfer-Encoding"):
            raise Refused("chunked request bodies are not allowed")
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise Refused("invalid Content-Length")
        if not 0 <= n <= MAX_BODY:
            raise Refused("request body too large")
        return self.rfile.read(n)

    def _call(self, method: str, path: str, body: bytes = b"") -> tuple[int, bytes, str]:
        c = _Upstream(self.server.upstream)
        try:
            c.request(method, path, body=body or None,
                      headers={"Content-Type": "application/json"} if body else {})
            r = c.getresponse()
            return r.status, r.read(), r.getheader("Content-Type") or "application/json"
        finally:
            c.close()

    def _container(self, ref: str) -> str:
        """Full id of a tool container. A name or id of any other container: refused."""
        status, data, _ = self._call("GET", f"/containers/{ref}/json")
        if status >= 500:
            raise OSError("Docker error")
        if status == 404 and ref in self.server.allowed:
            raise _NoContainer(ref)
        info = json.loads(data) if status == 200 else {}
        if str(info.get("Name", "")).lstrip("/") not in self.server.allowed:
            raise Refused(f"container {ref[:64]} is not a tool container")
        return info["Id"]

    # --- routes ----------------------------------------------------------------
    def _handle(self) -> None:
        method, path = self.command, self.path
        try:
            body = self._body()
            if method == "GET" and _INFO.fullmatch(path):
                return self._answer(*self._call("GET", path))
            if method == "GET" and (m := _INSPECT.fullmatch(path)):
                self._container(m.group(1))
                return self._answer(*self._call("GET", path))
            if method == "POST" and (m := _EXEC.fullmatch(path)):
                checked = check_exec_body(body)
                cid = self._container(m.group(1))
                status, data, ctype = self._call("POST", f"/containers/{cid}/exec", checked)
                if status == 201:
                    self.server.remember(json.loads(data)["Id"])
                return self._answer(status, data, ctype)
            if m := _EXEC_ID.fullmatch(path):
                actie = m.group(2)
                if (method == "GET") != (actie == "json") or method not in ("GET", "POST"):
                    raise Refused(f"{method} {path[:120]}")
                if not self.server.knows(m.group(1)):
                    raise Refused("unknown exec id")
                if actie == "start":
                    return self._stream(path, body)
                return self._answer(*self._call(method, path, body))
            raise Refused(f"{method} {path[:120]}")
        except Refused as e:
            _log.warning("refused: %s", e)
            self._answer(403, json.dumps({"message": f"docker proxy: {e}"}).encode())
        except _NoContainer as e:
            self._answer(404, json.dumps({"message": f"No such container: {e}"}).encode())
        except (OSError, http.client.HTTPException, ValueError, KeyError) as e:
            _log.warning("Docker not reachable: %s", type(e).__name__)
            self._answer(502, json.dumps({"message": "docker proxy: Docker not reachable"}).encode())

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = do_OPTIONS = _handle

    def _stream(self, path: str, body: bytes) -> None:
        """Starts an exec. Docker turns the connection into a raw stream with the output
        of the tool, so the bytes are copied until Docker closes it."""
        self.close_connection = True
        up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with up:
            up.settimeout(30)
            up.connect(self.server.upstream)
            upgrade = "Upgrade: tcp\r\nConnection: Upgrade\r\n" \
                if (self.headers.get("Upgrade") or "").lower() == "tcp" else "Connection: close\r\n"
            up.sendall((f"POST {path} HTTP/1.1\r\nHost: docker\r\n{upgrade}"
                        f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body)
            up.settimeout(None)      # a scan may be silent for a long time
            head = b""
            while b"\r\n\r\n" not in head and (data := up.recv(65536)):
                head += data
            head, sep, rest = head.partition(b"\r\n\r\n")
            try:
                self.connection.sendall(head + sep)
                self._wait_until_read()
                while rest or (rest := up.recv(65536)):
                    self.connection.sendall(rest)
                    rest = b""
            except OSError:          # the app went away; the tool keeps running, as with Docker itself
                pass

    def _wait_until_read(self) -> None:
        """Waits (at most 5 s) until the client has read the response headers. WHY: the
        Docker library switches to the bare socket after the headers and loses output that
        arrived together with them. Docker itself needs a moment to start the tool, so
        there it never happens; output that is already waiting here would be lost."""
        end = time.monotonic() + 5
        while time.monotonic() < end:
            waiting = struct.unpack("i", fcntl.ioctl(self.connection, termios.TIOCOUTQ, b"\0" * 4))[0]
            if waiting == 0:
                return
            time.sleep(0.002)


class Proxy(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, listen: str = LISTEN, upstream: str = UPSTREAM, allowed: set[str] | None = None):
        self.upstream = upstream
        self.allowed = allowed_containers() if allowed is None else allowed
        self._ids: dict[str, None] = {}
        self._lock = threading.Lock()
        try:
            os.unlink(listen)        # left over from the previous start
        except FileNotFoundError:
            pass
        old = os.umask(0o177)        # socket 600: only the same user (root) may connect
        try:
            super().__init__(listen, Handler)
        finally:
            os.umask(old)

    def remember(self, exec_id: str) -> None:
        with self._lock:
            self._ids[exec_id] = None
            while len(self._ids) > 10000:      # oldest first
                self._ids.pop(next(iter(self._ids)))

    def knows(self, exec_id: str) -> bool:
        with self._lock:
            return exec_id in self._ids


def main() -> None:
    with Proxy() as p:
        _log.info("Docker proxy ready for: %s", ", ".join(sorted(p.allowed)))
        p.serve_forever()


if __name__ == "__main__":
    main()
