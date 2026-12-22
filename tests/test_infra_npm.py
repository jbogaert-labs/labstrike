# =============================================================================
# tests/test_infra_npm.py  -  Module NPM/TLS (13-12)
# =============================================================================
# WAT:   versie + beheer-UI, login (enkel met de opgegeven login, één poging),
#        proxyhosts/streams/gebruikers uit een NAGEBOOTSTE NPM-API, TLS + http->https
#        per domein, site-zonder-login (enkel zwaar), validatie en een run via de DB.
# WAAROM: na de login enkel GET; het wachtwoord nooit in resultaat of rapport.
# =============================================================================
import json
import os

import pytest

from backend import infra_npm as npm
from backend import infrakern as k
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
H = "10.0.20.40"
LOGIN = "alice@voorbeeld.be:NpmWachtwoordGeheim42"
JWT = "eyJ.nep.jwt"

PROXYHOSTS = [
    {"domain_names": ["media.voorbeeld.be", "film.voorbeeld.be"], "certificate_id": 3, "ssl_forced": True,
     "hsts_enabled": True, "block_exploits": True, "forward_port": 8096, "access_list_id": 0, "enabled": 1},
    {"domain_names": ["pve.voorbeeld.be"], "certificate_id": 0, "block_exploits": False,
     "forward_port": 8006, "access_list_id": 0, "enabled": 1},
    {"domain_names": ["grafana.voorbeeld.be"], "certificate_id": 4, "ssl_forced": False, "hsts_enabled": False,
     "block_exploits": True, "forward_port": 3000, "access_list_id": 0, "enabled": True},
    {"domain_names": ["portainer.voorbeeld.be"], "certificate_id": 5, "ssl_forced": True, "hsts_enabled": True,
     "block_exploits": True, "forward_port": 9000, "access_list_id": 2, "enabled": 1},
    {"domain_names": ["uit.voorbeeld.be"], "enabled": 0},
    {"domain_names": [], "enabled": 1}, "rommel",
]
API = {
    "/nginx/proxy-hosts": PROXYHOSTS,
    "/nginx/streams": [{"incoming_port": 2222, "forwarding_port": 22, "enabled": 1},
                       {"incoming_port": 25565, "forwarding_port": 25565, "enabled": 1},
                       {"incoming_port": 5433, "forwarding_port": 5432, "enabled": 0}],
    "/users": [{"email": "admin@example.com", "is_disabled": False}, {"email": "alice@voorbeeld.be"}],
}
HTTP80 = {  # Host -> (status, location, body)
    "media.voorbeeld.be": (301, "https://media.voorbeeld.be/", b""),
    "film.voorbeeld.be": (301, "https://film.voorbeeld.be/", b""),
    "pve.voorbeeld.be": (200, "", b"<form><input type='password'></form>"),
    "grafana.voorbeeld.be": (200, "", b"<html>dashboard</html>"),
    "portainer.voorbeeld.be": (301, "http://portainer.voorbeeld.be/", b""),
}


@pytest.fixture(autouse=True)
def _cfg(monkeypatch, tmp_path):
    # De AI-server komt uit OLLAMA_URL (geen vast adres in de code): expliciet zetten.
    monkeypatch.setattr(config, "OLLAMA_URL", "http://10.0.10.151:11434")
    monkeypatch.setattr(config, "NPM_ALLOWLIST", [H])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [])
    monkeypatch.setattr(config, "INFRA_PAUZE_MS", 0)
    # De nagebootste NPM-API luistert op http :81; inloggen over http vraagt sinds
    # PT-16 een bewuste opt-in (zie test_security_login_logboek voor de weigering).
    monkeypatch.setattr(config, "INFRA_NPM_HTTP_LOGIN", True)
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))


class NepNet(k.Net):
    def __init__(self, api=None, login_ok=True, beheer=True, status=None, **kw):
        super().__init__(config.NPM_ALLOWLIST, **kw)
        self.api = api if api is not None else API
        self.login_ok, self.beheer, self.status = login_ok, beheer, status or {}
        self.verzoeken, self.logins = [], 0

    def _tls(self, host, poort, timeout, sni):
        if sni == "kapot.voorbeeld.be":
            raise ConnectionResetError()
        return {"protocol": "TLSv1.2", "cipher": "ECDHE-RSA-AES128-GCM-SHA256",
                "dagen_geldig": 10 if sni.startswith("grafana") else 60, "namen": [sni], "sleutel_bits": 2048,
                "handtekening": "sha256"}

    def _http(self, methode, url, headers, content):
        self.verzoeken.append((methode, url, dict(headers), content))
        if ":81/" in url:
            if not self.beheer:
                import httpx
                raise httpx.ConnectError("dicht")
            pad = url.split(":81", 1)[1]
            if pad == "/api/":
                return k.Antwoord(200, {}, b'{"status":"OK","version":{"major":2,"minor":12,"revision":3}}')
            if pad == "/api/tokens":
                assert methode == "POST"
                self.logins += 1
                ok = self.login_ok and json.loads(content) == {"identity": "alice@voorbeeld.be",
                                                              "secret": "NpmWachtwoordGeheim42"}
                return k.Antwoord(200 if ok else 401, {}, json.dumps({"token": JWT} if ok else {}).encode())
            assert methode == "GET" and headers["Authorization"] == f"Bearer {JWT}"
            api_pad = pad[len("/api"):]
            if api_pad in self.status:
                if self.status[api_pad] is None:
                    import httpx
                    raise httpx.ConnectError("weg")
                return k.Antwoord(self.status[api_pad], {}, b"{}")
            return k.Antwoord(200, {}, json.dumps(self.api.get(api_pad, {})).encode())
        assert methode == "GET" and ":80/" in url
        st, loc, body = HTTP80.get(headers["Host"], (404, "", b""))
        return k.Antwoord(st, {"Location": loc} if loc else {}, body)


DOEL = {"host": H, "beheerpoort": 81, "domeinen": ["media.voorbeeld.be"]}


def _run(profiel="licht", net=None, geheim=LOGIN, doel=None):
    return k.Run(npm.MODULE, net or NepNet(), dict(doel or DOEL), profiel, geheim=geheim)


def _ids(r):
    return {(b["check"], b["onderwerp"]) for b in r.bevindingen}


def test_valideer():
    doel, ips = npm.MODULE.valideer({"host": H, "domeinen": "Media.Voorbeeld.be, a.voorbeeld.be"})
    assert doel == {"host": H, "beheerpoort": 81, "domeinen": ["media.voorbeeld.be", "a.voorbeeld.be"]} and ips == [H]
    for slecht in ({"host": ""}, {"host": H, "beheerpoort": "81 82"}, {"host": H, "domeinen": "*.voorbeeld.be"},
                   {"host": H, "domeinen": " ".join(f"a{i}.be" for i in range(31))}, {"host": "10.0.10.151"}):
        with pytest.raises((k.InfraError, k.ScopeFout)):
            npm.MODULE.valideer(slecht)


def test_licht_volledig():
    net = NepNet()
    r = _run(net=net)
    npm.checks(r)
    ids = _ids(r)
    assert net.logins == 1
    assert r.software[0]["cpe"].startswith("cpe:2.3:a:jc21:nginx_proxy_manager:2.12.3")
    assert ("beheer-ui-zonder-tls", "81") in ids and ("standaard-admin", "admin@example.com") in ids
    assert ("geen-certificaat", "pve.voorbeeld.be") in ids and ("geen-block-exploits", "pve.voorbeeld.be") in ids
    assert ("geen-force-ssl", "grafana.voorbeeld.be") in ids and ("geen-hsts", "grafana.voorbeeld.be") in ids
    assert ("beheer-zonder-acl", "pve.voorbeeld.be") in ids               # poort 8006
    assert ("beheer-zonder-acl", "grafana.voorbeeld.be") in ids           # naam
    assert ("beheer-zonder-acl", "portainer.voorbeeld.be") not in ids      # heeft access list
    assert ("beheer-zonder-acl", "media.voorbeeld.be") not in ids
    assert ("stream-beheerpoort", "stream 2222") in ids and ("stream-beheerpoort", "stream 5433") not in ids
    assert ("tls-cert-bijna-verlopen", "grafana.voorbeeld.be") in ids
    redirect = {o for c, o in ids if c == "geen-https-redirect"}
    assert redirect == {"pve.voorbeeld.be", "grafana.voorbeeld.be", "portainer.voorbeeld.be"}
    assert not any(c == "site-zonder-login" for c, _ in ids)              # enkel zwaar
    rijen = r.waarnemingen["tabel"]["rijen"]
    assert [x[0] for x in rijen][:2] == ["media.voorbeeld.be", "film.voorbeeld.be"] and len(rijen) == 5
    assert "NpmWachtwoordGeheim42" not in json.dumps(k.resultaat(r))
    assert all(m == "GET" for m, u, _, _ in net.verzoeken if not u.endswith("/api/tokens"))


def test_zwaar_site_zonder_login():
    r = _run("zwaar")
    npm.checks(r)
    assert [o for c, o in _ids(r) if c == "site-zonder-login"] == ["grafana.voorbeeld.be"]


def test_zonder_login_en_fouten():
    net = NepNet(beheer=False)
    r = _run(net=net, geheim=None, doel=dict(DOEL, domeinen=["media.voorbeeld.be", "kapot.voorbeeld.be",
                                                             "nergens.voorbeeld.be"]))
    npm.checks(r)
    assert any("Geen NPM-login" in n for n in r.notities) and any("niet bereikbaar" in n for n in r.notities)
    assert any("kapot.voorbeeld.be: TLS niet te testen" in n for n in r.notities)
    assert r.waarnemingen["tabel"]["rijen"][1][1] == "ConnectionResetError"
    assert ("geen-https-redirect", "nergens.voorbeeld.be") in _ids(r)
    # foute vorm: geen loginpoging
    net = NepNet()
    r = _run(net=net, geheim="zonderdubbelepunt")
    npm.checks(r)
    assert net.logins == 0 and any("e-mail:wachtwoord" in n for n in r.notities)
    # login geweigerd: precies één poging
    net = NepNet(login_ok=False)
    r = _run(net=net)
    npm.checks(r)
    assert net.logins == 1 and any("Inloggen op NPM lukte niet" in n for n in r.notities)
    # 403 en verbroken
    r = _run(net=NepNet(status={"/users": 403}))
    npm.checks(r)
    assert any("Geen rechten voor: /users" in n for n in r.notities)
    r = _run(net=NepNet(status={"/nginx/streams": None}))
    npm.checks(r)
    assert any("verbroken bij /nginx/streams" in n for n in r.notities)
    r = _run(net=NepNet(api=dict(API, **{"/users": {"geen": "lijst"}})))
    npm.checks(r)
    assert ("standaard-admin", "admin@example.com") not in _ids(r)


def test_versie_rommel_en_veel_domeinen():
    class Net2(NepNet):
        def _http(self, methode, url, headers, content):
            if url.endswith(":81/api/"):
                return k.Antwoord(200, {}, b'{"version":{"major":"x"}}')
            return super()._http(methode, url, headers, content)
    veel = [f"d{i}.voorbeeld.be" for i in range(25)]
    api = dict(API, **{"/nginx/proxy-hosts": [{"domain_names": veel[:10] + ["extra" + n for n in veel[:10]],
                                               "certificate_id": 1, "ssl_forced": 1, "hsts_enabled": 1,
                                               "block_exploits": 1, "enabled": 1}]})
    r = _run(net=Net2(api=api), doel=dict(DOEL, domeinen=veel))
    npm.checks(r)
    assert not r.software and ("beheer-ui-zonder-tls", "81") in _ids(r)
    assert any("enkel de eerste 30" in n for n in r.notities) and len(r.waarnemingen["tabel"]["rijen"]) == 30


def test_module_geregistreerd():
    assert k.module("npm") is npm.MODULE
    for c in npm.CATALOGUS.values():
        assert c["a"] and c["e"] in ("kritiek", "hoog", "middel", "laag", "info")


@db_nodig
def test_run_via_db():
    import secrets
    naam = f"npm-{secrets.token_hex(3)}"
    did = k.bewaar_doel("npm", naam, {"host": H, "domeinen": "media.voorbeeld.be", "login": LOGIN})
    assert k.get_doel(did)["hint"].endswith("im42")
    run = k.get_run(k.start(did, profiel="licht", door="t", bevestig_naam=naam, eigen_doel=True,
                            zwaar_bevestigd=False, net=NepNet(), synchroon=True))
    assert run["status"] == "klaar" and run["oordeel"]["cijfer"] in ("D", "E", "F")
    assert "NpmWachtwoordGeheim42" not in json.dumps(run, default=str)
    k.verwijder_doel(did)
