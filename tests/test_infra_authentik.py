# =============================================================================
# tests/test_infra_authentik.py  -  Module Authentik/SSO (13-12)
# =============================================================================
# WAT:   TLS + OIDC-discovery zonder token, en met token (NAGEBOOTSTE API): versie,
#        redirect-URI's (oud en nieuw formaat), tokengeldigheid, MFA-stage en
#        not_configured_action, wachtwoordbeleid, tokens, sessieduur, akadmin,
#        inschrijvingsflow (zwaar); 401/403/paginering/verbroken; run via de DB.
# WAAROM: enkel GET, het token enkel als header, nooit in resultaat of rapport.
# =============================================================================
import json
import os
import socket

import pytest

from backend import infra_authentik as ak
from backend import infrakern as k
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
H = "10.0.20.30"
TOKEN = "akTokenLeesrechten0123456789abcdef"
FLOW = "0f3c2a10-aaaa-bbbb-cccc-1234567890ab"


@pytest.fixture(autouse=True)
def _cfg(monkeypatch, tmp_path):
    # De AI-server komt uit OLLAMA_URL (geen vast adres in de code): expliciet zetten.
    monkeypatch.setattr(config, "OLLAMA_URL", "http://10.0.10.151:11434")
    monkeypatch.setattr(config, "AUTHENTIK_ALLOWLIST", ["10.0.20.30"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [])
    monkeypatch.setattr(config, "INFRA_PAUZE_MS", 0)
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))


def _pag(items, volgende=0):
    return {"pagination": {"next": volgende}, "results": items}


PUBLIEK = {
    "/application/o/grafana/.well-known/openid-configuration": {
        "issuer": "http://auth.voorbeeld.be/application/o/grafana/",
        "response_types_supported": ["code", "id_token token", "code id_token"]},
    "/application/o/proxmox/.well-known/openid-configuration": {
        "issuer": "https://auth.voorbeeld.be/application/o/proxmox/", "response_types_supported": ["code"]},
    "/api/v3/flows/executor/inschrijven/": {"component": "ak-stage-prompt"},
    "/api/v3/flows/executor/uitnodiging/": {"component": "ak-stage-access-denied"},
}
API = {
    "/admin/version/": {"version_current": "2025.10.2", "version_latest": "2026.10.1", "outdated": True},
    "/providers/oauth2/?page_size=100": _pag([
        {"name": "grafana", "client_type": "confidential", "access_token_validity": "minutes=5",
         "refresh_token_validity": "days=30",
         "redirect_uris": [{"matching_mode": "strict", "url": "https://grafana.voorbeeld.be/login"},
                           {"matching_mode": "regex", "url": "https://.*"},
                           {"matching_mode": "strict", "url": "http://localhost:3000/cb"},
                           {"matching_mode": "strict", "url": "http://grafana.lan/cb"}, "rommel"]},
        {"name": "oud", "client_type": "public", "access_token_validity": "hours=8",
         "refresh_token_validity": "onleesbaar", "redirect_uris": "https://a.be/cb\nhttps://b.be/.*\n\n"},
    ]),
    "/flows/instances/?designation=authentication&page_size=100": _pag([
        {"pk": FLOW, "slug": "default-authentication-flow"}, {"pk": "../x", "slug": "kapot"}]),
    f"/flows/bindings/?target={FLOW}&page_size=100": _pag([
        {"stage_obj": {"component": "ak-stage-identification-form"}},
        {"stage_obj": {"component": "ak-stage-password-form"}}]),
    "/stages/authenticator/validate/?page_size=100": _pag([
        {"name": "mfa", "not_configured_action": "skip"}, {"name": "mfa2", "not_configured_action": "configure"}]),
    "/policies/password/?page_size=100": _pag([{"name": "basis", "length_min": 8, "check_have_i_been_pwned": False},
                                               {"name": "goed", "length_min": 14, "check_have_i_been_pwned": True}]),
    "/core/tokens/?intent=api&page_size=100": _pag([{"identifier": "ci", "expiring": False},
                                                    {"identifier": "tijdelijk", "expiring": True}], volgende=2),
    "/stages/user_login/?page_size=100": _pag([{"name": "login", "session_duration": "weeks=4"},
                                               {"name": "kort", "session_duration": "hours=8"}]),
    "/core/users/?username=akadmin&page_size=100": _pag([{"username": "akadmin", "is_active": True}]),
    "/flows/instances/?designation=enrollment&page_size=100": _pag([
        {"slug": "inschrijven"}, {"slug": "uitnodiging"}, {"slug": "../x"}]),
}


class NepNet(k.Net):
    def __init__(self, api=None, status=None, open_=True, **kw):
        super().__init__(config.AUTHENTIK_ALLOWLIST, **kw)
        self.api, self.status, self.open_, self.verzoeken = api if api is not None else API, status or {}, open_, []

    def _socket(self, host, poort, timeout):
        if not self.open_:
            raise ConnectionRefusedError()
        a, b = socket.socketpair()
        b.close()
        return a

    def _tls(self, host, poort, timeout, sni):
        self.sni = sni
        return {"protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "dagen_geldig": 80,
                "namen": ["auth.voorbeeld.be"], "sleutel_bits": 256, "handtekening": "sha256"}

    def _http(self, methode, url, headers, content, verify=False):
        assert methode == "GET"
        self.verzoeken.append((url, dict(headers)))
        pad = url.split(":9443", 1)[1]
        if pad in self.status:
            if self.status[pad] is None:
                import httpx
                raise httpx.ConnectError("weg")
            return k.Antwoord(self.status[pad], {}, b"{}")
        if pad.startswith("/api/v3/") and not pad.startswith("/api/v3/flows/executor/"):
            assert headers["Authorization"] == f"Bearer {TOKEN}"
            data = self.api.get(pad[len("/api/v3"):])
        else:
            assert "Authorization" not in headers
            data = PUBLIEK.get(pad)
        if data is None:
            return k.Antwoord(404 if not pad.startswith("/api/v3/") else 403, {}, b"{}")
        return k.Antwoord(200, {}, json.dumps(data).encode())


DOEL = {"host": H, "poort": 9443, "hostnaam": "auth.voorbeeld.be", "apps": ["grafana", "proxmox", "weg"]}


def _run(profiel="licht", net=None, geheim=TOKEN, doel=None):
    return k.Run(ak.MODULE, net or NepNet(), dict(doel or DOEL), profiel, geheim=geheim)


def _ids(r):
    return {(b["check"], b["onderwerp"]) for b in r.bevindingen}


def test_valideer_en_duur():
    doel, ips = ak.MODULE.valideer({"host": H, "hostnaam": "Auth.Voorbeeld.be", "apps": "grafana, proxmox"})
    assert doel == {"host": H, "poort": 9443, "hostnaam": "auth.voorbeeld.be", "apps": ["grafana", "proxmox"]}
    assert ips == [H]
    for slecht in ({"host": ""}, {"host": H, "poort": "1,2"}, {"host": H, "hostnaam": "niet geldig"},
                   {"host": H, "apps": "../x"}, {"host": H, "apps": " ".join(f"a{i}" for i in range(21))},
                   {"host": "10.0.10.151"}):
        with pytest.raises((k.InfraError, k.ScopeFout)):
            ak.MODULE.valideer(slecht)
    assert ak.seconden("hours=1;minutes=30") == 5400 and ak.seconden("weeks=1") == 604800
    assert ak.seconden("jaren=1") is None and ak.seconden("hours=x") is None and ak.seconden("") is None


def test_licht_volledig():
    net = NepNet()
    r = _run(net=net)
    ak.checks(r)
    ids = _ids(r)
    assert net.sni == "auth.voorbeeld.be" and not any(c == "tls-naam-klopt-niet" for c, _ in ids)
    assert ("issuer-http", "grafana") in ids and ("implicit-flow", "grafana") in ids
    assert ("issuer-http", "proxmox") not in ids and ("implicit-flow", "proxmox") not in ids
    assert any("'weg'" in n for n in r.notities)
    assert ("versie-verouderd", "versie") in ids
    assert r.software[0]["cpe"] == "cpe:2.3:a:goauthentik:authentik:2025.10.2:*:*:*:*:*:*:*"
    ruim = [b for b in r.bevindingen if b["check"] == "redirect-ruim"]
    assert {b["onderwerp"] for b in ruim} == {"grafana", "oud"}
    http = [b["detail"] for b in r.bevindingen if b["check"] == "redirect-http"]
    assert http == ["http://grafana.lan/cb"]                                  # localhost uitgezonderd
    assert ("token-lang-geldig", "oud") in ids and ("token-lang-geldig", "grafana") not in ids
    assert ("publieke-client", "oud") in ids
    assert ("geen-mfa-stage", "default-authentication-flow") in ids and ("mfa-overslaanbaar", "mfa") in ids
    assert ("mfa-overslaanbaar", "mfa2") not in ids
    assert ("wachtwoordbeleid-zwak", "basis") in ids and ("wachtwoordbeleid-zwak", "goed") not in ids
    assert ("token-verloopt-niet", "ci") in ids and ("token-verloopt-niet", "tijdelijk") not in ids
    assert ("sessie-lang", "login") in ids and ("sessie-lang", "kort") not in ids
    assert ("akadmin-actief", "akadmin") in ids
    assert not any(c == "inschrijving-open" for c, _ in ids)                   # enkel zwaar
    assert any("eerste 100" in n and "/core/tokens/" in n for n in r.notities)
    assert all(h.get("Host") == "auth.voorbeeld.be" for _, h in net.verzoeken)
    assert all(TOKEN not in u for u, _ in net.verzoeken)
    assert TOKEN not in json.dumps(k.resultaat(r))


def test_zwaar_inschrijving():
    r = _run("zwaar")
    ak.checks(r)
    assert [b["onderwerp"] for b in r.bevindingen if b["check"] == "inschrijving-open"] == ["inschrijven"]


def test_mfa_aanwezig_en_geen_beleid():
    api = dict(API)
    api[f"/flows/bindings/?target={FLOW}&page_size=100"] = _pag([{"stage_obj": {
        "component": "ak-stage-authenticator-validate"}}, {}])
    api["/policies/password/?page_size=100"] = _pag([])
    api["/admin/version/"] = {"version_current": "2026.10.1", "outdated": False}
    r = _run(net=NepNet(api=api), doel=dict(DOEL, hostnaam="", apps=[]))
    ak.checks(r)
    ids = _ids(r)
    assert not any(c in ("geen-mfa-stage", "versie-verouderd") for c, _ in ids)
    assert ("geen-wachtwoordbeleid", "wachtwoord") in ids
    # geen rechten op het beleid: geen valse 'geen beleid'
    api2 = {kk: v for kk, v in api.items() if not kk.startswith("/policies/password/")}
    api2["/admin/version/"] = {"version_current": "rommel"}
    r = _run(net=NepNet(api=api2), doel=dict(DOEL, apps=[]))
    ak.checks(r)
    assert ("geen-wachtwoordbeleid", "wachtwoord") not in _ids(r) and not r.software
    assert any("Geen rechten voor: /policies/password/" in n for n in r.notities)


def test_zonder_token_dicht_401_verbroken():
    r = _run(geheim=None)
    ak.checks(r)
    assert any("Geen API-token" in n for n in r.notities) and ("issuer-http", "grafana") in _ids(r)
    r = _run(net=NepNet(open_=False))
    ak.checks(r)
    assert r.bevindingen == [] and "niet bereikbaar" in r.notities[0]
    r = _run(net=NepNet(status={"/api/v3/admin/version/": 401}))
    ak.checks(r)
    assert any("weigerde het token" in n for n in r.notities)
    r = _run(net=NepNet(status={"/api/v3/stages/authenticator/validate/?page_size=100": None}))
    ak.checks(r)
    assert any("verbroken bij /stages/authenticator/validate/" in n for n in r.notities)
    api = dict(API, **{"/providers/oauth2/?page_size=100": ["geen dict"]})
    r = _run(net=NepNet(api=api))
    assert ak.Api(r).lijst("/providers/oauth2/") == []


def test_module_geregistreerd():
    assert k.module("authentik") is ak.MODULE
    assert [v.soort for v in ak.MODULE.velden][-1] == "geheim"
    for c in ak.CATALOGUS.values():
        assert c["a"] and c["e"] in ("kritiek", "hoog", "middel", "laag", "info")


@db_nodig
def test_run_via_db():
    import secrets
    naam = f"ak-{secrets.token_hex(3)}"
    did = k.bewaar_doel("authentik", naam, {"host": H, "hostnaam": "auth.voorbeeld.be", "apps": "grafana",
                                            "token": TOKEN})
    assert k.get_doel(did)["hint"].endswith("cdef")
    run = k.get_run(k.start(did, profiel="licht", door="t", bevestig_naam=naam, eigen_doel=True,
                            zwaar_bevestigd=False, net=NepNet(), synchroon=True))
    assert run["status"] == "klaar" and run["oordeel"]["cijfer"] in ("D", "E", "F")
    assert TOKEN not in json.dumps(run, default=str)
    k.verwijder_doel(did)
