# =============================================================================
# tests/test_codescan.py  -  Code-scan module (backend/codescan.py, codescan_web.py)
# =============================================================================
# WHAT:  scope of repositories/images, every parser (real tool output in
#        tests/data/codescan/ where the sandbox could produce it, documented formats
#        otherwise), de-duplication across tools, the scan flow with a fake executor
#        (commands, token handling, tool status), storage, routes and the CLI.
# WHY:   the module runs external tools on our own code; these tests pin down that it
#        never leaves its scope, never stores a secret value and never puts the GitHub
#        token in a command line.
# =============================================================================
import json
import os
from pathlib import Path

import pytest

from backend import codescan
from backend.config import config

DATA = Path(__file__).resolve().parent / "data" / "codescan"
db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
TOKEN = "ghp_testtokenDATnooitInArgvMagStaan1234"
GEHEIM = "AKIAIOSFODNN7EXAMPLESECRET"


@pytest.fixture(autouse=True)
def _config(monkeypatch):
    monkeypatch.setattr(config, "CODESCAN_EIGENAARS", ["example-org"])
    monkeypatch.setattr(config, "CODESCAN_IMAGE_PREFIXEN", ["ghcr.io/example-org/"])
    monkeypatch.setattr(config, "CODESCAN_PLATFORM_REPO", "https://github.com/example-org/platform")
    monkeypatch.setattr(config, "CODESCAN_PLATFORM_IMAGES", ["ghcr.io/example-org/platform-app:latest"])
    monkeypatch.setattr(config, "CODESCAN_TOOLS", list(codescan.TOOLS))
    monkeypatch.setattr(config, "CODESCAN_GIT_DIEPTE", 0)
    monkeypatch.setattr(config, "CODESCAN_GITHUB_TOKEN_FILE", "")


# --- 1) scope -------------------------------------------------------------------
@pytest.mark.parametrize("url,ok", [
    ("https://github.com/example-org/platform", True),
    ("https://github.com/Example-Org/platform.git", True),
    ("https://github.com/example-org/platform/", True),
    ("https://github.com/someone-else/platform", False),
    ("http://github.com/example-org/platform", False),
    ("git@github.com:example-org/pentest.git", False),
    ("file:///etc", False),
    ("https://github.com.evil.example/example-org/x", False),
    ("https://github.com/example-org/..", False),
    ("https://github.com/example-org/x --upload-pack=touch", False),
    ("", False),
])
def test_repo_scope(url, ok):
    assert codescan.repo_in_scope(url)[0] is ok


def test_repo_scope_geeft_naam_terug():
    assert codescan.repo_in_scope("https://github.com/Example-Org/platform.git") == (True, "example-org/platform")


@pytest.mark.parametrize("ref,ok", [
    ("ghcr.io/example-org/platform-db:latest", True),
    ("ghcr.io/example-org/app@sha256:" + "a" * 64, True),
    ("ghcr.io/other/app:latest", False),
    ("docker.io/library/debian:12", False),
    ("ghcr.io/example-org/../other/app", False),
    ("ghcr.io/example-org/app:latest; rm -rf /", False),
    ("--help", False),
])
def test_image_scope(ref, ok):
    assert codescan.image_in_scope(ref)[0] is ok


def test_projecten_platform_en_manifest(monkeypatch):
    from backend import eigenprojecten
    monkeypatch.setattr(eigenprojecten, "lijst", lambda: [
        {"slug": "app", "naam": "App", "repo": "https://github.com/example-org/app",
         "images": ["ghcr.io/example-org/app:1", "docker.io/x/y:1"]},
        {"slug": "vreemd", "naam": "Vreemd", "repo": "https://github.com/example/x", "images": []},
        {"slug": "pentest", "naam": "dubbel", "repo": "https://github.com/example-org/x", "images": []},
    ])
    p = {x["slug"]: x for x in codescan.projecten()}
    assert list(p) == ["pentest", "app", "vreemd"]       # platform first, manifest copy ignored
    assert p["pentest"]["repo_naam"] == "example-org/platform" and p["pentest"]["startbaar"]
    assert [i["ok"] for i in p["app"]["images"]] == [True, False]
    assert not p["vreemd"]["startbaar"] and "CODESCAN_EIGENAARS" in p["vreemd"]["repo_reden"]


def test_projecten_kapot_manifest_platform_blijft(monkeypatch):
    from backend import eigenprojecten

    def kapot():
        raise eigenprojecten.ProjectError("kapot")
    monkeypatch.setattr(eigenprojecten, "lijst", kapot)
    assert [p["slug"] for p in codescan.projecten()] == ["pentest"]


def test_platform_uit(monkeypatch):
    from backend import eigenprojecten
    monkeypatch.setattr(config, "CODESCAN_PLATFORM_REPO", "")
    monkeypatch.setattr(config, "CODESCAN_PLATFORM_IMAGES", [])
    monkeypatch.setattr(eigenprojecten, "lijst", lambda: [])
    assert codescan.projecten() == []


def test_manifest_images_veld(tmp_path, monkeypatch):
    from backend import eigenprojecten
    pad = tmp_path / "m.json"
    pad.write_text(json.dumps({"projecten": [{"slug": "a", "naam": "A", "repo": "https://github.com/x/a",
                                              "stack": "py", "images": ["ghcr.io/x/a:1", "", 5]}]}))
    monkeypatch.setattr(eigenprojecten, "MANIFEST_PAD", pad)
    assert eigenprojecten.lijst()[0]["images"] == ["ghcr.io/x/a:1"]


# --- 2) commands ------------------------------------------------------------------
def test_commandos_veilig():
    kloon = codescan.cmd_clone("https://github.com/example-org/platform", "/data/work/run-1/repo")
    assert kloon[:3] == ["timeout", "1200", "git"]
    assert "core.hooksPath=/dev/null" in kloon and "protocol.file.allow=never" in kloon
    assert kloon[-3] == "--" and "--depth" not in kloon       # full history for gitleaks
    assert "--redact=100" in codescan.cmd_gitleaks("/r")
    assert "off" in codescan.cmd_semgrep("/r") and "--metrics" in codescan.cmd_semgrep("/r")
    assert "--disable-telemetry" in codescan.cmd_trivy_fs("/r")
    assert "remote" in codescan.cmd_trivy_image("ghcr.io/example-org/a:1")
    assert "--disable-pip" in codescan.cmd_pip_audit("/r/requirements.txt")
    assert "--package-lock-only" in codescan.cmd_npm_audit("/r")
    assert codescan.cmd_scorecard("example-org/platform")[3] == "--repo=github.com/example-org/platform"
    assert all(a[2] for a in [codescan.cmd_grype("dir:/r"), codescan.cmd_govulncheck("/r")])


def test_kloondiepte(monkeypatch):
    monkeypatch.setattr(config, "CODESCAN_GIT_DIEPTE", 50)
    assert "--depth" in codescan.cmd_clone("https://github.com/example-org/a", "/x")


def test_git_omgeving_token_als_header():
    assert codescan.git_omgeving("") is None
    env = codescan.git_omgeving(TOKEN)
    assert env["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraheader"
    assert TOKEN not in env["GIT_CONFIG_VALUE_0"]          # base64, and only in the environment


def test_token_bestand(tmp_path, monkeypatch):
    assert codescan._token() == ""
    f = tmp_path / "t"
    f.write_text(TOKEN + "\n")
    monkeypatch.setattr(config, "CODESCAN_GITHUB_TOKEN_FILE", str(f))
    assert codescan._token() == TOKEN
    monkeypatch.setattr(config, "CODESCAN_GITHUB_TOKEN_FILE", str(tmp_path / "weg"))
    assert codescan._token() == ""


# --- 3) parsers ---------------------------------------------------------------------
def test_parse_gitleaks_bewaart_geen_geheim():
    rauw = json.dumps([{"RuleID": "aws-access-token", "Description": "AWS key", "File": "app/cfg.py",
                        "StartLine": 7, "Commit": "0123456789abcdef", "Secret": GEHEIM, "Match": f"k={GEHEIM}"},
                       "rommel"])
    b = codescan.parse_gitleaks(rauw)
    assert len(b) == 1 and b[0]["ernst"] == "hoog" and b[0]["pad"] == "app/cfg.py:7"
    assert b[0]["ref"] == "commit 0123456789ab"
    assert GEHEIM not in json.dumps(b)
    assert codescan.parse_gitleaks("") == [] and codescan.parse_gitleaks("{}") == []


def test_parse_semgrep_echte_uitvoer_zonder_code():
    b = codescan.parse_semgrep((DATA / "semgrep.json").read_text())
    assert b == [{**b[0], "check": "semgrep:no-eval", "ernst": "hoog", "pad": "app/x.py:1",
                  "ref": "https://example.org/eval"}]
    assert "lines" not in json.dumps(b)
    assert codescan.parse_semgrep("niet json") == []


def test_parse_trivy_misconfig_echte_uitvoer():
    b = codescan.parse_trivy((DATA / "trivy-fs.json").read_text(), "repo")
    assert len(b) == 3 and all(x["pad"] == "Dockerfile" for x in b)
    assert {x["ernst"] for x in b} <= {"middel", "laag", "hoog"}


def test_parse_trivy_vulns_en_pass():
    rauw = json.dumps({"Results": [{"Target": "requirements.txt", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2025-1", "PkgName": "jinja2", "InstalledVersion": "3.1.0",
         "FixedVersion": "3.1.6", "Severity": "HIGH", "Title": "XSS", "VendorIDs": ["GHSA-aaaa"]}],
        "Misconfigurations": [{"ID": "DS-1", "Status": "PASS", "Severity": "HIGH"}]}]})
    b = codescan.parse_trivy(rauw)
    assert len(b) == 1 and b[0]["ids"] == ["CVE-2025-1", "GHSA-aaaa"] and b[0]["fix"] == "3.1.6"


def test_parse_grype():
    rauw = json.dumps({"matches": [{"vulnerability": {"id": "GHSA-aaaa", "severity": "Critical",
                                                      "fix": {"versions": ["3.1.6"]}, "dataSource": "https://x"},
                                    "relatedVulnerabilities": [{"id": "CVE-2025-1"}],
                                    "artifact": {"name": "jinja2", "version": "3.1.0",
                                                 "locations": [{"path": "/requirements.txt"}]}}]})
    b = codescan.parse_grype(rauw, "repo")
    assert b[0]["ernst"] == "kritiek" and b[0]["ids"] == ["CVE-2025-1", "GHSA-aaaa"]
    assert codescan.parse_grype("[]") == []


def test_parse_pip_audit():
    rauw = json.dumps({"dependencies": [{"name": "jinja2", "version": "3.1.0", "vulns": [
        {"id": "PYSEC-1", "fix_versions": ["3.1.6"], "aliases": ["CVE-2025-1"], "description": "XSS"}]},
        {"name": "ok", "version": "1", "vulns": []}]})
    b = codescan.parse_pip_audit(rauw, "requirements.txt")
    assert len(b) == 1 and b[0]["ernst"] == "middel" and "CVE-2025-1" in b[0]["ids"]


def test_parse_npm_audit_echte_uitvoer():
    b = codescan.parse_npm_audit((DATA / "npm-audit.json").read_text(), "package-lock.json")
    assert len(b) == 1 and b[0]["pakket"] == "lodash" and b[0]["ernst"] == "hoog"
    assert "more advisories" in b[0]["titel"] and b[0]["fix"].startswith("lodash@")
    rauw = json.dumps({"vulnerabilities": {"a": {"severity": "moderate", "via": ["b"], "fixAvailable": True},
                                           "b": {"severity": "low", "via": [{"title": "t", "url": "u/GHSA-x"}],
                                                 "fixAvailable": True}}})
    b = codescan.parse_npm_audit(rauw)
    assert [x["pakket"] for x in b] == ["b"] and b[0]["fix"] == "npm audit fix"


def test_parse_govulncheck_bereikbaarheid():
    stroom = "\n".join(json.dumps(o, indent=2) for o in [
        {"config": {"scanner_name": "govulncheck"}},
        {"osv": {"id": "GO-2025-1", "summary": "Bug in x", "aliases": ["CVE-2025-9"]}},
        {"finding": {"osv": "GO-2025-1", "fixed_version": "v1.2.3",
                     "trace": [{"module": "example.org/x", "version": "v1.2.0"}]}},
        {"finding": {"osv": "GO-2025-1", "fixed_version": "v1.2.3",
                     "trace": [{"module": "example.org/x", "version": "v1.2.0", "package": "example.org/x/p",
                                "function": "F"}]}},
        {"finding": {"osv": "GO-2025-2", "trace": [{"module": "example.org/y", "package": "example.org/y"}]}},
    ]) + "\n{kapot"
    b = {x["check"]: x for x in codescan.parse_govulncheck(stroom, ".")}
    assert b["vuln:GO-2025-1"]["ernst"] == "hoog" and "CVE-2025-9" in b["vuln:GO-2025-1"]["ids"]
    assert b["vuln:GO-2025-2"]["ernst"] == "laag"
    assert codescan.parse_govulncheck("") == []


def test_parse_scorecard():
    rauw = json.dumps({"score": 6.4, "checks": [
        {"name": "Dangerous-Workflow", "score": 0, "reason": "x", "documentation": {"url": "https://d"}},
        {"name": "Pinned-Dependencies", "score": 7, "reason": "y"},
        {"name": "Fuzzing", "score": -1}, {"name": "License", "score": 10}, {"name": "Raar", "score": "?"},
        {"name": "Onbekend", "score": 2}]})
    b, score = codescan.parse_scorecard(rauw)
    assert score == 6.4
    assert [(x["check"], x["ernst"]) for x in b] == [("scorecard:Dangerous-Workflow", "kritiek"),
                                                      ("scorecard:Pinned-Dependencies", "laag"),
                                                      ("scorecard:Onbekend", "middel")]
    assert codescan.parse_scorecard("[]") == ([], None)
    assert codescan.parse_scorecard('{"score": "x"}') == ([], None)


# --- 4) bundling ----------------------------------------------------------------------
def test_ontdubbel_over_tools_hoogste_ernst():
    a = codescan._vind("pip-audit", "vuln:PYSEC-1", "", "middel", pakket="Jinja2", versie="3.1.0",
                       ids=["PYSEC-1", "CVE-2025-1"])
    b = codescan._vind("trivy", "vuln:CVE-2025-1", "XSS", "hoog", pakket="jinja2", versie="3.1.0",
                       fix="3.1.6", ids=["CVE-2025-1", "GHSA-aaaa"])
    c = codescan._vind("grype", "vuln:GHSA-aaaa", "x", "laag", pakket="jinja2", versie="3.1.0", ids=["GHSA-aaaa"])
    d = codescan._vind("trivy", "vuln:CVE-2025-1", "XSS", "hoog", pakket="jinja2", versie="3.0.0",
                       ids=["CVE-2025-1"])
    e = codescan._vind("semgrep", "semgrep:x", "y", "info")
    uit = codescan.ontdubbel([a, b, c, d, e])
    assert len(uit) == 3
    eerste = uit[0]
    assert eerste["tools"] == ["pip-audit", "trivy", "grype"] and eerste["ernst"] == "hoog"
    assert eerste["fix"] == "3.1.6" and eerste["titel"] == "XSS"
    assert uit[-1]["tool"] == "semgrep"
    assert codescan.telling(uit) == {"kritiek": 0, "hoog": 2, "middel": 0, "laag": 0, "info": 1}


# --- 5) scan flow (fake executor) -------------------------------------------------------
class Nep:
    """Fake 'docker exec': records argv + environment and answers per tool."""

    def __init__(self, antwoorden=None):
        self.calls: list[tuple[list[str], dict | None]] = []
        self.antwoorden = antwoorden or {}

    def __call__(self, argv, omgeving=None):
        self.calls.append((list(argv), omgeving))
        tool = argv[2]
        if tool in self.antwoorden:
            a = self.antwoorden[tool]
            if isinstance(a, Exception):
                raise a
            return a(argv) if callable(a) else a
        if tool == "find":
            r = argv[3]
            return 0, f"{r}/requirements.txt\n{r}/web/package-lock.json\n{r}/svc/go.mod\n/elders/go.mod\n"
        if tool == "gitleaks":
            return 0, json.dumps([{"RuleID": "r", "File": "a.py", "StartLine": 1, "Secret": GEHEIM}])
        if tool == "semgrep":
            return 1, (DATA / "semgrep.json").read_text().replace("app/x.py", argv[-1] + "/app/x.py")
        if tool == "trivy":
            return 0, (DATA / "trivy-fs.json").read_text()
        if tool == "npm":
            return 1, (DATA / "npm-audit.json").read_text()
        if tool == "scorecard":
            return 0, json.dumps({"score": 8.0, "checks": [{"name": "SAST", "score": 0}]})
        if tool in ("grype", "pip-audit", "govulncheck"):
            return 0, "{}"
        return 0, ""

    def tools(self):
        return [a[2] for a, _ in self.calls]


def _project(**kw):
    p = codescan.get_project("pentest")
    p.update(kw)
    return p


def test_scan_volledig_zonder_token():
    nep = Nep()
    res = codescan.scan(_project(), nep, run_id=7)
    t = res["tools"]
    assert nep.calls[0][0][2:] == ["rm", "-rf", "/data/work/run-7"]
    rm = [i for i, (a, _) in enumerate(nep.calls) if a[2] == "rm"]
    assert len(rm) == 2 and rm[1] > nep.tools().index("govulncheck")            # clone removed after use
    assert nep.tools().count("trivy") == 2 and nep.tools().count("grype") == 2    # repo + 1 image
    assert t["pip-audit"]["doelen"] == 1 and t["npm-audit"]["doelen"] == 1
    assert t["govulncheck"]["doelen"] == 1                                       # /elders ignored
    assert ["--prefix", "/data/work/run-7/repo/web"] == [a for a, _ in nep.calls if a[2] == "npm"][0][-2:]
    assert t["scorecard"]["status"] == "overgeslagen" and "scorecard" not in nep.tools()
    assert all(t[x]["status"] == "ok" for x in ("gitleaks", "semgrep", "trivy", "npm-audit"))
    paden = {b["pad"] for b in res["bevindingen"]}
    assert "app/x.py:1" in paden and not any("/data/work" in p for p in paden)
    assert GEHEIM not in json.dumps(res)
    assert all(o is None for _, o in nep.calls)                                  # no token, no env


def test_scan_token_enkel_in_omgeving(tmp_path, monkeypatch):
    nep = Nep()
    res = codescan.scan(_project(), nep, run_id=1, token=TOKEN)
    assert res["scorecard"] == 8.0 and res["tools"]["scorecard"]["status"] == "ok"
    assert all(TOKEN not in " ".join(a) for a, _ in nep.calls)
    kloon = next(o for a, o in nep.calls if a[2] == "git")
    assert kloon and "GIT_CONFIG_VALUE_0" in kloon
    assert next(o for a, o in nep.calls if a[2] == "scorecard") == {"GITHUB_AUTH_TOKEN": TOKEN}


def test_scan_kloon_mislukt_images_gaan_door():
    nep = Nep({"git": (128, "")})
    res = codescan.scan(_project(), nep, run_id=2)
    t = res["tools"]
    assert t["gitleaks"]["status"] == "fout" and t["gitleaks"]["reden"] == "git clone mislukt"
    assert t["trivy"]["status"] == "ok" and t["trivy"]["doelen"] == 1             # the image still scanned
    assert "find" not in nep.tools()


def test_scan_tool_fout_deels_en_uitzondering():
    def trivy(argv):
        return (1, "") if argv[3] == "image" else (0, (DATA / "trivy-fs.json").read_text())
    nep = Nep({"trivy": trivy, "gitleaks": RuntimeError("socket weg")})
    res = codescan.scan(_project(), nep, run_id=3)
    assert res["tools"]["trivy"]["status"] == "deels" and res["tools"]["trivy"]["reden"] == "exit 1"
    assert res["tools"]["trivy"]["aantal"] == 3
    assert res["tools"]["gitleaks"]["status"] == "fout" and "socket weg" in res["tools"]["gitleaks"]["reden"]


def test_scan_repo_buiten_scope_en_toolkeuze(monkeypatch):
    monkeypatch.setattr(config, "CODESCAN_TOOLS", ["trivy", "onbekend"])
    p = _project(repo_ok=False, repo_reden="eigenaar niet in CODESCAN_EIGENAARS")
    nep = Nep()
    res = codescan.scan(p, nep, run_id=4)
    assert list(res["tools"]) == ["trivy"] and res["tools"]["trivy"]["doelen"] == 1
    assert "git" not in nep.tools()


def test_scan_scorecard_zonder_repo(monkeypatch):
    monkeypatch.setattr(config, "CODESCAN_TOOLS", ["scorecard", "gitleaks"])
    res = codescan.scan(_project(repo_ok=False, repo_reden="geen repo", images=[]), Nep(), token=TOKEN)
    assert res["tools"]["scorecard"]["status"] == "overgeslagen"
    assert res["tools"]["gitleaks"]["reden"] == "geen repo"


def test_scan_stop_ruimt_kloon_op():
    nep = Nep()
    teller = {"n": 0}

    def stop():
        teller["n"] += 1
        return teller["n"] > 2
    with pytest.raises(codescan._Gestopt):
        codescan.scan(_project(), nep, run_id=5, stop=stop)
    assert [a for a, _ in nep.calls if a[2] == "rm"][-1][2:] == ["rm", "-rf", "/data/work/run-5"]


def test_echte_uitvoerder_via_scanner(monkeypatch):
    from backend import scanner
    gezien = {}

    def voer_uit(container, argv, **kw):
        gezien.update(container=container, argv=argv, **kw)
        return 0, "x"
    monkeypatch.setattr(scanner, "voer_uit", voer_uit)
    ux = codescan._echte_uitvoerder({"slug": "pentest"}, 1, lambda: False)
    assert ux(["timeout", "1", "git"], {"A": "b"}) == (0, "x")
    assert gezien["container"] == "pentest-codescan" and gezien["actie"] == "codescan"
    assert gezien["omgeving"] == {"A": "b"} and gezien["doel"] == "codescan:pentest"

    def gestopt(*a, **k):
        raise scanner.ScannerGestopt("stop")
    monkeypatch.setattr(scanner, "voer_uit", gestopt)
    with pytest.raises(codescan._Gestopt):
        ux(["timeout", "1", "git"])


def test_scanner_voer_uit_omgeving_niet_in_log(monkeypatch):
    """scanner.voer_uit passes the environment to exec_run, but logs only argv."""
    from backend import actielog, scanner
    logs = []
    monkeypatch.setattr(actielog, "log_actie", lambda actie, **kw: logs.append((actie, kw)) or 1)

    class C:
        def exec_run(self, cmd, demux=False, **k):
            self.k = k

            class R:
                exit_code, output = 0, (b"ok", b"")
            return R()
    c = C()

    class D:
        class containers:
            @staticmethod
            def get(naam):
                return c
    monkeypatch.setattr(scanner, "_client", D())
    assert scanner.voer_uit("pentest-codescan", ["timeout", "5", "scorecard"], doel="d",
                            omgeving={"GITHUB_AUTH_TOKEN": TOKEN}, actie="codescan") == (0, "ok")
    assert c.k == {"environment": {"GITHUB_AUTH_TOKEN": TOKEN}}
    assert [a for a, _ in logs] == ["codescan.start", "codescan.einde"] and TOKEN not in repr(logs)


def test_markdown_ontsnapt_pipes():
    run = {"id": 3, "project": "p", "project_naam": "P", "repo": "", "images": [], "status": "klaar", "fout": None,
           "telling": {"hoog": 1}, "scorecard": 7.5, "tools": {"semgrep": {"status": "ok", "doelen": 1, "aantal": 1}},
           "bevindingen": [codescan._vind("semgrep", "c", "a|b", "hoog", pad="x.py:1")]}
    md = codescan.markdown(run)
    assert "a\\|b" in md and "Scorecard: 7.5/10" in md and "| semgrep | ok | 1 | 1 |" in md


# --- 6) storage, routes and CLI (database) -----------------------------------------
@pytest.fixture
def c(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    return TestClient(app, follow_redirects=False)


@db_nodig
def test_start_bewaar_en_lees(monkeypatch):
    monkeypatch.setattr(codescan, "_killswitch", lambda: False)
    rid = codescan.start("pentest", door="test", uitvoerder=Nep(), synchroon=True)
    run = codescan.get_run(rid)
    assert run["status"] == "klaar" and run["telling"]["hoog"] >= 1 and run["images"]
    assert GEHEIM not in json.dumps(run, default=str)
    assert codescan.runs(project="pentest")[0]["id"] == rid
    assert next(p for p in codescan.per_project() if p["slug"] == "pentest")["laatste"]["id"] == rid
    with pytest.raises(codescan.CodescanFout, match="onbekend"):
        codescan.start("bestaat-niet", door="t")


@db_nodig
def test_start_weigert(monkeypatch):
    monkeypatch.setattr(codescan, "_killswitch", lambda: True)
    with pytest.raises(codescan.CodescanFout, match="kill-switch"):
        codescan.start("pentest", door="t")
    monkeypatch.setattr(codescan, "_killswitch", lambda: False)
    monkeypatch.setattr(config, "CODESCAN_EIGENAARS", [])
    monkeypatch.setattr(config, "CODESCAN_IMAGE_PREFIXEN", [])
    with pytest.raises(codescan.CodescanFout, match="buiten scope"):
        codescan.start("pentest", door="t")
    monkeypatch.setattr(config, "CODESCAN_EIGENAARS", ["example-org"])
    assert codescan._lock.acquire(blocking=False)
    try:
        with pytest.raises(codescan.CodescanFout, match="loopt al"):
            codescan.start("pentest", door="t")
    finally:
        codescan._lock.release()


@db_nodig
def test_run_mislukt_gestopt_crash(monkeypatch):
    monkeypatch.setattr(codescan, "_killswitch", lambda: False)
    rid = codescan.start("pentest", door="t", uitvoerder=Nep({t: (2, "") for t in
                                                              ("git", "trivy", "grype")}), synchroon=True)
    assert codescan.get_run(rid)["status"] == "mislukt"
    monkeypatch.setattr(codescan, "_killswitch", lambda: False)
    codescan._stop_run.clear()

    def stop_na_kloon(argv):
        codescan.stop()
        return 0, ""
    rid = codescan.start("pentest", door="t", uitvoerder=Nep({"git": stop_na_kloon}), synchroon=True)
    assert codescan.get_run(rid)["status"] == "gestopt"
    monkeypatch.setattr(codescan, "scan", lambda *a, **k: 1 / 0)
    rid = codescan.start("pentest", door="t", uitvoerder=Nep(), synchroon=True)
    assert "ZeroDivisionError" in codescan.get_run(rid)["fout"]
    assert not codescan.bezig()


@db_nodig
def test_wees_opruimen():
    from backend import db
    rij = db.execute("""INSERT INTO codescan_runs (project, project_naam, status, aangemaakt_op)
                        VALUES ('pentest', 'P', 'bezig', now() - interval '1 hour') RETURNING id""")
    codescan.ruim_wezen_op()
    assert codescan.get_run(rij["id"])["status"] == "mislukt"


@db_nodig
def test_routes(c, monkeypatch):
    from backend import scanner
    monkeypatch.setattr(codescan, "_killswitch", lambda: False)
    monkeypatch.setattr(scanner, "container_status", lambda naam: "ontbreekt")
    nep = Nep()
    monkeypatch.setattr(codescan, "_echte_uitvoerder", lambda *a: nep)
    r = c.get("/codescan")
    assert r.status_code == 200 and "example-org/platform" in r.text
    r = c.post("/codescan/start", data={"project": "pentest"})
    assert r.status_code == 303 and r.headers["location"].startswith("/codescan/runs/")
    rid = int(r.headers["location"].rsplit("/", 1)[1])
    codescan._thread.join(timeout=20)
    r = c.get(f"/codescan/runs/{rid}")
    assert r.status_code == 200 and "lodash" in r.text and GEHEIM not in r.text
    r = c.get(f"/codescan/runs/{rid}.md")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"] and "lodash" in r.text
    assert c.get(f"/api/codescan/runs/{rid}").json()["id"] == rid
    assert c.get("/api/codescan").json()["projecten"][0]["slug"] == "pentest"
    assert "onbekend" in c.post("/codescan/start", data={"project": "x"}).headers["location"]
    assert "stop" in c.post("/codescan/stop").headers["location"]
    for pad in ("/codescan/runs/999999999", "/codescan/runs/999999999.md", "/api/codescan/runs/999999999"):
        assert c.get(pad).status_code == 404


def test_routes_zonder_beheerrechten(monkeypatch):
    from backend import auth, codescan_web
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    monkeypatch.setattr(auth, "mag_beheren_request", lambda req: False)
    for r in (codescan_web.start(object(), project="pentest"), codescan_web.stop_knop(object())):
        assert "beheerrechten" in r.headers["location"]


@db_nodig
def test_cli(monkeypatch, capsys):
    monkeypatch.setattr(codescan, "_killswitch", lambda: False)
    monkeypatch.setattr(codescan, "_echte_uitvoerder", lambda *a: Nep())
    assert codescan.main(["--status"]) == 0
    assert "pentest: in scope" in capsys.readouterr().out
    assert codescan.main([]) == 2
    assert codescan.main(["--project", "pentest"]) == 0
    assert "run #" in capsys.readouterr().out
    assert codescan.main(["--project", "weg"]) == 1
    assert codescan.main(["--all"]) == 0
