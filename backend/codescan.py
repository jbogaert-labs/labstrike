# =============================================================================
# backend/codescan.py  -  Code and supply-chain scans of our OWN repositories and images
# =============================================================================
# WHAT:  Runs the public security scanners from the code-scan container
#        (Dockerfile.codescan) against one project and bundles the results:
#          repository : gitleaks (secrets in the git history), Semgrep (SAST),
#                       Trivy fs (vulnerable dependencies + misconfigurations),
#                       Grype dir (second opinion on dependencies), pip-audit
#                       (requirements*.txt), npm audit (package-lock.json),
#                       govulncheck (go.mod, only code that is really called),
#                       OpenSSF Scorecard (repository hygiene, needs a token);
#          images     : Trivy image + Grype registry for each published image.
#        A project is this platform itself (CODESCAN_PLATFORM_*) or an entry of
#        config/eigen-projecten.json ('repo' + optional 'images'). One run = one
#        project; the findings of all tools are normalised, de-duplicated (Trivy,
#        Grype and pip-audit often report the same CVE) and stored in codescan_runs.
# WHY:   Jonas (20-12): prepare the next round of hardening of our own software by
#        letting the pentest platform run the same scanners the CI uses, on demand,
#        for every own project, with one overview per project.
# SAFE:
#   - Nothing here connects to a server of ours: the tools read a git clone and query
#     GitHub, container registries and public advisory databases. Production is
#     never scanned by this module.
#   - Scope: only repositories on github.com whose owner is in CODESCAN_EIGENAARS and
#     images that start with one of CODESCAN_IMAGE_PREFIXEN. Anything else is refused
#     before a single command runs.
#   - Every command goes through scanner.voer_uit: logged in the action log BEFORE it
#     runs (strict), bounded by 'timeout', stoppable with the STOP button / kill switch.
#     The GitHub token travels in the exec environment, never in argv or the log.
#   - Secrets are never stored: gitleaks runs with --redact and we keep only rule,
#     file, line and commit. Semgrep code snippets are dropped.
#   - One code scan at a time; the clone is deleted after every run.
# =============================================================================
from __future__ import annotations

import base64
import json
import re
import shlex
import threading
from pathlib import Path

from . import db, hartslag
from .config import config
from .logging_setup import log

_log = log("codescan")

TOOLS = ("gitleaks", "semgrep", "trivy", "grype", "pip-audit", "npm-audit", "govulncheck", "scorecard")
ERNST = ("kritiek", "hoog", "middel", "laag", "info")
_RANG = {e: i for i, e in enumerate(ERNST)}
PLATFORM_SLUG = "pentest"
WERKMAP = "/data/work"

_REPO = re.compile(r"^https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$")
_IMAGE = re.compile(r"^[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?/[a-z0-9._/-]{1,200}"
                    r"(?::[A-Za-z0-9._-]{1,128})?(?:@sha256:[a-f0-9]{64})?$")


class CodescanFout(ValueError):
    """A scan could not start (unknown project, out of scope, already running)."""


class _Gestopt(RuntimeError):
    """STOP button or kill switch during a run."""


# =============================================================================
# 1) Projects and scope
# =============================================================================
def repo_in_scope(url: str) -> tuple[bool, str]:
    """(True, 'owner/name') or (False, reason). Only https://github.com/<owner>/<name>
    with an owner from CODESCAN_EIGENAARS: no other hosts, no local paths, no
    ssh/file URLs (git would follow those as well)."""
    m = _REPO.match((url or "").strip())
    if not m:
        return False, "geen https://github.com/<eigenaar>/<repo>-adres"
    eigenaar, naam = m.group(1).lower(), m.group(2)
    if naam in (".", ".."):
        return False, "ongeldige reponaam"
    if eigenaar not in config.CODESCAN_EIGENAARS:
        return False, "eigenaar niet in CODESCAN_EIGENAARS"
    return True, f"{eigenaar}/{naam}"


def image_in_scope(ref: str) -> tuple[bool, str]:
    """(True, ref) or (False, reason). The reference must be well-formed and start with
    one of CODESCAN_IMAGE_PREFIXEN (so only our own registry namespace)."""
    ref = (ref or "").strip()
    if not _IMAGE.match(ref) or ".." in ref:
        return False, "ongeldige image-referentie"
    if not any(ref.lower().startswith(p) for p in config.CODESCAN_IMAGE_PREFIXEN):
        return False, "image niet onder CODESCAN_IMAGE_PREFIXEN"
    return True, ref


def projecten() -> list[dict]:
    """The platform itself + every project from the manifest, each with its scope
    verdict per target. A project without a single in-scope target cannot start."""
    rauw: list[dict] = []
    if config.CODESCAN_PLATFORM_REPO or config.CODESCAN_PLATFORM_IMAGES:
        rauw.append({"slug": PLATFORM_SLUG, "naam": "Pentest orchestrator",
                     "repo": config.CODESCAN_PLATFORM_REPO, "images": list(config.CODESCAN_PLATFORM_IMAGES)})
    try:
        from . import eigenprojecten
        for p in eigenprojecten.lijst():
            if p["slug"] == PLATFORM_SLUG:
                continue
            rauw.append({"slug": p["slug"], "naam": p["naam"], "repo": p["repo"], "images": p.get("images") or []})
    except Exception as e:   # broken manifest: the platform itself stays scannable
        _log.warning("manifest unreadable for code scan: %s", type(e).__name__)
    uit = []
    for p in rauw:
        repo_ok, repo_info = repo_in_scope(p["repo"]) if p["repo"] else (False, "geen repo")
        images = []
        for ref in p["images"]:
            ok, info = image_in_scope(ref)
            images.append({"ref": ref, "ok": ok, "reden": "" if ok else info})
        uit.append({**p, "repo_ok": repo_ok, "repo_naam": repo_info if repo_ok else "",
                    "repo_reden": "" if repo_ok else repo_info, "images": images,
                    "startbaar": repo_ok or any(i["ok"] for i in images)})
    return uit


def get_project(slug: str) -> dict | None:
    return next((p for p in projecten() if p["slug"] == slug), None)


# =============================================================================
# 2) Commands (pure functions: argv lists, never a shell string with input)
# =============================================================================
def _t() -> str:
    return str(config.CODESCAN_TIMEOUT_MIN * 60)


def cmd_clone(url: str, doel: str) -> list[str]:
    """Clone without hooks, without file:// transport and without a credential helper.
    Full history by default so gitleaks sees every commit."""
    diepte = ["--depth", str(config.CODESCAN_GIT_DIEPTE)] if config.CODESCAN_GIT_DIEPTE else []
    return ["timeout", _t(), "git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never",
            "-c", "credential.helper=", "clone", "--quiet", "--no-tags", "--single-branch", *diepte,
            "--", url, doel]


def cmd_zoek_manifesten(repo: str) -> list[str]:
    """Dependency manifests for pip-audit, npm audit and govulncheck (depth <= 4,
    skipping vendored and installed code)."""
    return ["timeout", "60", "find", repo, "-maxdepth", "4",
            "(", "-name", "node_modules", "-o", "-name", ".git", "-o", "-name", "vendor", ")", "-prune",
            "-o", "-type", "f", "(", "-name", "requirements*.txt", "-o", "-name", "package-lock.json",
            "-o", "-name", "go.mod", ")", "-print"]


def cmd_gitleaks(repo: str) -> list[str]:
    return ["timeout", _t(), "gitleaks", "git", "--no-banner", "--redact=100", "--report-format", "json",
            "--report-path", "/dev/stdout", "--exit-code", "0", "--log-level", "error", repo]


def cmd_semgrep(repo: str) -> list[str]:
    return ["timeout", _t(), "semgrep", "scan", "--config", config.CODESCAN_SEMGREP_CONFIG, "--json",
            "--quiet", "--metrics", "off", "--disable-version-check", "--timeout", "30", repo]


def cmd_trivy_fs(repo: str) -> list[str]:
    # Secrets are gitleaks' job; Trivy does dependencies and misconfigurations.
    return ["timeout", _t(), "trivy", "fs", "--quiet", "--format", "json", "--scanners", "vuln,misconfig",
            "--skip-version-check", "--disable-telemetry", repo]


def cmd_trivy_image(ref: str) -> list[str]:
    # Pulled straight from the registry (no Docker socket in the code-scan container).
    return ["timeout", _t(), "trivy", "image", "--quiet", "--format", "json", "--scanners", "vuln",
            "--image-src", "remote", "--skip-version-check", "--disable-telemetry", ref]


def cmd_grype(bron: str) -> list[str]:
    """bron = 'dir:<path>' or 'registry:<image>'."""
    return ["timeout", _t(), "grype", bron, "-o", "json", "-q"]


def cmd_pip_audit(bestand: str) -> list[str]:
    # --no-deps --disable-pip: audit exactly the pins in the file, without installing anything.
    return ["timeout", _t(), "pip-audit", "-r", bestand, "--no-deps", "--disable-pip", "--format", "json",
            "--progress-spinner", "off", "--cache-dir", "/data/cache/pip-audit"]


def cmd_npm_audit(map_: str) -> list[str]:
    return ["timeout", _t(), "npm", "audit", "--json", "--package-lock-only", "--prefix", map_]


def cmd_govulncheck(map_: str) -> list[str]:
    return ["timeout", _t(), "govulncheck", "-C", map_, "-format", "json", "./..."]


def cmd_scorecard(repo_naam: str) -> list[str]:
    return ["timeout", _t(), "scorecard", f"--repo=github.com/{repo_naam}", "--format", "json"]


def _token() -> str:
    pad = config.CODESCAN_GITHUB_TOKEN_FILE
    if not pad:
        return ""
    try:
        return Path(pad).read_text(encoding="utf-8").strip()
    except OSError:
        _log.warning("CODESCAN_GITHUB_TOKEN_FILE unreadable")
        return ""


def git_omgeving(token: str) -> dict | None:
    """Token for a private clone via GIT_CONFIG_* (only for github.com), so it never
    appears in argv, the action log or .git/config of the clone."""
    if not token:
        return None
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
            "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}"}


# =============================================================================
# 3) Parsers: normalised findings, never secret values or source code
# =============================================================================
def _kort(tekst, n: int = 200) -> str:
    return re.sub(r"\s+", " ", str(tekst or "")).strip()[:n]


def _vind(tool: str, check: str, titel: str, ernst: str, *, pad: str = "", pakket: str = "",
          versie: str = "", fix: str = "", ref: str = "", ids=()) -> dict:
    return {"tool": tool, "tools": [tool], "check": _kort(check, 120), "titel": _kort(titel, 200) or check,
            "ernst": ernst if ernst in _RANG else "info", "pad": _kort(pad, 240), "pakket": _kort(pakket, 120),
            "versie": _kort(versie, 60), "fix": _kort(fix, 120), "ref": _kort(ref, 240),
            "ids": sorted({str(i) for i in ids if i})}


def _json(tekst: str, standaard):
    try:
        return json.loads(tekst or "")
    except ValueError:
        return standaard


def parse_gitleaks(tekst: str) -> list[dict]:
    rijen = _json(tekst, [])
    uit = []
    for r in rijen if isinstance(rijen, list) else []:
        if not isinstance(r, dict):
            continue
        regel = str(r.get("RuleID") or "secret")
        commit = str(r.get("Commit") or "")[:12]
        uit.append(_vind("gitleaks", f"gitleaks:{regel}", f"Secret in git history: {r.get('Description') or regel}",
                         "hoog", pad=f"{r.get('File') or ''}:{r.get('StartLine') or ''}",
                         fix="rotate the secret, then remove it from history",
                         ref=f"commit {commit}" if commit else ""))
    return uit


_SEMGREP = {"ERROR": "hoog", "WARNING": "middel", "INFO": "laag"}


def parse_semgrep(tekst: str) -> list[dict]:
    d = _json(tekst, {})
    uit = []
    for r in (d.get("results") or []) if isinstance(d, dict) else []:
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        refs = meta.get("references") or []
        cwe = meta.get("cwe") or []
        # extra.lines (the matched source code) is deliberately not kept.
        uit.append(_vind("semgrep", f"semgrep:{r.get('check_id')}", extra.get("message") or r.get("check_id"),
                         _SEMGREP.get(str(extra.get("severity") or "").upper(), "info"),
                         pad=f"{r.get('path') or ''}:{(r.get('start') or {}).get('line') or ''}",
                         ref=(refs[0] if isinstance(refs, list) and refs else "")
                         or (cwe[0] if isinstance(cwe, list) and cwe else "")))
    return uit


_TRIVY = {"CRITICAL": "kritiek", "HIGH": "hoog", "MEDIUM": "middel", "LOW": "laag"}


def parse_trivy(tekst: str, doel: str = "") -> list[dict]:
    d = _json(tekst, {})
    uit = []
    for res in (d.get("Results") or []) if isinstance(d, dict) else []:
        pad = str(res.get("Target") or doel)
        for v in res.get("Vulnerabilities") or []:
            vid = str(v.get("VulnerabilityID") or "")
            uit.append(_vind("trivy", f"vuln:{vid}", v.get("Title") or vid,
                             _TRIVY.get(str(v.get("Severity") or "").upper(), "info"), pad=pad,
                             pakket=v.get("PkgName") or "", versie=v.get("InstalledVersion") or "",
                             fix=v.get("FixedVersion") or "", ref=v.get("PrimaryURL") or vid,
                             ids=[vid, *(v.get("VendorIDs") or [])]))
        for m in res.get("Misconfigurations") or []:
            if str(m.get("Status") or "FAIL").upper() != "FAIL":
                continue
            mid = str(m.get("AVDID") or m.get("ID") or "")
            uit.append(_vind("trivy", f"config:{mid}", m.get("Title") or mid,
                             _TRIVY.get(str(m.get("Severity") or "").upper(), "info"), pad=pad,
                             fix=m.get("Resolution") or "", ref=m.get("PrimaryURL") or mid))
    return uit


_GRYPE = {"critical": "kritiek", "high": "hoog", "medium": "middel", "low": "laag", "negligible": "info"}


def parse_grype(tekst: str, doel: str = "") -> list[dict]:
    d = _json(tekst, {})
    uit = []
    for m in (d.get("matches") or []) if isinstance(d, dict) else []:
        v, a = m.get("vulnerability") or {}, m.get("artifact") or {}
        vid = str(v.get("id") or "")
        locs = a.get("locations") or []
        pad = str(locs[0].get("path") or "") if locs and isinstance(locs[0], dict) else doel
        fix = v.get("fix") or {}
        gerelateerd = [x.get("id") for x in (m.get("relatedVulnerabilities") or []) if isinstance(x, dict)]
        uit.append(_vind("grype", f"vuln:{vid}", v.get("description") or vid,
                         _GRYPE.get(str(v.get("severity") or "").lower(), "info"), pad=pad or doel,
                         pakket=a.get("name") or "", versie=a.get("version") or "",
                         fix=", ".join(fix.get("versions") or []), ref=v.get("dataSource") or vid,
                         ids=[vid, *gerelateerd]))
    return uit


def parse_pip_audit(tekst: str, bestand: str = "") -> list[dict]:
    d = _json(tekst, {})
    uit = []
    for dep in (d.get("dependencies") or []) if isinstance(d, dict) else []:
        for v in dep.get("vulns") or []:
            vid = str(v.get("id") or "")
            # pip-audit has no severity; 'middel' until Trivy/Grype (same CVE) say otherwise.
            uit.append(_vind("pip-audit", f"vuln:{vid}", v.get("description") or vid, "middel", pad=bestand,
                             pakket=dep.get("name") or "", versie=dep.get("version") or "",
                             fix=", ".join(v.get("fix_versions") or []), ref=vid,
                             ids=[vid, *(v.get("aliases") or [])]))
    return uit


_NPM = {"critical": "kritiek", "high": "hoog", "moderate": "middel", "low": "laag", "info": "info"}


def parse_npm_audit(tekst: str, bestand: str = "") -> list[dict]:
    d = _json(tekst, {})
    uit = []
    for naam, v in ((d.get("vulnerabilities") or {}) if isinstance(d, dict) else {}).items():
        if not isinstance(v, dict):
            continue
        bronnen = [x for x in (v.get("via") or []) if isinstance(x, dict)]
        if not bronnen:      # only vulnerable through another package: reported there
            continue
        eerste = bronnen[0]
        meer = f" (+{len(bronnen) - 1} more advisories)" if len(bronnen) > 1 else ""
        ghsa = [str(x.get("url") or "").rsplit("/", 1)[-1] for x in bronnen if x.get("url")]
        fix = v.get("fixAvailable")
        uit.append(_vind("npm-audit", f"npm:{naam}", f"{eerste.get('title') or naam}{meer}",
                         _NPM.get(str(v.get("severity") or "").lower(), "info"), pad=bestand,
                         pakket=naam, versie=str(v.get("range") or ""),
                         fix="npm audit fix" if fix is True else (f"{fix.get('name')}@{fix.get('version')}"
                                                                  if isinstance(fix, dict) else ""),
                         ref=eerste.get("url") or "", ids=ghsa))
    return uit


def _json_stroom(tekst: str) -> list:
    """govulncheck -format json writes a stream of (pretty-printed) JSON objects."""
    uit, dec, i, tekst = [], json.JSONDecoder(), 0, tekst or ""
    while i < len(tekst):
        while i < len(tekst) and tekst[i] in " \t\r\n":
            i += 1
        if i >= len(tekst):
            break
        try:
            obj, i = dec.raw_decode(tekst, i)
        except ValueError:
            break
        uit.append(obj)
    return uit


def parse_govulncheck(tekst: str, map_: str = "") -> list[dict]:
    """Only findings whose trace reaches a function are 'hoog' (the vulnerable code is
    called); imported-but-not-called is 'laag', required-but-not-imported is 'info'."""
    osv, beste = {}, {}
    for obj in _json_stroom(tekst):
        if not isinstance(obj, dict):
            continue
        if isinstance(obj.get("osv"), dict):
            o = obj["osv"]
            osv[o.get("id")] = o
        f = obj.get("finding")
        if isinstance(f, dict) and f.get("osv"):
            spoor = (f.get("trace") or [{}])[0] or {}
            ernst = "hoog" if spoor.get("function") else ("laag" if spoor.get("package") else "info")
            sleutel = (f["osv"], spoor.get("module"))
            if sleutel not in beste or _RANG[ernst] < _RANG[beste[sleutel][0]]:
                beste[sleutel] = (ernst, spoor, f.get("fixed_version") or "")
    uit = []
    for (vid, module), (ernst, spoor, fix) in beste.items():
        o = osv.get(vid) or {}
        uit.append(_vind("govulncheck", f"vuln:{vid}", o.get("summary") or vid, ernst, pad=map_,
                         pakket=module or "", versie=spoor.get("version") or "", fix=fix,
                         ref=f"https://pkg.go.dev/vuln/{vid}", ids=[vid, *(o.get("aliases") or [])]))
    return uit


# OpenSSF Scorecard risk level per check (from the Scorecard documentation).
_SCORECARD_RISICO = {
    "Dangerous-Workflow": "kritiek", "Binary-Artifacts": "hoog", "Branch-Protection": "hoog",
    "Code-Review": "hoog", "Dependency-Update-Tool": "hoog", "Maintained": "hoog",
    "Signed-Releases": "hoog", "Token-Permissions": "hoog", "Vulnerabilities": "hoog", "Webhooks": "hoog",
    "Fuzzing": "middel", "Packaging": "middel", "Pinned-Dependencies": "middel", "SAST": "middel",
    "Security-Policy": "middel", "CI-Tests": "laag", "CII-Best-Practices": "laag", "Contributors": "laag",
    "License": "laag",
}


def parse_scorecard(tekst: str) -> tuple[list[dict], float | None]:
    """Checks below 5/10 get their Scorecard risk level, 5-9 'laag'; 10/10 and
    'not applicable' (-1) are not findings. Also returns the overall score."""
    d = _json(tekst, {})
    if not isinstance(d, dict):
        return [], None
    uit = []
    for c in d.get("checks") or []:
        try:
            score = int(c.get("score"))
        except (TypeError, ValueError):
            continue
        if score < 0 or score >= 10:
            continue
        naam = str(c.get("name") or "")
        ernst = _SCORECARD_RISICO.get(naam, "middel") if score < 5 else "laag"
        uit.append(_vind("scorecard", f"scorecard:{naam}", f"Scorecard {naam}: {score}/10 — {c.get('reason') or ''}",
                         ernst, ref=(c.get("documentation") or {}).get("url") or ""))
    try:
        totaal = float(d.get("score"))
    except (TypeError, ValueError):
        totaal = None
    return uit, totaal


# =============================================================================
# 4) Bundling: de-duplicate across tools, count, sort
# =============================================================================
def ontdubbel(bevindingen: list[dict]) -> list[dict]:
    """The same vulnerability in the same package+version reported by several tools
    (Trivy, Grype, pip-audit, npm audit, govulncheck) becomes one finding with every
    tool listed and the HIGHEST severity. Matching on any shared id (CVE/GHSA/PYSEC/GO)."""
    uit: list[dict] = []
    index: dict[tuple, dict] = {}
    for b in bevindingen:
        doel = None
        if b["ids"] and b["pakket"]:
            for i in b["ids"]:
                doel = index.get((b["pakket"].lower(), b["versie"], i))
                if doel:
                    break
        if doel is None:
            doel = {**b, "tools": list(b["tools"]), "ids": list(b["ids"])}
            uit.append(doel)
        else:
            for t in b["tools"]:
                if t not in doel["tools"]:
                    doel["tools"].append(t)
            doel["ids"] = sorted(set(doel["ids"]) | set(b["ids"]))
            if _RANG[b["ernst"]] < _RANG[doel["ernst"]]:
                doel["ernst"] = b["ernst"]
            for veld in ("fix", "ref"):
                if not doel[veld] and b[veld]:
                    doel[veld] = b[veld]
            # A tool without a title falls back to the id; take a real title from another tool.
            if doel["titel"] in (doel["check"], *doel["ids"]) and b["titel"] not in (b["check"], *b["ids"]):
                doel["titel"] = b["titel"]
        if doel["pakket"]:
            for i in doel["ids"]:
                index[(doel["pakket"].lower(), doel["versie"], i)] = doel
    uit.sort(key=lambda b: (_RANG[b["ernst"]], b["tool"], b["pakket"], b["check"]))
    return uit


def telling(bevindingen: list[dict]) -> dict:
    t = {e: 0 for e in ERNST}
    for b in bevindingen:
        t[b["ernst"]] = t.get(b["ernst"], 0) + 1
    return t


# =============================================================================
# 5) The scan itself (independent of Docker: 'uitvoerder' runs one argv)
# =============================================================================
def _echte_uitvoerder(project: dict, run_id: int, stop):
    from . import scanner

    def uitvoerder(argv: list[str], omgeving: dict | None = None) -> tuple[int, str]:
        try:
            return scanner.voer_uit(config.CODESCAN_CONTAINER, argv, doel=f"codescan:{project['slug']}",
                                    stop=stop, omgeving=omgeving, actie="codescan")
        except scanner.ScannerGestopt as e:
            raise _Gestopt(str(e))
    return uitvoerder


def scan(project: dict, uitvoerder, *, run_id: int = 0, stop=lambda: False, token: str = "") -> dict:
    """Runs every enabled tool for this project and returns
    {'tools': {tool: {status, aantal, doelen}}, 'bevindingen': [...], 'scorecard': float|None}.
    Tool status: ok | deels | fout | overgeslagen | n.v.t. A failing tool never stops the others."""
    aan = [t for t in config.CODESCAN_TOOLS if t in TOOLS]
    tools: dict[str, dict] = {t: {"status": "n.v.t.", "aantal": 0, "doelen": 0, "mislukt": 0, "reden": ""}
                              for t in aan}
    alle: list[dict] = []
    scorecard_score = None

    def _check_stop():
        if stop():
            raise _Gestopt("gestopt via STOP-knop/kill-switch")

    def _draai(tool: str, argv: list[str], parser, *pargs, omgeving=None, ok_codes=(0,)):
        """One tool invocation; records status and findings. Exit codes other than
        ok_codes without parsable output count as an error for this tool."""
        _check_stop()
        info = tools[tool]
        info["doelen"] += 1

        def _mislukt(reden: str):
            # Status per tool: ok (every target), deels (some targets failed), fout (all failed).
            info["mislukt"] += 1
            info["reden"] = info["reden"] or reden
            info["status"] = "fout" if info["mislukt"] == info["doelen"] else "deels"
        try:
            code, out = uitvoerder(argv, omgeving)
        except _Gestopt:
            raise
        except Exception as e:
            _mislukt(_kort(f"{type(e).__name__}: {e}", 160))
            return None
        res = parser(out, *pargs)
        gevonden = res[0] if isinstance(res, tuple) else res
        if code not in ok_codes and not gevonden and not (out or "").strip().startswith(("{", "[")):
            _mislukt(f"exit {code}")
            return None
        info["status"] = "deels" if info["mislukt"] else "ok"
        for b in gevonden:
            # Paths relative to the repository root (the clone directory is meaningless later).
            b["pad"] = b["pad"].replace(repo + "/", "")
        info["aantal"] += len(gevonden)
        alle.extend(gevonden)
        return res

    werk = f"{WERKMAP}/run-{int(run_id)}"
    repo = f"{werk}/repo"
    repo_tools = [t for t in aan if t not in ("scorecard",)]
    if project.get("repo_ok"):
        try:
            _check_stop()
            uitvoerder(["timeout", "120", "rm", "-rf", werk], None)
            uitvoerder(["timeout", "30", "mkdir", "-p", werk], None)
            code, _ = uitvoerder(cmd_clone(project["repo"], repo), git_omgeving(token))
            if code != 0:
                for t in repo_tools:
                    tools[t].update(status="fout", reden="git clone mislukt")
            else:
                _, lijst = uitvoerder(cmd_zoek_manifesten(repo), None)
                bestanden = sorted({r.strip() for r in (lijst or "").splitlines() if r.strip().startswith(repo + "/")})
                rel = lambda p: p[len(repo) + 1:]   # noqa: E731 - path inside the repo for the report
                if "gitleaks" in aan:
                    _draai("gitleaks", cmd_gitleaks(repo), parse_gitleaks)
                if "semgrep" in aan:
                    _draai("semgrep", cmd_semgrep(repo), parse_semgrep, ok_codes=(0, 1))
                if "trivy" in aan:
                    _draai("trivy", cmd_trivy_fs(repo), parse_trivy, "repo")
                if "grype" in aan:
                    _draai("grype", cmd_grype(f"dir:{repo}"), parse_grype, "repo")
                if "pip-audit" in aan:
                    for f in [b for b in bestanden if Path(b).name.startswith("requirements")]:
                        _draai("pip-audit", cmd_pip_audit(f), parse_pip_audit, rel(f), ok_codes=(0, 1))
                if "npm-audit" in aan:
                    for f in [b for b in bestanden if Path(b).name == "package-lock.json"]:
                        _draai("npm-audit", cmd_npm_audit(str(Path(f).parent)), parse_npm_audit, rel(f),
                               ok_codes=(0, 1))
                if "govulncheck" in aan:
                    for f in [b for b in bestanden if Path(b).name == "go.mod"]:
                        _draai("govulncheck", cmd_govulncheck(str(Path(f).parent)), parse_govulncheck,
                               rel(str(Path(f).parent)) or ".", ok_codes=(0, 3))
        finally:
            try:
                uitvoerder(["timeout", "120", "rm", "-rf", werk], None)
            except Exception:
                pass
    else:
        for t in repo_tools:
            tools[t].update(status="overgeslagen", reden=project.get("repo_reden") or "geen repo")

    for img in [i for i in project.get("images") or [] if i.get("ok")]:
        if "trivy" in aan:
            _draai("trivy", cmd_trivy_image(img["ref"]), parse_trivy, img["ref"])
        if "grype" in aan:
            _draai("grype", cmd_grype(f"registry:{img['ref']}"), parse_grype, img["ref"])

    if "scorecard" in aan:
        if not project.get("repo_ok"):
            tools["scorecard"].update(status="overgeslagen", reden=project.get("repo_reden") or "geen repo")
        elif not token:
            tools["scorecard"].update(status="overgeslagen", reden="geen CODESCAN_GITHUB_TOKEN_FILE")
        else:
            res = _draai("scorecard", cmd_scorecard(project["repo_naam"]), parse_scorecard,
                         omgeving={"GITHUB_AUTH_TOKEN": token})
            if res:
                scorecard_score = res[1]
    return {"tools": tools, "bevindingen": ontdubbel(alle), "scorecard": scorecard_score}


# =============================================================================
# 6) Start + background run (one at a time) + storage
# =============================================================================
_lock = threading.Lock()
_stop_run = threading.Event()
_thread: threading.Thread | None = None


def bezig() -> bool:
    return _lock.locked()


def stop() -> None:
    _stop_run.set()


def _killswitch() -> bool:
    from . import webpentest
    return webpentest._killswitch()


def ruim_wezen_op(force: bool = False) -> None:
    """Runs still 'bezig' while nothing runs here (restart) -> 'mislukt'."""
    if bezig() and not force:
        return
    db.execute("""UPDATE codescan_runs SET status = 'mislukt', klaar_op = now(),
                      fout = 'onderbroken (orchestrator herstart)'
                  WHERE status IN ('wachtrij', 'bezig') AND """ + hartslag.WEES_SQL)


def stop_en_ruim_op(wacht: float = 5.0) -> None:
    stop()
    t = _thread
    if t is not None and t.is_alive():
        t.join(timeout=max(0.0, wacht))
    ruim_wezen_op()


def start(slug: str, *, door: str, uitvoerder=None, synchroon: bool = False) -> int:
    """Validates and starts a code scan of one project. HARD GATES: project known;
    at least one target in scope; nothing else running; kill switch off."""
    project = get_project(slug)
    if not project:
        raise CodescanFout("onbekend project")
    if not project["startbaar"]:
        raise CodescanFout(f"buiten scope: {project['repo_reden'] or 'geen repo of image in scope'}")
    if _killswitch():
        raise CodescanFout("kill-switch staat aan")
    if not _lock.acquire(blocking=False):
        raise CodescanFout("er loopt al een code-scan; wacht of stop hem")
    try:
        ruim_wezen_op(force=True)
        rij = db.execute(
            """INSERT INTO codescan_runs (project, project_naam, repo, images, status, gestart_door)
               VALUES (%s, %s, %s, %s, 'wachtrij', %s) RETURNING id""",
            (project["slug"], project["naam"], project["repo"] if project["repo_ok"] else "",
             [i["ref"] for i in project["images"] if i["ok"]], door))
        run_id = int(rij["id"])
    except Exception:
        _lock.release()
        raise
    _stop_run.clear()
    # Log the slug of the matched manifest entry, never the raw form value (log injection).
    _log.info("code scan #%s started: project=%s by=%s", run_id, project["slug"], door)
    if synchroon:
        _draai(run_id, project, uitvoerder)
    else:
        global _thread
        _thread = threading.Thread(target=_draai, args=(run_id, project, uitvoerder), daemon=True,
                                   name=f"codescan-{run_id}")
        _thread.start()
    return run_id


def _draai(run_id: int, project: dict, uitvoerder) -> None:
    """The actual run. ALWAYS releases the lock."""
    stop_hartslag = None
    try:
        db.execute("UPDATE codescan_runs SET status='bezig', gestart_op=now() WHERE id=%s", (run_id,))
        stop_hartslag = hartslag.begin("codescan_runs", run_id)
        stopf = lambda: _stop_run.is_set() or _killswitch()   # noqa: E731
        ux = uitvoerder or _echte_uitvoerder(project, run_id, stopf)
        status, fout = "klaar", None
        try:
            res = scan(project, ux, run_id=run_id, stop=stopf, token=_token())
        except _Gestopt as e:
            res, status, fout = {"tools": {}, "bevindingen": [], "scorecard": None}, "gestopt", str(e)
        if status == "klaar" and res["tools"] and all(t["status"] in ("fout", "overgeslagen", "n.v.t.")
                                                      for t in res["tools"].values()) \
                and any(t["status"] == "fout" for t in res["tools"].values()):
            status, fout = "mislukt", "geen enkele scanner kon draaien"
        db.execute(
            """UPDATE codescan_runs SET status=%s, klaar_op=now(), fout=%s, tools=%s::jsonb,
                      bevindingen=%s::jsonb, telling=%s::jsonb, scorecard=%s WHERE id=%s""",
            (status, fout, json.dumps(res["tools"]), json.dumps(res["bevindingen"]),
             json.dumps(telling(res["bevindingen"])), res["scorecard"], run_id))
        _log.info("code scan #%s %s: %s finding(s)", run_id, status, len(res["bevindingen"]))
    except Exception as e:
        _log.exception("code scan #%s crashed", run_id)
        try:
            db.execute("UPDATE codescan_runs SET status='mislukt', klaar_op=now(), fout=%s WHERE id=%s",
                       (f"interne fout: {type(e).__name__}", run_id))
        except Exception:
            pass
    finally:
        if stop_hartslag:
            stop_hartslag()
        _lock.release()


# =============================================================================
# 7) Reading back (UI/API/CLI)
# =============================================================================
_KOLOMMEN = ("id, project, project_naam, repo, images, status, gestart_door, aangemaakt_op, gestart_op, "
             "klaar_op, tools, telling, scorecard, fout")


def runs(limiet: int = 30, project: str | None = None) -> list[dict]:
    if project:
        return db.query(f"SELECT {_KOLOMMEN} FROM codescan_runs WHERE project = %s "   # noqa: S608
                        "ORDER BY id DESC LIMIT %s", (project, limiet))
    return db.query(f"SELECT {_KOLOMMEN} FROM codescan_runs ORDER BY id DESC LIMIT %s", (limiet,))  # noqa: S608


def get_run(run_id: int) -> dict | None:
    rij = db.query(f"SELECT {_KOLOMMEN}, bevindingen FROM codescan_runs WHERE id = %s", (run_id,))  # noqa: S608
    return rij[0] if rij else None


def per_project() -> list[dict]:
    """Every project with its scope verdict and latest completed run (the bundle)."""
    laatste = {r["project"]: r for r in db.query(
        f"""SELECT DISTINCT ON (project) {_KOLOMMEN} FROM codescan_runs
            WHERE status IN ('klaar', 'gestopt', 'mislukt') ORDER BY project, id DESC""")}  # noqa: S608
    return [{**p, "laatste": laatste.get(p["slug"])} for p in projecten()]


def markdown(run: dict) -> str:
    """Plain report of one run (for download / sharing in an issue)."""
    t = run.get("telling") or {}
    regels = [f"# Code scan #{run['id']}: {run['project_naam']}", "",
              f"- Repository: {run['repo'] or '-'}",
              f"- Images: {', '.join(run['images'] or []) or '-'}",
              f"- Status: {run['status']}" + (f" ({run['fout']})" if run.get("fout") else ""),
              "- Findings: " + ", ".join(f"{e} {t.get(e, 0)}" for e in ERNST)]
    if run.get("scorecard") is not None:
        regels.append(f"- OpenSSF Scorecard: {run['scorecard']}/10")
    regels += ["", "## Scanners", "", "| Tool | Status | Targets | Findings | Note |", "|---|---|---|---|---|"]
    for naam, i in (run.get("tools") or {}).items():
        regels.append(f"| {naam} | {i.get('status')} | {i.get('doelen', 0)} | {i.get('aantal', 0)} | "
                      f"{_md(i.get('reden') or '')} |")
    regels += ["", "## Findings", "", "| Severity | Tools | Finding | Package | Fix | Location | Reference |",
               "|---|---|---|---|---|---|---|"]
    for b in run.get("bevindingen") or []:
        pakket = f"{b['pakket']} {b['versie']}".strip()
        regels.append(f"| {b['ernst']} | {', '.join(b['tools'])} | {_md(b['titel'])} | {_md(pakket)} | "
                      f"{_md(b['fix'])} | {_md(b['pad'])} | {_md(b['ref'])} |")
    return "\n".join(regels) + "\n"


def _md(tekst: str) -> str:
    return str(tekst or "").replace("|", "\\|").replace("\n", " ")


def commando_tekst(argv: list[str]) -> str:
    """For the docs/tests: how a command looks in the action log."""
    return " ".join(shlex.quote(a) for a in argv)


# =============================================================================
# 8) CLI: python -m backend.codescan --project <slug> | --all | --status
# =============================================================================
def main(argv: list[str] | None = None) -> int:
    import argparse
    p = argparse.ArgumentParser(prog="python -m backend.codescan",
                                description="Code and supply-chain scans of your own repositories and images.")
    p.add_argument("--project", action="append", default=[], help="project slug (repeatable)")
    p.add_argument("--all", "--alle", dest="alle", action="store_true", help="every project in scope")
    p.add_argument("--status", action="store_true", help="list projects and their latest scan")
    a = p.parse_args(argv)
    if a.status or not (a.project or a.alle):
        for pr in per_project():
            l = pr["laatste"]
            stand = (f"#{l['id']} {l['status']} " + " ".join(f"{e}={(l['telling'] or {}).get(e, 0)}"
                                                              for e in ERNST[:3])) if l else "never scanned"
            scope = "in scope" if pr["startbaar"] else f"out of scope ({pr['repo_reden']})"
            print(f"- {pr['slug']}: {scope} · {stand}")
        return 0 if a.status else 2
    slugs = [pr["slug"] for pr in projecten() if pr["startbaar"]] if a.alle else a.project
    fouten = 0
    for slug in slugs:
        try:
            rid = start(slug, door="cli", synchroon=True)
        except CodescanFout as e:
            print(f"{slug}: not started: {e}")
            fouten += 1
            continue
        r = get_run(rid) or {}
        print(f"{slug}: run #{rid} {r.get('status')} · " +
              " ".join(f"{e}={(r.get('telling') or {}).get(e, 0)}" for e in ERNST))
        fouten += r.get("status") != "klaar"
    return 1 if fouten else 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
