# =============================================================================
# tests/test_publiek_klaar.py  -  Release-check 14-12: publiek klaar houden
# =============================================================================
# WAT:   bewaakt de punten uit de release-check van main f9b08de:
#          (1) één namespace: elke repo-/image-/Discussions-link volgt NAMESPACE;
#          (2) CONTRIBUTING.md bestaat;
#          (3) de curl-one-liner staat onder [0.9.0] in de CHANGELOG;
#          (4) geen echte interne IP's in de repo (buiten tests/, die de lekscan
#              van scripts/publiek-scan.sh dekt): enkel voorbeeldnetten;
#          (5) één standaardpoort: .env.example, deploy/compose.yaml en beide installers;
#          (6) CI draait gitleaks met .gitleaks.toml én de lekscan.
#        Bron = jbogaert-labs/labstrike (20-12): er is geen export/.publicignore
#        meer; wat in git staat is publiek. Dependabot houdt de afhankelijkheden bij.
# WAAROM: elk punt liep al eens uit elkaar; een test houdt het zo.
# =============================================================================
import importlib.util
import ipaddress
import re
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def _namespace_module():
    spec = importlib.util.spec_from_file_location("namespace_script", ROOT / "scripts" / "namespace.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_namespace_op_een_plek():
    ns = (ROOT / "NAMESPACE").read_text().strip()
    assert re.fullmatch(r"[a-z0-9][a-z0-9-]*", ns), "GHCR eist kleine letters"
    assert _namespace_module().afwijkingen() == []
    # De installers, de docs-site en de README gebruiken dezelfde namespace.
    for rel in ("docs/install.sh", "docs/install.ps1", "mkdocs.yml", "README.md", "deploy/compose.yaml"):
        assert ns in (ROOT / rel).read_text(encoding="utf-8"), rel
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text()
    assert "cat NAMESPACE" in release and "jonasz1996" not in release.lower()


def test_contributing_bestaat():
    tekst = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "SECURITY.md" in tekst and "pytest" in tekst and "AGPL" in tekst


def test_one_liner_onder_090():
    tekst = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    onuitgebracht = tekst[tekst.index("## [Unreleased]"):tekst.index("## [0.9.0]")]
    v090 = tekst[tekst.index("## [0.9.0]"):]
    # Een oude release houdt het adres van toen (de repo heette nog pentest).
    regel = "curl -fsSL https://docs.jbogaert.be/labstrike/install.sh | bash".replace("labstrike", "pentest")
    assert regel in v090 and regel not in onuitgebracht


# Voorbeeldnetten die in de publieke tree mogen staan (documentatie, defaults, demo).
VOORBEELD = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8",          # "deze host"-bereik (bv. 0.0.0.1 in uitleg over IP-parsing)
    "10.0.0.0/16",        # voorbeeldwaarden in docs, code en tests
    "10.20.30.0/24",      # demonet (db/seed_demo.sql)
)]
# Volledige privé-bereiken (als CIDR) zijn geen adres van iemand.
BEREIKEN = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}


def _publieke_bestanden() -> list[str]:
    """Alles wat git kent, behalve de tests (die hebben eigen voorbeeldadressen en
    worden door de lekscan in CI gedekt). 20-12: geen .publicignore meer, de repo is de bron."""
    uit = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [rel for rel in uit.splitlines() if not rel.startswith(("tests/", "backend/tests/"))]


def test_geen_interne_ips_in_publieke_tree():
    fout = []
    for rel in _publieke_bestanden():
        p = ROOT / rel
        if not p.is_file():
            continue
        try:
            tekst = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for m in re.finditer(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(/\d{1,2})?(?![\d.]*\d)", tekst):
            if (m.group(1) + (m.group(2) or "")) in BEREIKEN:
                continue
            try:
                ip = ipaddress.ip_address(m.group(1))
            except ValueError:
                continue
            # Docker-standaardnetten (172.17-172.31) zijn geen eigen adressen.
            if ip in ipaddress.ip_network("172.16.0.0/12"):
                continue
            if ip.is_private and not ip.is_loopback and not ip.is_unspecified and not any(ip in n for n in VOORBEELD):
                fout.append(f"{rel}: {m.group(0)}")
    assert fout == [], "echte/onbekende interne adressen:\n" + "\n".join(fout)


def test_een_standaardpoort():
    env_voorbeeld = (ROOT / ".env.example").read_text()
    poort = re.search(r"^WEB_PORT=(\d+)$", env_voorbeeld, re.M).group(1)
    assert f"${{PORT:-{poort}}}" in (ROOT / "deploy" / "compose.yaml").read_text()
    assert f"PORT=${{PORT:-{poort}}}" in (ROOT / "docs" / "install.sh").read_text()
    assert f"else {{ '{poort}' }}" in (ROOT / "docs" / "install.ps1").read_text()
    for rel in ("README.md", "docs/install.md", "docs/install.nl.md"):
        assert "8091" not in (ROOT / rel).read_text(encoding="utf-8"), rel


def test_ci_draait_gitleaks_en_lekscan():
    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    stappen = " ".join(str(s.get("run", "")) for s in ci["jobs"]["docs"]["steps"])
    assert "sha256sum -c" in stappen
    assert "gitleaks dir . --config .gitleaks.toml" in stappen
    assert "gitleaks git . --config .gitleaks.toml" in stappen
    # 20-12: de adres-/naamscan draait op de repo zelf, bij elke PR.
    assert "scripts/publiek-scan.sh" in stappen
    assert (ROOT / ".gitleaks.toml").exists()


def test_geen_export_meer_en_dependabot_aan():
    # Bron = deze repo (20-12): de oude export (publiceer.yml met rsync --delete)
    # zou dit werk wissen, en .publicignore heeft geen betekenis meer.
    assert not (ROOT / ".github" / "workflows" / "publiceer.yml").exists()
    assert not (ROOT / ".publicignore").exists()
    db = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text())
    assert {u["package-ecosystem"] for u in db["updates"]} >= {"pip", "docker", "github-actions"}


def test_publieke_release_workflow_eigen_jobs():
    tekst = (ROOT / ".github" / "workflows" / "release.yml").read_text()
    wf = yaml.safe_load(tekst)
    assert wf[True] == {"release": {"types": ["published"]}}
    # Eigen jobs, niet de org-public-release.yml met image:false/docs:false.
    assert not any("uses" in j and "public-release.yml" in j["uses"] for j in wf["jobs"].values())
    assert {"images", "docs"} <= set(wf["jobs"])
    assert "gh release create" not in tekst and "git tag" not in tekst


def test_release_allow_smal():
    # grep -vEf: een lege regel zou ELKE treffer vrijgeven; dat mag nooit.
    regels = (ROOT / ".release-allow").read_text().splitlines()
    assert regels and all(r.strip() for r in regels)
    for r in regels:
        re.compile(r)
        # Nooit een heel blok vrijgeven zoals 192.168. of 10. zonder vervolg.
        assert r not in {r"192\.168", r"10\.", "jbogaert\\.be", "Jonasz1996"}
