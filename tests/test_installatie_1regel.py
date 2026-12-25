# =============================================================================
# tests/test_installatie_1regel.py  -  1-regel-installatie (docs/install.sh/.ps1)
# =============================================================================
# WAT:   bewaakt de afspraken van de beheerder (14-12, online zetten):
#          - deploy/compose.yaml (wat de scripts ophalen): images gepind op VERSION,
#            dezelfde veilige stand als de plugin, geheimen via compose-secrets uit .env,
#            geen eigen IP's/hostnamen;
#          - docs/install.sh: bash met set -euo pipefail, shellcheck -S warning schoon,
#            haalt deploy/compose.yaml van de laatste release, maakt .env (600) met willekeurige
#            geheimen en overschrijft een bestaande .env NOOIT; zonder Docker en zonder
#            terminal een duidelijke fout;
#          - docs/install.ps1: RandomNumberGenerator, winget-aanbod, geen 'exit';
#          - de vereistentabel in README.md en docs/install(.nl).md toont exact de
#            waarden uit de scripts;
#          - README-volgorde en de vaste "About this project"-zin.
# WAAROM: dit is het eerste wat een nieuwe gebruiker draait; een vast geheim, een
#        overschreven .env of een tabel die iets anders zegt dan het script is meteen fout.
# =============================================================================
import ipaddress
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SH = ROOT / "docs" / "install.sh"
PS1 = ROOT / "docs" / "install.ps1"
COMPOSE = ROOT / "deploy" / "compose.yaml"
VERSIE = (ROOT / "VERSION").read_text().strip()
# Namespace op één plek (NAMESPACE, scripts/namespace.py).
NS = (ROOT / "NAMESPACE").read_text().strip()
TABELLEN = [ROOT / "README.md", ROOT / "docs" / "install.md", ROOT / "docs" / "install.nl.md"]


def _sh_const(naam: str) -> int:
    return int(re.search(rf"^{naam}=(\d+)$", SH.read_text(), re.M).group(1))


def _ps_const(naam: str) -> int:
    return int(re.search(rf"\${naam} = (\d+)", PS1.read_text()).group(1))


# --- compose.yaml -----------------------------------------------------------------

def test_compose_niet_in_repo_root():
    # 'docker compose' in de root zou compose.yaml boven docker-compose.yml kiezen en zo
    # de bestaande stack (auto-deploy.sh, self-update.sh) stil overnemen.
    assert not (ROOT / "compose.yaml").exists() and not (ROOT / "compose.yml").exists()


def test_compose_images_gepind_en_veilig():
    c = yaml.safe_load(COMPOSE.read_text())
    images = {n: d.get("image") for n, d in c["services"].items()}
    assert images == {
        "db": f"ghcr.io/{NS}/pentest-db:{VERSIE}",
        "migrate": f"ghcr.io/{NS}/pentest-db:{VERSIE}",
        "orchestrator": f"ghcr.io/{NS}/pentest-orchestrator:{VERSIE}",
    }
    tekst = COMPOSE.read_text()
    assert "docker.sock" not in tekst and "build:" not in tekst
    orch = c["services"]["orchestrator"]
    env = orch["environment"]
    for k, v in {"SCHEDULER_ENABLED": "false", "SCHEDULER_INCLUDE_DESTRUCTIVE": "false",
                 "SCHEDULER_DESTRUCTIVE_SUBNETS": "", "CLUSTERFORGE_ENABLED": "false",
                 "AUTH_ENABLED": "auto", "AUTH_PROXY_IPS": "", "ONLY_PRIVATE_RANGES": "true"}.items():
        assert env[k] == v, k
    # Elke module kan in deze editie zijn eigen hosts krijgen; standaard leeg = niets.
    for k in ("WEBPENTEST_ALLOWLIST", "WEBPENTEST_LAN_VIPS", "DBPENTEST_ALLOWLIST", "SEGMENT_ALLOWLIST",
              "DOCKER_ALLOWLIST", "SSH_ALLOWLIST", "PROXMOX_ALLOWLIST", "AUTHENTIK_ALLOWLIST",
              "NPM_ALLOWLIST", "VERKEER_ALLOWLIST"):
        assert env[k] == f"${{{k}:-}}", k
    # PRIVACY.md: enkel naar NVD/FIRST als de gebruiker het aanzet.
    assert env["CVE_ENRICH_ENABLED"] == "${CVE_ENRICH_ENABLED:-false}"
    assert orch["cap_drop"] == ["ALL"] and not orch.get("privileged")
    assert c["services"]["db"]["network_mode"] == "none" and "ports" not in c["services"]["db"]
    # Geheimen als bestand uit de .env, niet als omgevingsvariabele.
    assert c["secrets"] == {"session_secret": {"environment": "SESSION_SECRET"},
                            "geheim_sleutel": {"environment": "GEHEIM_SLEUTEL"}}
    assert env["AUTH_SESSION_SECRET_FILE"] == "/run/secrets/session_secret"
    assert env["GEHEIM_SLEUTEL_FILE"] == "/run/secrets/geheim_sleutel"
    assert "SESSION_SECRET" not in env and "GEHEIM_SLEUTEL" not in env


@pytest.mark.parametrize("pad", [COMPOSE, SH, PS1, *TABELLEN])
def test_geen_interne_ips_of_hostnamen(pad):
    tekst = pad.read_text(encoding="utf-8")
    for kand in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", tekst):
        try:
            ip = ipaddress.ip_address(kand)
        except ValueError:
            continue
        # 10.20.30.0/24 = het demonet van db/seed_demo.sql (README-screenshots), geen echt adres.
        # 10.0.0.0/16 = het voorbeeldnet van de docs (.release-allow).
        demo = any(ip in ipaddress.ip_network(n) for n in ("10.20.30.0/24", "10.0.0.0/16"))
        assert not ip.is_private or ip.is_loopback or ip.is_unspecified or demo, (pad, kand)
    assert not re.search(r"\b[a-z0-9-]+\.(lan|home|intern|local)\b", tekst, re.I), pad
    # Van jbogaert.be enkel docs.jbogaert.be.
    assert set(re.findall(r"([a-z0-9.-]*jbogaert\.be)", tekst)) <= {"docs.jbogaert.be"}, pad


# --- install.sh -------------------------------------------------------------------

def test_install_sh_basis():
    tekst = SH.read_text()
    assert tekst.startswith("#!/usr/bin/env bash")
    assert "\nset -euo pipefail\n" in tekst
    assert "/dev/tty" in tekst and "NONINTERACTIVE" in tekst and "get.docker.com" in tekst
    assert 'INSTALL_DIR:-/opt/pentest}' in tekst
    # De laatste release, nooit de ontwikkelversie op main.
    assert f"raw.githubusercontent.com/{NS}/labstrike" in tekst and "/labstrike/main/" not in tekst
    assert '"$REPO_URL/releases/latest"' in tekst
    assert "Only scan systems you own" in tekst
    assert "ghcr.io and pkg-containers.githubusercontent.com (firewall, proxy, DNS)" in tekst
    # Laatste regel start main: een afgebroken 'curl | bash' voert niets half uit.
    assert tekst.rstrip().splitlines()[-1] == 'main "$@"'


@pytest.mark.skipif(not shutil.which("shellcheck"), reason="shellcheck niet geïnstalleerd")
def test_install_sh_shellcheck():
    r = subprocess.run(["shellcheck", "-S", "warning", str(SH)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout


def _bin(tmp: Path, met_docker: bool) -> Path:
    """Map met nep-curl/-sudo/-docker en alle echte tools behalve docker."""
    b = tmp / "bin"
    b.mkdir()
    for map_ in ("/usr/local/bin", "/usr/bin", "/bin"):
        if not os.path.isdir(map_):
            continue
        for naam in os.listdir(map_):
            doel = b / naam
            if naam in ("docker", "curl", "sudo", "systemctl") or doel.exists():
                continue
            try:
                doel.symlink_to(os.path.join(map_, naam))
            except OSError:
                pass
    # curl: kopieert het gevraagde bestand uit deploy/ naar het -o-pad (geen netwerk in de
    # test); /releases/latest geeft de tag terug zoals GitHub dat doet. Logt elke URL.
    (b / "curl").write_text(
        "#!/bin/sh\nuit=''\nurl=''\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) uit=\"$2\"; shift;; "
        "-w) shift;; http*) url=\"$1\";; esac; shift; done\n"
        f"echo \"$url\" >> '{tmp}/curl.log'\n"
        "case \"$url\" in */releases/latest) echo \"${url%latest}tag/v9.8.7\"; exit 0;; esac\n"
        f"cp '{ROOT}/deploy/'\"${{url##*/}}\" \"$uit\"\n")
    (b / "sudo").write_text('#!/bin/sh\nexec "$@"\n')
    if met_docker:
        # docker: 'compose pull/up' en 'info' slagen; logt elke aanroep.
        (b / "docker").write_text(f"#!/bin/sh\necho \"$*\" >> '{tmp}/docker.log'\n"
                                  "case \"$*\" in *--short*) echo 2.30.0;; esac\nexit 0\n")
    for f in b.iterdir():
        if not f.is_symlink():
            f.chmod(0o755)
    return b


def _draai(tmp: Path, b: Path, **extra):
    env = {"PATH": str(b), "HOME": str(tmp), "INSTALL_DIR": str(tmp / "opt" / "pentest"),
           "NONINTERACTIVE": "1", "IGNORE_REQUIREMENTS": "1",
           "UNIT_DIR": str(tmp / "units"), **extra}
    return subprocess.run(["bash", str(SH)], capture_output=True, text=True, env=env,
                          stdin=subprocess.DEVNULL, timeout=60)


@pytest.mark.skipif(os.uname().sysname != "Linux", reason="enkel Linux")
def test_install_sh_maakt_env_en_overschrijft_nooit(tmp_path):
    b = _bin(tmp_path, met_docker=True)
    r = _draai(tmp_path, b)
    assert r.returncode == 0, r.stdout + r.stderr
    d = tmp_path / "opt" / "pentest"
    assert (d / "compose.yaml").read_text() == COMPOSE.read_text()
    env = d / ".env"
    assert oct(env.stat().st_mode & 0o777) == "0o600"
    inhoud = env.read_text()
    sessie = re.search(r"^SESSION_SECRET=([0-9a-f]+)$", inhoud, re.M).group(1)
    sleutel = re.search(r"^GEHEIM_SLEUTEL=([0-9a-f]+)$", inhoud, re.M).group(1)
    assert len(sessie) == 96 and len(sleutel) == 64
    # Geen geheimen in de uitvoer.
    assert sessie not in r.stdout + r.stderr and sleutel not in r.stdout + r.stderr
    urls = (tmp_path / "curl.log").read_text()
    assert f"{NS}/labstrike/v9.8.7/deploy/compose.yaml" in urls and "/main/" not in urls
    # Eigen systemen: leeg met uitleg, zodat de gebruiker ze zonder zoeken invult.
    for k in ("WEBPENTEST_ALLOWLIST", "WEBPENTEST_LAN_VIPS", "DBPENTEST_ALLOWLIST"):
        assert re.search(rf"^# .+\n{k}=$", inhoud, re.M), k
    assert "Only scan systems you own" in r.stdout
    log = (tmp_path / "docker.log").read_text()
    assert "compose pull" in log and "compose up -d" in log
    # Tweede run (= update): .env blijft byte voor byte gelijk.
    env.write_text(inhoud + "# eigen aanpassing\n")
    env.chmod(0o600)
    r2 = _draai(tmp_path, b)
    assert r2.returncode == 0, r2.stdout + r2.stderr
    assert env.read_text() == inhoud + "# eigen aanpassing\n"
    # Een derde, nieuwe installatie krijgt andere geheimen (niet vast).
    d2 = tmp_path / "ander"
    r3 = subprocess.run(["bash", str(SH)], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                        env={"PATH": str(b), "HOME": str(tmp_path), "INSTALL_DIR": str(d2),
                             "NONINTERACTIVE": "1", "IGNORE_REQUIREMENTS": "1"})
    assert r3.returncode == 0
    assert sessie not in (d2 / ".env").read_text()


@pytest.mark.skipif(os.uname().sysname != "Linux", reason="enkel Linux")
def test_install_sh_zonder_docker_en_zonder_terminal_duidelijke_fout(tmp_path):
    b = _bin(tmp_path, met_docker=False)
    env = {"PATH": str(b), "HOME": str(tmp_path), "INSTALL_DIR": str(tmp_path / "x"),
           "IGNORE_REQUIREMENTS": "1"}
    # start_new_session: geen controlerende terminal, dus /dev/tty is niet te openen.
    r = subprocess.run(["bash", str(SH)], capture_output=True, text=True, env=env,
                       stdin=subprocess.DEVNULL, start_new_session=True, timeout=60)
    assert r.returncode != 0
    assert "Docker is not installed" in r.stderr and "NONINTERACTIVE=1" in r.stderr
    assert not (tmp_path / "x" / ".env").exists()


@pytest.mark.skipif(os.uname().sysname != "Linux", reason="enkel Linux")
def test_install_sh_nachtelijke_backup(tmp_path):
    """Nieuwe installatie: timer aan. Bestaande: enkel met BACKUP=1. BACKUP=0: nooit."""
    b = _bin(tmp_path, met_docker=True)
    (b / "systemctl").write_text(f"#!/bin/sh\necho \"$*\" >> '{tmp_path}/systemctl.log'\n")
    (b / "systemctl").chmod(0o755)
    units = tmp_path / "units"
    units.mkdir()
    d = tmp_path / "opt" / "pentest"
    log = tmp_path / "systemctl.log"

    assert _draai(tmp_path, b, BACKUP="0").returncode == 0
    assert not list(units.iterdir()) and (d / "db-backup.sh").stat().st_mode & 0o100
    r = _draai(tmp_path, b)            # .env bestaat nu: niets aanzetten, wel zeggen hoe
    assert r.returncode == 0 and "BACKUP=1" in r.stdout and not list(units.iterdir())
    r = _draai(tmp_path, b, BACKUP="1")
    assert r.returncode == 0, r.stdout + r.stderr
    dienst = (units / "pentest-backup.service").read_text()
    assert f'STACK_DIR={d}"' in dienst and f'ExecStart="{d}/db-backup.sh"' in dienst
    assert "enable --now pentest-backup.timer" in log.read_text()

    (d / ".env").unlink()              # nieuwe installatie
    for f in units.iterdir():
        f.unlink()
    r = _draai(tmp_path, b)
    assert r.returncode == 0 and {f.name for f in units.iterdir()} == {"pentest-backup.service",
                                                                       "pentest-backup.timer"}


@pytest.mark.skipif(os.uname().sysname != "Linux", reason="enkel Linux")
def test_install_sh_cve_instelling_blijft(tmp_path):
    """Nieuw: CVE-opzoeking uit. Bestaande .env zonder de regel: blijft aan (zoals voorheen),
    één keer toegevoegd. Een eigen keuze blijft staan."""
    b = _bin(tmp_path, met_docker=True)
    env = tmp_path / "opt" / "pentest" / ".env"

    def regels():
        r = _draai(tmp_path, b)
        assert r.returncode == 0, r.stdout + r.stderr
        return re.findall(r"^CVE_ENRICH_ENABLED=.*$", env.read_text(), re.M)
    assert regels() == ["CVE_ENRICH_ENABLED=false"]
    assert regels() == ["CVE_ENRICH_ENABLED=false"]      # opnieuw draaien zet het niet aan

    geheim = "SESSION_SECRET=" + "a" * 96 + "\nGEHEIM_SLEUTEL=" + "b" * 64
    oud = geheim + "\n# CVE_ENRICH_ENABLED=false\nPORT=8090"   # geen regeleinde op het einde
    env.write_text(oud)
    assert regels() == ["CVE_ENRICH_ENABLED=true"]
    assert env.read_text().startswith(oud + "\n") and oct(env.stat().st_mode & 0o777) == "0o600"
    assert regels() == ["CVE_ENRICH_ENABLED=true"]       # niet dubbel

    env.write_text(geheim + "\nCVE_ENRICH_ENABLED=false\n")
    assert regels() == ["CVE_ENRICH_ENABLED=false"]


@pytest.mark.skipif(os.uname().sysname != "Linux", reason="enkel Linux")
def test_install_sh_vult_ontbrekende_geheimen_aan(tmp_path):
    """Oude .env zonder geheimen en zonder regeleinde: elke sleutel op een eigen regel."""
    b = _bin(tmp_path, met_docker=True)
    env = tmp_path / "opt" / "pentest" / ".env"
    env.parent.mkdir(parents=True)
    env.write_text("CVE_ENRICH_ENABLED=false\nPORT=8090")
    r = _draai(tmp_path, b)
    assert r.returncode == 0, r.stdout + r.stderr
    inhoud = env.read_text()
    assert re.search(r"^PORT=8090$", inhoud, re.M)
    assert len(re.findall(r"^SESSION_SECRET=[0-9a-f]{96}$", inhoud, re.M)) == 1
    assert len(re.findall(r"^GEHEIM_SLEUTEL=[0-9a-f]{64}$", inhoud, re.M)) == 1


@pytest.mark.skipif(os.uname().sysname != "Linux", reason="enkel Linux")
def test_install_sh_zonder_hostname_commando(tmp_path):
    """Een minimale Fedora of Arch heeft geen 'hostname': toch het adres en de volgende stap tonen."""
    b = _bin(tmp_path, met_docker=True)
    (b / "hostname").unlink(missing_ok=True)
    (b / "hostname").write_text("#!/bin/sh\nexit 127\n")
    (b / "hostname").chmod(0o755)
    r = _draai(tmp_path, b)
    assert r.returncode == 0, r.stdout + r.stderr
    assert re.search(r"Web UI: +http://\S+:8090$", r.stdout, re.M) and "First account:" in r.stdout


@pytest.mark.skipif(os.uname().sysname != "Linux", reason="enkel Linux")
def test_install_sh_docker_installatie_mislukt(tmp_path):
    """get.docker.com kent niet elke distributie: dan zeggen wat de gebruiker zelf moet doen."""
    b = _bin(tmp_path, met_docker=False)
    (b / "curl").write_text("#!/bin/sh\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) echo 'exit 1' > \"$2\";; esac; shift; done\n")
    r = _draai(tmp_path, b)
    assert r.returncode != 0 and "could not be installed automatically" in r.stderr
    assert not (tmp_path / "opt" / "pentest" / ".env").exists()


@pytest.mark.skipif(os.uname().sysname != "Linux", reason="enkel Linux")
def test_install_sh_mislukte_pull(tmp_path):
    """Pull mislukt en geen images: stoppen met uitleg. Staan ze er al: gewoon starten."""
    b = _bin(tmp_path, met_docker=True)

    def docker(images_er: int):
        (b / "docker").write_text(f"#!/bin/sh\necho \"$*\" >> '{tmp_path}/docker.log'\n"
                                  "case \"$*\" in *--short*) echo 2.30.0;; 'compose pull') exit 1;; "
                                  f"*--images*) echo een twee;; 'image inspect'*) exit {images_er};; esac\n")
    docker(1)
    r = _draai(tmp_path, b)
    assert r.returncode != 0 and "Could not download the images from ghcr.io." in r.stderr
    assert "compose up" not in (tmp_path / "docker.log").read_text()
    docker(0)
    r = _draai(tmp_path, b)
    assert r.returncode == 0 and "already on this machine" in r.stderr
    assert "compose up -d" in (tmp_path / "docker.log").read_text()


# --- install.ps1 ------------------------------------------------------------------

def test_install_ps1_basis():
    tekst = PS1.read_text(encoding="utf-8")
    assert "RandomNumberGenerator" in tekst
    assert "winget install -e --id Docker.DockerDesktop" in tekst
    assert "$Folder = 'pentest'" in tekst and "Join-Path $env:USERPROFILE $Folder" in tekst
    assert f"raw.githubusercontent.com/{NS}/labstrike/$tag/deploy/compose.yaml" in tekst
    assert f"repos/{NS}/labstrike/releases/latest" in tekst and "/labstrike/main/" not in tekst
    assert "ghcr.io and pkg-containers.githubusercontent.com (firewall, proxy, DNS)" in tekst
    assert "if (Test-Path $envPath)" in tekst and "Start-Process $url" in tekst
    # Nieuw: uit; bestaande .env zonder de regel: aan laten staan.
    assert "'CVE_ENRICH_ENABLED=false'," in tekst and "`nCVE_ENRICH_ENABLED=true`n" in tekst
    # Windows PowerShell 5.1 stopt bij 'Stop' op elke omgeleide stderr-regel van een programma:
    # uitvoer verbergen mag enkel via Invoke-Quiet.
    assert re.findall(r"^.*\*> \$null.*$", tekst, re.M) == ["        & $Command *> $null"]
    assert "Switch to Linux containers" in tekst and '"TIMEZONE=$(Get-IanaTimeZone)",' in tekst
    # 'exit' zou bij 'irm | iex' het PowerShell-venster van de gebruiker sluiten.
    assert not re.search(r"^\s*exit\b", tekst, re.M | re.I)
    assert tekst.rstrip().splitlines()[-1] == "Install-Pentesting"


# --- vereistentabel ---------------------------------------------------------------

@pytest.mark.parametrize("pad", TABELLEN)
def test_vereistentabel_gelijk_aan_scripts(pad):
    tekst = pad.read_text(encoding="utf-8")
    gb = lambda mb: f"{mb // 1024} GB"  # noqa: E731
    min_c, rec_c = _sh_const("MIN_CPUS"), _sh_const("REC_CPUS")
    assert (min_c, rec_c) == (_ps_const("MinCpus"), _ps_const("RecCpus"))
    assert re.search(rf"^\| CPU \| {min_c} core, amd64 o[rf] arm64 \| {rec_c} cores \|$", tekst, re.M), pad
    assert re.search(rf"^\| RAM \(Linux\) \| {gb(_sh_const('MIN_RAM_MB'))} \| {gb(_sh_const('REC_RAM_MB'))} \|$",
                     tekst, re.M), pad
    assert re.search(rf"^\| RAM \(Windows, Docker Desktop\) \| {gb(_ps_const('MinRamMb'))} \| "
                     rf"{gb(_ps_const('RecRamMb'))} \|$", tekst, re.M), pad
    assert (_sh_const("MIN_DISK_GB"), _sh_const("REC_DISK_GB")) == (_ps_const("MinDiskGb"), _ps_const("RecDiskGb"))
    assert re.search(rf"^\| (Free disk|Vrije schijfruimte) \| {_sh_const('MIN_DISK_GB')} GB \| "
                     rf"{_sh_const('REC_DISK_GB')} GB \|$", tekst, re.M), pad
    assert "| Software (Linux) |" in tekst and "| Software (Windows) |" in tekst


def test_readme_volgorde_en_ai_vermelding():
    tekst = (ROOT / "README.md").read_text(encoding="utf-8")
    # Opbouw volgens het goedgekeurde concept (14-12).
    posities = [tekst.index("<h1 align=\"center\">LabStrike</h1>"),
                tekst.index(f'<a href="https://github.com/orgs/{NS}/discussions">'),
                tekst.index("docs/assets/screenshots/dashboard.png"),
                tekst.index("## Key features"),
                tekst.index("curl -fsSL https://docs.jbogaert.be/labstrike/install.sh | bash"),
                tekst.index("irm https://docs.jbogaert.be/labstrike/install.ps1 | iex"),
                tekst.index("## Requirements"),
                tekst.index("## About this project"),
                tekst.index("## License")]
    assert posities == sorted(posities)
    assert ("Built by a sysadmin as a homelab hobby, developed with the help of AI (Claude) "
            "and tested daily on a multi-node Proxmox cluster.") in tekst
    assert "BMC_LINK" not in tekst and "https://buymeacoffee.com/jbogaertlabs" in tekst


def test_release_enkel_op_gepubliceerde_release():
    tekst = (ROOT / ".github" / "workflows" / "release.yml").read_text()
    wf = yaml.safe_load(tekst)
    # PyYAML leest de sleutel 'on' als True.
    assert wf[True] == {"release": {"types": ["published"]}}
    assert "gh release create" not in tekst and "git tag" not in tekst
    assert "deploy/compose.yaml" in tekst and "linux/amd64,linux/arm64" in tekst
