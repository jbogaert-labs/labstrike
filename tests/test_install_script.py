# =============================================================================
# tests/test_install_script.py  -  deploy/install.sh (installatie in één regel)
# =============================================================================
# WAT:   draait het script in een kopie van de checkout met een nep-docker en
#        NO_START=1: config/config.env komt uit het voorbeeld met een willekeurig
#        DB-wachtwoord (niet 'change-me'), 600-rechten, een aparte sleutelmap, en een
#        tweede run laat bestaande geheimen ongemoeid (idempotent). Zonder docker: fout.
# WAAROM: dit is het eerste wat een nieuwe gebruiker draait; een vast of leeg
#        wachtwoord of een overschreven config zou meteen een beveiligingsfout zijn.
# =============================================================================
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _kopie(tmp: Path) -> Path:
    d = tmp / "stack"
    (d / "config").mkdir(parents=True)
    (d / "deploy").mkdir()
    for f in ("docker-compose.yml", "Dockerfile.orchestrator"):
        shutil.copy(ROOT / f, d / f)
    shutil.copy(ROOT / "config" / "config.env.example", d / "config" / "config.env.example")
    shutil.copy(ROOT / "deploy" / "install.sh", d / "deploy" / "install.sh")
    return d


def _draai(d: Path, tmp: Path, met_docker=True):
    b = tmp / "bin"
    b.mkdir(exist_ok=True)
    if met_docker:
        (b / "docker").write_text("#!/bin/sh\nexit 0\n")
        (b / "docker").chmod(0o755)
    pad = f"{b}:/usr/bin:/bin" if met_docker else str(b) + ":/usr/bin:/bin"
    return subprocess.run(["sh", "deploy/install.sh"], cwd=d, capture_output=True, text=True,
                          env={"PATH": pad, "NO_START": "1", "APP_TAAL": "nl", "HOME": str(tmp)})


def test_maakt_config_met_willekeurig_wachtwoord(tmp_path):
    d = _kopie(tmp_path)
    r = _draai(d, tmp_path)
    assert r.returncode == 0, r.stderr
    cfg = (d / "config" / "config.env").read_text()
    ww = [r for r in cfg.splitlines() if r.startswith("POSTGRES_PASSWORD=")][0].split("=", 1)[1]
    assert len(ww) == 48 and "change-me" not in ww and ww not in r.stdout
    assert "APP_TAAL=nl" in cfg
    assert oct((d / "config" / "config.env").stat().st_mode)[-3:] == "600"
    assert oct((d / "keys").stat().st_mode)[-3:] == "700"
    (d / "config" / "session_secret").write_text("bestaand")
    # Tweede run: niets overschreven.
    assert _draai(d, tmp_path).returncode == 0
    assert (d / "config" / "config.env").read_text() == cfg
    assert (d / "config" / "session_secret").read_text() == "bestaand"


def test_zonder_docker_duidelijke_fout(tmp_path):
    d = _kopie(tmp_path)
    if shutil.which("docker", path="/usr/bin:/bin"):
        return   # echte docker op deze machine: deze test zegt dan niets
    r = _draai(d, tmp_path, met_docker=False)
    assert r.returncode != 0 and "Docker" in r.stderr
    assert not (d / "config" / "config.env").exists()


def test_nieuwe_installatie_laadt_de_hele_catalogus():
    """Docker loads these files into an empty database: the schema first, then every seed."""
    tekst = (ROOT / "docker-compose.yml").read_text()
    regels = [r.split(":")[0].split("/")[-1] for r in tekst.splitlines() if "/docker-entrypoint-initdb.d/0" in r]
    assert regels == ["schema.sql", "seed.sql", "seed_web.sql", "seed_hardening.sql"]


def test_handmatig_bijwerken_laadt_schema_en_seeds():
    """Without the schema the dashboard of the new version shows an error."""
    for naam in ("updating.md", "updating.nl.md"):
        tekst = (ROOT / "docs" / naam).read_text()
        stop, laden, start = (tekst.index(x) for x in (
            "docker compose stop orchestrator", "for f in schema seed seed_web seed_hardening",
            "docker compose up -d\n"))
        assert tekst.index("deploy/db-backup.sh\n#") < stop < laden < start


def test_nieuwe_installatie_zoekt_en_scant_niets_vanzelf():
    regels = (ROOT / "config" / "config.env.example").read_text().splitlines()
    for sleutel in ("AI_ENABLED", "CVE_ENRICH_ENABLED", "LICHTE_SCANS_ENABLED", "SCHEDULER_ENABLED"):
        assert f"{sleutel}=false" in regels, sleutel
