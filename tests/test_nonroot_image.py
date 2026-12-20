# =============================================================================
# tests/test_nonroot_image.py  -  The orchestrator does not run as root
# =============================================================================
# WHAT:  text checks on Dockerfile.orchestrator and the compose files.
# WHY:   a non-root process limits the damage of a bug in the web app (no writes
#        to the code in /app or to system files). The public install and the
#        Lokale AI plugin run the image as uid 10001; the results volume is handed
#        to that uid by the migrate service, also for volumes created by older,
#        root-running versions. Only the home-lab stack keeps root on purpose
#        (Docker socket and root-owned host bind mounts).
# =============================================================================
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PUBLIC_COMPOSES = [
    ROOT / "deploy" / "compose.yaml",
    ROOT / "deploy" / "plugin" / "compose.yml",
    ROOT / "deploy" / "plugin" / "lokale-ai" / "pentest" / "compose.yml",
]


def test_image_switches_to_non_root_user():
    lines = [r.strip() for r in (ROOT / "Dockerfile.orchestrator").read_text().splitlines()]
    users = [r for r in lines if r.startswith("USER ")]
    assert users == ["USER 10001:10001"]
    # The USER line comes after every RUN, so the build steps still run as root
    # but the container does not.
    assert lines.index(users[0]) > max(i for i, r in enumerate(lines) if r.startswith("RUN "))
    assert any("chown 10001:10001 /app/results" in r for r in lines)


def test_public_composes_run_orchestrator_as_10001():
    for pad in PUBLIC_COMPOSES:
        diensten = yaml.safe_load(pad.read_text())["services"]
        orch = diensten["orchestrator"]
        assert orch["user"] == "10001:10001", pad
        assert orch["cap_drop"] == ["ALL"], pad
        # The one-shot migrate service fixes the ownership of the results volume
        # before the orchestrator starts.
        migrate = diensten["migrate"]
        assert "results:/app/results" in migrate["volumes"], pad
        assert "chown -R 10001:10001 /app/results" in " ".join(migrate["command"]), pad
        assert orch["depends_on"]["migrate"]["condition"] == "service_completed_successfully"


def test_homelab_stack_keeps_root_explicitly():
    orch = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]["orchestrator"]
    assert orch["user"] == "0:0"
    assert any("docker.sock" in str(v) for v in orch["volumes"])
