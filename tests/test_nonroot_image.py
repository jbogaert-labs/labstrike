# =============================================================================
# tests/test_nonroot_image.py  -  The orchestrator does not run as root
# =============================================================================
# WHAT:  text checks on Dockerfile.orchestrator and the compose files.
# WHY:   a non-root process limits the damage of a bug in the web app (no writes
#        to the code in /app or to system files). The public install and the
#        Lokale AI plugin run the image as uid 10001; the results volume is handed
#        to that uid by the migrate service, also for volumes created by older,
#        root-running versions. The source stack keeps root inside the container for its
#        root-owned host folders, without capabilities and without the Docker socket.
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


def test_source_stack_only_proxy_has_the_docker_socket():
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]
    with_socket = [n for n, d in services.items()
                   if any("/var/run/docker.sock" in str(v) for v in d.get("volumes", []))]
    assert with_socket == ["docker-proxy"]
    orch, proxy = services["orchestrator"], services["docker-proxy"]
    for d in (orch, proxy):
        assert d["cap_drop"] == ["ALL"] and d["security_opt"] == ["no-new-privileges:true"]
        assert "privileged" not in d
    assert set(orch["cap_add"]) == {"DAC_OVERRIDE", "FOWNER"} and "cap_add" not in proxy
    assert proxy["network_mode"] == "none" and proxy["read_only"] is True
    assert orch["environment"]["DOCKER_HOST"] == "unix:///run/docker-proxy/docker.sock"
    assert orch["depends_on"]["docker-proxy"]["condition"] == "service_healthy"


def test_every_container_has_limits():
    for pad in [ROOT / "docker-compose.yml", *PUBLIC_COMPOSES]:
        for naam, d in yaml.safe_load(pad.read_text())["services"].items():
            assert d.get("mem_limit") and d.get("pids_limit"), (pad.name, naam)
            assert d["ulimits"]["core"] == 0 and d["ulimits"]["nofile"]["hard"], (pad.name, naam)


def test_keys_apart_from_the_data():
    for pad in [ROOT / "docker-compose.yml", *PUBLIC_COMPOSES[1:]]:
        orch = yaml.safe_load(pad.read_text())["services"]["orchestrator"]
        assert orch["environment"]["SLEUTEL_DIR"] == "/app/sleutel", pad
        assert any(str(v).endswith(":/app/sleutel") for v in orch["volumes"]), pad
