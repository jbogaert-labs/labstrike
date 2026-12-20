# =============================================================================
# tests/test_plugin_release.py  -  Plugin-levering (GHCR-images + compose) bewaken
# =============================================================================
# WAT:   controleert deploy/plugin/ (compose.yml, Lokale-AI-manifest), Dockerfile.db en
#        release.yml op de afspraken van Jonas (13-12):
#          - images gepind op VERSION, geen bouwstap, geen docker-socket;
#          - vaste veiligheidsstand (scheduler/destructief/CF uit, scope leeg);
#          - geen eigen IP's, hostnamen of geheimen als standaardwaarde;
#          - manifest en compose noemen dezelfde variabelen met dezelfde defaults en
#            die waarden passen in de invoerregels van Lokale AI;
#        plus de twee codewijzigingen die de plugin nodig heeft (geen config-map):
#        ontbrekend eigen-projecten-manifest = lege lijst, en een automatisch bewaarde
#        sessiesleutel in RESULTS_DIR.
# WAAROM: image en compose worden publiek; een vergeten IP of een destructieve default
#        mag nooit ongemerkt in een release belanden.
# =============================================================================
import ipaddress
import json
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "deploy" / "plugin"
COMPOSE = PLUGIN / "compose.yml"
CATALOGUS = PLUGIN / "lokale-ai" / "pentest"
VERSIE = (ROOT / "VERSION").read_text().strip()
# Namespace op één plek (NAMESPACE, scripts/namespace.py).
NS = (ROOT / "NAMESPACE").read_text().strip()

# Invoerregels van Lokale AI (lokaleai/helper.py, VALUE_RE/SECRET_RE): geen spaties,
# quotes of newlines. Een default die hier niet past, kan Lokale AI niet installeren.
LAI_VALUE_RE = re.compile(r"^[A-Za-z0-9._:/@,+=-]{0,200}$")
LAI_SECRET_RE = re.compile(r"^[A-Za-z0-9._:/@,+=~-]{0,512}$")


def _compose() -> dict:
    return yaml.safe_load(COMPOSE.read_text())


def _manifest() -> dict:
    return json.loads((CATALOGUS / "manifest.json").read_text())


def _compose_vars() -> dict[str, str]:
    """{VAR: default} voor elke ${VAR:-default} in compose.yml."""
    return dict(re.findall(r"\$\{([A-Z_][A-Z0-9_]*):-([^}]*)\}", COMPOSE.read_text()))


def test_catalogus_compose_is_kopie():
    # Lokale AI kopieert enkel de compose uit zijn catalogus: die moet gelijk blijven.
    assert (CATALOGUS / "compose.yml").read_text() == COMPOSE.read_text()


def test_images_gepind_op_version():
    diensten = _compose()["services"]
    images = {n: d.get("image", "") for n, d in diensten.items()}
    assert images == {
        "db": f"ghcr.io/{NS}/pentest-db:{VERSIE}",
        "migrate": f"ghcr.io/{NS}/pentest-db:{VERSIE}",
        "orchestrator": f"ghcr.io/{NS}/pentest-orchestrator:{VERSIE}",
    }
    assert _manifest()["image"] == images["orchestrator"]
    for d in diensten.values():
        assert "build" not in d and "env_file" not in d


def test_geen_docker_socket_of_privileges():
    tekst = COMPOSE.read_text()
    assert "docker.sock" not in tekst
    for naam, d in _compose()["services"].items():
        assert not d.get("privileged"), naam
        assert not d.get("cap_add"), naam
        for v in d.get("volumes") or []:
            # Enkel benoemde volumes, geen host-paden (Lokale AI levert geen bestanden mee).
            assert not str(v).startswith(("/", ".")), (naam, v)
    orch = _compose()["services"]["orchestrator"]
    assert orch["cap_drop"] == ["ALL"]
    # De DB heeft geen netwerk en geen TCP: daarom is trust op de socket aanvaardbaar.
    db = _compose()["services"]["db"]
    assert db["network_mode"] == "none" and "listen_addresses=" in db["command"]
    assert "ports" not in db


def test_vaste_veiligheidsstand():
    env = _compose()["services"]["orchestrator"]["environment"]
    assert env["SCHEDULER_ENABLED"] == "false"
    assert env["SCHEDULER_INCLUDE_DESTRUCTIVE"] == "false"
    assert env["SCHEDULER_DESTRUCTIVE_SUBNETS"] == ""
    assert env["CLUSTERFORGE_ENABLED"] == "false"
    assert env["ONLY_PRIVATE_RANGES"] == "true"
    assert env["AUTH_ENABLED"] == "auto"
    assert env["AUTH_PROXY_IPS"] == ""
    # Deze mogen niet via .env te wijzigen zijn (geen ${...}).
    for k in ("SCHEDULER_ENABLED", "SCHEDULER_INCLUDE_DESTRUCTIVE", "SCHEDULER_DESTRUCTIVE_SUBNETS",
              "CLUSTERFORGE_ENABLED", "AUTH_ENABLED", "AUTH_PROXY_IPS"):
        assert "${" not in str(env[k]), k
    standaard = _compose_vars()
    for k in ("SCOPE_ALLOWED_SUBNETS", "SCOPE_NEVER_TOUCH", "WEBPENTEST_ALLOWLIST",
              "WEBPENTEST_LAN_VIPS", "DBPENTEST_ALLOWLIST", "NTFY_URL", "NTFY_TOKEN"):
        assert standaard[k] == "", k
    assert standaard["LICHTE_SCANS_ENABLED"] == "false"


def _privé_ips(tekst: str) -> list[str]:
    gevonden = []
    for kand in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", tekst):
        try:
            ip = ipaddress.ip_address(kand)
        except ValueError:
            continue
        if ip.is_private and not ip.is_loopback and not ip.is_unspecified:
            gevonden.append(kand)
    return gevonden


@pytest.mark.parametrize("pad", [COMPOSE, CATALOGUS / "manifest.json", ROOT / "Dockerfile.db",
                                 PLUGIN / "migreer.sh"])
def test_geen_eigen_ips_hostnamen_of_geheimen(pad):
    tekst = pad.read_text()
    assert _privé_ips(tekst) == [], pad
    assert not re.search(r"\b[a-z0-9-]+\.(lan|home|intern|local)\b", tekst, re.I), pad
    assert not re.search(r"(cfi|cfa)_[A-Za-z0-9]{6,}|BEGIN [A-Z ]*PRIVATE KEY", tekst), pad


def test_manifest_en_compose_in_overeenstemming():
    m = _manifest()
    assert m["id"] == "pentest" and m.get("kind", "compose") == "compose"
    assert m["port_var"] == "PORT" and m["health"] == "/health"
    standaard = _compose_vars()
    sleutels = [v["key"] for v in m["env"]]
    assert len(sleutels) == len(set(sleutels))
    for v in m["env"]:
        # Elke manifest-variabele wordt gebruikt, met dezelfde default.
        assert v["key"] in standaard, v["key"]
        assert v["default"] == standaard[v["key"]], v["key"]
        regel = LAI_SECRET_RE if v.get("secret") else LAI_VALUE_RE
        assert regel.match(v["default"]), v["key"]
        assert v["label"]["en"] and v["label"]["nl"]
    # Alleen het token is geheim; het staat in Lokale AI dan enkel als 'gezet'.
    assert [v["key"] for v in m["env"] if v.get("secret")] == ["NTFY_TOKEN"]


def test_dockerfile_db_zonder_demo_en_met_migratie():
    tekst = (ROOT / "Dockerfile.db").read_text()
    # Enkel de COPY-regels tellen (het commentaar noemt seed_demo bewust).
    kopie = "\n".join(r for r in tekst.splitlines() if r.startswith("COPY"))
    assert "seed_demo" not in kopie
    assert "db/schema.sql" in tekst and "migreer.sh" in tekst


def test_release_bouwt_beide_images_en_meldt_digest():
    tekst = (ROOT / ".github" / "workflows" / "release.yml").read_text()
    assert "pentest-orchestrator" in tekst and "Dockerfile.orchestrator" in tekst
    assert "pentest-db" in tekst and "Dockerfile.db" in tekst
    # Multi-arch via buildx: digest van de push in de samenvatting en de release-notes.
    assert "steps.push.outputs.digest" in tekst and "GITHUB_STEP_SUMMARY" in tekst
    assert "deploy/plugin/compose.yml" in tekst


def test_scope_subnetten_ook_komma_gescheiden():
    # Lokale AI laat geen spaties toe in een waarde; komma's moeten dus ook werken.
    # In een apart proces: config herladen in dit proces zou andere modules (die het
    # oude config-object vasthouden) uit de pas laten lopen.
    import os
    import subprocess
    import sys

    def lees(waarde: str) -> str:
        env = {**os.environ, "SCOPE_ALLOWED_SUBNETS": waarde}
        return subprocess.run(
            [sys.executable, "-c", "from backend.config import config; print(config.SCOPE_ALLOWED_SUBNETS)"],
            cwd=ROOT, env=env, capture_output=True, text=True, check=True).stdout.strip()

    assert lees("10.0.99.0/24,10.0.98.0/24 10.0.97.0/24") == "['10.0.99.0/24', '10.0.98.0/24', '10.0.97.0/24']"
    assert lees("") == "[]"


def test_eigen_projecten_zonder_manifest_is_leeg(monkeypatch, tmp_path):
    from backend import eigenprojecten
    monkeypatch.setattr(eigenprojecten, "MANIFEST_PAD", tmp_path / "bestaat-niet.json")
    assert eigenprojecten.lijst() == []
    # Een kapot bestand blijft wel een fout (fail-fast).
    kapot = tmp_path / "kapot.json"
    kapot.write_text("{niet json")
    monkeypatch.setattr(eigenprojecten, "MANIFEST_PAD", kapot)
    with pytest.raises(eigenprojecten.ProjectError):
        eigenprojecten.lijst()


def test_sessiesleutel_automatisch_bewaard(monkeypatch, tmp_path):
    from backend import auth
    monkeypatch.setattr(auth.config, "AUTH_SESSION_SECRET_FILE", str(tmp_path / "geen"))
    monkeypatch.setattr(auth.config, "RESULTS_DIR", str(tmp_path / "results"))
    eerste = auth.sessie_sleutel()
    pad = tmp_path / "results" / "sleutel" / "session_secret"
    assert pad.exists() and (pad.stat().st_mode & 0o777) == 0o600
    assert len(eerste) >= 32
    # Na een 'herstart' dezelfde sleutel: sessies blijven geldig.
    assert auth.sessie_sleutel() == eerste
    # Een expliciet 600-bestand gaat altijd voor.
    eigen = tmp_path / "eigen"
    eigen.write_text("x" * 40)
    monkeypatch.setattr(auth.config, "AUTH_SESSION_SECRET_FILE", str(eigen))
    assert auth.sessie_sleutel() == "x" * 40
