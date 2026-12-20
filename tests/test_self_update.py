# =============================================================================
# tests/test_self_update.py  -  deploy/self-update.sh met nep-docker en nep-curl
# =============================================================================
# WAT:   draait het echte script tegen een echte lokale git-'origin' met release-tags,
#        een nep-'docker compose' (logt zijn argumenten, kan falen) en een nep-curl
#        (antwoordt /health met de commit die nu uitgecheckt is). Gedekt: geen verzoek,
#        ongeldige tag, ClusterForge-installatie, onbestaande tag, mislukte back-up
#        (niets gewijzigd), geslaagde update (back-up + status + release-modus),
#        mislukte healthcheck (rollback incl. DB) en een mislukte rollback (exit 2).
# WAAROM: dit script wijzigt een live installatie op één klik. Een fout erin merk je
#        pas als een update de app plat legt, dus elke tak wordt hier echt gedraaid.
# =============================================================================
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "self-update.sh"
pytestmark = pytest.mark.skipif(not (shutil.which("git") and shutil.which("flock")),
                                reason="git en flock nodig")


def _git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                          text=True).stdout.strip()


class Box:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.origin, self.werk, self.stack = tmp / "origin.git", tmp / "werk", tmp / "stack"
        self.bin, self.calls, self.log = tmp / "bin", tmp / "calls", tmp / "update.log"
        _git(tmp, "init", "-q", "--bare", "-b", "main", str(self.origin))
        _git(tmp, "init", "-q", "-b", "main", str(self.werk))
        for k, v in (("user.email", "t@t"), ("user.name", "t")):
            _git(self.werk, "config", k, v)
        _git(self.werk, "remote", "add", "origin", str(self.origin))
        self.v1 = self.commit({"backend/a.py": "1", "db/schema.sql": "--", "config/x.json": "{}"},
                              tag="v1.0.0")
        _git(tmp, "clone", "-q", str(self.origin), str(self.stack))
        _git(self.stack, "checkout", "-q", "v1.0.0")
        self.v2 = self.commit({"backend/a.py": "2", "Dockerfile.attacker": "FROM y"}, tag="v1.1.0")
        self.bin.mkdir()
        # Nep-docker: logt argumenten; pg_dump geeft bytes; faalt op verzoek.
        (self.bin / "docker").write_text(
            '#!/bin/sh\necho "$*" >> "$CALLS"\n'
            'case "$*" in *pg_dump*) [ -e "$DUMP_FAALT" ] && exit 1; echo DUMP;; esac\n'
            'case "$*" in *"up -d"*) [ -e "$BUILD_FAALT" ] && exit 1;; esac\n'
            'cat >/dev/null 2>&1 &\nexit 0\n')
        # Nep-curl: /health met de korte commit van de checkout; faalt als die in SLECHT staat.
        (self.bin / "curl").write_text(
            '#!/bin/sh\nc=$(git -C "$STACK_DIR" rev-parse --short HEAD)\n'
            '[ -e "$SLECHT" ] && grep -qx "$c" "$SLECHT" && exit 22\n'
            'echo "{\\"versie\\": \\"$c\\", \\"database\\": \\"ok\\"}"\n')
        for f in ("docker", "curl"):
            (self.bin / f).chmod(0o755)
        (self.stack / "update").mkdir()

    def commit(self, bestanden: dict, tag: str = ""):
        for pad, inhoud in bestanden.items():
            p = self.werk / pad
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(inhoud)
        _git(self.werk, "add", "-A")
        _git(self.werk, "commit", "-q", "-m", "c")
        if tag:
            _git(self.werk, "tag", tag)
        _git(self.werk, "push", "-q", "--tags", "origin", "main")
        return _git(self.werk, "rev-parse", "HEAD")

    def verzoek(self, tag):
        (self.stack / "update" / "verzoek.json").write_text(json.dumps({"tag": tag, "door": "t"}))

    def draai(self, **env):
        omgeving = {**os.environ, "STACK_DIR": str(self.stack), "LOG_FILE": str(self.log),
                    "LOCK_FILE": str(self.tmp / "lock"), "COMPOSE": "docker compose",
                    "CALLS": str(self.calls), "BUILD_FAALT": str(self.tmp / "bouwfaalt"),
                    "DUMP_FAALT": str(self.tmp / "dumpfaalt"), "SLECHT": str(self.tmp / "slecht"),
                    "HEALTH_POGINGEN": "2", "HEALTH_PAUZE": "0",
                    "PATH": f"{self.bin}:{os.environ['PATH']}", **env}
        self.calls.write_text("")
        r = subprocess.run(["bash", str(SCRIPT)], env=omgeving, capture_output=True, text=True,
                           timeout=60)
        return r.returncode, self.calls.read_text().splitlines(), r.stderr

    def status(self):
        return json.loads((self.stack / "update" / "status.json").read_text())

    def head(self):
        return _git(self.stack, "rev-parse", "HEAD")


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def test_geen_verzoek_doet_niets(box):
    code, calls, err = box.draai()
    assert code == 0 and calls == [] and "geen verzoek" in err


def test_ongeldige_tag_geweigerd(box):
    box.verzoek("v1.1.0; rm -rf /")
    code, calls, _ = box.draai()
    assert code == 1 and calls == [] and box.status()["fase"] == "geweigerd"
    assert not (box.stack / "update" / "verzoek.json").exists()   # niet blijven herhalen
    assert box.head() == box.v1


def test_clusterforge_geweigerd(box):
    (box.stack / "config" / "config.env").write_text('UPDATE_BEHEER="ClusterForge"\n')
    box.verzoek("v1.1.0")
    code, calls, _ = box.draai()
    assert code == 1 and calls == [] and box.head() == box.v1
    assert "ClusterForge" in box.status()["stap"]


def test_onbestaande_tag(box):
    box.verzoek("v9.9.9")
    code, calls, _ = box.draai()
    assert code == 1 and box.head() == box.v1
    assert box.status()["fase"] == "geweigerd"
    assert not any("up -d" in c for c in calls)          # niets gebouwd


def test_mislukte_backup_wijzigt_niets(box):
    (box.tmp / "dumpfaalt").touch()
    box.verzoek("v1.1.0")
    code, calls, _ = box.draai()
    assert code == 1 and box.head() == box.v1
    assert box.status()["fase"] == "mislukt" and not any("up -d" in c for c in calls)


def test_geslaagde_update(box):
    box.verzoek("v1.1.0")
    code, calls, err = box.draai()
    assert code == 0, err
    assert box.head() == box.v2
    st = box.status()
    assert st["fase"] == "klaar" and st["van"] == "v1.0.0" and st["naar"] == "v1.1.0"
    bdir = box.stack / "backup" / st["backup"]
    assert (bdir / "db.dump").read_text().strip() == "DUMP"
    assert (bdir / "commit.txt").read_text().strip() == box.v1
    assert (bdir / "config.tgz").exists()
    assert oct((bdir / "db.dump").stat().st_mode)[-3:] == "600"
    # Back-up vóór de build; attacker mee omdat zijn Dockerfile wijzigde.
    i_dump = next(i for i, c in enumerate(calls) if "pg_dump" in c)
    i_bouw = calls.index("compose up -d --build --force-recreate orchestrator")
    assert i_dump < i_bouw and "compose up -d --build --force-recreate attacker" in calls
    assert (box.stack / "deploy" / ".release-modus").read_text().strip() == "v1.1.0"


def test_healthcheck_faalt_rollback(box):
    (box.tmp / "slecht").write_text(_git(box.werk, "rev-parse", "--short", box.v2) + "\n")
    box.verzoek("v1.1.0")
    code, calls, err = box.draai()
    assert code == 1, err
    assert box.head() == box.v1                                   # code terug
    assert any("pg_restore --clean" in c for c in calls)          # DB terug
    assert "compose stop orchestrator" in calls
    st = box.status()
    assert st["fase"] == "teruggezet" and "healthcheck" in st["stap"]
    assert not (box.stack / "deploy" / ".release-modus").exists()


def test_rollback_faalt_ook(box):
    (box.tmp / "bouwfaalt").touch()
    box.verzoek("v1.1.0")
    code, _, err = box.draai()
    assert code == 2 and "handmatig" in err.lower()
    assert box.status()["fase"] == "rollback_mislukt"
