# =============================================================================
# tests/test_auto_deploy.py  -  deploy/auto-deploy.sh met nep-docker
# =============================================================================
# WAT:   draait het echte script tegen een echte lokale git-'origin' en een nep-
#        'docker compose' (logt enkel zijn argumenten) en een nep-curl:
#        pauze-sentinel, bezet slot, niets nieuw, enkel docs gewijzigd (geen
#        rebuild), backend gewijzigd (orchestrator), schema/seed (psql), attacker,
#        geen git-checkout, en een MISLUKTE build die de volgende tik opnieuw
#        probeert (bugfix: vroeger bleef de box dan op de oude image hangen).
# WAAROM: dit script rolt de box onbewaakt uit, elke 5 minuten. Een fout erin merk
#        je pas als een fix "uitgerold" is maar nooit draait.
# =============================================================================
import fcntl
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "auto-deploy.sh"
pytestmark = pytest.mark.skipif(not (shutil.which("git") and shutil.which("flock")),
                                reason="git en flock nodig")


def _git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                          text=True).stdout.strip()


class Box:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.origin = tmp / "origin.git"
        self.werk = tmp / "werk"
        self.stack = tmp / "stack"
        self.bin = tmp / "bin"
        self.calls = tmp / "compose-calls"
        self.log = tmp / "deploy.log"
        _git(tmp, "init", "-q", "--bare", "-b", "main", str(self.origin))
        _git(tmp, "init", "-q", "-b", "main", str(self.werk))
        for k, v in (("user.email", "t@t"), ("user.name", "t")):
            _git(self.werk, "config", k, v)
        self.commit({"backend/a.py": "1", "docs/x.md": "1", "db/schema.sql": "--",
                     "Dockerfile.attacker": "FROM x"})
        _git(self.werk, "remote", "add", "origin", str(self.origin))
        _git(self.werk, "push", "-q", "origin", "main")
        _git(tmp, "clone", "-q", str(self.origin), str(self.stack))
        (self.stack / "deploy").mkdir(exist_ok=True)
        self.bin.mkdir()
        # Nep-docker: 'docker compose ...' -> argumenten loggen; faalt als BUILD_FAALT bestaat.
        (self.bin / "docker").write_text(
            '#!/bin/sh\necho "$*" >> "$CALLS"\n'
            'case "$*" in *"psql -tAq"*) echo "${BEZIG:-0}"; exit 0;; '
            '*"config --services"*) echo db; echo wireshark; echo codescan; exit 0;; esac\n'
            '[ "$2 $3" = "up -d" ] && [ -e "$BUILD_FAALT" ] && exit 1\nexit 0\n')
        (self.bin / "curl").write_text('#!/bin/sh\necho \'{"status":"ok"}\'\n')
        for f in ("docker", "curl"):
            (self.bin / f).chmod(0o755)

    def commit(self, bestanden: dict):
        for pad, inhoud in bestanden.items():
            p = self.werk / pad
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(inhoud)
        _git(self.werk, "add", "-A")
        _git(self.werk, "commit", "-q", "-m", "c")
        if _git(self.werk, "remote"):          # de eerste commit komt vóór de remote
            _git(self.werk, "push", "-q", "origin", "main")
        return _git(self.werk, "rev-parse", "HEAD")

    def draai(self, **env):
        omgeving = {**os.environ, "STACK_DIR": str(self.stack), "LOG_FILE": str(self.log),
                    "LOCK_FILE": str(self.tmp / "lock"), "COMPOSE": "docker compose",
                    "CALLS": str(self.calls), "BUILD_FAALT": str(self.tmp / "faalt"),
                    "PATH": f"{self.bin}:{os.environ['PATH']}", **env}
        omgeving.setdefault("WACHT_PAUZE", "0")
        omgeving.setdefault("RUN_WACHT", "0")
        self.calls.write_text("")
        r = subprocess.run(["bash", str(SCRIPT)], env=omgeving, capture_output=True, text=True,
                           timeout=60)
        # De vraag "loopt er een run?" en de aparte build horen bij elke uitrol; hier niet mee tellen.
        self.alles = self.calls.read_text().splitlines()
        return r.returncode, [c for c in self.alles if c.startswith("compose") and "psql -tAq" not in c
                              and "config --services" not in c
                              and c not in ("compose build orchestrator", "compose build attacker")], r.stderr

    def head(self):
        return _git(self.stack, "rev-parse", "HEAD")


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def test_niets_nieuw_doet_niets(box):
    code, calls, err = box.draai()
    assert code == 0 and calls == [] and "geen wijziging" in err


def test_pauze_en_slot(box):
    box.commit({"backend/a.py": "2"})
    (box.stack / "deploy" / "DEPLOY_PAUSE").touch()
    code, calls, err = box.draai()
    assert code == 0 and calls == [] and "pauze-sentinel" in err
    (box.stack / "deploy" / "DEPLOY_PAUSE").unlink()
    # Slot bezet (een vorige deploy draait nog): stopt meteen, zonder iets te doen.
    with open(box.tmp / "lock", "w") as slot:
        fcntl.flock(slot, fcntl.LOCK_EX)
        code, calls, err = box.draai()
    assert code == 0 and calls == [] and "lock bezet" in err


def test_enkel_docs_geen_rebuild(box):
    nieuw = box.commit({"docs/x.md": "2"})
    code, calls, err = box.draai()
    assert code == 0 and calls == [] and box.head() == nieuw
    assert "rebuild overgeslagen" in err and "health ok" in err


def test_backend_herbouwt_orchestrator(box):
    box.commit({"backend/a.py": "2"})
    code, calls, _ = box.draai()
    assert code == 0 and calls == ["compose up -d --build --force-recreate orchestrator"]
    assert not (box.stack / "deploy" / ".deploy-onvoltooid").exists()


def test_schema_en_attacker(box):
    box.commit({"db/schema.sql": "-- 2", "Dockerfile.attacker": "FROM y"})
    code, calls, _ = box.draai()
    assert code == 0
    assert calls[0].startswith("compose exec -T db sh -c PGOPTIONS=") and "ON_ERROR_STOP=1" in calls[0]
    assert calls[1] == "compose up -d --build --force-recreate attacker"
    assert len(calls) == 2


@pytest.mark.parametrize("pad, dienst", [
    ("wireshark/pentest.lua", "wireshark"), ("Dockerfile.wireshark", "wireshark"),
    ("Dockerfile.codescan", "codescan"), ("deploy/codescan-requirements.txt", "codescan")])
def test_toolcontainers_volgen_hun_bouwstenen(box, pad, dienst):
    box.commit({pad: "nieuw"})
    code, calls, _ = box.draai()
    assert code == 0 and calls == [f"compose up -d --build {dienst}"]


@pytest.mark.parametrize("pad", ["VERSION", "scripts/host-inventaris.py"])
def test_versie_en_scripts_zitten_in_de_image(box, pad):
    box.commit({pad: "2"})
    code, calls, _ = box.draai()
    assert code == 0 and calls == ["compose up -d --build --force-recreate orchestrator"]


@pytest.mark.parametrize("seed", ["seed", "seed_web", "seed_hardening"])
def test_elke_seed_wordt_opnieuw_geladen(box, seed):
    box.commit({f"db/{seed}.sql": "-- 2"})
    code, calls, err = box.draai()
    assert code == 0 and len(calls) == 1 and calls[0].startswith("compose exec -T db sh -c PGOPTIONS=")
    assert f"db/{seed}.sql geladen" in err


def test_mislukte_build_wordt_opnieuw_geprobeerd(box):
    oud = box.head()
    nieuw = box.commit({"backend/a.py": "2"})
    (box.tmp / "faalt").touch()
    code, calls, err = box.draai()
    assert code != 0 and "FOUT" in err
    assert box.head() == nieuw                                   # checkout al gereset
    assert (box.stack / "deploy" / ".deploy-onvoltooid").read_text().strip() == oud
    # Volgende tik: build lukt nu. Vroeger: "geen wijziging" en nooit herbouwd.
    (box.tmp / "faalt").unlink()
    code, calls, err = box.draai()
    assert code == 0 and "niet afgerond" in err
    assert calls == ["compose up -d --build --force-recreate orchestrator"]
    assert not (box.stack / "deploy" / ".deploy-onvoltooid").exists()
    # En daarna weer rustig.
    assert box.draai()[1] == []


def test_onleesbare_toestand_wordt_volledige_rebuild(box):
    (box.stack / "deploy" / ".deploy-onvoltooid").write_text("rommel-zzz\n")
    code, calls, err = box.draai()
    assert code == 0 and "volledige rebuild" in err
    assert "compose up -d --build --force-recreate orchestrator" in calls


def test_geen_git_checkout(box, tmp_path):
    leeg = tmp_path / "leeg"
    leeg.mkdir()
    code, calls, err = box.draai(STACK_DIR=str(leeg), PAUSE_FILE=str(leeg / "p"))
    assert code == 1 and "geen git-checkout" in err and calls == []


def test_release_modus_slaat_over(box):
    # Over & updates (13-12): na een zelfupdate naar een release-tag mag deze timer de
    # box niet stil terug naar main trekken.
    box.commit({"backend/a.py": "2"})
    (box.stack / "deploy" / ".release-modus").write_text("v1.2.0\n")
    oud = box.head()
    code, calls, err = box.draai()
    assert code == 0 and calls == [] and "release-modus" in err and box.head() == oud


# --- Nooit midden in een run --------------------------------------------------------
def test_uitstel_zolang_er_een_run_loopt(box):
    oud = box.head()
    nieuw = box.commit({"backend/a.py": "2"})
    code, calls, err = box.draai(BEZIG="1")
    assert code == 0 and calls == [] and box.head() == oud and "loopt nog een run" in err
    code, calls, _ = box.draai()
    assert code == 0 and box.head() == nieuw and len(calls) == 1


@pytest.mark.parametrize("aan, minuut, uitstel", [
    ("true", "39", False), ("true", "40", True), ("true", "59", True), ("false", "50", False), ("ja", "08", False)])
def test_niet_in_het_autonome_venster(box, aan, minuut, uitstel):
    box.commit({"backend/a.py": "2"})
    (box.stack / "config").mkdir(exist_ok=True)
    (box.stack / "config" / "config.env").write_text(f"SCHEDULER_ENABLED={aan}\nSCHEDULER_WINDOW_START_MIN=45\n")
    _, calls, err = box.draai(NU_MINUUT=minuut)
    assert (calls == []) is uitstel and ("venster" in err) is uitstel


def test_run_begint_tijdens_het_bouwen(box):
    # De eerste vraag zegt vrij, na de build loopt er een run: niet herstarten, later verder.
    box.commit({"backend/a.py": "2"})
    docker = box.bin / "docker"
    docker.write_text(docker.read_text().replace('echo "${BEZIG:-0}"', 'grep -q "compose build" "$CALLS" && echo 1 || echo 0'))
    code, calls, err = box.draai()
    assert code == 0 and calls == [] and "uitgesteld" in err
    assert (box.stack / "deploy" / ".deploy-onvoltooid").exists()


def test_run_tijdens_het_bouwen_houdt_ook_schema_en_attacker_tegen(box):
    box.commit({"backend/a.py": "2", "db/schema.sql": "-- 2", "Dockerfile.attacker": "FROM y"})
    docker = box.bin / "docker"
    docker.write_text(docker.read_text().replace('echo "${BEZIG:-0}"', 'grep -q "compose build" "$CALLS" && echo 1 || echo 0'))
    code, calls, err = box.draai()
    assert code == 0 and calls == [] and "uitgesteld" in err
    code, calls, _ = box.draai(FORCE="0")
    assert code == 0 and calls == []           # nog steeds bezet na de build: weer uitgesteld
