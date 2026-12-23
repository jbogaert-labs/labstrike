# =============================================================================
# tests/test_self_update.py  -  deploy/self-update.sh met nep-docker en nep-curl
# =============================================================================
# WAT:   draait het echte script tegen een echte lokale git-'origin' met release-tags,
#        een nep-'docker compose' (logt zijn argumenten, kan falen) en een nep-curl
#        (antwoordt /health met de commit die nu uitgecheckt is). Gedekt: geen verzoek,
#        ongeldige, verplaatste, losse of niet-ondertekende tag, ClusterForge-installatie, onbestaande tag, mislukte back-up
#        (niets gewijzigd), geslaagde update (back-up + status + release-modus),
#        mislukte healthcheck (rollback incl. DB) en een mislukte rollback (exit 2).
# WAAROM: dit script wijzigt een live installatie op één klik. Een fout erin merk je
#        pas als een update de app plat legt, dus elke tak wordt hier echt gedraaid.
# =============================================================================
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "self-update.sh"
pytestmark = pytest.mark.skipif(not (shutil.which("git") and shutil.which("flock")),
                                reason="git en flock nodig")


@pytest.fixture(autouse=True)
def _eigen_git(monkeypatch):
    # De git-instellingen van de machine (hooks, ondertekenprogramma) doen niet mee.
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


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
            'case "$*" in *"psql -tAq"*) [ -e "$BEZIG" ] && cat "$BEZIG";; esac\n'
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
                    "BEZIG": str(self.tmp / "bezig"), "RUN_WACHT": "0", "WACHT_PAUZE": "0",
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
    # De sleutels horen niet naast de databasedump.
    namen = subprocess.run(["tar", "-tzf", str(bdir / "config.tgz")], capture_output=True, text=True).stdout
    assert "config/x.json" in namen
    assert "geheim_sleutel" not in namen and "session_secret" not in namen
    assert oct((bdir / "db.dump").stat().st_mode)[-3:] == "600"
    # Back-up vóór de build; attacker mee omdat zijn Dockerfile wijzigde.
    i_dump = next(i for i, c in enumerate(calls) if "pg_dump" in c)
    i_bouw = calls.index("compose up -d --build --force-recreate orchestrator")
    assert i_dump < i_bouw and "compose up -d --build --force-recreate attacker" in calls
    assert (box.stack / "deploy" / ".release-modus").read_text().strip() == "v1.1.0"


def test_oude_updateback_ups_weg(box):
    """Na een geslaagde update blijven de drie nieuwste; al de rest van de map blijft staan."""
    b = box.stack / "backup"
    for n in ("update-2025-01-01_010101", "update-2025-02-01_010101", "update-2025-03-01_010101",
              "update-2025-04-01_010101", "update-eigen", "ander"):
        (b / n).mkdir(parents=True)
    (b / "orchestrator-2025-01-01.dump").write_text("x")
    box.verzoek("v1.1.0")
    code, _, err = box.draai()
    assert code == 0, err
    assert {p.name for p in b.iterdir()} == {
        box.status()["backup"], "update-2025-04-01_010101", "update-2025-03-01_010101",
        "update-eigen", "ander", "orchestrator-2025-01-01.dump"}


def test_mislukte_update_wist_geen_back_ups(box):
    b = box.stack / "backup"
    for m in range(1, 6):
        (b / f"update-2025-0{m}-01_010101").mkdir(parents=True)
    (box.tmp / "dumpfaalt").touch()
    box.verzoek("v1.1.0")
    assert box.draai()[0] == 1
    assert len(list(b.glob("update-2025-*"))) == 5


def test_healthcheck_faalt_rollback(box):
    (box.tmp / "slecht").write_text(_git(box.werk, "rev-parse", "--short", box.v2) + "\n")
    box.verzoek("v1.1.0")
    code, calls, err = box.draai()
    assert code == 1, err
    assert box.head() == box.v1                                   # code terug
    assert any("_terugzetten" in c for c in calls)                # DB terug
    assert "compose stop orchestrator" in calls
    st = box.status()
    assert st["fase"] == "teruggezet" and "healthcheck" in st["stap"]
    assert not (box.stack / "deploy" / ".release-modus").exists()


def test_rollback_faalt_ook(box):
    (box.tmp / "bouwfaalt").touch()
    box.verzoek("v1.1.0")
    code, calls, err = box.draai()
    assert code == 2 and "handmatig" in err.lower()
    assert box.status()["fase"] == "rollback_mislukt"
    calls = [c for c in calls if c.startswith("compose")]
    assert calls[-1] == "compose up -d orchestrator"      # de app niet gestopt achterlaten


def test_nooit_midden_in_een_run(box):
    (box.tmp / "bezig").write_text("1\n")
    box.verzoek("v1.1.0")
    code, calls, _ = box.draai()
    assert code == 1 and box.head() == box.v1
    assert box.status()["fase"] == "mislukt" and "niets gewijzigd" in box.status()["stap"]
    assert not any("up -d" in c or "stop" in c or "pg_dump" in c for c in calls)


def _bezig_na_de_build(box):
    """De eerste vraag zegt vrij; zodra de orchestrator gebouwd is, loopt er een run."""
    docker = box.bin / "docker"
    docker.write_text(docker.read_text().replace(
        '[ -e "$BEZIG" ] && cat "$BEZIG"', 'grep -q "compose build orchestrator" "$CALLS" && echo 1 || echo 0'))


def test_run_die_tijdens_het_bouwen_begint_blijft_ongemoeid(box):
    """Blijft het na de build bezet, dan raakt de updater de app, de database en de
    attacker niet aan: een rollback zou de run midden in een aanval afbreken."""
    _bezig_na_de_build(box)
    box.verzoek("v1.1.0")
    code, calls, err = box.draai()
    assert code == 1 and box.head() == box.v1, err
    assert not any("up -d" in c or " stop " in c or "_terugzetten" in c or "ON_ERROR_STOP" in c for c in calls)
    assert calls[-2:] == ["compose build attacker", "compose build orchestrator"]   # de oude images terug
    assert calls.count("compose build orchestrator") == 2
    st = box.status()
    assert st["fase"] == "mislukt" and st["stap"] == "er loopt nog een run of cyclus - niets gewijzigd"


def test_mislukte_build_raakt_de_app_niet_aan(box):
    docker = box.bin / "docker"
    docker.write_text(docker.read_text().replace("#!/bin/sh\n", '#!/bin/sh\n[ "$*" = "compose build orchestrator" ] && exit 1\n'))
    box.verzoek("v1.1.0")
    code, calls, _ = box.draai()
    assert code == 1 and box.head() == box.v1
    assert not any("up -d" in c or " stop " in c or "_terugzetten" in c for c in calls)
    assert box.status()["stap"] == "bouwen mislukt - niets gewijzigd"


def test_volgorde_bouwen_stoppen_schema_starten(box):
    box.verzoek("v1.1.0")
    code, calls, err = box.draai()
    assert code == 0, err
    volgorde = [next(i for i, c in enumerate(calls) if t in c) for t in (
        "build attacker", "build orchestrator", "stop orchestrator", "ON_ERROR_STOP",
        "--force-recreate attacker", "--force-recreate orchestrator")]
    assert volgorde == sorted(volgorde)


def test_onderbroken_tijdens_het_bouwen_zet_de_checkout_terug(box):
    docker = box.bin / "docker"
    docker.write_text(docker.read_text().replace(
        "#!/bin/sh\n", '#!/bin/sh\n[ "$*" = "compose build orchestrator" ] && { pkill -TERM -o -f "bash $SELF"; sleep 0.3; }\n'))
    box.verzoek("v1.1.0")
    code, calls, _ = box.draai(SELF=str(SCRIPT))
    assert code == 143 and box.head() == box.v1 and not any("up -d" in c for c in calls)


# --- Het autonome venster -------------------------------------------------------------
@pytest.mark.parametrize("start, eind, minuut, bezet", [
    (45, 60, 39, False), (45, 60, 40, True), (45, 60, 59, True), (45, 60, 0, False),
    (0, 60, 30, False), (5, 55, 30, False),          # breed: enkel echte runs tellen
    (0, 15, 57, True), (0, 15, 54, False),           # de marge valt in het vorige uur
    (30, 60, 35, True), (50, 40, 45, False), (45, 70, 50, False),   # ongeldig = dicht
])
def test_venster(box, start, eind, minuut, bezet):
    (box.stack / "config" / "config.env").write_text(
        f"SCHEDULER_ENABLED=true\nSCHEDULER_WINDOW_START_MIN={start}\nSCHEDULER_WINDOW_END_MIN={eind}\n")
    box.verzoek("v1.1.0")
    code, _, err = box.draai(NU_MINUUT=f"{minuut:02d}")
    assert (code == 1) is bezet, err
    if bezet:
        assert box.status()["stap"] == (f"het autonome venster (:{start:02d}-:{eind % 60:02d}) is open "
                                        "of begint bijna - niets gewijzigd")


def test_breed_venster_wacht_wel_op_een_run(box):
    (box.stack / "config" / "config.env").write_text(
        "SCHEDULER_ENABLED=true\nSCHEDULER_WINDOW_START_MIN=0\nSCHEDULER_WINDOW_END_MIN=60\n")
    (box.tmp / "bezig").write_text("1\n")
    box.verzoek("v1.1.0")
    assert box.draai()[0] == 1 and "run of cyclus" in box.status()["stap"]


def test_elke_stap_heeft_een_engelse_vertaling():
    """Een nieuwe stap in het script zonder vertaling valt hier door de mand."""
    from backend import i18n
    tekst = SCRIPT.read_text()
    stappen = re.findall(r'\bstatus (?:bezig|mislukt|geweigerd) "([^"]+)"', tekst)
    stappen += re.findall(r'\bweiger "[^"]*"\s*(?:\\\n\s*)?"([^"]+)"', tekst)
    redenen = re.findall(r'\bterugzetten "([^"]+)"', tekst) + re.findall(r"terugzetten \"(.+?)\"' ERR", tekst)
    redenen += ["er loopt nog een run of cyclus", "het autonome venster (:45-:00) is open of begint bijna"]
    assert len(stappen) > 15 and len(redenen) >= 5
    uit = []
    for s in stappen:
        for r in (redenen if "$reden" in s or "$1" in s or "$BEZET_REDEN" in s else [""]):
            s2 = re.sub(r"\$(reden|1\b|BEZET_REDEN)", lambda _: r, s).replace("$LINENO", "12")
            uit.append(re.sub(r"\$\{[^}]*\}|\$[A-Z]+", "v1.2.3", s2))
    for zin in (z for z in uit if z != "v1.2.3" and not z.startswith("$")):
        en = i18n.reden(zin, "en")
        assert en != zin, zin
        assert not re.search(r"\b(niet|naar|een|geen|mislukt|wachten|venster|regel)\b", en), (zin, en)


def test_poort_uit_env(box):
    # Een nep-curl die enkel op poort 9000 antwoordt.
    curl = box.bin / "curl"
    curl.write_text(curl.read_text().replace("#!/bin/sh\n", '#!/bin/sh\ncase "$*" in *:9000/health*) ;; *) exit 7;; esac\n'))
    (box.stack / ".env").write_text('WEB_PORT="9000"  # eigen poort\n')
    box.verzoek("v1.1.0")
    code, _, err = box.draai()
    assert code == 0, err


def test_onderbroken_update_blijft_niet_op_bezig(box):
    docker = box.bin / "docker"
    docker.write_text(docker.read_text().replace("#!/bin/sh\n", '#!/bin/sh\ncase "$*" in *pg_dump*) kill -TERM $PPID; sleep 0.2;; esac\n'))
    box.verzoek("v1.1.0")
    code, _, _ = box.draai()
    assert code == 143 and box.status()["fase"] == "mislukt" and "voortijdig" in box.status()["stap"]


def test_onschrijfbaar_log_en_status_breken_de_rollback_niet_af(box):
    (box.tmp / "slecht").write_text(_git(box.werk, "rev-parse", "--short", box.v2) + "\n")
    mktemp = box.bin / "mktemp"
    mktemp.write_text("#!/bin/sh\nexit 1\n")
    mktemp.chmod(0o755)
    box.verzoek("v1.1.0")
    code, calls, err = box.draai(LOG_FILE=str(box.tmp / "geen-map" / "x.log"))
    assert code == 1 and box.head() == box.v1 and "rollback gelukt" in err
    assert any("_terugzetten" in c for c in calls)


@pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1" or not shutil.which("pg_restore"),
                    reason="zet ORCH_TEST_DB=1 + DB-env, met de postgres-client")
def test_database_terugzetten_over_een_nieuwer_schema(box):
    """Echte Postgres: de nieuwe versie voegde een tabel met een verwijzing toe; de oude
    stand komt volledig terug. Mislukt het inlezen, dan verandert er niets."""
    naam = "zelfupdate_test"
    env = {**os.environ, "PGHOST": os.environ.get("DB_HOST", "localhost"), "PGPORT": os.environ.get("DB_PORT", "5432"),
           "PGPASSWORD": os.environ["POSTGRES_PASSWORD"], "POSTGRES_DB": naam}

    def sql(tekst, db=naam):
        return subprocess.run(["psql", "-v", "ON_ERROR_STOP=1", "-tAq", "-U", env["POSTGRES_USER"], "-d", db, "-c", tekst],
                              env=env, capture_output=True, text=True, check=True).stdout.strip()
    functie = SCRIPT.read_text().split("db_terugzetten() {")[1].split("\n}\n")[0]
    (box.bin / "docker").write_text('#!/bin/sh\nshift 6\nexec sh -c "$1"\n')

    def terugzetten(bdir):
        return subprocess.run(["bash", "-c", "db_terugzetten() {" + functie + "\n}\nBDIR=$1; COMPOSE='docker compose'; db_terugzetten",
                               "x", str(bdir)], env={**env, "PATH": f"{box.bin}:{env['PATH']}"},
                              capture_output=True, text=True)
    sql(f"DROP DATABASE IF EXISTS {naam} WITH (FORCE)", "template1")
    sql(f"CREATE DATABASE {naam}", "template1")
    try:
        sql("CREATE TABLE oud (id int PRIMARY KEY); INSERT INTO oud VALUES (1)")
        with open(box.tmp / "db.dump", "wb") as f:
            subprocess.run(["pg_dump", "-Fc", "-U", env["POSTGRES_USER"], naam], env=env, stdout=f, check=True)
        sql("CREATE TABLE nieuw (oud_id int REFERENCES oud(id)); INSERT INTO oud VALUES (2)")
        (box.tmp / "kapot").mkdir()
        (box.tmp / "kapot" / "db.dump").write_bytes((box.tmp / "db.dump").read_bytes()[:400])
        assert terugzetten(box.tmp / "kapot").returncode != 0
        assert sql("SELECT count(*) FROM oud") == "2"
        r = terugzetten(box.tmp)
        assert r.returncode == 0, r.stderr
        assert sql("SELECT count(*) FROM oud") == "1" and sql("SELECT to_regclass('nieuw') IS NULL") == "t"
        assert sql(f"SELECT count(*) FROM pg_database WHERE datname LIKE '{naam}_%'") == "0"
    finally:
        sql(f"DROP DATABASE IF EXISTS {naam} WITH (FORCE)", "template1")


# --- Welke tag is te vertrouwen? -----------------------------------------------
def _verplaats(box, tag):
    _git(box.werk, "tag", "-f", tag)
    _git(box.werk, "push", "-q", "-f", "origin", f"refs/tags/{tag}")


def test_verplaatste_tag_geweigerd(box):
    _git(box.stack, "fetch", "-q", "--tags", "origin")            # de box kent v1.1.0 al
    box.commit({"backend/a.py": "anders"})
    _verplaats(box, "v1.1.0")
    box.verzoek("v1.1.0")
    code, calls, err = box.draai()
    assert code == 1 and box.head() == box.v1 and not any("up -d" in c for c in calls)
    assert box.status()["fase"] == "geweigerd" and "verplaatst" in box.status()["stap"]
    assert _git(box.stack, "rev-parse", "v1.1.0") == box.v2       # lokale tag blijft staan
    _git(box.stack, "tag", "-d", "v1.1.0")                        # bewust aanvaard
    box.verzoek("v1.1.0")
    code, _, err = box.draai()
    assert code == 0, err


def test_andere_verplaatste_tag_blokkeert_niet(box):
    _verplaats(box, "v1.0.0")
    box.verzoek("v1.1.0")
    code, _, err = box.draai()
    assert code == 0, err
    assert _git(box.stack, "rev-parse", "v1.0.0") == box.v1


def test_tag_buiten_de_hoofdtak_geweigerd(box):
    _git(box.werk, "checkout", "-q", "-b", "los")
    (box.werk / "backend/a.py").write_text("los")
    _git(box.werk, "commit", "-q", "-am", "los")
    _git(box.werk, "tag", "v1.2.0")
    _git(box.werk, "push", "-q", "origin", "v1.2.0")
    box.verzoek("v1.2.0")
    code, _, _ = box.draai()
    assert code == 1 and box.head() == box.v1 and "hoofdtak" in box.status()["stap"]


def test_origin_onbereikbaar(box):
    box.origin.rename(box.tmp / "weg.git")
    box.verzoek("v1.1.0")
    code, _, _ = box.draai()
    assert code == 1 and box.status()["fase"] == "mislukt" and box.head() == box.v1


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="ssh-keygen nodig")
def test_ondertekende_tags(box):
    for naam in ("goed", "fout"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(box.tmp / naam)], check=True)
    (box.stack / "deploy").mkdir(exist_ok=True)
    (box.stack / "deploy" / "release-signers").write_text("t@t " + (box.tmp / "goed.pub").read_text())

    def teken(tag, sleutel):
        _git(box.werk, "-c", "gpg.format=ssh", "-c", f"user.signingkey={box.tmp / sleutel}.pub",
             "tag", "-s", "-m", tag, tag)
        _git(box.werk, "push", "-q", "origin", f"refs/tags/{tag}")

    def update(tag):
        box.verzoek(tag)
        return box.draai()[0]

    assert update("v1.1.0") == 1 and "handtekening" in box.status()["stap"]     # niet ondertekend
    teken("v1.2.0", "fout")
    assert update("v1.2.0") == 1 and "handtekening" in box.status()["stap"]     # verkeerde sleutel
    teken("v1.3.0", "goed")
    _git(box.werk, "push", "-q", "origin", "refs/tags/v1.3.0:refs/tags/v1.4.0")
    assert update("v1.4.0") == 1 and "handtekening" in box.status()["stap"]     # andere naam
    assert box.head() == box.v1
    assert update("v1.3.0") == 0 and box.head() == box.v2
