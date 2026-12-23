# =============================================================================
# tests/test_backup_script.py  -  deploy/db-backup.sh, zonder Docker
# =============================================================================
# WAT:   syntax van het script, en de veiligheidsregels in de tekst: enkel
#        pg_dump (lezen), rechten 600/700, bewaartermijn enkel op eigen dumps.
#        De echte werking is lokaal getest met een nep-'docker compose' tegen de
#        test-DB (zie PR #59).
# WAAROM: een back-upscript dat stilletjes iets anders wist dan zijn eigen dumps,
#        of de dump leesbaar laat voor iedereen, is erger dan geen back-up.
# =============================================================================
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "db-backup.sh"


def test_syntax():
    subprocess.run(["bash", "-n", str(SCRIPT)], check=True)


def test_veiligheidsregels():
    t = SCRIPT.read_text()
    assert "pg_dump" in t and "pg_restore --list" in t
    assert "umask 077" in t and 'chmod 600 "$doel"' in t and 'chmod 700 "$BACKUP_DIR"' in t
    assert "-name 'orchestrator-*.dump'" in t and "-maxdepth 1" in t
    for verboden in ("rm -rf", "--clean"):
        assert verboden not in t
    # Inlezen en wissen enkel in de tijdelijke proefdatabase, nooit in de echte.
    assert t.count("DROP DATABASE") == 1 and 'DROP DATABASE IF EXISTS \\"$p\\"' in t
    assert t.count("pg_restore --exit-on-error") == 1 and 'p="${POSTGRES_DB}_proef"' in t
