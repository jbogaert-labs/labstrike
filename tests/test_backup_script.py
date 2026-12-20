# =============================================================================
# tests/test_backup_script.py  -  deploy/db-backup.sh (backlog B7), zonder Docker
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
    for verboden in ("rm -rf", "DROP ", "pg_restore -d", "--clean"):
        assert verboden not in t
