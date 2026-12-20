# =============================================================================
# tests/test_ci_lint.py  -  CI-lint en docs/testen.md zeggen hetzelfde (L10)
# =============================================================================
# WAT:   de ruff-stap in CI dekt backend, tests EN scripts, net als de regel in
#        docs/testen.md; CI controleert de syntax van elk deploy/*.sh-script; en
#        die scripts zijn nu ook echt geldig. O5: geen letterlijke onzichtbare of
#        bidi-tekens (U+202E, U+FEFF …) in de code.
# WAAROM: docs/testen.md beloofde al ruff op scripts/, maar CI deed het niet. Wie de
#        doc volgt, moet hetzelfde groen zien als CI, en omgekeerd.
# =============================================================================
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
DOC = (ROOT / "docs" / "testen.md").read_text(encoding="utf-8")


def _ruff_mappen(tekst):
    m = re.search(r"ruff check --select F ([\w ./-]+?)\s*(?:#|$)", tekst, re.M)
    assert m, "geen ruff-regel gevonden"
    return set(m.group(1).split())


def test_ruff_in_ci_dekt_wat_de_doc_zegt():
    assert _ruff_mappen(CI) == _ruff_mappen(DOC) == {"backend", "tests", "scripts"}


def test_ci_controleert_shell_syntax():
    assert re.search(r'for f in deploy/\*\.sh; do bash -n "\$f"', CI)


@pytest.mark.skipif(not shutil.which("bash"), reason="bash nodig")
@pytest.mark.parametrize("script", sorted((ROOT / "deploy").glob("*.sh")), ids=lambda p: p.name)
def test_shell_scripts_geldig(script):
    assert subprocess.run(["bash", "-n", str(script)], capture_output=True).returncode == 0


def test_geen_onzichtbare_of_bidi_tekens_in_de_code():
    # Backlog O5: een letterlijk U+202E (bidi-override) of U+FEFF in de broncode kan
    # code anders tonen dan ze uitgevoerd wordt ('Trojan Source'). In code en tests
    # altijd als escape schrijven ("\u202e"), in commentaar als "U+202E".
    from pathlib import Path
    slecht = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069,
              0xFEFF, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F}
    root = Path(__file__).resolve().parent.parent
    gevonden = []
    for map_ in ("backend", "tests", "scripts", "web", "deploy", "db", "docs"):
        for p in (root / map_).rglob("*"):
            if p.suffix in (".py", ".html", ".js", ".css", ".sh", ".sql", ".md") and p.is_file():
                tekst = p.read_text(encoding="utf-8", errors="replace")
                if any(ord(c) in slecht for c in tekst):
                    gevonden.append(str(p.relative_to(root)))
    assert not gevonden, f"onzichtbare/bidi-tekens letterlijk in: {gevonden}"
