# =============================================================================
# tests/test_startpagina.py  -  GitHub-startpagina + steunknoppen (Jonas 14-12)
# =============================================================================
# WAT:   README.md en README.nl.md volgen het goedgekeurde concept (zelfde opbouw),
#        alle afbeeldingen bestaan, de security-badges blijven HTML-commentaar, de
#        AI-vermelding staat er letterlijk, LICENSE is de volledige AGPL-3.0, en het
#        label 'Experimental' komt uit één lijst (backend/stabiliteit.py).
# WAAROM: de startpagina is het eerste wat bezoekers zien; een kapotte afbeelding of
#        een te vroeg geactiveerde badge valt anders pas na publicatie op.
# =============================================================================
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
README_NL = (ROOT / "README.nl.md").read_text(encoding="utf-8")
AI = ("Built by a sysadmin as a homelab hobby, developed with the help of AI (Claude) and tested "
      "daily on a multi-node Proxmox cluster.\nThe code is largely \"vibe-coded\" with Claude: I "
      "design, test and run it, the AI writes most of the code. Review it like you would any young "
      "project before trusting it with important data.")


def _afbeeldingen(tekst: str) -> set[str]:
    return set(re.findall(r'src="(docs/[^"]+)"', tekst)) | set(re.findall(r"\]\((docs/assets/[^)]+)\)", tekst))


def test_afbeeldingen_bestaan():
    beelden = _afbeeldingen(README) | _afbeeldingen(README_NL)
    for naam in ("dashboard", "web-pentest", "infra", "db-pentest", "report"):
        assert f"docs/assets/screenshots/{naam}.png" in beelden
    assert "docs/assets/logo.svg" in beelden
    for b in beelden:
        assert (ROOT / b).is_file(), b


def test_zelfde_opbouw_nl():
    koppen = re.findall(r"^## .+$", README, re.M)
    koppen_nl = re.findall(r"^## .+$", README_NL, re.M)
    assert len(koppen) == len(koppen_nl) == 9
    assert "README.nl.md" in README and "README.md" in README_NL


def test_badges_nog_commentaar():
    for tekst in (README, README_NL):
        commentaar = "".join(re.findall(r"<!--.*?-->", tekst, re.S))
        zonder = re.sub(r"<!--.*?-->", "", tekst, flags=re.S)
        for badge in ("scorecard", "codeql", "bestpractices"):
            assert badge in commentaar.lower() and badge not in zonder.lower(), badge


def test_ai_vermelding_letterlijk():
    assert AI in README and AI in README_NL


def test_licentie_agpl_volledig():
    tekst = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert tekst.lstrip().startswith("GNU AFFERO GENERAL PUBLIC LICENSE")
    assert "END OF TERMS AND CONDITIONS" in tekst and len(tekst.splitlines()) > 600


def test_steunlinks():
    for tekst in (README, README_NL):
        assert "https://github.com/sponsors/Jonasz1996" in tekst
        assert "https://buymeacoffee.com/jbogaertlabs" in tekst


def test_experimenteel_label_uit_een_lijst():
    from backend import stabiliteit
    from backend.infrakern import INFRA_MODULES
    assert stabiliteit.experimenteel("db") and not stabiliteit.experimenteel("web")
    for mod in INFRA_MODULES:
        assert stabiliteit.experimenteel("infra:" + mod.removeprefix("infra_"))
    sjabloon = (ROOT / "web" / "templates" / "_experimenteel.html").read_text()
    assert "_t('over.experimenteel')" in sjabloon
