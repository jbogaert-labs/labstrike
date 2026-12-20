# =============================================================================
# tests/test_changelog_engels.py  -  CHANGELOG en release-notes blijven Engels
# =============================================================================
# WAT:   geen typisch Nederlandse woorden in CHANGELOG.md buiten `code`.
# WAAROM: Jonas 20-12: alles wat publiek op GitHub staat (CHANGELOG, release-notes,
#        die uit de CHANGELOG gekopieerd worden) is Engels; de app zelf blijft
#        tweetalig NL/EN. Een NL-regel sloop er al eens in; deze test vangt dat.
# =============================================================================
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Woorden die in Engelse tekst niet voorkomen (dus geen 'de', 'in', 'is', 'op').
NL = {"het", "een", "niet", "wordt", "worden", "voor", "zijn", "naar", "ook", "nu", "bij",
      "toegevoegd", "opgelost", "gewijzigd", "verwijderd", "nieuwe", "geen", "wanneer", "zonder"}


def test_changelog_is_engels():
    fout = []
    for nr, regel in enumerate((ROOT / "CHANGELOG.md").read_text(encoding="utf-8").splitlines(), 1):
        # Code, paden en UI-labels tussen backticks of *...* mogen NL zijn (bv. `app_instellingen`).
        tekst = re.sub(r"`[^`]*`|\*[^*]*\*|\([^)]*\)", " ", regel)
        woorden = {w.lower() for w in re.findall(r"[A-Za-zÀ-ÿ]+", tekst)}
        if woorden & NL:
            fout.append(f"{nr}: {regel.strip()} -> {sorted(woorden & NL)}")
    assert fout == [], "Nederlandse woorden in CHANGELOG.md:\n" + "\n".join(fout)
