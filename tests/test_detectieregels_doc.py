# =============================================================================
# tests/test_detectieregels_doc.py  -  docs/detectieregels.md actueel (K9)
# =============================================================================
# WAT:   de doc moet exact zijn wat scripts/detectieregels.py uit findings.py
#        genereert, en elke regel en open poort moet erin staan.
# WAAROM: zo kan een nieuwe of gewijzigde detectieregel niet binnenkomen zonder
#        dat operator en klant kunnen nalezen wat ze doet.
# =============================================================================
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import detectieregels  # noqa: E402

from backend import findings  # noqa: E402


def test_doc_is_actueel(capsys):
    assert detectieregels.main(["--controle"]) == 0, capsys.readouterr().out


def test_elke_regel_en_poort_staat_erin():
    tekst = detectieregels.DOC.read_text(encoding="utf-8")
    for sid, r in findings.RULES.items():
        assert f"`{sid}`" in tekst and r["titel"] in tekst
    for poort in findings.BLOOTGESTELDE_POORTEN:
        assert f"| {poort}/tcp |" in tekst


def test_controle_ziet_verouderde_doc(monkeypatch, tmp_path, capsys):
    oud = tmp_path / "detectieregels.md"
    oud.write_text("verouderd", encoding="utf-8")
    monkeypatch.setattr(detectieregels, "DOC", oud)
    assert detectieregels.main(["--controle"]) == 1
    assert "verouderd" in capsys.readouterr().out
