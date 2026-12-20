# =============================================================================
# tests/test_opruimen_randen.py  -  Ruwe output opruimen: wat tussendoor gebeurt (R5)
# =============================================================================
# WAT:   (1) een bestand dat verdwijnt tussen het lezen van de map en stat() of
#            unlink(), stopt de ronde niet: de andere oude bestanden gaan nog weg;
#        (2) een bewaartermijn die tekst, NaN, bool, 0 of negatief is = niets wissen;
#        (3) een symlink naar een oud bestand buiten RESULTS_DIR: de symlink blijft,
#            het doelbestand ook. (Symlinks, toekomstige datum en mappen: M10.)
# WAAROM: één verdwenen bestand liet de hele dagelijkse ronde vallen (FileNotFoundError
#        uit stat), en de rest van de map bleef staan.
# =============================================================================
import os
import time

import pytest

from backend import opruimen
from backend.config import config
from tests.test_opruimen_grenzen import DAG, _oud, d  # noqa: F401  (fixture)


def test_bestand_verdwijnt_tijdens_stat(d, monkeypatch):  # noqa: F811
    for n in ("a.log", "b.log", "c.xml"):
        _oud(d / n)
    echte_scandir = os.scandir

    class Verdwijnt:
        def __init__(self, e):
            self._e, self.name, self.path = e, e.name, e.path

        def is_file(self, **k):
            return True

        def stat(self, **k):
            raise FileNotFoundError(self.path)

    class Scan:
        def __init__(self, pad):
            self._it = echte_scandir(pad)

        def __enter__(self):
            return [Verdwijnt(e) if e.name == "b.log" else e for e in sorted(self._it, key=lambda e: e.name)]

        def __exit__(self, *a):
            self._it.close()
    monkeypatch.setattr(opruimen.os, "scandir", Scan)
    uit = opruimen.ruim_ruwe_output(dagen=30)
    assert uit["verwijderd"] == 2 and sorted(os.listdir(d)) == ["b.log"]


def test_bestand_verdwijnt_tijdens_unlink(d, monkeypatch):  # noqa: F811
    for n in ("a.log", "b.log"):
        _oud(d / n)
    echte_unlink = os.unlink

    def unlink(pad):
        if pad.endswith("a.log"):
            echte_unlink(pad)            # iemand anders was sneller
            raise FileNotFoundError(pad)
        echte_unlink(pad)
    monkeypatch.setattr(opruimen.os, "unlink", unlink)
    uit = opruimen.ruim_ruwe_output(dagen=30)
    assert uit["verwijderd"] == 1 and os.listdir(d) == []


@pytest.mark.parametrize("dagen", ["30", float("nan"), 30.0, True, 0, -1])
def test_rare_bewaartermijn_wist_niets(d, dagen):  # noqa: F811
    _oud(d / "a.log")
    assert opruimen.ruim_ruwe_output(dagen=dagen)["verwijderd"] == 0 and os.listdir(d) == ["a.log"]


def test_symlink_naar_buiten(d, tmp_path):  # noqa: F811
    buiten = tmp_path / "buiten.log"
    _oud(buiten)
    os.symlink(buiten, d / "link.log")
    t = time.time() - 400 * DAG
    os.utime(d / "link.log", (t, t), follow_symlinks=False)
    opruimen.ruim_ruwe_output(dagen=30)
    assert buiten.exists() and os.path.islink(d / "link.log")
    assert config.RESULTS_DIR == str(d)
