# =============================================================================
# tests/test_docs_site.py  -  Docs-site en README passen bij de installatie met één regel
# =============================================================================
# WAT:   (1) de configuratiepagina's noemen elke variabele die deploy/compose.yaml uit de
#            .env leest, en geen andere;
#        (2) elke pagina in het menu bestaat, staat niet in exclude_docs en krijgt de
#            uitleg voor de installatie met één regel, in beide talen;
#        (3) de tabel met wat in welke editie zit, is gelijk in README en docs;
#        (4) releases krijgen een imagetag met en zonder v.
# WAAROM: de handleiding stuurde nieuwe gebruikers naar bestanden en knoppen die hun
#        installatie niet heeft.
# =============================================================================
import re
import types
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
COMPOSE = (ROOT / "deploy" / "compose.yaml").read_text(encoding="utf-8")


def _lees(pad):
    return (ROOT / pad).read_text(encoding="utf-8")


@pytest.mark.parametrize("pagina, kop", [("configuration.md", "One-line install"),
                                         ("configuration.nl.md", "Installatie met een regel")])
def test_variabelen_van_de_installatie_met_een_regel(pagina, kop):
    deel = re.search(rf"^## {kop}$(.*?)^## ", (DOCS / pagina).read_text(encoding="utf-8"), re.M | re.S)[1]
    genoemd = set(re.findall(r"`([A-Z][A-Z_]+)`", "\n".join(r for r in deel.splitlines() if r.startswith("|"))))
    gelezen = set(re.findall(r"\$\{([A-Z_]+)", COMPOSE)) | set(re.findall(r"^    environment: ([A-Z_]+)$", COMPOSE, re.M))
    assert genoemd == gelezen


def _menu(items):
    for item in items:
        for waarde in item.values():
            yield from (_menu(waarde) if isinstance(waarde, list) else [waarde])


def test_menu_en_uitleg_op_elke_pagina():
    mk = yaml.safe_load(_lees("mkdocs.yml"))
    assert mk["site_name"] == "LabStrike" and mk["hooks"] == ["scripts/docs_hook.py"]
    ns = types.ModuleType("docs_hook")
    exec(_lees("scripts/docs_hook.py"), ns.__dict__)
    paginas = list(_menu(mk["nav"]))
    assert {"webpentest.md", "infra-pentest.md", "dbpentest.md", "codescan.md", "lichte-scans.md",
            "klantopdracht.md", "bevinding-betwisten.md", "architectuur.md", "runbook.md"} <= set(paginas)
    toegelaten = [r[2:] for r in mk["exclude_docs"].splitlines() if r.startswith("!/")]
    for p in paginas:
        assert any(Path(p).match(t) for t in toegelaten), p
        for taal, tekst in (("en", "/opt/pentest/.env"), ("nl", "commando van één regel")):
            uit = ns.on_page_markdown((DOCS / p).read_text(encoding="utf-8"), None,
                                      {"theme": {"language": taal}}, None)
            assert "!!! tip" in uit and tekst in uit, p


def _edities(pad):
    rijen = re.findall(r"^\| (.+?) \| (yes|no|ja|nee) \| (?:yes|ja) \|$", _lees(pad), re.M)
    assert len(rijen) == 9, pad
    return rijen


def test_editietabel_gelijk():
    assert _edities("README.md") == _edities("docs/install.md")
    assert _edities("README.nl.md") == _edities("docs/install.nl.md")
    n = sum(len(re.findall(r"^\s*\('EXP-", _lees(f"db/{s}.sql"), re.M)) for s in ("seed", "seed_web", "seed_hardening"))
    assert f"({n} scans)" in _lees("README.md")


def test_imagetags_met_en_zonder_v():
    wf = _lees(".github/workflows/release.yml")
    assert "value=${{ needs.controle.outputs.versie }}" in wf and "value=v${{ needs.controle.outputs.versie }}" in wf
