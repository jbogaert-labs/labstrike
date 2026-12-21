#!/usr/bin/env python3
# =============================================================================
# scripts/configref.py  -  Configuratiereferentie genereren + controleren (B12)
# =============================================================================
# WAT:   leest met 'ast' (dus zonder iets uit te voeren) elke environment-sleutel
#        die de backend leest: os.environ.get("X", ...), os.getenv, os.environ["X"],
#        _bool("X", ...) en _tls_verify("X"). Per sleutel: standaardwaarde, bestand,
#        en de uitleg uit het commentaar er vlak boven (of erachter op de regel).
#        Schrijft docs/configuratie.md.
#          python scripts/configref.py            -> docs/configuratie.md schrijven
#          python scripts/configref.py --controle -> exit 1 als de doc verouderd is
#                                                   of config.env.example een
#                                                   sleutel noemt die de code niet kent
# WAAROM: er zijn ~90 sleutels, verspreid over config.py en een paar modules. Een
#        hand-geschreven lijst loopt na één PR achter. Zo is de uitleg in de code
#        de bron, en kleurt de CI rood zodra code en doc uit elkaar lopen.
# =============================================================================
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "docs" / "configuratie.md"
VOORBEELD = ROOT / "config" / "config.env.example"
FUNCTIES = {"_bool", "_bool_veilig", "_tls_verify", "_int", "_float"}
STANDAARD_TLS = '"true"'   # _tls_verify(naam) zonder tweede argument (zie config.py)


def _sleutel_en_default(node: ast.AST, bron: str):
    """(sleutel, default-tekst) als deze node een env-lezing is, anders None."""
    if isinstance(node, ast.Subscript):   # os.environ["X"]
        v = node.value
        if (isinstance(v, ast.Attribute) and v.attr == "environ"
                and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str)):
            return node.slice.value, "(verplicht)"
        return None
    if not isinstance(node, ast.Call) or not node.args:
        return None
    f = node.func
    naam = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else "")
    is_env_get = (isinstance(f, ast.Attribute) and naam == "get"
                  and isinstance(f.value, ast.Attribute) and f.value.attr == "environ")
    if not (is_env_get or naam == "getenv" or naam in FUNCTIES):
        return None
    eerste = node.args[0]
    if not (isinstance(eerste, ast.Constant) and isinstance(eerste.value, str)):
        return None          # dynamische naam (bv. _bool(naam, ...) zelf): overslaan
    if len(node.args) > 1:
        default = ast.get_source_segment(bron, node.args[1]) or "?"
    elif naam == "_tls_verify":
        default = STANDAARD_TLS
    else:
        default = "(leeg)"
    return eerste.value, " ".join(default.split())


def _uitleg(regels: list[str], lijn: int) -> str:
    """Commentaar vlak boven regel 'lijn' (1-based) plus een commentaar achteraan
    op die regel. Sectiekoppen ('# --- X ---') horen er niet bij."""
    stukken = []
    i = lijn - 2
    while i >= 0 and regels[i].strip().startswith("#") and not regels[i].strip().startswith("# ---"):
        stukken.insert(0, regels[i].strip().lstrip("#").strip())
        i -= 1
    achter = re.search(r"\)\s*#\s*(.+)$", regels[lijn - 1])
    if achter:
        stukken.append(achter.group(1).strip())
    return " ".join(s for s in stukken if s)


def _sectie(regels: list[str], lijn: int) -> str:
    for i in range(lijn - 1, -1, -1):
        m = re.match(r"\s*# --- (.+?) ---", regels[i])
        if m:
            return m.group(1)
    return "Overig"


def verzamel() -> dict[str, dict]:
    sleutels: dict[str, dict] = {}
    for pad in sorted((ROOT / "backend").glob("*.py")):
        bron = pad.read_text(encoding="utf-8")
        regels = bron.splitlines()
        boom = ast.parse(bron)
        # Per statement (niet per call): het commentaar staat boven de toewijzing,
        # ook als de os.environ.get(...) zelf over meerdere regels loopt.
        for stmt in ast.walk(boom):
            if not isinstance(stmt, ast.stmt) or isinstance(stmt, (ast.FunctionDef, ast.ClassDef,
                                                                     ast.AsyncFunctionDef, ast.If,
                                                                     ast.For, ast.While, ast.With,
                                                                     ast.Try)):
                continue
            for node in ast.walk(stmt):
                r = _sleutel_en_default(node, bron)
                if not r or r[0] in sleutels:
                    continue
                sleutels[r[0]] = {
                    "default": r[1],
                    "bestand": pad.relative_to(ROOT).as_posix(),
                    "regel": stmt.lineno,
                    "uitleg": _uitleg(regels, stmt.lineno),
                    "sectie": _sectie(regels, stmt.lineno) if pad.name == "config.py" else "Overig",
                }
    return sleutels


def _md_cel(t: str) -> str:
    return t.replace("|", "\\|").replace("\n", " ")


def markdown(sleutels: dict[str, dict]) -> str:
    uit = [
        "# Configuratiereferentie",
        "",
        "<!-- GEGENEREERD door scripts/configref.py — niet met de hand bewerken. -->",
        "<!-- Uitleg aanpassen = het commentaar boven de sleutel in de code aanpassen, -->",
        "<!-- daarna: python scripts/configref.py. De CI controleert dat dit klopt. -->",
        "",
        "Elke sleutel die de orchestrator uit de omgeving leest (op de box: `config/config.env`).",
        "Secrets staan **nooit** in `config.env`: daar staat enkel het pad naar een 600-bestand",
        "(sleutels die eindigen op `_FILE`).",
        "",
        f"Aantal sleutels: **{len(sleutels)}**.",
        "",
    ]
    secties: dict[str, list[str]] = {}
    for k, v in sleutels.items():
        secties.setdefault(v["sectie"], []).append(k)
    # Volgorde: zoals in config.py (eerste voorkomen), 'Overig' achteraan.
    volgorde = sorted(secties, key=lambda s: (s == "Overig",
                                              min(sleutels[k]["regel"] for k in secties[s])
                                              if s != "Overig" else 0))
    for s in volgorde:
        uit += [f"## {s}", "", "| Sleutel | Standaard | Uitleg |", "|---|---|---|"]
        for k in sorted(secties[s], key=lambda k: (sleutels[k]["bestand"], sleutels[k]["regel"])):
            v = sleutels[k]
            uitleg = v["uitleg"] or "—"
            if v["bestand"] != "backend/config.py":
                uitleg += f" _(in `{v['bestand']}`)_"
            uit.append(f"| `{k}` | `{_md_cel(v['default'])}` | {_md_cel(uitleg)} |")
        uit.append("")
    return "\n".join(uit)


def voorbeeld_sleutels() -> set[str]:
    if not VOORBEELD.exists():
        return set()
    return set(re.findall(r"^#?\s*([A-Z][A-Z0-9_]+)=", VOORBEELD.read_text(encoding="utf-8"), re.M))


def main(argv: list[str]) -> int:
    sleutels = verzamel()
    tekst = markdown(sleutels)
    if "--controle" not in argv:
        DOC.write_text(tekst, encoding="utf-8")
        print(f"{DOC.relative_to(ROOT)} geschreven ({len(sleutels)} sleutels)")
        return 0
    fout = False
    if not DOC.exists() or DOC.read_text(encoding="utf-8") != tekst:
        print("docs/configuratie.md is verouderd: draai 'python scripts/configref.py' en commit.")
        fout = True
    onbekend = sorted(voorbeeld_sleutels() - set(sleutels))
    if onbekend:
        print("config.env.example noemt sleutels die de code niet (meer) leest: " + ", ".join(onbekend))
        fout = True
    if not fout:
        print(f"configuratiereferentie klopt ({len(sleutels)} sleutels)")
    return 1 if fout else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
