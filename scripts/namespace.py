#!/usr/bin/env python3
# =============================================================================
# scripts/namespace.py  -  GitHub/GHCR-namespace op één plek instelbaar
# =============================================================================
# WAT:   het bestand NAMESPACE (repo-root) bevat de GitHub-eigenaar (org of gebruiker)
#        van deze repo, bv. "jbogaert-labs". Elke verwijzing naar de eigen repo, de
#        eigen images en de Discussions volgt die waarde:
#          github.com/<ns>/pentesting, raw.githubusercontent.com/<ns>/pentesting,
#          api.github.com/repos/<ns>/pentesting, ghcr.io/<ns>/pentest-orchestrator,
#          ghcr.io/<ns>/pentest-db, github.com/orgs/<ns>/discussions, shields-badges.
#        Daarnaast de reponaam (REPO hieronder): docs.jbogaert.be/<repo>/ en repo-links.
#          python scripts/namespace.py             -> controleren (exit 1 bij afwijking)
#          python scripts/namespace.py --zet ORG [REPO] -> NAMESPACE (+ REPO) schrijven
#                                                        en alles herschrijven
# WAAROM: release-check 14-12: compose pinde ghcr.io/jonasz1996/…, installer en docs
#        mikten op jbogaert-labs. Eén bron (NAMESPACE) + deze controle in de tests
#        voorkomt dat het opnieuw uit elkaar loopt. release.yml leest NAMESPACE ook.
# VEILIG: raakt enkel bestanden die git kent, en enkel de patronen hierboven (links
#        naar andere repo's van dezelfde eigenaar blijven ongemoeid).
# =============================================================================
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BESTAND = ROOT / "NAMESPACE"
NAAM = r"[A-Za-z0-9][A-Za-z0-9-]*"
# Publieke reponaam (jbogaert-labs/labstrike, vroeger pentest; de ontwikkeling gebeurt in
# een aparte privé-repo). Samen met NAMESPACE de enige plek; --zet ORG [REPO] herschrijft.
REPO = "labstrike"
_REPOS = r"(?:pentesting|pentest|labstrike)(?![\w-])"
# Repo-links: (prefix)(namespace)(/)(repo). Namespace en reponaam worden gecontroleerd.
REPO_PATRONEN = [
    re.compile(rf"(github\.com/(?!orgs/|sponsors/))({NAAM})(/)({_REPOS})"),
    re.compile(rf"(raw\.githubusercontent\.com/)({NAAM})(/)({_REPOS})"),
    re.compile(rf"(api\.github\.com/repos/)({NAAM})(/)({_REPOS})"),
    re.compile(rf"(img\.shields\.io/github/[a-z]+(?:/[a-z]+)?/)({NAAM})(/)({_REPOS})"),
]
# Enkel de namespace: (prefix)(namespace)(suffix).
NS_PATRONEN = [
    re.compile(rf"(ghcr\.io/)({NAAM})(/pentest-(?:orchestrator|db)\b)"),
    re.compile(rf"(github\.com/orgs/)({NAAM})(/discussions\b)"),
]
# Docs-site: docs.jbogaert.be/<repo>/
DOCS = re.compile(r"(docs\.jbogaert\.be/)([A-Za-z0-9-]+)(?=/)")
# Deze tekst beschrijft de oude toestand of de patronen zelf; die blijven zoals ze zijn.
UITGEZONDERD = {"scripts/namespace.py", "CHANGELOG.md"}


def namespace() -> str:
    return BESTAND.read_text(encoding="utf-8").strip()


def _bestanden() -> list[Path]:
    uit = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    paden = []
    for rel in uit.splitlines():
        p = ROOT / rel
        if rel in UITGEZONDERD or not p.is_file() or p.suffix in {".png", ".gif", ".pdf", ".whl"}:
            continue
        paden.append(p)
    return paden


def afwijkingen(ns: str | None = None, repo: str | None = None) -> list[str]:
    """Regels die naar een andere namespace of reponaam verwijzen ('pad:regel: tekst')."""
    ns = (ns or namespace()).lower()
    repo = repo or REPO
    fout = []
    for p in _bestanden():
        try:
            tekst = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for nr, regel in enumerate(tekst.splitlines(), 1):
            waar = f"{p.relative_to(ROOT)}:{nr}"
            for pat in REPO_PATRONEN:
                for m in pat.finditer(regel):
                    if m.group(2).lower() != ns or m.group(4) != repo:
                        fout.append(f"{waar}: {m.group(0)}")
            for pat in NS_PATRONEN:
                for m in pat.finditer(regel):
                    # GHCR eist kleine letters.
                    if m.group(2) != ns:
                        fout.append(f"{waar}: {m.group(0)}")
            for m in DOCS.finditer(regel):
                if m.group(2) != repo:
                    fout.append(f"{waar}: {m.group(0)}")
    return fout


def zet(ns: str, repo: str | None = None) -> int:
    if not re.fullmatch(NAAM, ns) or (repo and not re.fullmatch(NAAM, repo)):
        print(f"ongeldige namespace/repo: {ns!r} {repo!r}", file=sys.stderr)
        return 2
    ns, repo = ns.lower(), (repo or REPO)
    BESTAND.write_text(ns + "\n", encoding="utf-8")
    if repo != REPO:
        # De reponaam zelf staat in dit script: mee aanpassen.
        eigen = Path(__file__)
        eigen.write_text(re.sub(r'^REPO = "[^"]*"', f'REPO = "{repo}"', eigen.read_text(), count=1,
                                flags=re.M), encoding="utf-8")
    gewijzigd = 0
    for p in _bestanden():
        try:
            tekst = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        nieuw = tekst
        for pat in REPO_PATRONEN:
            nieuw = pat.sub(lambda m: m.group(1) + ns + m.group(3) + repo, nieuw)
        for pat in NS_PATRONEN:
            nieuw = pat.sub(lambda m: m.group(1) + ns + m.group(3), nieuw)
        nieuw = DOCS.sub(lambda m: m.group(1) + repo, nieuw)
        if nieuw != tekst:
            p.write_text(nieuw, encoding="utf-8")
            gewijzigd += 1
            print(f"bijgewerkt: {p.relative_to(ROOT)}")
    print(f"NAMESPACE = {ns}, repo = {repo}, {gewijzigd} bestand(en) bijgewerkt")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) in (2, 3) and argv[0] == "--zet":
        return zet(*argv[1:])
    if argv:
        print(__doc__ or "gebruik: namespace.py [--zet ORG]", file=sys.stderr)
        return 2
    fout = afwijkingen()
    for f in fout:
        print(f)
    if fout:
        print(f"{len(fout)} verwijzing(en) wijken af van NAMESPACE ({namespace()}). "
              "Herstel: python scripts/namespace.py --zet " + namespace(), file=sys.stderr)
        return 1
    print(f"OK: alle verwijzingen gebruiken {namespace()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
