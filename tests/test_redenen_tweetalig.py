# =============================================================================
# tests/test_redenen_tweetalig.py  -  Elke reden, notitie en detailtekst heeft Engels
# =============================================================================
# WAT:   (1) loopt met ast door backend/ en haalt elke Nederlandse zin op die als
#            foutreden, notitie, weigering of detail op het scherm of in het rapport
#            komt; elke zin moet een sjabloon in de vertaalbestanden hebben;
#        (2) enkele ingevulde zinnen, ook genest, komen volledig in het Engels terug.
# WAAROM: zo'n zin wordt pas zichtbaar als er iets misgaat. Zonder deze test merkt
#        niemand dat een nieuwe reden op een Engels scherm Nederlands blijft.
# =============================================================================
import ast
import json
import re
from pathlib import Path

import pytest

from backend import i18n

WORTEL = Path(__file__).resolve().parents[1]
# Waarden die in beide talen hetzelfde zijn (namen, instellingen, protocollen).
NEUTRAAL = re.compile(
    r"^(\W|\{\}|v\d*|account|database|container|cipher|parameter|bits|http|ssl|off|on|true|pve|OpenSSH|Docker|API|"
    r"Proxmox|VE|Portainer|PermitRootLogin|PasswordAuthentication|MaxAuthTries|agent\.version|listen_addresses|"
    r"bind_address|have_ssl|ssl_min_protocol_version|enable_signup)+$")
# Geen schermtekst: de Docker-proxy (Engels API-antwoord), de testcrash in het
# crashrapport en de startfout van een veiligheidsschakelaar (containerlog).
# Samengesteld uit een vaste slotzin: per slotzin staat er een eigen sjabloon.
SAMEN = {"GEBLOKKEERD: {} ({})"}
BUITEN = {"dockerproxy.py", "crashrapport.py", "config.py"}


def _tekst(n):
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return n.value
    if isinstance(n, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in n.values)
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        links, rechts = _tekst(n.left), _tekst(n.right)
        return links + rechts if links and rechts else None
    return None


def _zinnen(bron: str):
    for n in ast.walk(ast.parse(bron)):
        kandidaten = []
        if isinstance(n, ast.Raise) and isinstance(n.exc, ast.Call):
            kandidaten = n.exc.args[:1]
        elif isinstance(n, ast.Call):
            naam = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
            if naam == "append" and "notities" in ast.unparse(n.func):
                kandidaten = n.args
            elif naam == "_blokkeer":
                kandidaten = n.args[-1:]
            elif naam == "vind":
                kandidaten = n.args[3:] + [k.value for k in n.keywords if k.arg == "detail"]
        elif isinstance(n, ast.Return) and isinstance(n.value, ast.Dict):
            kandidaten = [v for k, v in zip(n.value.keys, n.value.values)
                          if isinstance(k, ast.Constant) and k.value in ("reden", "fout")]
        for k in kandidaten:
            for deel in ((k.body, k.orelse) if isinstance(k, ast.IfExp) else (k,)):
                zin = _tekst(deel)
                if zin and " " in zin:
                    yield deel.lineno, zin


def _vorm(zin: str) -> str:
    # Twee velden vlak na elkaar zijn voor de lezer (en het sjabloon) één veld.
    return re.sub(r"(\{\})+", "{}", re.sub(r"\{[^}]*\}", "{}", zin))


@pytest.mark.parametrize("pad", sorted((WORTEL / "backend").glob("*.py")), ids=lambda p: p.name)
def test_elke_zin_heeft_een_sjabloon(pad):
    if pad.name in BUITEN:
        pytest.skip("geen schermtekst")
    nl = json.loads((WORTEL / "web/locales/nl.json").read_text(encoding="utf-8"))
    bekend = {_vorm(k[2:]) for k in nl if k.startswith("w.")}
    mist = [f"{pad.name}:{regel}: {zin}" for regel, zin in _zinnen(pad.read_text(encoding="utf-8"))
            if _vorm(zin) not in bekend | SAMEN and not NEUTRAAL.match(zin)]
    assert not mist, "zinnen zonder vertaling:\n" + "\n".join(mist)


@pytest.mark.parametrize("nl, en", [
    ("GEBLOKKEERD (kill-switch): STOP is actief", "BLOCKED (kill switch): STOP is active"),
    ("GEBLOKKEERD (scope): 127.0.0.1 is een loopback-, link-local-, multicast- of gereserveerd adres",
     "BLOCKED (scope): 127.0.0.1 is a loopback, link-local, multicast or reserved address"),
    ("GEBLOKKEERD: doel bestaat niet meer (snapshot weer verwijderd)",
     "BLOCKED: target no longer exists (snapshot removed again)"),
    ("3 runs, 2 bevindingen, 1 opgelost (afgebroken: buiten venster)",
     "3 runs, 2 findings, 1 resolved (aborted: outside the window)"),
    ("3 runs, 2 bevindingen, 1 opgelost", "3 runs, 2 findings, 1 resolved"),
    ("min. 8 tekens, HIBP uit", "min. 8 characters, HIBP off"),
    ("poort 6379 open", "port 6379 open"),
])
def test_ingevulde_zin_volledig_in_het_engels(nl, en):
    assert i18n.waarde(nl, "en") == en and i18n.waarde(nl, "nl") == nl
