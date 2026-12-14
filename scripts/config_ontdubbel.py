#!/usr/bin/env python3
# =============================================================================
# scripts/config_ontdubbel.py  -  Dubbele sleutels in config/config.env opsporen/opruimen
# =============================================================================
# WAT:   python3 scripts/config_ontdubbel.py [pad]            -> toont dubbele sleutels (exit 1 als er zijn)
#        python3 scripts/config_ontdubbel.py [pad] --schrijf  -> zet elke EERDERE regel van een
#                                                               dubbele sleutel in commentaar
#                                                               (# DUBBEL: ...), maakt eerst
#                                                               een back-up <pad>.bak-<tijd> (600)
# WAAROM: security-bundel 13-12: op de box stonden SCHEDULER_ENABLED en
#        SCHEDULER_INCLUDE_DESTRUCTIVE twee keer in config.env (een env-merge plakte
#        regels achteraan). Docker compose (env_file) en 'source' nemen dan stil de
#        LAATSTE waarde; wie bovenaan leest, denkt iets anders. Bij een rem als
#        INCLUDE_DESTRUCTIVE mag dat nooit onduidelijk zijn.
# VEILIG: toont enkel sleutelnamen en regelnummers, NOOIT waarden (kan een geheim zijn).
#        --schrijf verandert de werking niet: de laatste regel blijft de geldende, net
#        als bij docker compose; enkel de eerdere (genegeerde) regels gaan in commentaar.
#        Enkel de standaardbibliotheek (draait ook op de host zonder venv).
# =============================================================================
from __future__ import annotations

import os
import re
import shutil
import sys
import time
from pathlib import Path

_SLEUTEL = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")


def dubbels(regels: list[str]) -> dict[str, list[int]]:
    """{sleutel: [regelnummers (1-based)]} voor elke sleutel die vaker dan één keer staat."""
    gezien: dict[str, list[int]] = {}
    for nr, regel in enumerate(regels, 1):
        m = _SLEUTEL.match(regel)
        if m:
            gezien.setdefault(m.group(1), []).append(nr)
    return {k: v for k, v in gezien.items() if len(v) > 1}


def ontdubbel(regels: list[str]) -> list[str]:
    """Zet elke eerdere regel van een dubbele sleutel in commentaar; de laatste blijft."""
    uit = list(regels)
    for nrs in dubbels(regels).values():
        for nr in nrs[:-1]:
            uit[nr - 1] = "# DUBBEL (genegeerd, laatste regel geldt): " + uit[nr - 1]
    return uit


def main(argv: list[str]) -> int:
    schrijf = "--schrijf" in argv
    paden = [a for a in argv if not a.startswith("--")]
    pad = Path(paden[0] if paden else "config/config.env")
    if not pad.is_file():
        print(f"{pad}: bestaat niet", file=sys.stderr)
        return 2
    tekst = pad.read_text(encoding="utf-8")
    regels = tekst.splitlines(keepends=True)
    d = dubbels(regels)
    if not d:
        print(f"{pad}: geen dubbele sleutels")
        return 0
    for sleutel, nrs in sorted(d.items()):
        print(f"DUBBEL {sleutel}: regels {', '.join(map(str, nrs))} (regel {nrs[-1]} geldt)")
    if not schrijf:
        print("Opruimen: python3 scripts/config_ontdubbel.py " + str(pad) + " --schrijf")
        return 1
    backup = pad.with_name(pad.name + time.strftime(".bak-%Y%m%d%H%M%S"))
    shutil.copy2(pad, backup)
    os.chmod(backup, 0o600)
    pad.write_text("".join(ontdubbel(regels)), encoding="utf-8")
    print(f"{len(d)} dubbele sleutel(s) opgeruimd; back-up: {backup}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
