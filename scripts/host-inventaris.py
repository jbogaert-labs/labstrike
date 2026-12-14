#!/usr/bin/env python3
# =============================================================================
# scripts/host-inventaris.py  -  sshd/sudo/poorten/updates van deze host, als JSON
# VERSIE: 1.0.0   (verhoog bij elke wijziging; /infra toont versie + sha256)
# =============================================================================
# WAT:   Draai dit als root op elke eigen Linux-host:
#          python3 host-inventaris.py --ip 10.0.20.11 > inventaris.json
#        en plak de uitvoer in het doel van de SSH/hosts-module (/infra/ssh).
#        Meerdere hosts: zet de objecten samen in een JSON-lijst [ {...}, {...} ].
#        Uitvoer: ip, sshd (effectieve config uit 'sshd -T', enkel de sleutels die de
#        module beoordeelt), sudo_nopasswd (regels met NOPASSWD), luistert (lokale
#        adressen van luisterende TCP-poorten) en auto_updates (unattended-upgrades aan?).
# WAAROM: of root/wachtwoordlogin aan staat lees je betrouwbaar uit sshd -T, zonder
#        ook maar één inlogpoging. Dat is veiliger en juister dan raden van buitenaf.
# VEILIG: leest enkel. Geen wachtwoord-hashes, geen sleutels, geen gebruikerslijsten:
#        enkel de configuratieregels hieronder. Enkel Python-stdlib.
# =============================================================================
from __future__ import annotations

import argparse
import glob
import json
import re
import subprocess
import sys

# Enkel deze sshd -T-sleutels gaan mee (de rest is niet nodig voor de beoordeling).
SSHD_SLEUTELS = ("permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication",
                 "permitemptypasswords", "x11forwarding", "maxauthtries", "kexalgorithms",
                 "hostkeyalgorithms", "ciphers", "macs", "port", "listenaddress")


def sshd_config(uitvoer: str) -> dict:
    """'sshd -T'-uitvoer ('sleutel waarde' per regel) -> dict met de bekende sleutels."""
    cfg = {}
    for regel in uitvoer.splitlines():
        sleutel, _, waarde = regel.strip().partition(" ")
        if sleutel.lower() in SSHD_SLEUTELS:
            # listenaddress/port kunnen meermaals voorkomen: samenvoegen.
            cfg[sleutel.lower()] = (cfg[sleutel.lower()] + "," if sleutel.lower() in cfg else "") + waarde.strip()
    return cfg


def sudo_nopasswd(bestanden: list[str]) -> list[str]:
    """Niet-commentaarregels met NOPASSWD uit sudoers en sudoers.d."""
    uit = []
    for pad in bestanden:
        try:
            with open(pad, encoding="utf-8", errors="replace") as f:
                for regel in f:
                    regel = regel.strip()
                    if regel and not regel.startswith("#") and "NOPASSWD" in regel:
                        uit.append(regel[:120])
        except OSError:
            continue
    return uit[:50]


def luisterende_adressen(ss_uitvoer: str) -> list[str]:
    """'ss -tlnH' -> lokale adressen ('0.0.0.0:22', '127.0.0.1:5432', '[::]:80')."""
    uit = []
    for regel in ss_uitvoer.splitlines():
        delen = regel.split()
        if len(delen) >= 4:
            uit.append(delen[3])
    return sorted(set(uit))[:200]


def auto_updates(bestanden: list[str]) -> bool:
    """True als APT::Periodic::Unattended-Upgrade op "1" staat in een apt-configbestand."""
    for pad in bestanden:
        try:
            with open(pad, encoding="utf-8", errors="replace") as f:
                if re.search(r'Unattended-Upgrade\s+"1"', f.read()):
                    return True
        except OSError:
            continue
    return False


def _draai(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Inventaris voor de SSH/hosts-module (enkel lezen).")
    p.add_argument("--ip", required=True, help="het IP van deze host zoals het in het doel staat")
    a = p.parse_args(argv)
    data = {
        "ip": a.ip,
        "sshd": sshd_config(_draai(["sshd", "-T"])),
        "sudo_nopasswd": sudo_nopasswd(["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*"))),
        "luistert": luisterende_adressen(_draai(["ss", "-tlnH"])),
        "auto_updates": auto_updates(sorted(glob.glob("/etc/apt/apt.conf.d/*"))),
    }
    json.dump(data, sys.stdout, indent=1)
    print()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
