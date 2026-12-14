#!/usr/bin/env python3
# =============================================================================
# scripts/segmentatie-meetpunt.py  -  Extern meetpunt voor de segmentatiemodule
# VERSIE: 1.0.0   (verhoog bij elke wijziging; /infra toont versie + sha256)
# =============================================================================
# WAT:   Draai dit op een host in een ANDER VLAN dan de orchestrator. Het leest het
#        plan (download op /infra/segmentatie: proefhosts + poorten), probeert per
#        proefhost een TCP-verbinding op elke poort en schrijft het resultaat als JSON.
#        Dat plak je op de modulepagina; de orchestrator beoordeelt het met hetzelfde
#        beleid.
#          python3 segmentatie-meetpunt.py plan.json --zone iot > resultaat.json
# WAAROM: één meetpunt (de orchestrator) ziet enkel wat vanuit zijn eigen VLAN kan;
#        segmentatie test je vanuit elke zone.
# VEILIG: enkel Python-standaardbibliotheek, enkel TCP-connect (geen payload), enkel
#        de hosts uit het plan, nooit de adressen in plan['nooit'] (de AI-box), en een
#        harde bovengrens op het aantal verbindingen.
# =============================================================================
from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import sys
import time

MAX_VERBINDINGEN = 2000


def meet(plan: dict, zone: str, timeout: float = 2.0, pauze: float = 0.05, verbind=None) -> dict:
    """Geeft {'zone', 'metingen': [{host, poort, open}]} terug. verbind is los zodat
    de tests het kunnen vervangen."""
    verbind = verbind or _verbind
    # plan['nooit'] = de nooit-aanraken-lijst van de orchestrator (AI-server + SCOPE_NEVER_TOUCH),
    # als IP's of CIDR's. Geen vaste adressen in dit script (publieke release).
    nooit = []
    for n in plan.get("nooit") or []:
        try:
            nooit.append(ipaddress.ip_network(str(n), strict=False))
        except ValueError:
            continue
    poorten = [int(p) for p in plan.get("poorten") or [] if 1 <= int(p) <= 65535]
    metingen, teller = [], 0
    for z in plan.get("zones") or []:
        if z.get("naam") == zone:
            continue   # de eigen zone meten zegt niets over segmentatie
        for h in z.get("proefhosts") or []:
            ip = ipaddress.ip_address(h)   # gooit bij een hostnaam: enkel IP's uit het plan
            if any(ip in n for n in nooit) or not ip.is_private:
                continue
            for p in poorten:
                if teller >= MAX_VERBINDINGEN:
                    return {"zone": zone, "metingen": metingen, "afgekapt": True}
                teller += 1
                metingen.append({"host": str(ip), "poort": p, "open": verbind(str(ip), p, timeout)})
                if pauze:
                    time.sleep(pauze)
    return {"zone": zone, "metingen": metingen}


def _verbind(host: str, poort: int, timeout: float) -> bool:   # pragma: no cover - echt netwerk
    try:
        with socket.create_connection((host, poort), timeout=timeout):
            return True
    except OSError:
        return False


def main(argv=None) -> int:   # pragma: no cover - dunne CLI-schil
    ap = argparse.ArgumentParser(description="Extern meetpunt voor de segmentatiemodule")
    ap.add_argument("plan", help="plan.json van /infra/segmentatie")
    ap.add_argument("--zone", required=True, help="zone waarin deze host staat")
    ap.add_argument("--timeout", type=float, default=2.0)
    a = ap.parse_args(argv)
    with open(a.plan, encoding="utf-8") as fh:
        plan = json.load(fh)
    json.dump(meet(plan, a.zone.lower(), a.timeout), sys.stdout)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
