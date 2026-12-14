#!/usr/bin/env python3
# =============================================================================
# scripts/docker-inventaris.py  -  Securityvelden van alle containers op deze host
# VERSIE: 1.0.0   (verhoog bij elke wijziging; /infra toont versie + sha256)
# =============================================================================
# WAT:   Draai dit op een Docker-host (als een gebruiker die 'docker inspect' mag):
#          python3 docker-inventaris.py > inventaris.json
#        en plak de uitvoer in het doel van de Docker-module (/infra/docker).
#        Per container ENKEL: naam, image, privileged, cap_add, network/pid/ipc-mode,
#        user, security_opt, mounts (bron/doel/rw) en gepubliceerde poorten.
# WAAROM: zonder open Docker-API (goed zo!) ziet de orchestrator de containers niet;
#        dit script geeft hem precies genoeg om privileged containers, docker.sock-
#        mounts e.d. te beoordelen.
# VEILIG: leest enkel (docker ps + docker inspect). Omgevingsvariabelen, commando's en
#        labels worden NOOIT meegenomen: daar staan vaak wachtwoorden en tokens in.
# =============================================================================
from __future__ import annotations

import json
import subprocess
import sys


def compact(c: dict) -> dict:
    """docker inspect -> enkel de securityvelden (zelfde vorm als infra_docker.normaliseer)."""
    hc = c.get("HostConfig") or {}
    cfg = c.get("Config") or {}
    poorten = []
    for binds in (hc.get("PortBindings") or {}).values():
        for b in binds or []:
            poorten.append({"ip": b.get("HostIp") or "", "poort": b.get("HostPort") or ""})
    return {
        "naam": (c.get("Name") or "").lstrip("/"),
        "image": cfg.get("Image") or "",
        "privileged": bool(hc.get("Privileged")),
        "cap_add": list(hc.get("CapAdd") or []),
        "network_mode": hc.get("NetworkMode") or "",
        "pid_mode": hc.get("PidMode") or "",
        "ipc_mode": hc.get("IpcMode") or "",
        "user": cfg.get("User") or "",
        "security_opt": list(hc.get("SecurityOpt") or []),
        "mounts": [{"bron": m.get("Source") or "", "doel": m.get("Destination") or "", "rw": bool(m.get("RW"))}
                   for m in c.get("Mounts") or []],
        "poorten": poorten,
    }


def main() -> int:   # pragma: no cover - roept docker aan op de host
    ids = subprocess.run(["docker", "ps", "-q"], capture_output=True, text=True, check=True).stdout.split()
    if not ids:
        print("[]")
        return 0
    data = json.loads(subprocess.run(["docker", "inspect", *ids], capture_output=True, text=True,
                                     check=True).stdout)
    json.dump([compact(c) for c in data], sys.stdout, indent=1)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
