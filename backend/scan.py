# =============================================================================
# backend/scan.py  -  CLI: lichte scans starten op de box zelf (zonder UI/login)
# =============================================================================
# WAT:   python -m backend.scan --licht --module web|segment|docker|ssh|proxmox|authentik|npm|alle
#                               [--doel <naam>] [--alleen-achterstallig]
#        python -m backend.scan --status
#        Op de box: docker compose exec orchestrator python -m backend.scan --licht --module alle
# WAAROM: Jonas (13-12): zonder dashboardlogin weigert de UI elke POST, en de Kali-pc /
#        RC-sessie valt weg. Deze CLI draait in de orchestrator-container en gebruikt
#        EXACT dezelfde code als de autonome lus (backend/lichtescans.py), dus dezelfde
#        scope-poort, SCOPE_NEVER_TOUCH, AI-box-blokkade en kill-switch.
# VEILIG: enkel het LICHTE profiel. '--zwaar' bestaat bewust niet: zware en
#        destructieve checks blijven in de UI met Jonas' bevestiging per run. Geen
#        venster (het is Jonas' eigen commando), wel één scan tegelijk (bestandslot).
# EXIT:  0 = alles klaar (of niets te doen), 1 = minstens één scan mislukt/geweigerd/
#        gestopt/overgeslagen, 2 = ongeldige aanroep of er loopt al iets.
# =============================================================================
from __future__ import annotations

import argparse
import sys


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m backend.scan",
        description="Lichte (read-only) scans van de web- en infra-modules, op de box zelf.")
    p.add_argument("--licht", action="store_true",
                   help="verplicht bij starten: enkel het lichte profiel (zwaar kan enkel via de UI)")
    p.add_argument("--module", action="append", default=[],
                   help="web, segment(atie), docker, ssh, proxmox, authentik, npm of alle (herhaalbaar)")
    p.add_argument("--doel", default="", help="enkel dit doel (app-slug of infra-doelnaam)")
    p.add_argument("--alleen-achterstallig", action="store_true",
                   help="sla doelen over die binnen het ritme al gescand zijn")
    p.add_argument("--status", action="store_true", help="toon per module de doelen en laatste scans")
    return p


def _status() -> int:
    from . import lichtescans as ls
    inst = ls.instellingen()
    print(f"autonoom: {'aan' if inst['aan'] else 'uit'} · elke {inst['interval_uur']} u · "
          f"vensters {', '.join(inst['vensters']) or 'geen (dicht)'}")
    for s in ls.status():
        print(f"- {s['soort']}: {s['doelen']} doel(en), {s['achterstallig']} achterstallig"
              f"{'' if s['autonoom'] else ' (autonoom uit)'}")
        for r in s["laatste"]:
            print(f"    #{r['id']} {r['doel_naam']} {r['trigger']} {r['status']}"
                  f"{' run #' + str(r['run_id']) if r['run_id'] else ''} · {r['aantal']} bevinding(en)")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    from . import lichtescans as ls
    if args.status:
        return _status()
    if not args.licht:
        print("Geef --licht mee: deze CLI draait enkel het lichte profiel. "
              "Zware checks start je in de UI (met bevestiging).", file=sys.stderr)
        return 2
    if not args.module:
        print("Geef --module mee (web, segment, docker, ssh, proxmox, authentik, npm of alle).",
              file=sys.stderr)
        return 2
    try:
        soorten = (list(ls.SOORTEN) if any(m.lower() == "alle" for m in args.module)
                   else [ls.normaliseer_soort(m) for m in args.module])
        res = ls.ronde("cli", soorten=soorten, doel_naam=args.doel.strip().lower(),
                       alleen_achterstallig=args.alleen_achterstallig)
    except ls.LichteScanFout as e:
        print(f"Niet gestart: {e}", file=sys.stderr)
        return 2
    if not res:
        print("Niets te scannen: geen (achterstallige) doelen voor deze module(s). "
              "Web: web_url in config/eigen-projecten.json; infra: sla een doel op in de UI "
              "en zet de allowlist in config.env.")
        return 0
    for r in res:
        oordeel = (r.get("oordeel") or {}).get("cijfer") or "-"
        run = f"run #{r['run_id']}" if r.get("run_id") else "geen run"
        reden = f" — {r['reden']}" if r.get("reden") and r["status"] != "klaar" else ""
        print(f"{r['soort']}/{r['doel']}: {r['status']} ({run}, {len(r['bevindingen'])} bevinding(en), "
              f"oordeel {oordeel}){reden}")
    return 0 if all(r["status"] == "klaar" for r in res) else 1


if __name__ == "__main__":
    sys.exit(main())
