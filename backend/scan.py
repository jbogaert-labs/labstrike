# =============================================================================
# backend/scan.py  -  CLI: lichte scans starten op de box zelf (zonder UI/login)
# =============================================================================
# WAT:   python -m backend.scan --licht --module web|segment|docker|ssh|proxmox|authentik|npm|verkeer|alle
#        (Engels mag ook: --light, --target, --overdue-only, --module all)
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


def _m(zin: str, **velden) -> str:
    """CLI-tekst in de standaardtaal van de installatie (APP_TAAL); de NL-zin is de
    sleutel in web/locales (tweetaligheid 16-12). Laat import: --help blijft licht."""
    from . import i18n
    return i18n.sjabloon(zin, None, **velden)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m backend.scan",
        description=_m("Lichte (read-only) scans van de web- en infra-modules, op de box zelf."))
    p.add_argument("--licht", "--light", dest="licht", action="store_true",
                   help=_m("verplicht bij starten: enkel het lichte profiel (zwaar kan enkel via de UI)"))
    p.add_argument("--module", action="append", default=[],
                   help=_m("web, segment(atie), docker, ssh, proxmox, authentik, npm, verkeer of alle (herhaalbaar)"))
    p.add_argument("--doel", "--target", dest="doel", default="",
                   help=_m("enkel dit doel (app-slug of infra-doelnaam)"))
    p.add_argument("--alleen-achterstallig", "--overdue-only", dest="alleen_achterstallig",
                   action="store_true", help=_m("sla doelen over die binnen het ritme al gescand zijn"))
    p.add_argument("--status", action="store_true", help=_m("toon per module de doelen en laatste scans"))
    return p


def _status() -> int:
    from . import i18n
    from . import lichtescans as ls
    inst = ls.instellingen()
    print(_m("autonoom: {staat} · elke {uur} u · vensters {vensters}",
             staat=_m("aan") if inst["aan"] else _m("uit"), uur=inst["interval_uur"],
             vensters=", ".join(inst["vensters"]) or _m("geen (dicht)")))
    for s in ls.status():
        print(_m("- {soort}: {n} doel(en), {achter} achterstallig", soort=s["soort"], n=s["doelen"],
                 achter=s["achterstallig"]) + ("" if s["autonoom"] else _m(" (autonoom uit)")))
        for r in s["laatste"]:
            print(f"    #{r['id']} {r['doel_naam']} {r['trigger']} {i18n.waarde(r['status'])}"
                  f"{' run #' + str(r['run_id']) if r['run_id'] else ''} · "
                  + _m("{n} bevinding(en)", n=r["aantal"]))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    from . import i18n
    from . import lichtescans as ls
    if args.status:
        return _status()
    if not args.licht:
        print(_m("Geef --licht mee: deze CLI draait enkel het lichte profiel. "
                 "Zware checks start je in de UI (met bevestiging)."), file=sys.stderr)
        return 2
    if not args.module:
        print(_m("Geef --module mee (web, segment, docker, ssh, proxmox, authentik, npm, verkeer of alle)."),
              file=sys.stderr)
        return 2
    try:
        # 'all' = 'alle' (Engelse aanroep, tweetaligheid 16-12).
        soorten = (list(ls.SOORTEN) if any(m.lower() in ("alle", "all") for m in args.module)
                   else [ls.normaliseer_soort(m) for m in args.module])
        res = ls.ronde("cli", soorten=soorten, doel_naam=args.doel.strip().lower(),
                       alleen_achterstallig=args.alleen_achterstallig)
    except ls.LichteScanFout as e:
        print(_m("Niet gestart: {reden}", reden=i18n.reden(str(e))), file=sys.stderr)
        return 2
    if not res:
        print(_m("Niets te scannen: geen (achterstallige) doelen voor deze module(s). "
                 "Web: web_url in config/eigen-projecten.json; infra: sla een doel op in de UI "
                 "en zet de allowlist in config.env."))
        return 0
    for r in res:
        oordeel = (r.get("oordeel") or {}).get("cijfer") or "-"
        run = f"run #{r['run_id']}" if r.get("run_id") else _m("geen run")
        reden = (f" — {i18n.reden(str(r['reden']))}"
                 if r.get("reden") and r["status"] != "klaar" else "")
        print(f"{r['soort']}/{r['doel']}: {i18n.waarde(r['status'])} ("
              + _m("{run}, {n} bevinding(en), oordeel {oordeel}", run=run, n=len(r["bevindingen"]),
                   oordeel=oordeel) + f"){reden}")
    return 0 if all(r["status"] == "klaar" for r in res) else 1


if __name__ == "__main__":
    sys.exit(main())
