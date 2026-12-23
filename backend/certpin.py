# =============================================================================
# backend/certpin.py  -  Servercertificaat vastleggen voor er een login naartoe gaat
# =============================================================================
# WAT:   - context(host, poort, naam): een SSLContext die het certificaat van de server
#          vergelijkt met wat bij de vorige login op dat adres is vastgelegd. Het eerste
#          certificaat wordt vastgelegd (zoals SSH met known_hosts); wijkt een later
#          certificaat af, dan gaat de verbinding dicht VOOR er iets verstuurd is.
#        - vergeet(host, poort) en de CLI: een bewuste wijziging aanvaarden.
# WAAROM: de auditmodules loggen in op eigen Proxmox-, Authentik- en MySQL/MariaDB-servers.
#        Die hebben meestal een zelfondertekend certificaat, dus een gewone CA-controle
#        kan niet de standaard zijn. Zonder controle krijgt wie zich als die server
#        voordoet het token of wachtwoord.
# REGELS: - een vernieuwd certificaat dat een publieke CA voor de ingestelde hostnaam
#          uitgaf, wordt vanzelf overgenomen (anders weigert elke Let's Encrypt-verlenging);
#        - kan de database niet gelezen worden, dan gaat de login niet door.
# Gebruik: python -m backend.certpin lijst
#          python -m backend.certpin forget <ip>:<poort>
# =============================================================================
from __future__ import annotations

import argparse
import hashlib
import socket
import ssl
import sys

from . import actielog, db
from .logging_setup import log

_log = log("certpin")


class CertGewijzigd(ssl.SSLError):
    """Het certificaat wijkt af van het vastgelegde; er is geen login verstuurd."""

    def __str__(self) -> str:
        return str(self.args[-1]) if self.args else ""


def _adres(host: str, poort: int) -> str:
    return f"[{host}]:{poort}" if ":" in host else f"{host}:{poort}"


def _publiek_geldig(host: str, poort: int, naam: str, der: bytes) -> bool:
    """Is dit certificaat door een publieke CA voor deze hostnaam uitgegeven?"""
    try:
        with socket.create_connection((host, poort), timeout=5) as s, \
                ssl.create_default_context().wrap_socket(s, server_hostname=naam) as t:
            return t.getpeercert(binary_form=True) == der
    except (OSError, ValueError):
        return False


def controleer(host: str, poort: int, der: bytes | None, naam: str = "") -> None:
    """Legt het certificaat vast of vergelijkt het; CertGewijzigd als het afwijkt."""
    adres = _adres(host, poort)
    if not der:
        raise CertGewijzigd(f"{adres}: geen certificaat ontvangen")
    vinger = hashlib.sha256(der).hexdigest()
    # INSERT eerst: twee runs tegelijk leggen zo nooit elk een ander certificaat vast.
    db.execute("INSERT INTO cert_vastgelegd (adres, vingerafdruk) VALUES (%s, %s) "
               "ON CONFLICT (adres) DO NOTHING", (adres, vinger))
    bekend = db.query("SELECT vingerafdruk FROM cert_vastgelegd WHERE adres = %s", (adres,))
    if bekend and bekend[0]["vingerafdruk"] == vinger:
        return
    if naam and _publiek_geldig(host, poort, naam, der):
        db.execute("UPDATE cert_vastgelegd SET vingerafdruk = %s, vastgelegd_op = now() WHERE adres = %s",
                   (vinger, adres))
        _log.info("nieuw certificaat van %s overgenomen: uitgegeven door een publieke CA", adres)
        return
    _log.warning("certificaat van %s wijkt af van het vastgelegde: login niet verstuurd", adres)
    raise CertGewijzigd(f"Het certificaat van {adres} is gewijzigd sinds de vorige login: login niet "
                        f"verstuurd. Klopt de wijziging, voer dan uit: python -m backend.certpin forget {adres}")


class _Context(ssl.SSLContext):
    """Controleert het certificaat meteen na de handshake, op dezelfde verbinding."""
    adres: tuple = ()
    fout: CertGewijzigd | None = None

    def wrap_socket(self, *args, **kwargs):
        s = super().wrap_socket(*args, **kwargs)
        try:
            controleer(*self.adres[:2], s.getpeercert(binary_form=True), self.adres[2])
        except BaseException as e:
            s.close()
            if isinstance(e, CertGewijzigd):
                self.fout = e
            raise
        return s


def context(host: str, poort: int, naam: str = "") -> _Context:
    """SSLContext voor een verbinding die een login draagt. Na een weigering staat de
    reden in .fout (httpx en PyMySQL verpakken de fout in een eigen type)."""
    ctx = _Context(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE      # de controle gebeurt in wrap_socket()
    ctx.adres = (host, poort, naam)
    return ctx


def vergeet(adres: str) -> bool:
    """Wist het vastgelegde certificaat; de volgende login legt het nieuwe vast."""
    weg = db.query("SELECT adres FROM cert_vastgelegd WHERE adres = %s", (adres,))
    if not weg:
        return False
    actielog.log_actie("cert.vergeten", doel=adres, streng=True)
    db.execute("DELETE FROM cert_vastgelegd WHERE adres = %s", (adres,))
    return True


def _m(zin: str, **velden) -> str:
    """CLI-tekst in de standaardtaal van de installatie (APP_TAAL)."""
    from . import i18n
    return i18n.sjabloon(zin, None, **velden)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m backend.certpin",
                                description=_m("Vastgelegde certificaten van servers waarop de audits inloggen"))
    sub = p.add_subparsers(dest="actie", required=True)
    # De Nederlandse namen van vroeger blijven werken.
    sub.add_parser("list", aliases=["lijst"])
    sub.add_parser("forget", aliases=["vergeet"]).add_argument(
        "adres", metavar="address", help=_m("ip:poort, zoals in 'list'"))
    args = p.parse_args(argv)
    if args.actie in ("list", "lijst"):
        for r in db.query("SELECT adres, vingerafdruk, vastgelegd_op FROM cert_vastgelegd ORDER BY adres"):
            print(f"{r['adres']}  sha256:{r['vingerafdruk']}  {r['vastgelegd_op']:%Y-%m-%d}")
        return 0
    if vergeet(args.adres):
        print(_m("{adres}: certificaat vergeten; de volgende login legt het nieuwe vast.", adres=args.adres))
        return 0
    print(_m("{adres}: geen vastgelegd certificaat.", adres=args.adres), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
