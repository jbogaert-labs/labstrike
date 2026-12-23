# =============================================================================
# backend/infrakern.py  -  Gedeelde kern voor de infra-pentestmodules (13-12)
# =============================================================================
# WAT:   Eén kern voor jouw infra-modules (netwerksegmentatie, Docker, SSH,
#        Proxmox-API, Authentik/SSO, NPM/TLS). Een module levert enkel haar velden,
#        tekstcatalogus en checks; de kern doet de rest:
#          - scope-poort per module (eigen allowlist, standaard LEEG = alles geweigerd,
#            enkel privé-IP's, AI-box hard geblokkeerd, SCOPE_NEVER_TOUCH);
#          - netwerklaag (TCP/HTTP/TLS) met scope-check op ELKE verbinding, limiet,
#            pauze, STOP-knop en kill-switch;
#          - doelen + geheimen (600-bestand, UI toont enkel de laatste 4 tekens);
#          - start met doelbevestiging per run (vinkje + naam overtypen, extra vinkje
#            voor zwaar), één infra-run tegelijk, opslag in infra_runs;
#          - oordeel A-F + rapport (HTML/Markdown/JSON) met fixadvies.
# WAAROM: zes modules met dezelfde veiligheidsregels: één plek voor de poorten
#        voorkomt dat er in één module stil een slot ontbreekt. Zelfde opzet als de
#        web- (webpentest.py) en database-module (dbpentest.py).
# VEILIG:
#   - Licht = enkel lezen. Zwaar = per run bevestigd, nog steeds niets wijzigen.
#   - Geen wachtwoordlijsten of brute force, geen schrijvende API-verzoeken.
#   - Redactie: enkel namen/instellingen/type + pad; nooit inhoud, tokens of hashes.
# TEKSTEN: per module een CATALOGUS (check-id -> titel/ernst/categorie/advies), zodat
#        de i18n (EN/NL) ze per id kan vervangen zonder de checks te raken.
# =============================================================================
from __future__ import annotations

import json
import os
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

import httpx

from . import db
from . import certpin, geheimkluis, hartslag
from .config import config
from .logging_setup import log
from .webscope import _ALTIJD_NOOIT, _in_netten, _ip

_log = log("infra")

PROFIELEN = ("licht", "zwaar")
ERNSTEN = ("kritiek", "hoog", "middel", "laag", "info")
_ERNST_RANG = {e: i for i, e in enumerate(ERNSTEN)}
_ERNST_SCORE = {"kritiek": 9.5, "hoog": 7.5, "middel": 5.0, "laag": 3.0, "info": 0.0}
_MAX_BODY = 64 * 1024            # een gewone pagina: het begin volstaat
_MAX_JSON = 16 * 1024 * 1024     # een API-antwoord moet volledig zijn om te kunnen lezen
_USER_AGENT = "pentest-orchestrator-infra/1.0 (eigen infra-audit)"
_NAAM = re.compile(r"[a-z0-9][a-z0-9-]{1,40}")


class InfraError(ValueError):
    """Een infra-run kon niet starten (scope, bevestiging, invoer, al bezig)."""


class ScopeFout(ValueError):
    """Een adres valt buiten de scope van de module."""


class Gestopt(Exception):
    """STOP-knop, kill-switch of verbindingenlimiet."""


class Mislukt(Exception):
    """Een module kon haar werk niet doen (bv. een hulpcontainer ontbreekt). De run
    wordt 'mislukt' met deze reden, i.p.v. 'klaar' zonder bevindingen (dat zou een
    lichte scan ten onrechte groen maken). Verkeer-module 18-12."""


# =============================================================================
# 1) Module-definitie
# =============================================================================
@dataclass
class Veld:
    """Eén invoerveld van een doel. soort: tekst | tekstvak | geheim."""
    sleutel: str
    label: str
    soort: str = "tekst"
    verplicht: bool = False
    hulp: str = ""
    voorbeeld: str = ""
    maximum: int = 8000              # tekens; meer = weigeren met een melding, nooit stil afknippen


@dataclass
class Module:
    slug: str
    naam: str
    beschrijving: str
    allowlist: Callable[[], list]         # leest de allowlist uit config (tests patchen config)
    velden: list[Veld]
    catalogus: dict[str, dict]
    valideer: Callable[[dict], tuple[dict, list[str]]]   # (schone config, IP's voor scope)
    checks: Callable[["Run"], None]
    licht_uitleg: str = ""
    zwaar_uitleg: str = ""
    extra: dict = field(default_factory=dict)


MODULES: dict[str, Module] = {}


def registreer(m: Module) -> Module:
    MODULES[m.slug] = m
    return m


# Security-bundel 13-12 ronde 2: een docker-exec-script of de CLI die enkel infrakern
# importeerde, vond geen enkele module ("onbekende module") tot het eerst backend.infra_web
# importeerde. Nu registreert de kern de modules zelf, lui (de modules importeren de kern,
# dus niet bovenaan dit bestand: dat zou een kringimport geven).
INFRA_MODULES = ("infra_segmentatie", "infra_docker", "infra_ssh", "infra_proxmox",
                 "infra_authentik", "infra_npm", "infra_verkeer")


def registreer_alle() -> dict[str, Module]:
    """Importeert (en registreert zo) alle infra-modules; idempotent."""
    import importlib
    for naam in INFRA_MODULES:
        mod = importlib.import_module(f"{__package__}.{naam}")
        # Al eerder geïmporteerd (dan liep registreer() niet opnieuw): alsnog opnemen.
        MODULES.setdefault(mod.MODULE.slug, mod.MODULE)
    return MODULES


def module(slug: str) -> Module:
    if slug not in MODULES:
        registreer_alle()
    m = MODULES.get(slug)
    if m is None:
        raise InfraError(f"onbekende module: {slug!r}")
    return m


# =============================================================================
# 2) Scope
# =============================================================================
def controleer_ip(host: str, allowlist: list) -> str:
    """Enkel een privé-IP binnen de allowlist van de module, nooit AI-box of
    SCOPE_NEVER_TOUCH. Hostnamen worden bewust niet aanvaard (geen DNS-trucs)."""
    ip = _ip((host or "").strip())
    if ip is None:
        raise ScopeFout(f"geen geldig IP-adres: {host!r}")
    net = _in_netten(ip, list(_ALTIJD_NOOIT) + list(config.SCOPE_NEVER_TOUCH))
    if net:
        raise ScopeFout(f"{ip} valt op de nooit-aanraken-lijst ({net})")
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        raise ScopeFout(f"{ip} is geen geldig doeladres")
    if not ip.is_private:
        raise ScopeFout(f"{ip} is geen privé-adres")
    if not _in_netten(ip, allowlist):
        raise ScopeFout(f"{ip} staat niet in de allowlist van deze module")
    return str(ip)


def ip_lijst(tekst, allowlist: list, maximum: int = 64) -> list[str]:
    """Komma-/spatie-gescheiden IP's, elk door de scope. Uniek, volgorde behouden."""
    delen = tekst.replace(",", " ").split() if isinstance(tekst, str) else list(tekst or [])
    uit: list[str] = []
    for d in delen:
        ip = controleer_ip(d, allowlist)
        if ip not in uit:
            uit.append(ip)
    if len(uit) > maximum:
        raise ScopeFout(f"hooguit {maximum} adressen")
    return uit


def poortlijst(tekst: str, maximum: int = 64) -> list[int]:
    uit: list[int] = []
    for d in (tekst or "").replace(",", " ").split():
        if not d.isdigit() or not 1 <= int(d) <= 65535:
            raise InfraError(f"ongeldige poort: {d[:10]!r}")
        if int(d) not in uit:
            uit.append(int(d))
    if len(uit) > maximum:
        raise InfraError(f"hooguit {maximum} poorten")
    return uit


# =============================================================================
# 3) Netwerklaag
# =============================================================================
class Net:
    """Alle verkeer van een run. Tests vervangen _socket/_http/_tls door nepversies."""

    def __init__(self, allowlist: list, *, slaap=time.sleep, stop=lambda: False,
                 max_verbindingen: int | None = None):
        self.allowlist = allowlist
        self._slaap = slaap
        self._stop = stop
        self.max = max_verbindingen or config.INFRA_MAX_VERBINDINGEN
        self.verbindingen = 0
        self.timeout = config.INFRA_TIMEOUT
        self.meldingen: list[str] = []    # komen bij de notities van de run

    def poort(self, host: str) -> None:
        """Stop/limiet/scope/pauze vóór elke verbinding."""
        if stand := self._stop():
            raise Gestopt(hartslag.stop_reden(stand))
        if self.verbindingen >= self.max:
            raise Gestopt(f"limiet van {self.max} verbindingen bereikt")
        controleer_ip(host, self.allowlist)
        if self.verbindingen and config.INFRA_PAUZE_MS:
            self._slaap(config.INFRA_PAUZE_MS / 1000)
        self.verbindingen += 1

    def _socket(self, host: str, poort: int, timeout: float) -> socket.socket:
        return socket.create_connection((host, poort), timeout=timeout)

    def verbind(self, host: str, poort: int, timeout: float | None = None) -> socket.socket | None:
        self.poort(host)
        try:
            return self._socket(host, poort, timeout or self.timeout)
        except OSError:
            return None

    def tcp_open(self, host: str, poort: int, timeout: float | None = None) -> bool:
        s = self.verbind(host, poort, timeout)
        if s is None:
            return False
        s.close()
        return True

    def banner(self, host: str, poort: int, n: int = 256) -> bytes | None:
        """Leest de eerste bytes die de server uit zichzelf stuurt (bv. SSH-banner)."""
        s = self.verbind(host, poort)
        if s is None:
            return None
        try:
            return s.recv(n)
        except OSError:
            return b""
        finally:
            s.close()

    def _http(self, methode, url, headers, content, verify=False):
        with httpx.Client(verify=verify, trust_env=False, follow_redirects=False,
                          timeout=httpx.Timeout(self.timeout, connect=min(5, self.timeout)),
                          headers={"User-Agent": _USER_AGENT}) as c, \
                c.stream(methode, url, headers=headers, content=content) as r:
            # JSON wordt als geheel gelezen: afgekapt op 64 KB was het ongeldig en leek een
            # Docker-host met veel containers leeg (en dus veilig).
            is_json = "json" in r.headers.get("content-type", "").lower()
            grens = _MAX_JSON if is_json else _MAX_BODY
            body = bytearray()
            for stuk in r.iter_bytes():
                body += stuk
                if len(body) > grens:
                    return Antwoord(r.status_code, dict(r.headers), bytes(body[:grens]), afgekapt=is_json)
            return Antwoord(r.status_code, dict(r.headers), bytes(body))

    def http(self, host: str, poort: int, pad: str, *, https: bool = True, methode: str = "GET",
             headers: dict | None = None, content: bytes | None = None) -> "Antwoord | None":
        """Enkel lezende verzoeken (GET/HEAD/OPTIONS; POST alleen voor een lezend
        endpoint dat een module expliciet zo documenteert). None bij netwerkfout."""
        assert methode in ("GET", "HEAD", "OPTIONS", "POST")
        self.poort(host)
        h = f"[{host}]" if ":" in host else host
        url = f"{'https' if https else 'http'}://{h}:{poort}{pad}"
        headers = headers or {}
        # PT-16: een token gaat enkel naar de server die we al kennen (certpin); zonder
        # login volstaat lezen zonder controle, want het certificaat is zelf onderwerp van de test.
        extra = {}
        if https and any(k.lower() == "authorization" for k in headers):
            extra["verify"] = certpin.context(host, poort, headers.get("Host", ""))
        try:
            a = self._http(methode, url, headers, content, **extra)
            if a is not None and a.afgekapt:
                self.meldingen.append(f"{host}:{poort}{pad.split('?')[0]}: het antwoord was te groot om volledig te "
                                      "lezen; deze controle is onvolledig.")
            return a
        except httpx.HTTPError:
            fout = extra["verify"].fout if extra else None
            if fout and str(fout) not in self.meldingen:
                self.meldingen.append(str(fout))
            return None

    def _tls(self, host: str, poort: int, timeout: float, sni: str | None) -> dict:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, poort), timeout=timeout) as s, \
                ctx.wrap_socket(s, server_hostname=sni or host) as t:
            return tls_details(t)

    def tls(self, host: str, poort: int, sni: str | None = None) -> dict:
        """Protocol/cipher/certificaat (zonder verificatie). {'fout'} als het niet lukt."""
        self.poort(host)
        try:
            return self._tls(host, poort, self.timeout, sni)
        except (OSError, ssl.SSLError, ValueError) as e:
            return {"fout": type(e).__name__}


@dataclass
class Antwoord:
    status: int
    headers: dict
    body: bytes
    afgekapt: bool = False           # een JSON-antwoord dat groter was dan _MAX_JSON

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8", "replace"))
        except ValueError:
            return None

    def header(self, naam: str) -> str:
        for k, v in self.headers.items():
            if k.lower() == naam.lower():
                return v
        return ""


def tls_details(t: ssl.SSLSocket) -> dict:
    uit = {"protocol": t.version(), "cipher": (t.cipher() or ("",))[0]}
    der = t.getpeercert(binary_form=True)
    if der:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID
        cert = x509.load_der_x509_certificate(der)
        uit["dagen_geldig"] = (cert.not_valid_after_utc - datetime.now(timezone.utc)).days
        uit["zelfondertekend"] = cert.issuer == cert.subject
        try:
            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            uit["namen"] = [str(n) for n in san.get_values_for_type(x509.DNSName)][:50]
        except x509.ExtensionNotFound:
            uit["namen"] = []
        uit["sleutel_bits"] = getattr(cert.public_key(), "key_size", 0)
        uit["handtekening"] = getattr(cert.signature_hash_algorithm, "name", "") or ""
    return uit


# =============================================================================
# 4) Run
# =============================================================================
class Run:
    def __init__(self, mod: Module, net: Net, doel: dict, profiel: str = "licht",
                 geheim: str | None = None):
        self.mod = mod
        self.net = net
        self.doel = doel                  # schone config (geen geheimen)
        self.profiel = profiel
        self.geheim = geheim              # enkel in het geheugen, nooit opgeslagen
        self.bevindingen: list[dict] = []
        self.waarnemingen: dict = {}      # module-specifiek overzicht (poorten, matrix, ...)
        self.software: list[dict] = []
        self.notities: list[str] = []

    @property
    def zwaar(self) -> bool:
        return self.profiel == "zwaar"

    def vind(self, check: str, host: str = "", onderwerp: str = "", detail: str = "",
             ernst: str | None = None) -> None:
        k = self.mod.catalogus[check]
        ernst = ernst or k["e"]
        assert ernst in _ERNST_RANG
        if any(b["check"] == check and b["host"] == host and b["onderwerp"] == onderwerp
               for b in self.bevindingen):
            return
        # Nooit het geheim in een bevinding (vangnet, ook als een module het vergeet).
        if self.geheim and (self.geheim in detail or self.geheim in onderwerp):
            detail = detail.replace(self.geheim, "***")
            onderwerp = onderwerp.replace(self.geheim, "***")
        # Logreview 13-12 (bug 8): elke bevinding in het (blijvende) log; nooit het geheim.
        _log.info("infra-check %s/%s: %s (%s) op %s %s", self.mod.slug, check, k["t"], ernst, host or "-",
                  onderwerp[:60])
        self.bevindingen.append({
            "check": check, "titel": k["t"], "ernst": ernst, "categorie": k["c"], "host": host,
            "onderwerp": onderwerp[:120], "detail": detail[:240], "advies": k["a"],
            "ref": k.get("r", ""), "score": _ERNST_SCORE[ernst]})

    def software_toevoegen(self, product: str, versie: str, cpe: str | None, bron: str) -> None:
        if not any(s["product"] == product and s["versie"] == versie for s in self.software):
            self.software.append({"product": product, "versie": versie, "cpe": cpe, "bron": bron})


def beoordeel_tls(r: Run, host: str, t: dict, onderwerp: str, verwachte_naam: str = "") -> None:
    """Gemeenschappelijke TLS-beoordeling. De module moet de checks 'tls-*' in haar
    catalogus hebben (TLS_CATALOGUS hieronder samenvoegen)."""
    if t.get("fout"):
        r.notities.append(f"{host}:{onderwerp}: TLS niet te testen ({t['fout']})")
        return
    if t.get("protocol") in ("SSLv3", "TLSv1", "TLSv1.1"):
        r.vind("tls-oud-protocol", host, onderwerp, f"onderhandeld: {t['protocol']}")
    if re.search(r"(NULL|EXPORT|RC4|DES|MD5|anon)", t.get("cipher") or "", re.I):
        r.vind("tls-zwakke-cipher", host, onderwerp, f"cipher {t['cipher']}")
    dagen = t.get("dagen_geldig")
    if dagen is not None and dagen < 0:
        r.vind("tls-cert-verlopen", host, onderwerp)
    elif dagen is not None and dagen < 21:
        r.vind("tls-cert-bijna-verlopen", host, onderwerp, f"nog {dagen} dagen")
    if t.get("zelfondertekend"):
        r.vind("tls-zelfondertekend", host, onderwerp)
    if t.get("sleutel_bits") and 0 < t["sleutel_bits"] < 2048 and t.get("sleutel_bits") not in (256, 384, 521):
        r.vind("tls-zwakke-sleutel", host, onderwerp, f"{t['sleutel_bits']} bits")
    if t.get("handtekening") in ("sha1", "md5"):
        r.vind("tls-zwakke-handtekening", host, onderwerp, t["handtekening"])
    if verwachte_naam and t.get("namen") is not None and not naam_past(verwachte_naam, t["namen"]):
        r.vind("tls-naam-klopt-niet", host, onderwerp, f"{verwachte_naam} niet in het certificaat")


def naam_past(naam: str, namen: list[str]) -> bool:
    naam = naam.lower()
    for n in namen:
        n = n.lower()
        if n == naam or (n.startswith("*.") and naam.endswith(n[1:]) and naam.count(".") == n.count(".")):
            return True
    return False


TLS_CATALOGUS = {
    "tls-oud-protocol": dict(t="Oude TLS-versie onderhandeld", e="middel", c="tls",
        a="Sta enkel TLS 1.2 en 1.3 toe."),
    "tls-zwakke-cipher": dict(t="Zwakke TLS-cipher onderhandeld", e="middel", c="tls",
        a="Sta enkel ECDHE met AES-GCM of CHACHA20 toe."),
    "tls-cert-verlopen": dict(t="TLS-certificaat verlopen", e="hoog", c="tls",
        a="Vernieuw het certificaat en automatiseer de vernieuwing (ACME of interne CA)."),
    "tls-cert-bijna-verlopen": dict(t="TLS-certificaat verloopt binnenkort", e="laag", c="tls",
        a="Vernieuw het certificaat en controleer de automatische vernieuwing."),
    "tls-zelfondertekend": dict(t="Zelfondertekend TLS-certificaat", e="info", c="tls",
        a="Binnen het LAN aanvaardbaar als clients het pinnen; beter: een eigen interne CA."),
    "tls-zwakke-sleutel": dict(t="Zwakke certificaatsleutel", e="middel", c="tls",
        a="Gebruik RSA 2048+ of ECDSA P-256."),
    "tls-zwakke-handtekening": dict(t="Certificaat met SHA-1/MD5-handtekening", e="middel", c="tls",
        a="Vervang het certificaat door één met een SHA-256-handtekening."),
    "tls-naam-klopt-niet": dict(t="Hostnaam staat niet in het certificaat", e="middel", c="tls",
        a="Zet de hostnaam in de SAN van het certificaat."),
}


def resultaat(r: Run) -> dict:
    bev = sorted(r.bevindingen, key=lambda b: (_ERNST_RANG[b["ernst"]], b["categorie"], b["check"], b["host"]))
    for i, b in enumerate(bev, 1):
        b["prioriteit"] = i
    return {"bevindingen": bev, "waarnemingen": r.waarnemingen, "software": r.software,
            "notities": r.notities, "verbindingen": r.net.verbindingen, "oordeel": oordeel(bev)}


def telling(bevindingen: list[dict]) -> dict:
    t = {e: 0 for e in ERNSTEN}
    for b in bevindingen:
        t[b["ernst"]] = t.get(b["ernst"], 0) + 1
    return t


def oordeel(bevindingen: list[dict]) -> dict:
    """A-F, zelfde schaal als de web- en databasemodule."""
    t = telling(bevindingen)
    cijfer = ("F" if t["kritiek"] else "D" if t["hoog"] else "C" if t["middel"] > 3
              else "B" if t["middel"] else "A")
    ok = not (t["kritiek"] or t["hoog"])
    return {"cijfer": cijfer, "in_orde": ok,
            "uitleg": "Geen kritieke of hoge bevindingen." if ok else
                      "Los eerst de kritieke en hoge bevindingen op."}


# =============================================================================
# 5) Geheimen (600-bestand)
# =============================================================================
def _geheimmap() -> str:
    return os.path.join(config.RESULTS_DIR, "infra", "geheimen")


def _geheimpad(doel_id: int) -> str:
    return os.path.join(_geheimmap(), f"doel-{int(doel_id)}")


def zet_geheim(doel_id: int, waarde: str) -> None:
    """Logreview 13-12: versleuteld (AES-GCM, backend/geheimkluis.py), niet meer in klare
    tekst. Map 700, bestand 600; de context bindt het geheim aan dit doel."""
    if not waarde or len(waarde) > 4096 or "\n" in waarde or "\0" in waarde:
        raise InfraError("ongeldig geheim (leeg, te lang of met regeleinde)")
    try:
        geheimkluis.schrijf(_geheimmap(), f"doel-{int(doel_id)}", waarde, f"infra/doel-{int(doel_id)}")
    except geheimkluis.GeheimFout as e:
        raise InfraError(str(e))


def lees_geheim(doel_id: int) -> str | None:
    """Ontsleutelt; een oud bestand in klare tekst wordt meteen versleuteld herschreven."""
    return geheimkluis.lees(_geheimmap(), f"doel-{int(doel_id)}", f"infra/doel-{int(doel_id)}")


def wis_geheim(doel_id: int) -> None:
    try:
        os.remove(_geheimpad(doel_id))
    except OSError:
        pass


def geheim_hint(doel_id: int) -> str:
    """Enkel de laatste 4 tekens; bij <8 tekens niets (anders verklapt de hint te veel)."""
    return geheimkluis.hint(lees_geheim(doel_id))


# =============================================================================
# 6) Doelen
# =============================================================================
def doelen(slug: str) -> list[dict]:
    rijen = db.query("SELECT * FROM infra_doelen WHERE module = %s ORDER BY naam", (slug,))
    for d in rijen:
        d["hint"] = geheim_hint(d["id"])
    return rijen


def get_doel(doel_id: int) -> dict | None:
    rijen = db.query("SELECT * FROM infra_doelen WHERE id = %s", (doel_id,))
    if not rijen:
        return None
    d = dict(rijen[0])
    d["hint"] = geheim_hint(d["id"])
    return d


def bewaar_doel(slug: str, naam: str, waarden: dict, doel_id: int | None = None) -> int:
    """Valideert via de module (incl. scope) en bewaart. Het veld van soort 'geheim'
    gaat naar het 600-bestand; leeg = bestaand geheim behouden."""
    m = module(slug)
    naam = (naam or "").strip().lower()
    if not _NAAM.fullmatch(naam):
        raise InfraError("naam: 2-41 tekens, kleine letters, cijfers en '-'")
    geheim_veld = next((v.sleutel for v in m.velden if v.soort == "geheim"), None)
    ruw = {v.sleutel: str(waarden.get(v.sleutel) or "").strip() for v in m.velden if v.soort != "geheim"}
    for v in m.velden:
        if v.verplicht and v.soort != "geheim" and not ruw.get(v.sleutel):
            raise InfraError(f"veld '{v.label}' is verplicht")
    try:
        m.valideer(ruw)
    except ScopeFout as e:
        raise InfraError(f"buiten scope: {e}")
    if doel_id is None:
        # De FORMULIERWAARDEN (ruw) bewaren: start() valideert ze opnieuw (scope kan intussen
        # veranderd zijn) en de bewerkpagina toont ze zoals de beheerder ze typte.
        rij = db.execute("INSERT INTO infra_doelen (module, naam, instellingen) VALUES (%s, %s, %s::jsonb) "
                         "RETURNING id", (slug, naam, json.dumps(ruw)))
        doel_id = int(rij["id"])
    else:
        db.execute("UPDATE infra_doelen SET naam=%s, instellingen=%s::jsonb, bijgewerkt_op=now() "
                   "WHERE id=%s AND module=%s", (naam, json.dumps(ruw), doel_id, slug))
    geheim = str(waarden.get(geheim_veld) or "") if geheim_veld else ""
    if geheim:
        zet_geheim(doel_id, geheim)
    return doel_id


def verwijder_doel(doel_id: int) -> None:
    wis_geheim(doel_id)
    db.execute("DELETE FROM infra_doelen WHERE id = %s", (doel_id,))


# =============================================================================
# 7) Start + achtergrond-run + opslag
# =============================================================================
_lock = threading.Lock()
_stop_run = threading.Event()
_thread: threading.Thread | None = None


def bezig() -> bool:
    return _lock.locked()


def stop() -> None:
    _stop_run.set()


def _killswitch() -> bool | str:
    from . import webpentest
    return webpentest._killswitch()


def ruim_wezen_op(force: bool = False) -> None:
    if bezig() and not force:
        return
    db.execute("""UPDATE infra_runs SET status='mislukt', klaar_op=now(),
                      fout='onderbroken (orchestrator herstart)' WHERE status IN ('wachtrij', 'bezig') AND """ + hartslag.WEES_SQL)


def stop_en_ruim_op(wacht: float = 5.0) -> None:
    """Security-bundel 13-12: STOP-knop/kill-switch. Vraagt de lopende run te stoppen,
    wacht hooguit 'wacht' seconden tot de thread klaar is en ruimt dan runs op die nog
    op 'bezig'/'wachtrij' staan terwijl hier niets meer loopt (bv. van een afgebroken
    CLI-proces). WAAROM: zo'n run bleef 'bezig' in de DB tot de orchestrator herstartte."""
    stop()
    t = _thread
    if t is not None and t.is_alive():
        t.join(timeout=max(0.0, wacht))
    ruim_wezen_op()


def start(doel_id: int, *, profiel: str, door: str, bevestig_naam: str, eigen_doel: bool,
          zwaar_bevestigd: bool, net: Net | None = None, synchroon: bool = False) -> int:
    """HARDE POORTEN: profiel; doel bestaat; config opnieuw door de module-validatie
    (scope); vinkje 'eigen infrastructuur' + naam exact; zwaar = extra vinkje;
    niets anders bezig."""
    if profiel not in PROFIELEN:
        raise InfraError(f"onbekend profiel: {profiel!r}")
    doel = get_doel(doel_id)
    if not doel:
        raise InfraError("onbekend doel")
    m = module(doel["module"])
    try:
        schoon, _ = m.valideer({k: str(v) for k, v in (doel["instellingen"] or {}).items()})
    except (ScopeFout, InfraError) as e:
        raise InfraError(f"buiten scope: {e}")
    if not eigen_doel:
        raise InfraError("bevestig dat dit je eigen infrastructuur is")
    if (bevestig_naam or "").strip().lower() != doel["naam"]:
        raise InfraError(f"doelbevestiging klopt niet: typ exact '{doel['naam']}'")
    if profiel == "zwaar" and not zwaar_bevestigd:
        raise InfraError("het zware profiel vraagt je extra bevestiging")
    if not _lock.acquire(blocking=False):
        raise InfraError("er loopt al een infra-run; wacht of stop hem")
    try:
        ruim_wezen_op(force=True)
        rij = db.execute(
            """INSERT INTO infra_runs (module, doel_id, doel_naam, instellingen, profiel, status,
                                       gestart_door, bevestigd_naam, zwaar_bevestigd)
               VALUES (%s, %s, %s, %s::jsonb, %s, 'wachtrij', %s, %s, %s) RETURNING id""",
            (m.slug, doel["id"], doel["naam"], json.dumps(schoon), profiel, door, doel["naam"],
             bool(zwaar_bevestigd)))
        run_id = int(rij["id"])
    except Exception:
        _lock.release()
        raise
    _stop_run.clear()
    _log.info("infra-run #%s gestart: module=%s doel=%s profiel=%s door=%s", run_id, m.slug,
              doel["naam"], profiel, door)
    args = (run_id, m, doel["id"], schoon, profiel, net)
    if synchroon:
        _draai(*args)
    else:
        global _thread
        _thread = threading.Thread(target=_draai, args=args, daemon=True, name=f"infra-{run_id}")
        _thread.start()
    return run_id


def _draai(run_id, m: Module, doel_id, schoon, profiel, net) -> None:
    stop_hartslag = None
    try:
        db.execute("UPDATE infra_runs SET status='bezig', gestart_op=now() WHERE id=%s", (run_id,))
        # 13-12 ronde 2: hartslag, zodat een opruimronde (ook uit een ander proces) deze
        # levende run nooit als wees afsluit.
        stop_hartslag = hartslag.begin("infra_runs", run_id)
        net = net or Net(m.allowlist(), stop=lambda: _stop_run.is_set() or _killswitch())
        r = Run(m, net, schoon, profiel, geheim=lees_geheim(doel_id))
        status, fout = "klaar", None
        try:
            m.checks(r)
        except Gestopt as e:
            status, fout = "gestopt", str(e)
        except ScopeFout as e:
            status, fout = "mislukt", f"buiten scope: {e}"
        except Mislukt as e:
            status, fout = "mislukt", str(e)[:300]
        r.notities += getattr(net, "meldingen", [])
        res = resultaat(r)
        if status != "klaar":
            res["oordeel"] = None        # een halve meting zonder bevindingen is geen cijfer A
        _bewaar(run_id, status, res, fout)
    except Exception as e:
        _log.exception("infra-run #%s crashte", run_id)
        try:
            db.execute("UPDATE infra_runs SET status='mislukt', klaar_op=now(), fout=%s WHERE id=%s",
                       (f"interne fout: {type(e).__name__}", run_id))
        except Exception:
            pass
    finally:
        if stop_hartslag:
            stop_hartslag()
        _lock.release()


def _bewaar(run_id: int, status: str, res: dict, fout: str | None) -> None:
    db.execute(
        """UPDATE infra_runs SET status=%s, klaar_op=now(), fout=%s, verbindingen=%s,
               bevindingen=%s::jsonb, waarnemingen=%s::jsonb, software=%s::jsonb, notities=%s::jsonb,
               oordeel=%s::jsonb WHERE id=%s""",
        (status, fout, res["verbindingen"], json.dumps(res["bevindingen"]), json.dumps(res["waarnemingen"]),
         json.dumps(res["software"]), json.dumps(res["notities"]), json.dumps(res["oordeel"]), run_id))
    try:
        nieuw = False
        for s in res["software"]:
            if s.get("cpe"):
                rij = db.execute("INSERT INTO cve_cache (cpe) VALUES (%s) ON CONFLICT (cpe) DO NOTHING "
                                 "RETURNING cpe", (s["cpe"],))
                nieuw = nieuw or bool(rij)
        if nieuw:
            from . import cve
            cve.wek()
    except Exception as e:
        _log.warning("CPE's van infra-run #%s niet klaargezet: %s", run_id, e)


def bewaar_extern(doel_id: int, meetpunt: str, door: str, res: dict) -> int:
    """Resultaat van een EXTERN meetpunt (script op een andere host, zie module
    segmentatie) bewaren als afgeronde run. De module heeft de invoer al gevalideerd."""
    doel = get_doel(doel_id)
    if not doel:
        raise InfraError("onbekend doel")
    rij = db.execute(
        """INSERT INTO infra_runs (module, doel_id, doel_naam, instellingen, profiel, status, gestart_door,
                                   bevestigd_naam, meetpunt, gestart_op)
           VALUES (%s, %s, %s, %s::jsonb, 'licht', 'bezig', %s, %s, %s, now()) RETURNING id""",
        (doel["module"], doel["id"], doel["naam"], json.dumps(doel["instellingen"]), door, doel["naam"],
         meetpunt))
    _bewaar(int(rij["id"]), "klaar", res, None)
    return int(rij["id"])


# =============================================================================
# 8) Lezen + rapport
# =============================================================================
def get_run(run_id: int) -> dict | None:
    rijen = db.query("SELECT * FROM infra_runs WHERE id = %s", (run_id,))
    if not rijen:
        return None
    run = dict(rijen[0])
    run["telling"] = telling(run.get("bevindingen") or [])
    from .webpentest import cves_voor
    run["cves"] = cves_voor([s for s in run.get("software") or [] if s.get("cpe")])
    return run


def runs(slug: str | None = None, limiet: int = 50) -> list[dict]:
    return db.query(
        """SELECT id, module, doel_id, doel_naam, profiel, status, gestart_door, aangemaakt_op, klaar_op,
                  verbindingen, meetpunt, oordeel, fout, jsonb_array_length(bevindingen) AS aantal
           FROM infra_runs WHERE (%s::text IS NULL OR module = %s) ORDER BY id DESC LIMIT %s""",
        (slug, slug, limiet))


def per_doel(slug: str) -> list[dict]:
    laatste = {r["doel_id"]: r for r in db.query(
        """SELECT DISTINCT ON (doel_id) id, doel_id, status, klaar_op, oordeel, bevindingen
           FROM infra_runs WHERE module = %s AND doel_id IS NOT NULL AND status IN ('klaar', 'gestopt')
           ORDER BY doel_id, (status = 'klaar') DESC, id DESC""", (slug,))}
    uit = []
    for d in doelen(slug):
        rij = laatste.get(d["id"])
        d["laatste"] = ({"id": rij["id"], "klaar_op": rij["klaar_op"],
                         "oordeel": rij["oordeel"] if rij["status"] == "klaar" else None,
                         "status": rij["status"], "telling": telling(rij["bevindingen"] or [])} if rij else None)
        uit.append(d)
    return uit


def overzicht() -> list[dict]:
    """Per module: aantal doelen + het slechtste laatste cijfer (startpagina /infra)."""
    uit = []
    for m in registreer_alle().values():
        pd = per_doel(m.slug)
        cijfers = [d["laatste"]["oordeel"]["cijfer"] for d in pd if d["laatste"] and d["laatste"]["oordeel"]]
        uit.append({"slug": m.slug, "naam": m.naam, "beschrijving": m.beschrijving, "doelen": len(pd),
                    "slechtste": max(cijfers) if cijfers else None,
                    "allowlist_leeg": not m.allowlist()})
    return uit


def rapport_markdown(run: dict, taal: str | None = None) -> str:
    """Rapport per infra-run als Markdown (download), in de taal van de gebruiker."""
    # Download in de taal van de gebruiker (webcheck 14-12): NL-zinnen zijn sleutels
    # (w.<zin>), DB-waarden (titel, advies, ernst, status) via waarde().
    from . import i18n
    def z(zin: str, **velden) -> str:
        return i18n.sjabloon(zin, taal, **velden)
    def w(waarde):
        return i18n.waarde(waarde, taal)
    m = MODULES.get(run["module"])
    o = run.get("oordeel") or {}
    t = run.get("telling") or telling(run.get("bevindingen") or [])
    regels = [f"# {w(m.naam) if m else run['module']} #{run['id']}: {run['doel_naam']}", "",
              z("- Profiel: {profiel}", profiel=w(run['profiel']))
              + (z(" · meetpunt {meetpunt}", meetpunt=run['meetpunt']) if run.get("meetpunt") else ""),
              z("- Status: {status}", status=w(run['status'])) + (f" ({w(run['fout'])})" if run.get("fout") else ""),
              z("- Cijfer: **{cijfer}**, {uitleg}", cijfer=o.get('cijfer', '?'), uitleg=w(o.get('uitleg', ''))),
              z("- Telling: {telling}", telling=", ".join(f"{w(e)} {t.get(e, 0)}" for e in ERNSTEN)), "",
              z("## Bevindingen (op prioriteit)"), ""]
    for b in run.get("bevindingen") or []:
        regels += [f"### {b.get('prioriteit', '-')}. [{w(b['ernst']).upper()}] {w(b['titel'])}",
                   z("- Host: {host} · categorie: {cat}", host=b['host'] or '-', cat=w(b['categorie']))
                   + (f" · {w(b['detail'])}" if b.get("detail") else ""),
                   z("- Fixadvies: {advies}", advies=w(b['advies'])) + (f" ({b['ref']})" if b.get("ref") else ""), ""]
    if run.get("cves"):
        regels += [z("## Gekende CVE's per herkende versie"), ""]
        for s in run["cves"]:
            sam = s.get("samenvatting")
            regels.append(f"- {s['product']} {s['versie']}: " + (
                z("{aantal} CVE's, hoogste CVSS {cvss}, KEV {kev}", aantal=sam['aantal'], cvss=sam['max_cvss'], kev=sam['kev'])
                if sam else z("nog niet opgezocht ({status})", status=w(s['cve_status']))))
        regels.append("")
    if run.get("notities"):
        regels += [z("## Notities"), ""] + [f"- {w(n)}" for n in run["notities"]] + [""]
    regels.append(z("_Enkel namen, instellingen en type + pad; geen inhoud, tokens of hashes bewaard._"))
    return "\n".join(regels)
