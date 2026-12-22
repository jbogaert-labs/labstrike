# =============================================================================
# backend/scanner.py  -  Diepe, NIET-destructieve scans in de eigen scannercontainer
# =============================================================================
# WAT:   Draait externe scanners voor het web-pentestprofiel "diep":
#          - nmap -sT -sV -p- met enkel veilige NSE-scripts (alle TCP-poorten, versies);
#          - testssl.sh (TLS-protocollen, ciphers, certificaat, bekende TLS-lekken);
#          - nuclei met een vaste lijst veilige tags, rate limit, zonder OAST/interactsh;
#          - OWASP ZAP baseline (spider + PASSIEVE regels, geen actieve aanval);
#          - dig: SPF/DMARC/CAA/DNSSEC van het domein (enkel lookups, v0.10.0);
#          - whatweb met aggression 1: technologie + versies (één GET, v0.10.0).
#        Elke tool draait via 'docker exec' in een eigen, lichte container
#        (pentest-scanner, resp. pentest-zap), nooit in de Kali-attacker. De uitvoer
#        wordt hier geparsed tot bevindingen in het formaat van webpentest.Run.vind.
# WAAROM: Jonas (logreview 13-12): dieper scannen zonder Kali-image en zonder iets
#        kapot te maken. Een eigen container met enkel deze tools is klein, draait
#        als niet-root, zonder extra capabilities, read-only, en kan niets anders.
# VEILIG:
#   - De scope-poort (webscope) zit in webpentest: elke tool krijgt pas een doel na
#     een verse controle_host (DNS opnieuw, DNS-rebinding), en nmap/testssl krijgen
#     het GECONTROLEERDE IP mee (geen eigen DNS-opzoeking naar een ander adres).
#   - Harde uitsluitingen die geen config kan opheffen: nuclei-tags intrusive/dos/
#     fuzz/bruteforce/default-login/oast/... en nmap-categorieën intrusive/exploit/
#     brute/dos/vuln/external/broadcast.
#   - Elk commando komt VOOR het draait in het actielogboek (streng: lukt dat niet,
#     dan draait de tool niet), zoals bij engine.run_attack.
#   - Uit de uitvoer bewaren we enkel type/pad/naam, nooit response-bodies,
#     extracted-results of request-dumps (nuclei -omit-raw, ZAP-evidence weg).
# =============================================================================
from __future__ import annotations

import json
import re
import shlex
import threading
import time
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from . import actielog
from . import hartslag
from .config import config
from .logging_setup import log

_log = log("scanner")

TOOLS = ("nmap", "testssl", "nuclei", "zap", "dns", "whatweb")


class ScannerFout(RuntimeError):
    """Tool kon niet draaien (container weg, socket weg, actielog faalt)."""


class ScannerGestopt(RuntimeError):
    """STOP-knop of kill-switch tijdens een tool."""


# --- harde veiligheidsgrenzen (NIET via config te verruimen) ------------------
# nuclei: templates met deze tags sturen payloads, proberen logins of belasten het
# doel. Ze blijven ALTIJD uitgesloten, ook als DIEP_NUCLEI_TAGS ze zou noemen.
NUCLEI_ETAGS_HARD = ("intrusive", "dos", "fuzz", "fuzzing", "bruteforce", "brute-force",
                     "default-login", "oast", "headless", "code", "rce", "sqli", "xss", "lfi",
                     "ssrf", "injection", "unauth-write")
# nmap: enkel scripts uit 'default' of 'safe', en nooit uit deze categorieën.
NMAP_SCRIPTS = ("(default or safe) and not (intrusive or exploit or brute or dos or vuln "
                "or external or broadcast or fuzzer or malware)")
_ERNST_NUCLEI = {"critical": "kritiek", "high": "hoog", "medium": "middel", "low": "laag"}
_ERNST_TESTSSL = {"CRITICAL": "kritiek", "HIGH": "hoog", "MEDIUM": "middel", "LOW": "laag"}
_ERNST_ZAP = {"3": "hoog", "2": "middel", "1": "laag", "0": "info"}
_CPE_DEEL = re.compile(r"^[a-z0-9._\-~+]+$")


def _tags(waarde: str) -> list[str]:
    """Komma-lijst opschonen: enkel [a-z0-9-], en nooit een hard uitgesloten tag."""
    uit = []
    for t in (waarde or "").split(","):
        t = t.strip().lower()
        if t and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", t) and t not in NUCLEI_ETAGS_HARD and t not in uit:
            uit.append(t)
    return uit


# =============================================================================
# 1) Commando's (pure functies: argv-lijsten, nooit een shell-string met invoer)
# =============================================================================
def cmd_nmap(ip: str, limiet: int) -> list[str]:
    """Alle TCP-poorten met connect-scan (-sT: geen raw sockets/capabilities nodig),
    lichte versiedetectie en veilige scripts. XML naar stdout."""
    return ["timeout", str(limiet), "nmap", "-Pn", "-sT", "-sV", "--version-light", "-p-", "-T3",
            "--max-rate", str(config.DIEP_NMAP_RATE), "--script", NMAP_SCRIPTS, "-oX", "-", ip]


def cmd_testssl(host: str, poort: int, ip: str, json_pad: str, limiet: int) -> list[str]:
    """testssl.sh op host:poort, maar verbinden met het GECONTROLEERDE ip (--ip) zodat
    testssl niet zelf naar een ander adres kan resolven. SNI blijft de hostnaam."""
    return ["timeout", str(limiet), "testssl.sh", "--quiet", "--warnings", "off", "--color", "0",
            "--connect-timeout", "5", "--openssl-timeout", "5", "--ip", ip,
            "--jsonfile", json_pad, f"{host}:{poort}"]


def cmd_nuclei(url: str, limiet: int, via: str | None = None) -> list[str]:
    """nuclei met enkel de toegelaten tags, harde uitsluitingen, rate limit en zonder
    interactsh (-ni: geen verkeer naar een externe OAST-server, dus geen doelinfo naar
    derden). -or: geen request/response in de uitvoer. Templates zitten in de image
    (geen download tijdens de scan).
    via (13-12): verbind met het NPM-IP, met de hostnaam als SNI (-sni) en Host-header."""
    tags = _tags(config.DIEP_NUCLEI_TAGS) or ["tech"]
    extra: list[str] = []
    if via:
        d = urlsplit(url)
        ip = f"[{via}]" if ":" in via else via
        url = d._replace(netloc=f"{ip}:{d.port}" if d.port else ip).geturl()
        extra = ["-sni", d.hostname or "", "-H", f"Host: {d.netloc}"]
    # -dr (PT-05): nooit een redirect volgen. Templates met 'redirects: true' volgden
    # anders een Location naar een willekeurige host, buiten de scope-poort.
    return ["timeout", str(limiet), "nuclei", "-u", url, *extra, "-dr", "-t", "/opt/nuclei-templates",
            "-tags", ",".join(tags), "-etags", ",".join(NUCLEI_ETAGS_HARD),
            "-pt", "http,ssl", "-rl", str(config.DIEP_NUCLEI_RATE), "-c", "5", "-bs", "5",
            "-timeout", "10", "-retries", "1", "-ni", "-duc", "-nc", "-silent", "-jsonl", "-or",
            "-no-stdin", "-H", "User-Agent: pentest-orchestrator-diep/1.0 (eigen server-test)"]


def cmd_zap(url: str, json_naam: str, limiet: int) -> list[str]:
    """ZAP baseline: spider (max DIEP_ZAP_MINUTEN) + enkel PASSIEVE regels. -I: waarschuwingen
    geven geen foutcode. -silent: ZAP doet geen ongevraagde verzoeken (update-check)."""
    return ["timeout", str(limiet), "zap-baseline.py", "-t", url, "-m", str(config.DIEP_ZAP_MINUTEN),
            "-J", json_naam, "-I", "-z", f"-silent -Xmx{config.DIEP_ZAP_GEHEUGEN_MB}m"]


# =============================================================================
# 2) Uitvoeren in de container (stopbaar, met actielogboek)
# =============================================================================
_client = None


def _docker():
    global _client
    if _client is None:
        try:
            import docker
            _client = docker.from_env()
        except Exception as e:
            raise ScannerFout(f"geen verbinding met de docker-socket: {type(e).__name__}")
    return _client


def container_status(naam: str) -> str:
    """'running', een andere docker-status, of 'ontbreekt' (voor UI/notities)."""
    try:
        return _docker().containers.get(naam).status
    except Exception:
        return "ontbreekt"


def voer_uit(container: str, argv: list[str], *, doel: str, stop=lambda: False,
             run_id: int | None = None, omgeving: dict | None = None,
             actie: str = "diep") -> tuple[int, str]:
    """Draait argv in de container en geeft (exit-code, stdout) terug.
    STOP: elke seconde kijken we naar stop(); dan doden we het proces IN de container
    (_dood), want de docker-exec-client stoppen doodt het niet. 'timeout' vooraan in
    argv begrenst elke tool sowieso.
    omgeving (20-12, code-scanmodule): extra omgevingsvariabelen voor dit ene commando,
    bv. een GitHub-token. WAAROM niet in argv: argv komt in het actielogboek, de
    omgeving bewust NIET (geheimen blijven uit de log).
    actie: voorvoegsel in het actielogboek ('diep' of 'codescan')."""
    commando = " ".join(shlex.quote(a) for a in argv)
    try:
        start_id = actielog.log_actie(f"{actie}.start", doel=doel, run_id=run_id, commando=commando,
                                      details={"container": container, "tool": argv[2] if len(argv) > 2 else ""},
                                      streng=True)
    except actielog.ActielogFout as e:
        raise ScannerFout(str(e))
    try:
        c = _docker().containers.get(container)
    except ScannerFout:
        raise
    except Exception as e:
        actielog.log_actie(f"{actie}.einde", doel=doel, run_id=run_id, commando=commando,
                           resultaat=f"FOUT: container {container} niet bruikbaar",
                           details={"start_id": start_id})
        raise ScannerFout(f"container {container} niet bruikbaar: {type(e).__name__}")
    uitkomst: dict = {}

    def _draai():
        try:
            res = (c.exec_run(cmd=argv, demux=True, environment=omgeving) if omgeving
                   else c.exec_run(cmd=argv, demux=True))
            out = (res.output[0] if res.output else b"") or b""
            uitkomst["res"] = (res.exit_code, out.decode(errors="replace"))
        except Exception as e:   # socket weg midden in de run
            uitkomst["fout"] = e
    t0 = time.monotonic()
    th = threading.Thread(target=_draai, daemon=True, name=f"scanner-{argv[2] if len(argv) > 2 else 'tool'}")
    th.start()
    gestopt = False
    while th.is_alive():
        th.join(timeout=1.0)
        if th.is_alive() and (stand := stop()):
            gestopt = stand
            _dood(c, argv)
            th.join(timeout=10)
            break
    duur = round(time.monotonic() - t0, 1)
    if gestopt:
        actielog.log_actie(f"{actie}.einde", doel=doel, run_id=run_id, commando=commando,
                           resultaat="gestopt", details={"start_id": start_id, "duur_s": duur})
        raise ScannerGestopt(hartslag.stop_reden(gestopt))
    if "fout" in uitkomst or "res" not in uitkomst:
        actielog.log_actie(f"{actie}.einde", doel=doel, run_id=run_id, commando=commando,
                           resultaat="FOUT: exec mislukt", details={"start_id": start_id})
        raise ScannerFout(f"uitvoeren in {container} mislukt: {type(uitkomst.get('fout')).__name__}")
    code, out = uitkomst["res"]
    actielog.log_actie(f"{actie}.einde", doel=doel, run_id=run_id, commando=commando,
                       resultaat=f"exit {code}", details={"start_id": start_id, "duur_s": duur})
    _log.info(actie + " %s in %s: exit %s, %.1f s", argv[2] if len(argv) > 2 else "?", container, code, duur)
    return code, out


def _dood(c, argv: list[str]) -> None:
    """Stopt de tool in de container: TERM naar de 'timeout'-wrapper van deze tool, die
    het signaal doorgeeft aan de tool zelf. WAAROM op de wrapper: er loopt maar één
    diepe scan tegelijk (webpentest-lock) en de container doet verder niets. ZAP start
    zelf een Java-proces; dat krijgt in de ZAP-container ook een TERM. Niet-fataal:
    'timeout' begrenst de tool anders toch."""
    tool = argv[2] if len(argv) > 2 else ""
    for patroon in [f"^timeout [0-9]+ {re.escape(tool)}"] + (["java"] if tool == "zap-baseline.py" else []):
        try:
            c.exec_run(cmd=["pkill", "-TERM", "-f", patroon])
        except Exception:
            pass


def lees_bestand(container: str, pad: str) -> str:
    """Leest een uitvoerbestand uit de container en wist het daarna."""
    try:
        c = _docker().containers.get(container)
        res = c.exec_run(cmd=["cat", pad], demux=True)
        out = (res.output[0] if res.output else b"") or b""
        c.exec_run(cmd=["rm", "-f", pad])
        return out.decode(errors="replace") if res.exit_code == 0 else ""
    except Exception:
        return ""


def zet_hosts(container: str, pad: str, host: str, ip: str) -> dict:
    """Schrijft in de container een hosts-bestand met enkel host -> ip en geeft de omgeving
    terug waarmee een Java-tool (ZAP) uitsluitend dat bestand gebruikt om namen op te lossen.
    Zo gaat ZAP naar het gecontroleerde adres, met de gewone Host-header en SNI, en vindt hij
    geen enkele andere host. Ontbreekt het bestand, dan lost Java niets op (fail-closed).
    De lokale naam staat erbij omdat Java die bij het opstarten opvraagt."""
    script = 'printf "127.0.0.1 localhost %s\\n%s %s\\n" "$(hostname)" "$1" "$2" > "$3"'
    try:
        res = _docker().containers.get(container).exec_run(cmd=["sh", "-c", script, "sh", ip, host, pad])
    except ScannerFout:
        raise
    except Exception as e:
        raise ScannerFout(f"container {container} niet bruikbaar: {type(e).__name__}")
    if res.exit_code != 0:
        raise ScannerFout(f"hosts-bestand schrijven in {container} mislukt")
    return {"JAVA_TOOL_OPTIONS": f"-Djdk.net.hosts.file={pad}"}


# =============================================================================
# 3) Parsers: enkel naam/ernst/pad, nooit inhoud van de server
# =============================================================================
def _pad(url: str) -> str:
    try:
        d = urlsplit(url)
        return (d.path or "/")[:200]
    except ValueError:
        return "/"


def _schoon(tekst: str, n: int = 240) -> str:
    """HTML-tags en witruimte weg, ingekort (adviesteksten van ZAP zijn HTML)."""
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", tekst or "")).strip()[:n]


def parse_nuclei(uitvoer: str) -> list[dict]:
    uit = []
    for regel in (uitvoer or "").splitlines():
        regel = regel.strip()
        if not regel.startswith("{"):
            continue
        try:
            d = json.loads(regel)
        except ValueError:
            continue
        info = d.get("info") or {}
        tid = re.sub(r"[^a-z0-9._-]", "", str(d.get("template-id") or "").lower())[:80]
        if not tid:
            continue
        refs = info.get("reference") or []
        uit.append({
            "check": f"nuclei:{tid}", "titel": _schoon(str(info.get("name") or tid), 120),
            "ernst": _ERNST_NUCLEI.get(str(info.get("severity") or "").lower(), "info"),
            "categorie": "diep", "pad": _pad(str(d.get("matched-at") or "/")),
            "detail": f"nuclei-template {tid}",
            "advies": _schoon(str(info.get("remediation") or ""), 300)
            or "Zie de referentie van de nuclei-template en pas de configuratie aan.",
            "ref": str(refs[0])[:200] if isinstance(refs, list) and refs else f"nuclei {tid}",
        })
    return uit


def parse_testssl(tekst: str) -> list[dict]:
    try:
        rijen = json.loads(tekst or "[]")
    except ValueError:
        return []
    if isinstance(rijen, dict):   # --jsonfile-pretty: {"scanResult": [{...: [...]}]}
        rijen = [x for blok in rijen.get("scanResult", []) for v in blok.values()
                 if isinstance(v, list) for x in v]
    uit = []
    for r in rijen if isinstance(rijen, list) else []:
        if not isinstance(r, dict):
            continue
        ernst = _ERNST_TESTSSL.get(str(r.get("severity") or "").upper())
        if not ernst:
            continue
        rid = re.sub(r"[^A-Za-z0-9._-]", "", str(r.get("id") or ""))[:60]
        cve = str(r.get("cve") or "").strip()
        uit.append({
            "check": f"testssl:{rid}", "titel": f"TLS: {rid}", "ernst": ernst, "categorie": "tls",
            "pad": "/", "detail": _schoon(str(r.get("finding") or ""), 200),
            "advies": "Schakel het zwakke protocol/de zwakke cipher of optie uit in de TLS-config "
                      "(NPM/nginx: ssl_protocols TLSv1.2 TLSv1.3; moderne ciphers; certificaat vernieuwen).",
            "ref": cve[:120] or "testssl.sh",
        })
    return uit


def parse_zap(tekst: str) -> list[dict]:
    try:
        d = json.loads(tekst or "{}")
    except ValueError:
        return []
    uit = []
    for site in d.get("site") or []:
        for a in site.get("alerts") or []:
            if str(a.get("confidence")) == "0":     # door ZAP zelf als vals positief gemarkeerd
                continue
            inst = a.get("instances") or []
            pad = _pad(str(inst[0].get("uri") or "/")) if inst and isinstance(inst[0], dict) else "/"
            pid = re.sub(r"[^0-9]", "", str(a.get("pluginid") or ""))[:10] or "0"
            cwe = str(a.get("cweid") or "").strip()
            uit.append({
                "check": f"zap:{pid}", "titel": _schoon(str(a.get("name") or a.get("alert") or pid), 120),
                "ernst": _ERNST_ZAP.get(str(a.get("riskcode")), "info"), "categorie": "diep",
                "pad": pad, "detail": f"{a.get('count') or len(inst)} plaats(en), ZAP passief",
                "advies": _schoon(str(a.get("solution") or ""), 300) or "Zie de ZAP-uitleg bij deze regel.",
                "ref": f"CWE-{cwe}" if cwe and cwe not in ("0", "-1") else "OWASP ZAP baseline",
            })
    return uit


# Aanvulling 3 (13-12): bevindingen die op een interne VIP of als passieve heuristiek
# vooral ruis gaven (self-signed als CRITICAL -> cijfer F; CSRF-tokens op OPNsense/Zabbix).
_CERT_VERTROUWEN = ("cert_chain_of_trust", "cert_trust", "cert_caissuers", "cert_commonname",
                    "cert_subjectaltname", "self-signed-ssl", "untrusted-root-certificate",
                    "mismatched-ssl-certificate")
_ZAP_HEURISTIEK = {"zap:10202": "ZAP ziet geen anti-CSRF-token in een formulier (passieve heuristiek; "
                                "beheer-UI's als OPNsense/Zabbix beschermen dit anders)"}


def weeg(b: dict, *, intern: bool) -> dict:
    """Zet bekende vals-positieven op INFO (nooit hoger). intern = doel is een eigen
    interne VIP: certificaatvertrouwen (self-signed, eigen CA, naam) is daar normaal."""
    sleutel = b["check"].lower().split(":", 1)[-1]
    if intern and any(sleutel.startswith(c) for c in _CERT_VERTROUWEN) and b["ernst"] != "info":
        return {**b, "ernst": "info", "detail": f"{b['detail'][:200]} · interne VIP: eigen certificaat verwacht"}
    if b["check"] in _ZAP_HEURISTIEK and b["ernst"] != "info":
        return {**b, "ernst": "info", "detail": _ZAP_HEURISTIEK[b["check"]][:240]}
    return b


def parse_nmap(xml_tekst: str) -> tuple[list[dict], list[dict]]:
    """Geeft (open poorten, software) terug. Scriptuitvoer bewaren we niet (kan inhoud
    bevatten); enkel poort/proto/dienst/product/versie en CPE's voor de CVE-verrijking."""
    from .findings import veilig_xml
    try:
        root = veilig_xml(xml_tekst or "")
    except ET.ParseError:
        return [], []
    poorten, software = [], []
    for host in root.findall("host"):
        for p in host.findall("ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            s = p.find("service")
            dienst = {"poort": int(p.get("portid") or 0), "proto": p.get("protocol") or "tcp",
                      "dienst": (s.get("name") if s is not None else "") or "",
                      "product": ((s.get("product") if s is not None else "") or "")[:60],
                      "versie": ((s.get("version") if s is not None else "") or "")[:40]}
            poorten.append(dienst)
            for cpe in (s.findall("cpe") if s is not None else []):
                deel = (cpe.text or "").removeprefix("cpe:/").split(":")
                if len(deel) >= 4 and deel[0] == "a" and all(_CPE_DEEL.match(x) for x in deel[1:4]):
                    # Aanvulling 3 (13-12): OpenSSH '10.0p2' als versie gaf een veel te brede
                    # NVD-match (77 CVE's). Zelfde vorm als de SSH-module: versie + update.
                    v, upd = deel[3], (deel[4] if len(deel) > 4 and _CPE_DEEL.match(deel[4]) else "*")
                    m = re.fullmatch(r"(\d+(?:\.\d+)*)(p\d+)", v)
                    if m and upd == "*":
                        v, upd = m.group(1), m.group(2)
                    c23 = f"cpe:2.3:a:{deel[1]}:{deel[2]}:{v}:{upd}:*:*:*:*:*:*"
                    if not any(x["cpe"] == c23 for x in software):
                        software.append({"product": dienst["product"] or deel[2], "versie": deel[3],
                                         "cpe": c23, "bron": f"nmap -sV poort {dienst['poort']}"})
    return poorten, software


# =============================================================================
# 4) Nieuwe niet-destructieve tools (v0.10.0): DNS-/mailhygiëne en whatweb
# =============================================================================
# WAT:   - dns: één 'dig'-aanroep met enkel gewone lookups (TXT, MX, CAA, DS) voor het
#          domein van de host -> SPF, DMARC, CAA en DNSSEC. GEEN zone transfer (AXFR):
#          nmap rekent die tot 'intrusive', en dat blijft hier zo.
#        - whatweb: technologie- en versieherkenning met aggression 1 ("stealthy"): één
#          GET per doel (plus hooguit twee redirects), dezelfde last als een browser.
#          Versies met een gekende CPE gaan naar de CVE-verrijking, net als nmap -sV.
# WAAROM: Jonas (18-12): extra pentest-scans die niets kapot kunnen maken. dig zat al in
#        de image (dnsutils); whatweb is een klein Debian-pakket.
# VEILIG: geen van beide stuurt payloads, probeert logins of schrijft iets. De dns-tool
#        draait enkel voor een publieke DNS-naam (nooit voor een IP of een intern
#        domein als .lan/.internal) en raakt het doel zelf niet: enkel de resolver.
_INTERNE_TLD = frozenset({"lan", "local", "internal", "intern", "home", "arpa", "localdomain", "localhost",
                          "test", "example", "invalid", "corp", "private", "intranet", "lab", "box"})
_TWEEDE_NIVEAU = frozenset({"co", "com", "org", "net", "ac", "gov", "edu", "or", "ne", "gv", "ltd", "plc"})
_NAAM = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def domein_van(host: str) -> str | None:
    """Het registreerbare domein van een publieke DNS-naam (benadering zonder public-
    suffix-lijst: 'app.example.com' -> 'example.com', 'x.example.co.uk' -> 'example.co.uk').
    None voor een IP, een ongeldige naam of een intern domein (.lan, .internal, ...)."""
    h = (host or "").strip().rstrip(".").lower()
    if not _NAAM.match(h):
        return None
    delen = h.split(".")
    if delen[-1] in _INTERNE_TLD or (len(delen) >= 2 and delen[-2:] == ["home", "arpa"]):
        return None
    if len(delen) >= 3 and len(delen[-1]) == 2 and delen[-2] in _TWEEDE_NIVEAU:
        return ".".join(delen[-3:])
    return ".".join(delen[-2:])


def cmd_dns(domein: str, limiet: int) -> list[str]:
    """Eén dig-aanroep met vier gewone lookups; enkel de answer-sectie, korte time-outs.
    domein komt uit domein_van() (strikte regex), nooit vrije invoer."""
    if not _NAAM.match(domein or ""):
        raise ValueError("ongeldig domein")
    return ["timeout", str(limiet), "dig", "+noall", "+answer", "+time=3", "+tries=1",
            domein, "TXT", domein, "MX", domein, "CAA", domein, "DS", f"_dmarc.{domein}", "TXT"]


def _dig_records(uitvoer: str) -> list[tuple[str, str, str]]:
    """'naam TTL IN TYPE data' -> [(naam, type, data)], naam zonder punt, data zonder
    aanhalingstekens (lange TXT-records staan in stukken: "v=spf1 " "include:...")."""
    uit = []
    for regel in (uitvoer or "").splitlines():
        if not regel.strip() or regel.startswith(";"):
            continue
        delen = regel.split(None, 4)
        if len(delen) < 5 or delen[2].upper() != "IN":
            continue
        data = delen[4].strip()
        if delen[3].upper() == "TXT":
            stukken = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
            data = "".join(stukken) if stukken else data
        uit.append((delen[0].rstrip(".").lower(), delen[3].upper(), data[:500]))
    return uit


_DNS = {
    "dns-spf-ontbreekt": ("Geen SPF-record voor het domein",
                          "Publiceer een SPF-record (TXT 'v=spf1 ... -all'); verstuurt het domein geen mail, "
                          "zet dan 'v=spf1 -all' zodat niemand namens het domein mailt."),
    "dns-spf-zwak": ("SPF-record laat te veel toe",
                     "Eindig het SPF-record met '-all' (of '~all' tijdens een overgang), nooit '+all' of '?all'."),
    "dns-spf-dubbel": ("Meerdere SPF-records (ongeldig, permerror)",
                       "Voeg alle SPF-regels samen in één TXT-record dat met 'v=spf1' begint."),
    "dns-dmarc-ontbreekt": ("Geen DMARC-record voor het domein",
                            "Publiceer _dmarc.<domein> TXT 'v=DMARC1; p=quarantine; rua=mailto:...' "
                            "(of p=reject); zonder DMARC kan iedereen het domein vervalsen."),
    "dns-dmarc-none": ("DMARC staat op p=none (enkel monitoren)",
                       "Zet het DMARC-beleid op p=quarantine of p=reject zodra de rapporten in orde zijn."),
    "dns-caa-ontbreekt": ("Geen CAA-record voor het domein",
                          "Beperk met een CAA-record welke CA's certificaten mogen uitgeven, "
                          "bv. 'example.com CAA 0 issue \"letsencrypt.org\"'."),
    "dns-dnssec-uit": ("DNSSEC staat niet aan voor het domein",
                       "Zet DNSSEC aan bij je DNS-provider en registrar (DS-record), tegen vervalste DNS-antwoorden."),
}


def parse_dns(uitvoer: str, domein: str) -> list[dict]:
    """Bevindingen uit de dig-uitvoer. Enkel het domein en de soort fout in detail;
    nooit de inhoud van TXT-records (kan verificatietokens bevatten)."""
    recs = _dig_records(uitvoer)
    d = (domein or "").lower()

    def van(naam: str, soort: str) -> list[str]:
        return [x[2] for x in recs if x[0] == naam and x[1] == soort]
    mail = bool(van(d, "MX"))
    spf = [t for t in van(d, "TXT") if t.lower().startswith("v=spf1")]
    dmarc = [t for t in van(f"_dmarc.{d}", "TXT") if t.lower().replace(" ", "").startswith("v=dmarc1")]
    vondsten: list[tuple[str, str, str]] = []   # (check, ernst, detail)
    if not spf:
        vondsten.append(("dns-spf-ontbreekt", "middel" if mail else "laag",
                         "het domein ontvangt mail (MX)" if mail else "geen MX-record"))
    elif len(spf) > 1:
        vondsten.append(("dns-spf-dubbel", "middel", f"{len(spf)} SPF-records"))
    else:
        einde = re.search(r"(^|\s)([+?~-]?)all(\s|$)", spf[0].lower())
        kwal = einde.group(2) if einde else None
        if kwal in ("", "+"):
            vondsten.append(("dns-spf-zwak", "hoog", "'+all': elke server mag namens het domein mailen"))
        elif kwal == "?":
            vondsten.append(("dns-spf-zwak", "laag", "'?all' (neutraal)"))
    if not dmarc:
        vondsten.append(("dns-dmarc-ontbreekt", "middel" if mail else "laag",
                         "het domein ontvangt mail (MX)" if mail else "geen MX-record"))
    elif re.search(r"(^|;)\s*p\s*=\s*none\b", dmarc[0].lower()):
        vondsten.append(("dns-dmarc-none", "laag", "p=none"))
    if not van(d, "CAA"):
        vondsten.append(("dns-caa-ontbreekt", "info", "geen CAA"))
    if not van(d, "DS"):
        vondsten.append(("dns-dnssec-uit", "info", "geen DS-record bij de parent"))
    return [{"check": check, "titel": _DNS[check][0], "ernst": ernst, "categorie": "dns", "pad": "/",
             "detail": f"{d}: {detail}"[:240], "advies": _DNS[check][1], "ref": "RFC 7208/7489/8659"}
            for check, ernst, detail in vondsten]


def cmd_whatweb(url: str, json_pad: str, limiet: int) -> list[str]:
    """whatweb met aggression 1 (één verzoek per doel), JSON-log naar een bestand in de
    tmpfs, geen eigen uitvoer naar stdout. Korte time-outs.
    PT-05: --follow-redirect=never. Vroeger volgde hij twee redirects, ook naar een
    host buiten de scope, en kwam de fingerprint van dat andere systeem bij dit doel."""
    return ["timeout", str(limiet), "whatweb", "--aggression", "1", "--quiet", "--no-errors",
            "--follow-redirect=never", "--open-timeout", "10", "--read-timeout", "20",
            "--user-agent", "pentest-orchestrator-diep/1.0 (eigen server-test)",
            f"--log-json={json_pad}", url]


# whatweb-plugin -> (vendor, product) in NVD. Enkel deze krijgen een CPE (CVE-verrijking);
# de rest staat enkel in de technologielijst.
_WHATWEB_CPE = {
    "apache": ("apache", "http_server"), "nginx": ("f5", "nginx"), "php": ("php", "php"),
    "wordpress": ("wordpress", "wordpress"), "drupal": ("drupal", "drupal"), "jquery": ("jquery", "jquery"),
    "microsoft-iis": ("microsoft", "internet_information_services"), "openssl": ("openssl", "openssl"),
    "lighttpd": ("lighttpd", "lighttpd"), "apache-tomcat": ("apache", "tomcat"),
    "phpmyadmin": ("phpmyadmin", "phpmyadmin"), "grafana": ("grafana", "grafana"),
    "openresty": ("openresty", "openresty"), "caddy": ("caddyserver", "caddy"),
}
# Plugins die niets over de software zeggen (statuscode, land, opgemaakte titel, ...).
_WHATWEB_RUIS = frozenset({"country", "ip", "title", "httpserver", "redirectlocation", "uncommonheaders",
                           "html5", "script", "meta-author", "email", "cookies", "httponly", "x-frame-options",
                           "strict-transport-security", "x-xss-protection", "x-ua-compatible", "frame",
                           "passwordfield", "meta-refresh-redirect", "content-language", "via-proxy"})
_VERSIE = re.compile(r"^\d+(\.\d+){0,3}[a-z0-9.~+-]{0,12}$", re.I)


def parse_whatweb(tekst: str) -> tuple[list[str], list[dict]]:
    """Geeft (technologieën, software) terug. technologie = 'Naam' of 'Naam versie';
    software in hetzelfde formaat als parse_nmap (enkel bekende producten met een
    geldige versie). Strings uit de plugins (titels, e-mails, IP's) bewaren we nooit."""
    try:
        data = json.loads(tekst or "[]")
    except ValueError:   # onvolledig bestand (timeout): per regel proberen
        data = []
        for regel in (tekst or "").splitlines():
            regel = regel.strip().rstrip(",")
            if regel.startswith("{"):
                try:
                    data.append(json.loads(regel))
                except ValueError:
                    pass
    if isinstance(data, dict):
        data = [data]
    tech: list[str] = []
    software: list[dict] = []
    for doel in data if isinstance(data, list) else []:
        plugins = doel.get("plugins") if isinstance(doel, dict) else None
        if not isinstance(plugins, dict):
            continue
        for naam, info in plugins.items():
            sleutel = str(naam).strip().lower()
            if not re.fullmatch(r"[a-z0-9][a-z0-9 ._-]{0,40}", sleutel) or sleutel in _WHATWEB_RUIS:
                continue
            versies = [str(v) for v in ((info or {}).get("version") or []) if _VERSIE.match(str(v))] \
                if isinstance(info, dict) else []
            label = f"{naam} {versies[0]}" if versies else str(naam)
            if label not in tech:
                tech.append(label[:60])
            cpe = _WHATWEB_CPE.get(sleutel)
            if cpe and versies:
                v = versies[0].lower()
                if not _CPE_DEEL.match(v):
                    continue
                c23 = f"cpe:2.3:a:{cpe[0]}:{cpe[1]}:{v}:*:*:*:*:*:*:*"
                if not any(x["cpe"] == c23 for x in software):
                    software.append({"product": str(naam)[:60], "versie": v[:40], "cpe": c23,
                                     "bron": "whatweb (aggression 1)"})
    return tech[:40], software
