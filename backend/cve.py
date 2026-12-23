# =============================================================================
# backend/cve.py  -  CVE- en EPSS-verrijking van gevonden softwareversies
# =============================================================================
# WAT:   1) Haalt uit de nmap-XML (-sV) welke product/versie op welke host:poort
#           draait, met de CPE die nmap meegeeft, en zet dat in software_inventory.
#        2) Zoekt per CPE de bekende CVE's op bij NVD (CVSS, CISA-KEV-vlag) en per
#           CVE de EPSS-kans bij FIRST, en cachet beide in de DB.
#        3) Levert per doel een overzicht voor de UI/API (welke versie heeft welke
#           CVE's, gesorteerd op KEV -> EPSS -> CVSS).
# WAAROM: een versienummer alleen zegt weinig; 'OpenSSH 8.9p1 heeft 4 CVE's, één
#        met 40 % kans op misbruik deze maand' wél. Dat helpt prioriteren in een
#        klantrapport.
#
# ONTWERPKEUZES:
#   - NOOIT BLOKKEREND: stap 1 is puur lokaal (XML -> DB) en draait na een run in
#     een try/except. Stap 2 (internet) draait ENKEL in een eigen achtergrond-
#     thread. Ligt NVD of FIRST plat, dan loopt elke aanval/scan gewoon door; de
#     verrijking probeert het later opnieuw (backoff per CPE, ronde stopt na N
#     fouten op rij zodat we een platte dienst niet blijven bestoken).
#   - PRIVACY: naar buiten gaat UITSLUITEND (a) een CPE-string (vendor/product/
#     versie) en (b) CVE-id's. Geen IP, hostname, poort of klantnaam. Dat wordt
#     hard afgedwongen: een CPE moet een strikte whitelist-regex halen, mag het IP
#     van de host niet bevatten, en een CVE-id moet exact 'CVE-jjjj-nnnn' zijn.
#   - CACHE per CPE/CVE (niet per host): tien hosts met dezelfde nginx-versie =
#     één NVD-vraag. TTL instelbaar (CVE_CACHE_TTL_UUR / EPSS_CACHE_TTL_UUR).
#   - AANWIJZING, GEEN BEVINDING: distro's backporten fixes zonder het versie-
#     nummer te verhogen (bv. 'OpenSSH 8.9p1 Ubuntu-3ubuntu0.6'). Daarom maken we
#     hier geen findings aan; de UI toont het als 'te verifiëren' context.
# =============================================================================
from __future__ import annotations

import json
import math
import re
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from . import db
from .config import config
from .logging_setup import log

_log = log("cve")

# Generieke User-Agent: geen naam/e-mail/hostname van de box naar buiten.
_USER_AGENT = "pentest-orchestrator-cve/1.0"

# CPE-onderdeel: enkel kleine letters, cijfers en . _ - ~ +. WAAROM zo strikt:
# alles wat hier doorkomt gaat naar NVD. Rare tekens (spaties, '/', '%', '@')
# kunnen nooit een geldige CPE zijn en zouden een lek-vector kunnen zijn.
_CPE_DEEL = re.compile(r"^[a-z0-9._\-~+]+$")
# Volledige CPE 2.3 zoals wij hem opbouwen: 'cpe:2.3:' + 11 velden.
_CPE23 = re.compile(r"^cpe:2\.3:[aoh](:([a-z0-9._\-~+]+|\*)){10}$")
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")

# CVSS-voorkeur: v3.1 is wat klantrapporten (en ons rapport) gebruiken; daarna
# v3.0, v4.0 en als laatste v2 (oude CVE's hebben enkel v2).
_CVSS_VOLGORDE = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")

# NVD-rate-limit: zonder sleutel 5 vragen per 30 s, met sleutel 50 per 30 s.
# We houden een veilige marge aan tussen twee NVD-calls.
_NVD_PAUZE_ZONDER_SLEUTEL = 6.5
_NVD_PAUZE_MET_SLEUTEL = 0.7
_NVD_MAX_PER_PAGINA = 2000      # NVD-maximum voor resultsPerPage
_NVD_MAX_PAGINAS = 5            # vangnet: nooit meer dan 10 000 CVE's per CPE
_EPSS_BATCH = 100               # FIRST accepteert een komma-lijst; 100 is veilig


# =============================================================================
# 1) LOKAAL: versies uit nmap-XML halen en opslaan (geen netwerk)
# =============================================================================
def _versie_token(versie: str) -> str:
    """Eerste woord van nmap's versie-attribuut, in kleine letters: '8.9p1 Ubuntu
    3ubuntu0.6' -> '8.9p1'. WAAROM: NVD kent de upstream-versie, niet de distro-
    suffix; het distro-deel zou de CPE ook ongeldig maken (spaties)."""
    return (versie or "").strip().split(" ", 1)[0].lower()


def normaliseer_cpe(cpe22: str, versie_attr: str = "", host_ip: str = "") -> str | None:
    """Zet nmap's CPE 2.2 ('cpe:/a:openbsd:openssh:8.9p1') om naar een volledige
    CPE 2.3-string voor NVD. Ontbreekt de versie in de CPE, dan vullen we die aan
    uit nmap's versie-attribuut (alleen voor applicaties, part 'a').
    Geeft None als het resultaat niet veilig/bruikbaar is:
      - geen vendor/product/versie  (zonder versie geeft NVD álle CVE's ooit);
      - een onderdeel buiten de whitelist (bv. percent-encoding of spaties);
      - het IP van de host zit erin (privacy-vangnet: dat mag nooit naar buiten)."""
    if not cpe22 or not cpe22.startswith("cpe:/"):
        return None
    delen = cpe22[len("cpe:/"):].lower().split(":")
    part = delen[0] if delen else ""
    if part not in ("a", "o", "h"):
        return None
    vendor = delen[1] if len(delen) > 1 else ""
    product = delen[2] if len(delen) > 2 else ""
    versie = delen[3] if len(delen) > 3 else ""
    rest = [d for d in delen[4:7]]      # update, edition, language (CPE 2.2-velden)
    if not versie and part == "a":
        versie = _versie_token(versie_attr)
    if not (vendor and product and versie):
        return None
    velden = [vendor, product, versie] + rest
    if any(v and not _CPE_DEEL.match(v) for v in velden):
        return None
    # Aanvullen tot de 10 velden na 'part' (vendor..other); lege velden = '*'.
    velden = [v or "*" for v in velden] + ["*"] * (10 - len(velden))
    cpe23 = "cpe:2.3:" + part + ":" + ":".join(velden[:10])
    if not _CPE23.match(cpe23):
        return None
    if host_ip and host_ip in cpe23:
        # Hoort nooit te gebeuren (nmap zet geen IP in een CPE), maar als het
        # toch gebeurt sturen we liever niets dan een klant-IP naar NVD.
        return None
    return cpe23


def versies_uit_xml(xml_text: str) -> list[dict]:
    """Leest nmap-XML en geeft per open poort met een herkend product één dict:
    {host, port, proto, service_name, product, version, cpe}. Puur parsen, geen
    DB of netwerk, zodat het makkelijk te testen is. Kapotte XML -> lege lijst."""
    uit: list[dict] = []
    if not xml_text or not xml_text.strip():
        return uit
    try:
        # Zelfde veilige parse als de bevindingen-parser (geen DTD/entiteiten).
        from .findings import veilig_xml
        root = veilig_xml(xml_text)
    except ET.ParseError:
        return uit
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") == "down":
            continue
        ip = next((a.get("addr") for a in host.findall("address")
                   if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not ip:
            continue
        ports_el = host.find("ports")
        if ports_el is None:
            continue
        for port in ports_el.findall("port"):
            st = port.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = port.find("service")
            if svc is None:
                continue
            product = (svc.get("product") or "").strip()
            versie = (svc.get("version") or "").strip()
            if not product:
                continue   # zonder product valt er niets te verrijken
            # Kies de beste CPE: liefst een applicatie ('a'), anders os/hardware.
            cpes = [c.text.strip() for c in svc.findall("cpe") if c.text]
            cpes.sort(key=lambda c: 0 if c.startswith("cpe:/a:") else 1)
            gekozen = None
            for c in cpes:
                gekozen = normaliseer_cpe(c, versie, ip)
                if gekozen:
                    break
            uit.append({
                "host": ip,
                "port": int(port.get("portid", "0") or 0),
                "proto": port.get("protocol", "tcp"),
                "service_name": svc.get("name") or "",
                "product": product[:200],
                "version": versie[:200],
                "cpe": gekozen,
            })
    return uit


def inventaris_opslaan(xml_text: str, target_id: int, run_id: int) -> int:
    """Schrijft de gevonden versies weg (idempotent) en zet nieuwe CPE's klaar in
    cve_cache. Geeft het aantal verwerkte versies terug. Geen netwerk: veilig om
    direct na een run aan te roepen. Wekt de achtergrond-thread als er een nog
    onbekende CPE bij zit, zodat die niet een vol interval moet wachten."""
    items = versies_uit_xml(xml_text)
    nieuwe_cpe = False
    for it in items:
        db.execute(
            """
            INSERT INTO software_inventory
                (target_id, host, port, proto, service_name, product, version, cpe,
                 first_seen_run, last_seen_run)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (target_id, host, port, proto, product, version) DO UPDATE SET
                last_seen_run = EXCLUDED.last_seen_run,
                service_name  = EXCLUDED.service_name,
                cpe           = COALESCE(EXCLUDED.cpe, software_inventory.cpe),
                updated_at    = now()
            """,
            (target_id, it["host"], it["port"], it["proto"], it["service_name"],
             it["product"], it["version"], it["cpe"], run_id, run_id),
        )
        if it["cpe"]:
            rij = db.execute(
                "INSERT INTO cve_cache (cpe) VALUES (%s) ON CONFLICT (cpe) DO NOTHING RETURNING cpe",
                (it["cpe"],),
            )
            nieuwe_cpe = nieuwe_cpe or bool(rij)
    if nieuwe_cpe:
        _wek.set()
    return len(items)


# =============================================================================
# 2) EXTERN: NVD (CVE's) en FIRST (EPSS) — enkel vanuit de achtergrond-thread
# =============================================================================
def _nvd_sleutel() -> str | None:
    """Leest de optionele NVD-API-sleutel uit het 600-bestand. Nooit loggen."""
    try:
        s = Path(config.NVD_API_KEY_FILE).read_text().strip()
        return s or None
    except OSError:
        return None


def _getal_in(waarde, laag: float, hoog: float) -> float | None:
    """P5: een score van buiten (NVD, FIRST) of uit de cache als eindig getal binnen
    [laag, hoog], anders None. WAAROM: float("NaN") en "Infinity" zijn geldige
    Python-floats en NUMERIC slaat NaN gewoon op; een NaN maakt max() en sorteren
    onvoorspelbaar en toont "nan" in het rapport. Een CVSS als tekst ("9.8") gaf een
    TypeError bij het sorteren tegen getallen, en een EPSS van 5 toonde als 500 %."""
    if isinstance(waarde, bool) or waarde is None:
        return None
    try:
        x = float(waarde)
    except (TypeError, ValueError, OverflowError):
        return None
    return x if math.isfinite(x) and laag <= x <= hoog else None


def _datum_of_none(waarde) -> str | None:
    """P5: 'YYYY-MM-DD' of None. WAAROM: epss_datum is een DATE-kolom; een onzin-datum
    van buiten gaf een DB-fout midden in de ronde (en stopte de rest van de batch)."""
    if not isinstance(waarde, str) or len(waarde) != 10 or not waarde.isascii():
        return None
    try:
        return datetime.strptime(waarde, "%Y-%m-%d").date().isoformat()
    except ValueError:
        return None


def parse_nvd_cve(item: dict) -> dict | None:
    """Eén NVD-'vulnerabilities'-element -> compacte dict voor de cache. Bewaart
    enkel wat de UI/het rapport nodig heeft (geen volledige NVD-record)."""
    cve = item.get("cve") or {}
    cid = cve.get("id") or ""
    if not _CVE_ID.match(cid) or cve.get("vulnStatus") == "Rejected":
        return None
    score = severity = vector = versie = None
    metrics = cve.get("metrics") or {}
    for sleutel in _CVSS_VOLGORDE:
        lijst = metrics.get(sleutel) or []
        if not lijst:
            continue
        # 'Primary' = de score van NVD zelf; die heeft voorrang op die van een CNA.
        lijst = sorted(lijst, key=lambda m: 0 if m.get("type") == "Primary" else 1)
        data = lijst[0].get("cvssData") or {}
        score = _getal_in(data.get("baseScore"), 0.0, 10.0)   # P5: CVSS is 0..10
        # v2 zet baseSeverity naast cvssData, v3/v4 erin.
        severity = data.get("baseSeverity") or lijst[0].get("baseSeverity")
        vector = data.get("vectorString")
        versie = data.get("version")
        break
    beschrijving = next((d.get("value", "") for d in cve.get("descriptions") or []
                         if d.get("lang") == "en"), "")
    return {
        "id": cid,
        "cvss": score,
        "severity": severity,
        "vector": vector,
        "cvss_versie": versie,
        # CISA Known Exploited Vulnerabilities: bewezen misbruik in het wild.
        "kev": bool(cve.get("cisaExploitAdd")),
        "gepubliceerd": (cve.get("published") or "")[:10],
        "samenvatting": beschrijving[:300],
    }


class _Extern:
    """Dunne client rond NVD en FIRST met rate-limit. WAAROM een klasse: zo kan
    een test een nep-transport (httpx.MockTransport) en een nep-sleep injecteren
    en controleren wat er precies naar buiten zou gaan."""

    def __init__(self, transport: httpx.BaseTransport | None = None, slaap=time.sleep):
        self.sleutel = _nvd_sleutel()
        self.pauze = _NVD_PAUZE_MET_SLEUTEL if self.sleutel else _NVD_PAUZE_ZONDER_SLEUTEL
        self._slaap = slaap
        self._laatste_nvd = 0.0
        self.client = httpx.Client(
            timeout=httpx.Timeout(config.CVE_HTTP_TIMEOUT, connect=5),
            headers={"User-Agent": _USER_AGENT},
            transport=transport,
        )

    def sluit(self):
        self.client.close()

    def _wacht_nvd(self):
        # Minimale tussentijd tussen twee NVD-calls (rate-limit respecteren).
        wacht = self.pauze - (time.monotonic() - self._laatste_nvd)
        if wacht > 0 and self._laatste_nvd:
            self._slaap(wacht)
        self._laatste_nvd = time.monotonic()

    def cves_voor_cpe(self, cpe23: str) -> tuple[str, list[dict], int]:
        """Vraagt NVD alle CVE's waarvan de kwetsbare configuratie deze CPE raakt.
        Geeft (status, cves, totaal): status 'ok' of 'ongeldig' (NVD kent de CPE-
        vorm niet). Netwerk-/serverfouten gooien een uitzondering (-> backoff)."""
        if not _CPE23.match(cpe23):
            # Laatste privacy-poort vlak voor de deur: enkel een whitelist-CPE gaat weg.
            raise ValueError("CPE haalt de whitelist niet; niet verstuurd")
        headers = {"apiKey": self.sleutel} if self.sleutel else {}
        cves: list[dict] = []
        start, totaal = 0, 0
        for _ in range(_NVD_MAX_PAGINAS):
            self._wacht_nvd()
            r = self.client.get(config.NVD_API_URL, headers=headers, params={
                # virtualMatchString: CVE's waarvan een kwetsbare versie-RANGE deze
                # CPE omvat (bv. 'openssh < 9.3'), niet enkel exacte CPE-namen.
                "virtualMatchString": cpe23,
                "resultsPerPage": _NVD_MAX_PER_PAGINA,
                "startIndex": start,
            })
            if r.status_code in (400, 404):
                return "ongeldig", [], 0
            r.raise_for_status()
            data = r.json()
            totaal = int(data.get("totalResults") or 0)
            for item in data.get("vulnerabilities") or []:
                c = parse_nvd_cve(item)
                if c:
                    cves.append(c)
            # Zonder (of met 0 als) resultsPerPage bleef startIndex
            # staan; dan vroegen we dezelfde pagina tot _NVD_MAX_PAGINAS keer opnieuw
            # en kwam elke CVE dubbel in de cache. Val terug op wat er echt kwam.
            stap = int(data.get("resultsPerPage") or 0) or len(data.get("vulnerabilities") or [])
            start += stap
            if start >= totaal or not data.get("vulnerabilities"):
                break
        return "ok", cves, totaal

    def epss(self, cve_ids: list[str]) -> dict[str, dict]:
        """EPSS voor een lijst CVE-id's (max _EPSS_BATCH per call). Geeft
        {cve: {epss, percentile, datum}}. Fouten gooien een uitzondering."""
        ids = [c for c in cve_ids if _CVE_ID.match(c)]   # enkel echte CVE-id's naar buiten
        if not ids:
            return {}
        r = self.client.get(config.EPSS_API_URL,
                            params={"cve": ",".join(ids), "limit": len(ids)})
        r.raise_for_status()
        uit: dict[str, dict] = {}
        gevraagd = set(ids)
        for d in (r.json().get("data") or []):
            # P5: enkel een CVE die we vroegen, met een kans en percentiel tussen 0 en 1
            # (geen NaN/oneindig). WAAROM: een kapot of vreemd antwoord mocht anders
            # willekeurige sleutels of 'NaN' in epss_cache zetten.
            if not isinstance(d, dict) or d.get("cve") not in gevraagd:
                continue
            kans = _getal_in(d.get("epss"), 0.0, 1.0)
            if kans is None:
                continue
            uit[d["cve"]] = {"epss": kans, "percentile": _getal_in(d.get("percentile"), 0.0, 1.0),
                             "datum": _datum_of_none(d.get("date"))}
        return uit


def _backoff(fouten: int) -> timedelta:
    """Wachttijd na N mislukte pogingen voor één CPE: 1 u, 2 u, 4 u ... max 24 u."""
    return timedelta(hours=min(2 ** max(fouten - 1, 0), 24))


def _nu() -> datetime:
    return datetime.now(timezone.utc)


def ronde(extern: _Extern | None = None) -> dict:
    """Eén verrijkingsronde: (1) verouderde/nieuwe CPE's bij NVD opvragen, (2) EPSS
    ophalen voor CVE's zonder (verse) score. Geeft een kleine samenvatting terug.
    Faalt nooit naar buiten: elke fout wordt gelogd en per CPE in de cache gezet."""
    eigen = extern is None
    extern = extern or _Extern()
    sam = {"cpe_ok": 0, "cpe_fout": 0, "epss": 0, "gestopt": None}
    try:
        # --- (1) CVE's per CPE. Enkel CPE's die nog in de inventaris staan. ---
        te_doen = db.query(
            """
            -- Unpack the scan results once, not again for every CPE.
            WITH gezien AS MATERIALIZED (
                SELECT cpe FROM software_inventory WHERE cpe IS NOT NULL
                -- Web-pentest (13-12): ook CPE's die de web-pentestmodule herkende
                -- (webpentest_runs.software), zodat haar rapport CVE's kan tonen.
                UNION
                SELECT ws.v->>'cpe' FROM webpentest_runs w, jsonb_array_elements(w.software) AS ws(v)
                -- Database-pentest (13-12): idem voor dbpentest_runs.software.
                UNION
                SELECT ds.v->>'cpe' FROM dbpentest_runs d, jsonb_array_elements(d.software) AS ds(v)
                -- Infra-scans (SSH, Docker, NPM, ...): idem voor infra_runs.software.
                UNION
                SELECT xs.v->>'cpe' FROM infra_runs i, jsonb_array_elements(i.software) AS xs(v)
            )
            SELECT c.cpe, c.fouten FROM cve_cache c
            WHERE c.volgende_poging_at <= now()
              AND (c.status IN ('nieuw','fout')
                   OR c.opgehaald_at IS NULL
                   OR c.opgehaald_at < now() - make_interval(hours => %s))
              AND c.cpe IN (SELECT cpe FROM gezien)
            ORDER BY c.opgehaald_at NULLS FIRST
            LIMIT %s
            """,
            (config.CVE_CACHE_TTL_UUR, config.CVE_MAX_CPE_PER_RONDE),
        )
        fouten_op_rij = 0
        for rij in te_doen:
            if _stop.is_set():
                break
            cpe = rij["cpe"]
            try:
                status, cves, totaal = extern.cves_voor_cpe(cpe)
                volgende = _nu() + (timedelta(days=7) if status == "ongeldig"
                                    else timedelta(hours=config.CVE_CACHE_TTL_UUR))
                db.execute(
                    """UPDATE cve_cache SET status=%s, cves=%s::jsonb, totaal=%s,
                           opgehaald_at=now(), fouten=0, laatste_fout=NULL,
                           volgende_poging_at=%s
                       WHERE cpe=%s""",
                    (status, json.dumps(cves), totaal, volgende, cpe),
                )
                sam["cpe_ok"] += 1
                fouten_op_rij = 0
            except Exception as e:  # netwerk, time-out, 5xx, 429, ...
                fouten = int(rij["fouten"] or 0) + 1
                db.execute(
                    """UPDATE cve_cache SET status='fout', fouten=%s, laatste_fout=%s,
                           volgende_poging_at=%s WHERE cpe=%s""",
                    (fouten, str(e)[:300], _nu() + _backoff(fouten), cpe),
                )
                sam["cpe_fout"] += 1
                fouten_op_rij += 1
                _log.warning("NVD-opvraging mislukt (%s): %s", cpe, e)
                if fouten_op_rij >= config.CVE_MAX_FOUTEN_PER_RONDE:
                    sam["gestopt"] = "NVD onbereikbaar: ronde gestopt"
                    break

        # --- (2) EPSS voor CVE's zonder of met verouderde score. ---
        ids = [r["cve_id"] for r in db.query(
            """
            SELECT DISTINCT j.value->>'id' AS cve_id
            FROM cve_cache c
            CROSS JOIN LATERAL jsonb_array_elements(c.cves) AS j(value)
            LEFT JOIN epss_cache e ON e.cve_id = j.value->>'id'
            WHERE c.status = 'ok'
              AND (e.cve_id IS NULL OR e.opgehaald_at < now() - make_interval(hours => %s))
            LIMIT 2000
            """,
            (config.EPSS_CACHE_TTL_UUR,),
        )]
        fouten_op_rij = 0
        for i in range(0, len(ids), _EPSS_BATCH):
            if _stop.is_set():
                break
            batch = ids[i:i + _EPSS_BATCH]
            try:
                scores = extern.epss(batch)
                fouten_op_rij = 0
            except Exception as e:
                fouten_op_rij += 1
                _log.warning("EPSS-opvraging mislukt: %s", e)
                if fouten_op_rij >= config.CVE_MAX_FOUTEN_PER_RONDE:
                    sam["gestopt"] = (sam["gestopt"] or "") + " FIRST onbereikbaar: EPSS gestopt"
                    break
                continue
            for cid in batch:
                s = scores.get(cid) or {}
                # Ook CVE's zonder EPSS-score (te nieuw) krijgen een rij met NULL,
                # zodat we ze niet elke ronde opnieuw vragen (TTL geldt ook hier).
                db.execute(
                    """INSERT INTO epss_cache (cve_id, epss, percentile, epss_datum, opgehaald_at)
                       VALUES (%s,%s,%s,%s,now())
                       ON CONFLICT (cve_id) DO UPDATE SET epss=EXCLUDED.epss,
                           percentile=EXCLUDED.percentile, epss_datum=EXCLUDED.epss_datum,
                           opgehaald_at=now()""",
                    (cid, s.get("epss"), s.get("percentile"), s.get("datum")),
                )
                sam["epss"] += 1 if s else 0
    finally:
        if eigen:
            extern.sluit()
    _log.info("CVE-verrijking: %s", sam)
    return sam


# =============================================================================
# 3) Achtergrond-thread (zelfde patroon als de AI-sweep)
# =============================================================================
_stop = threading.Event()      # nette shutdown
_wek = threading.Event()       # 'er is werk' (nieuwe CPE of knop in de UI)
_ronde_lock = threading.Lock() # nooit twee rondes tegelijk (rate-limit!)
_thread: threading.Thread | None = None
_status: dict = {"laatste": None, "samenvatting": None}


def _loop(interval_min: int) -> None:
    # Eerste ronde kort na het opstarten, daarna elk interval of zodra gewekt.
    wacht = 60.0
    while not _stop.is_set():
        _wek.wait(timeout=wacht)
        _wek.clear()
        if _stop.is_set():
            break
        wacht = interval_min * 60.0
        if not _ronde_lock.acquire(blocking=False):
            continue
        try:
            _status["samenvatting"] = ronde()
        except Exception as e:
            # Een kapotte ronde (bv. DB even weg) mag de thread nooit doden.
            _log.warning("CVE-verrijkingsronde mislukt: %s", e)
            _status["samenvatting"] = {"fout": str(e)[:200]}
        finally:
            _status["laatste"] = _nu()
            _ronde_lock.release()


def start() -> None:
    """Start de achtergrond-thread (idempotent). Doet niets als de verrijking uit
    staat (CVE_ENRICH_ENABLED=false of interval 0)."""
    global _thread
    if not config.CVE_ENRICH_ENABLED or config.CVE_ENRICH_INTERVAL_MIN <= 0:
        _log.info("CVE lookup is off")
        return
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    interval = max(config.CVE_ENRICH_INTERVAL_MIN, 5)   # nooit vaker dan elke 5 min
    _thread = threading.Thread(target=_loop, args=(interval,), name="cve-verrijking", daemon=True)
    _thread.start()
    _log.info("CVE lookup started (every %s min, cache %s h, %s)", interval,
              config.CVE_CACHE_TTL_UUR,
              "with an NVD key" if _nvd_sleutel() else "without an NVD key")


def stop() -> None:
    _stop.set()
    _wek.set()


def wek() -> bool:
    """Vraagt een ronde zo snel mogelijk (knop in de UI). False = verrijking uit."""
    if not (_thread and _thread.is_alive()):
        return False
    _wek.set()
    return True


def status() -> dict:
    """Voor de UI: draait de thread, wanneer was de laatste ronde, wat gaf ze."""
    return {"actief": bool(_thread and _thread.is_alive()),
            "bezig": _ronde_lock.locked(), **_status}


# =============================================================================
# 4) Lezen voor UI/API/rapport
# =============================================================================
def sorteer_sleutel(c: dict):
    """KEV eerst (bewezen misbruik), dan EPSS (kans op misbruik), dan CVSS."""
    return (1 if c.get("kev") else 0, c.get("epss") or 0.0, c.get("cvss") or 0.0)


def voor_target(target_id: int, top: int = 10) -> list[dict]:
    """Per gevonden versie op dit doel: de CVE-status en de top-N CVE's met EPSS.
    Enkel versies die in de laatste 30 dagen nog gezien zijn, zodat een al
    geüpgradede versie niet blijft hangen."""
    rijen = db.query(
        """
        SELECT s.host, s.port, s.proto, s.service_name, s.product, s.version, s.cpe,
               s.updated_at, s.last_seen_run,
               c.status AS cve_status, c.cves, c.totaal, c.opgehaald_at, c.laatste_fout
        FROM software_inventory s
        LEFT JOIN cve_cache c ON c.cpe = s.cpe
        WHERE s.target_id = %s AND s.updated_at > now() - interval '30 days'
          -- Een latere run zag op deze poort een andere versie van hetzelfde product: de
          -- oude is dan weg, niet pas na 30 dagen.
          AND NOT EXISTS (
              SELECT 1 FROM software_inventory n
              WHERE n.target_id = s.target_id AND n.host = s.host AND n.port = s.port
                AND n.proto = s.proto AND n.product = s.product
                AND n.version IS DISTINCT FROM s.version AND n.last_seen_run > s.last_seen_run)
        ORDER BY s.host, s.port, s.updated_at DESC
        """,
        (target_id,),
    )
    alle_ids = {c["id"] for r in rijen for c in (r.get("cves") or [])}
    epss = {}
    if alle_ids:
        epss = {e["cve_id"]: e for e in db.query(
            "SELECT cve_id, epss, percentile, epss_datum FROM epss_cache WHERE cve_id = ANY(%s)",
            (list(alle_ids),))}
    uit = []
    for r in rijen:
        cves = []
        for c in r.get("cves") or []:
            e = epss.get(c["id"]) or {}
            # P5: ook wat al in de cache staat (van vóór deze controle) schoon lezen.
            cves.append({**c, "cvss": _getal_in(c.get("cvss"), 0.0, 10.0),
                         "epss": _getal_in(e.get("epss"), 0.0, 1.0),
                         "percentile": _getal_in(e.get("percentile"), 0.0, 1.0)})
        cves.sort(key=sorteer_sleutel, reverse=True)
        r = dict(r)
        r.pop("cves", None)
        r["aantal"] = len(cves)
        r["kev"] = sum(1 for c in cves if c.get("kev"))
        r["max_cvss"] = max((c["cvss"] for c in cves if c.get("cvss") is not None), default=None)
        r["max_epss"] = max((c["epss"] for c in cves if c.get("epss") is not None), default=None)
        r["cves"] = cves[:top]
        uit.append(r)
    return uit


# =============================================================================
# 5) CVE's per BEVINDING
# =============================================================================
# WAT:   Koppelt een bevinding aan de softwareversie die op dezelfde host+poort+proto
#        gezien is, en vat de CVE's van die versie samen (aantal, hoogste CVSS,
#        KEV, hoogste EPSS, top 3). WAAROM via host+poort: een bevinding ("MariaDB
#        blootgesteld op 3306") en de versie die nmap -sV daar zag, horen bij
#        dezelfde dienst. Enkel lezen uit de lokale cache: geen internet.
def _samenvatting(cves_ruw, epss: dict, top: int = 3) -> dict:
    cves = []
    for c in cves_ruw or []:
        e = epss.get(c["id"]) or {}
        # P5: cache schoon lezen (zie _getal_in).
        cves.append({**c, "cvss": _getal_in(c.get("cvss"), 0.0, 10.0),
                     "epss": _getal_in(e.get("epss"), 0.0, 1.0)})
    cves.sort(key=sorteer_sleutel, reverse=True)
    return {
        "aantal": len(cves),
        "kev": sum(1 for c in cves if c.get("kev")),
        "max_cvss": max((c["cvss"] for c in cves if c.get("cvss") is not None), default=None),
        "max_epss": max((c["epss"] for c in cves if c.get("epss") is not None), default=None),
        "top": cves[:top],
    }


def voor_bevindingen(bevindingen: list[dict]) -> dict[str, dict]:
    """{finding_id: {product, version, aantal, kev, max_cvss, max_epss, top}} voor de
    bevindingen waarvan de dienst een bekende versie met CVE-gegevens heeft.
    Nooit-fataal: zonder tabellen of bij een DB-fout gewoon een lege dict."""
    sleutels = {(str(b.get("host_txt") or b.get("host") or ""), int(b.get("port") or 0),
                 str(b.get("proto") or "tcp")) for b in bevindingen if b.get("port")}
    if not sleutels:
        return {}
    try:
        hosts = sorted({h for h, _, _ in sleutels})
        rijen = db.query(
            """
            SELECT DISTINCT ON (s.host, s.port, s.proto)
                   host(s.host) AS host, s.port, s.proto, s.product, s.version,
                   c.status AS cve_status, c.cves
            FROM software_inventory s
            LEFT JOIN cve_cache c ON c.cpe = s.cpe
            WHERE host(s.host) = ANY(%s) AND s.updated_at > now() - interval '30 days'
            ORDER BY s.host, s.port, s.proto, s.updated_at DESC
            """, (hosts,))
        per_sleutel = {(r["host"], r["port"], r["proto"]): r for r in rijen
                       if (r["host"], r["port"], r["proto"]) in sleutels}
        ids = {c["id"] for r in per_sleutel.values() for c in (r.get("cves") or [])}
        epss = {e["cve_id"]: e for e in db.query(
            "SELECT cve_id, epss FROM epss_cache WHERE cve_id = ANY(%s)", (list(ids),))} if ids else {}
    except Exception as e:
        _log.warning("CVE's per bevinding niet beschikbaar: %s", e)
        return {}
    uit = {}
    for b in bevindingen:
        r = per_sleutel.get((str(b.get("host_txt") or b.get("host") or ""), int(b.get("port") or 0),
                             str(b.get("proto") or "tcp")))
        if r and r.get("cve_status") == "ok":
            uit[b["id"]] = {"product": r["product"], "version": r["version"],
                            **_samenvatting(r.get("cves"), epss)}
    return uit
