# =============================================================================
# backend/rapport.py  -  Rapport per opdracht (engagement) als HTML en PDF, NL/EN
# =============================================================================
# WAT:   Bouwt voor één opdracht een klantrapport met managementsamenvatting,
#        scope, overzicht en per bevinding: ernst + CVSS, bewijs, hersteladvies en
#        hertestresultaat. Eén Jinja-template (web/templates/rapport.html) levert de
#        HTML; dezelfde HTML wordt met WeasyPrint omgezet naar PDF.
# WAAROM één bron voor HTML en PDF: wat je in de browser nakijkt is exact wat de
#        klant als PDF krijgt. Geen tweede layout die uit de pas kan lopen.
#
# OPBOUW (zodat het testbaar blijft zonder database):
#   1. laad_opdracht() / laad_gegevens()  -> lezen uit de DB (dunne laag)
#   2. bouw_context()                     -> PURE functie: rijen -> rapportinhoud
#   3. render_html() / render_pdf()       -> template + WeasyPrint
#
# OPDRACHTEN-MODEL: de tabel `engagements` (+ targets/findings.engagement_id) komt
#   uit een parallelle PR. Deze module detecteert bij elke aanvraag of die tabel en
#   kolommen bestaan. Bestaan ze niet (nog), dan is er één pseudo-opdracht 0
#   'Homelab' = alle doelen met in_scope = TRUE. Zo werkt het rapport vóór én na
#   die PR, zonder dat de volgorde van mergen uitmaakt.
#
# VEILIGHEID: dit is puur lezen + opmaken; er start geen enkele aanval. Bewijs
#   wordt bij het opmaken NOG EENS geredigeerd (secrets eruit, web-bewijs enkel
#   'type + pad'), bovenop de redactie bij het opslaan in findings.py. Zo lekt
#   een oudere, nog niet geredigeerde rij niet alsnog via het rapport naar de klant.
# =============================================================================
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import cve as cve_mod   # P9: _getal_in voor de CVSS-schaal
from . import db
from . import findings as findings_mod
from . import herstel
from . import huisstijl
from . import i18n
from . import pdfmaker
from . import tijdzone
from . import sla
from . import stuurtekens
from . import rapport_teksten as T
from . import scope
from .config import config
from .logging_setup import log

_log = log("rapport")
_TZ = tijdzone.ZONE      # ingestelde tijdzone (TIMEZONE)
_TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "web" / "templates"

# Eigen Jinja-omgeving (los van FastAPI's Jinja2Templates) zodat we de HTML ook
# buiten een request kunnen renderen, bv. voor de PDF of in een test.
# N8: stuurtekens, ANSI-kleurcodes en bidi-overrides horen niet in een klantrapport
# (NUL is ongeldige HTML). O4: de filter zelf staat in backend/stuurtekens.py, zodat
# de ntfy-melding hetzelfde filtert. Elke {{ … }} gaat erdoor vóór het escapen.
_zonder_stuurtekens = stuurtekens.zonder_stuurtekens


_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATE_DIR)),
    autoescape=select_autoescape(["html"]),   # alle DB-tekst wordt ge-escaped
    finalize=_zonder_stuurtekens,
)
# P1: filter voor tekst binnen een CSS-string (paginavoet); zie huisstijl.css_tekst.
_env.filters["css_tekst"] = huisstijl.css_tekst

# Pseudo-opdracht-id voor 'homelab' zolang het opdrachten-model er nog niet is.
HOMELAB_ID = 0


class RapportFout(Exception):
    """Rapport kan niet gemaakt worden (onbekende opdracht, PDF-motor ontbreekt)."""


# =============================================================================
# 1. DATABASE-LAAG
# =============================================================================
def _tabel_bestaat(naam: str) -> bool:
    """Bestaat deze tabel? WAAROM: het opdrachten-model komt uit een andere PR."""
    r = db.query("SELECT to_regclass(%s) IS NOT NULL AS ok", (f"public.{naam}",))
    return bool(r and r[0]["ok"])


def _kolom_bestaat(tabel: str, kolom: str) -> bool:
    r = db.query(
        """SELECT 1 FROM information_schema.columns
           WHERE table_schema = 'public' AND table_name = %s AND column_name = %s""",
        (tabel, kolom),
    )
    return bool(r)


def lijst_opdrachten() -> list[dict]:
    """Alle opdrachten waarvoor een rapport kan (voor de keuzelijst in de UI).
    Zonder engagements-tabel: enkel de pseudo-opdracht 'Homelab'."""
    if _tabel_bestaat("engagements"):
        return db.query(
            "SELECT id, naam, klant, actief FROM engagements ORDER BY actief DESC, naam")
    return [{"id": HOMELAB_ID, "naam": "Homelab", "klant": None, "actief": True}]


def laad_opdracht(opdracht_id: int) -> dict:
    """Leest één opdracht en normaliseert ze naar een vaste vorm voor het rapport.
    Werpt RapportFout als de opdracht niet bestaat."""
    if _tabel_bestaat("engagements"):
        rij = db.query("SELECT * FROM engagements WHERE id = %s", (opdracht_id,))
        if not rij:
            raise RapportFout(f"opdracht {opdracht_id} bestaat niet")
        return normaliseer_opdracht(rij[0])
    if opdracht_id != HOMELAB_ID:
        raise RapportFout("opdrachten-model nog niet geladen; enkel opdracht 0 (Homelab)")
    return normaliseer_opdracht({
        "id": HOMELAB_ID, "naam": "Homelab", "klant": "Eigen omgeving",
        "scope_subnets": list(config.SCOPE_ALLOWED_SUBNETS),
        "scope_uitsluiten": list(config.SCOPE_NEVER_TOUCH),
        "eigen_omgeving": True,
    })


def normaliseer_opdracht(rij: dict) -> dict:
    """engagements-rij -> vaste dict. Gebruikt .get() overal zodat een ontbrekende
    of later hernoemde kolom het rapport niet breekt (toont dan 'niet opgegeven').
    Het pad van het toestemmingsbestand gaat bewust NIET mee: de klant hoeft de
    serverstructuur niet te zien; naam + SHA-256 bewijzen welk document het was."""
    return {
        "id": rij.get("id"),
        "naam": rij.get("naam") or f"Opdracht {rij.get('id')}",
        "klant": rij.get("klant"),
        "regels": rij.get("regels"),
        "scope": list(rij.get("scope_subnets") or []),
        "uitsluiten": list(rij.get("scope_uitsluiten") or []),
        "venster_start": rij.get("venster_start"),
        "venster_eind": rij.get("venster_eind"),
        "dag_start": rij.get("dag_start"),
        "dag_eind": rij.get("dag_eind"),
        "contact_naam": rij.get("contact_naam"),
        "contact_email": rij.get("contact_email"),
        "contact_telefoon": rij.get("contact_telefoon"),
        "toestemming_naam": rij.get("toestemming_naam"),
        "toestemming_sha256": rij.get("toestemming_sha256"),
        "toestemming_op": rij.get("toestemming_geupload_op"),
        "eigen_omgeving": bool(rij.get("eigen_omgeving")),
        # Klantstijl (backlog A1). Het logopad blijft intern: bouw_context zet het
        # om naar een data:-URI, zodat er geen serverpad in het rapport komt.
        "rapport_kleur": rij.get("rapport_kleur"),
        "rapport_label": rij.get("rapport_label"),
        "rapport_opsteller": rij.get("rapport_opsteller"),
        "rapport_logo": rij.get("rapport_logo"),
    }


def laad_gegevens(opdracht: dict) -> dict:
    """Haalt doelen, bevindingen, fixes, hertests en run-tellingen op voor één
    opdracht. Bron van 'welke bevinding hoort bij deze opdracht', in volgorde:
      1. findings.engagement_id  (vastgelegd bij ontstaan; aanbevolen bron)
      2. targets.engagement_id   (voor oudere rijen zonder eigen engagement_id)
      3. targets.in_scope        (pseudo-opdracht Homelab zonder opdrachten-model)
    """
    oid = opdracht["id"]
    f_kol = _kolom_bestaat("findings", "engagement_id")
    t_kol = _kolom_bestaat("targets", "engagement_id")

    if t_kol:
        doelen = db.query(
            """SELECT id, host(ip) AS ip, hostname, rol, doeltype::text AS doeltype,
                      gearchiveerd, in_scope
               FROM targets WHERE engagement_id = %s ORDER BY ip""", (oid,))
    else:
        doelen = db.query(
            """SELECT id, host(ip) AS ip, hostname, rol, doeltype::text AS doeltype,
                      gearchiveerd, in_scope
               FROM targets WHERE in_scope = TRUE ORDER BY ip""")
    # Webcheck 13-12 punt 1: gearchiveerde doelen en doelen op de nooit-aanraken-lijst
    # (bv. een oud wegwerp-lab) horen niet in het rapport; zelfde regel als dashboard
    # en /metrics (scope.finding_telt_mee). Er wordt niets in de DB gewijzigd.
    # Webcheck 20-12 point 2: and only targets in scope, like the dashboard and
    # /metrics (scope.telt_in_kerncijfers).
    doelen = [d for d in doelen if scope.telt_in_kerncijfers(
        {"target_id": d["id"], "tgt_in_scope": d.get("in_scope"),
         "tgt_gearchiveerd": d.get("gearchiveerd"), "tgt_ip": d.get("ip")})]
    doel_ids = [d["id"] for d in doelen]

    # Filter voor de bevindingen (zie docstring). Parameters apart, nooit f-string
    # met waarden: enkel vaste SQL-stukken worden samengesteld.
    if f_kol and t_kol:
        filt, params = ("(f.engagement_id = %s OR (f.engagement_id IS NULL "
                        "AND t.engagement_id = %s))"), (oid, oid)
    elif t_kol:
        filt, params = "t.engagement_id = %s", (oid,)
    else:
        filt, params = "f.target_id = ANY(%s)", (doel_ids,)

    bevindingen = db.query(
        f"""SELECT f.*, host(f.host) AS host_txt, f.status::text AS status_txt,
                   f.severity::text AS severity_txt,
                   t.hostname, t.rol,
                   host(t.ip) AS tgt_ip, t.gearchiveerd AS tgt_gearchiveerd,
                   t.in_scope AS tgt_in_scope,
                   e.naam AS exploit_naam, e.categorie, e.default_score,
                   r1.started_at AS eerst_op, r1.command AS eerst_commando,
                   COALESCE(rl.finished_at, rl.started_at) AS laatst_op
            FROM findings f
            LEFT JOIN targets t          ON t.id = f.target_id
            LEFT JOIN exploit_catalog e  ON e.id = f.exploit_id
            LEFT JOIN attack_runs r1     ON r1.id = f.first_run_id
            LEFT JOIN attack_runs rl     ON rl.id = f.last_seen_run
            WHERE {filt}""",
        params,
    )
    # Zelfde filter op de bevindingen zelf (punt 1): via engagement_id kan een
    # bevinding van een intussen uitgesloten doel anders toch binnenkomen.
    bevindingen = [b for b in bevindingen if scope.telt_in_kerncijfers(b)]
    fids = [b["id"] for b in bevindingen]

    # Laatste fix per bevinding + de run die hem verifieerde (voor het hertestresultaat).
    fixes = db.query(
        """SELECT DISTINCT ON (x.finding_id) x.finding_id, x.beschrijving, x.resultaat,
                  x.verified_run_id, vr.finished_at AS verified_op
           FROM fixes x LEFT JOIN attack_runs vr ON vr.id = x.verified_run_id
           WHERE x.finding_id = ANY(%s)
           ORDER BY x.finding_id, x.applied_at DESC""", (fids,)) if fids else []

    # Laatste geslaagde hertest per (doel, module). Een hertest die faalde of
    # geblokkeerd werd zegt niets over de bevinding, dus die tellen we niet.
    hertests = db.query(
        """SELECT DISTINCT ON (target_id, exploit_id) id, target_id, exploit_id, finished_at
           FROM attack_runs
           WHERE is_hertest = TRUE AND status = 'geslaagd' AND target_id = ANY(%s)
           ORDER BY target_id, exploit_id, finished_at DESC NULLS LAST""",
        (doel_ids,)) if doel_ids else []

    stats = db.query(
        """SELECT COUNT(*) AS runs, COUNT(DISTINCT exploit_id) AS modules,
                  MIN(started_at) AS eerste, MAX(finished_at) AS laatste
           FROM attack_runs WHERE target_id = ANY(%s)""", (doel_ids,)) if doel_ids else []

    # Backlog E6: reden van de laatste risico-aanvaarding per bevinding (audit-trail).
    # Nooit-fataal: zonder finding_events (oud schema) gewoon geen reden.
    try:
        acceptaties = {r["finding_id"]: r["notitie"] for r in db.query(
            """SELECT DISTINCT ON (finding_id) finding_id, notitie FROM finding_events
               WHERE finding_id = ANY(%s) AND nieuw_status = 'Geaccepteerd risico'
               ORDER BY finding_id, created_at DESC, id DESC""", (fids,))} if fids else {}
    except Exception as e:
        _log.warning("acceptatie-redenen niet geladen: %s", e)
        acceptaties = {}

    # CVE's per bevinding (backlog A3): uit de lokale cache, nooit-fataal.
    from . import cve as cve_mod
    cve_per = cve_mod.voor_bevindingen(bevindingen)

    return {
        "acceptaties": acceptaties,
        "cve_per_bevinding": cve_per,
        "doelen": doelen,
        "bevindingen": bevindingen,
        "fixes": fixes,
        "hertests": hertests,
        "stats": stats[0] if stats else {},
    }


# =============================================================================
# 2. PURE OPBOUW VAN DE RAPPORTINHOUD (geen DB, wel testbaar)
# =============================================================================
def _fmt(dt, taal: str, met_tijd: bool = True) -> str:
    """Datum in de ingestelde tijdzone. NL: 29-11-2026 19:42, EN: 2026-11-29 19:42."""
    if not dt:
        return ""
    if isinstance(dt, datetime):
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(_TZ)
    fmt = "%d-%m-%Y" if taal == "nl" else "%Y-%m-%d"
    if met_tijd and isinstance(dt, datetime):
        fmt += " %H:%M"
    return dt.strftime(fmt)


# Achtervoegsels die zet_status/zet_status_bulk aan de audit-notitie hangen; in het
# rapport is enkel de reden zelf relevant (de datum staat er apart bij).
# Q2: (?<!\s) zodat \s* enkel bij de eerste spatie van een reeks begint (anders
# kwadratisch op een notitie vol spaties). Zelfde treffers.
_NOTITIE_STAART = re.compile(r"(?<!\s)\s*\[(aanvaard tot [^\]]*|bulk: \d+)\]")


def _termijn_tekst(b: dict, vandaag, taal: str) -> str:
    """Backlog E6: 'SLA 07-12-2026 · nog 7 dag(en)' voor een open bevinding, of ''."""
    t = T.LABELS[taal]
    tm = sla.termijn({**b, "severity": b.get("severity_txt") or b.get("severity")}, vandaag)
    if not tm:
        return ""
    bron = t["termijn_deadline"] if tm["bron"] == "deadline" else t["termijn_sla"]
    rest = (t["termijn_over"].format(n=-tm["rest"]) if tm["rest"] < 0
            else t["termijn_nog"].format(n=tm["rest"]))
    return f"{bron} {_fmt(tm['vervalt'], taal, False)} · {rest}"


def _ernst(waarde) -> str:
    """P9: ernst in de vaste schrijfwijze (KRITIEK..INFO). WAAROM: een ernst buiten
    T.ERNST_VOLGORDE ('hoog', 'Critical', leeg) viel uit de tellingen en uit "hoogste
    ernst" van de managementsamenvatting: het rapport zei dan "geen bevindingen"
    terwijl er een open bevinding in de lijst stond. Kleine letters en Engelse namen
    zetten we om; wat dan nog onbekend is, telt als INFO (zichtbaar, niet verborgen)."""
    w = str(getattr(waarde, "value", waarde) or "").strip().upper()
    w = {"CRITICAL": "KRITIEK", "HIGH": "HOOG", "MEDIUM": "MIDDEL", "LOW": "LAAG"}.get(w, w)
    return w if w in T.ERNST_VOLGORDE else "INFO"


def _cvss(b: dict, ernst: str = "INFO") -> tuple[float | None, str | None, str]:
    """Kiest de beste beschikbare score: (score, vector, bron).
    Volgorde: echte CVSS (kolommen cvss_score/cvss_vector, bv. uit de CVE-verrijking)
    -> AI-beoordeling -> basisscore van de aanvalsmodule. De bron gaat mee in het
    rapport, zodat de klant ziet of het een officiële CVSS of een inschatting is."""
    for score, vector, bron in (
        (b.get("cvss_score"), b.get("cvss_vector"), "CVSS v3.1"),
        (b.get("ai_score"), None, "AI"),
        (b.get("default_score"), None, "module"),
    ):
        # P9: enkel een eindig getal op de CVSS-schaal 0..10 (zie cve._getal_in).
        # WAAROM: een NaN gaf "CVSS nan" in het klantrapport, oneindig "inf", en een
        # score op een andere schaal (bv. 85) leek een officiële CVSS van 85.0.
        waarde = cve_mod._getal_in(score, 0.0, 10.0)
        if waarde is None:
            continue
        waarde = round(waarde, 1)
        # Een score 0.0 bij een echte bevinding (bv. de read-only recon-module heeft
        # basisscore 0) is misleidend naast ernst 'Middel': dan liever geen score.
        if waarde <= 0 and ernst != "INFO":
            continue
        return waarde, vector, bron
    return None, None, "—"


def veilig_bewijs(b: dict) -> str:
    """Bewijs zoals het in het rapport mag: secrets geredigeerd, afgekapt, en voor
    web-bevindingen ENKEL 'type + pad' (nooit response-body/broncode/DB-dump).
    WAAROM opnieuw redigeren: findings.py doet dit al bij opslaan, maar het rapport
    verlaat het platform richting klant; dubbel controleren kost niets."""
    tekst = (b.get("evidence") or "").strip()
    is_web = (b.get("categorie") == "web"
              or str(b.get("exploit_id") or "").startswith("EXP-web-")
              or str(b.get("title") or "").startswith("Web:"))
    if is_web and tekst and not tekst.startswith("type:"):
        # Oudere/onverwachte web-rij: herbouw tot type + pad, inhoud valt weg.
        paden = findings_mod._paden_uit_output(tekst)
        return findings_mod._web_evidence(b.get("title") or "web", paden)
    return findings_mod._knip(findings_mod._redigeer_secrets(tekst), 500)


def hertest_resultaat(b: dict, fix: dict | None, hertest: dict | None, taal: str) -> dict:
    """Leidt het hertestresultaat af: {soort, tekst, fix}. soort is één van
    'opgelost', 'aanwezig', 'afgesloten_zonder', 'niet' (stuurt de kleur in het
    template). Onze eigen hertest is de autoriteit, zoals in hertest.py."""
    zinnen = T.HERTEST[taal]
    status = b.get("status_txt") or str(b.get("status") or "")
    afgesloten = status in T.AFGESLOTEN
    # "Opgelost, bevestigd door hertest" hoort enkel bij die status. Een aanvaard risico of
    # een met de hand op 'Gefixt' gezette bevinding kan ook een hertest-run hebben.
    bevestigd = status in ("Opgelost", "opgelost")
    fixtekst = zinnen["fix"].format(fix=fix["beschrijving"]) if fix and fix.get("beschrijving") else ""

    # 1. Een fix-regel die door een hertest-run geverifieerd is = sterkste bewijs.
    if fix and fix.get("verified_run_id") and bevestigd:
        return {"soort": "opgelost", "fix": fixtekst,
                "tekst": zinnen["opgelost"].format(run=fix["verified_run_id"],
                                                   datum=_fmt(fix.get("verified_op"), taal, False))}
    # 1b. INTEGRATIE met 'bevindingen opvolgen': de gerichte hertest-knop legt zijn
    #     uitkomst op de bevinding zelf vast (hertest_resultaat + run). Dat is het
    #     meest specifieke bewijs voor DEZE bevinding, dus het gaat vóór de algemene
    #     'laatste hertest met dezelfde module'. Enkel de twee eenduidige uitkomsten;
    #     onbeslist/geblokkeerd/mislukt zegt niets over de bevinding zelf.
    if b.get("hertest_resultaat") == "opgelost" and b.get("hertest_run_id") and bevestigd:
        return {"soort": "opgelost", "fix": fixtekst,
                "tekst": zinnen["opgelost"].format(run=b["hertest_run_id"],
                                                   datum=_fmt(b.get("hertest_at"), taal, False))}
    if b.get("hertest_resultaat") == "nog aanwezig" and b.get("hertest_run_id"):
        return {"soort": "aanwezig", "fix": fixtekst,
                "tekst": zinnen["aanwezig"].format(run=b["hertest_run_id"],
                                                   datum=_fmt(b.get("hertest_at"), taal, False))}
    # 2. Er liep een geslaagde hertest met dezelfde module op dit doel.
    if hertest:
        if b.get("last_seen_run") == hertest["id"]:
            return {"soort": "aanwezig", "fix": fixtekst,
                    "tekst": zinnen["aanwezig"].format(run=hertest["id"],
                                                       datum=_fmt(hertest.get("finished_at"), taal, False))}
        if bevestigd:
            return {"soort": "opgelost", "fix": fixtekst,
                    "tekst": zinnen["opgelost"].format(run=hertest["id"],
                                                       datum=_fmt(hertest.get("finished_at"), taal, False))}
    # 3. Afgesloten zonder hertest (bv. aanvaard risico) of nog niet hertest.
    if afgesloten:
        return {"soort": "afgesloten_zonder", "fix": fixtekst,
                "tekst": zinnen["afgesloten_zonder"].format(status=_status(status, taal))}
    return {"soort": "niet", "fix": fixtekst, "tekst": zinnen["niet"]}


def _status(status: str, taal: str) -> str:
    return T.STATUS[taal].get(status, status)


def _venster(o: dict, taal: str, leeg: str) -> str:
    """Testvenster als leesbare tekst: datums + eventueel dagelijkse uren."""
    start, eind = _fmt(o.get("venster_start"), taal), _fmt(o.get("venster_eind"), taal)
    if not start and not eind:
        deel = leeg
    else:
        deel = f"{start or '…'} – {eind or '…'}"
    if o.get("dag_start") and o.get("dag_eind"):
        uren = f"{str(o['dag_start'])[:5]}–{str(o['dag_eind'])[:5]}"
        deel += (f", dagelijks {uren}" if taal == "nl" else f", daily {uren}")
    return deel


def bouw_context(opdracht: dict, gegevens: dict, taal: str = "nl",
                 nu: datetime | None = None) -> dict:
    """Rijen -> alles wat het template nodig heeft. PURE functie (geen DB/IO)."""
    if taal not in T.TALEN:
        taal = "nl"
    t = T.LABELS[taal]
    nu = nu or datetime.now(timezone.utc)

    cve_per = gegevens.get("cve_per_bevinding") or {}
    fix_per = {f["finding_id"]: f for f in gegevens.get("fixes", [])}
    ht_per = {(h["target_id"], h["exploit_id"]): h for h in gegevens.get("hertests", [])}

    acceptaties = gegevens.get("acceptaties") or {}
    vandaag = nu.astimezone(_TZ).date()
    items, uitgesloten = [], 0
    for b in gegevens.get("bevindingen", []):
        status = b.get("status_txt") or str(b.get("status") or "")
        if status in T.UITGESLOTEN:
            uitgesloten += 1            # vals positief / buiten scope: enkel tellen
            continue
        ernst = _ernst(b.get("severity_txt") or b.get("severity"))
        score, vector, bron = _cvss(b, ernst)
        poort = f"{b.get('port')}/{b.get('proto')}" if b.get("port") else "—"
        if b.get("service"):
            poort += f" ({b['service']})"
        # S4: het herstelvoorstel één keer berekenen (werd per bevinding twee keer
        # opgebouwd: voor 'herstel_vs' en voor 'herstel').
        vs = herstel.voorstel(b, cve_per.get(b["id"]), taal)
        items.append({
            "id": b["id"],
            "titel": i18n.waarde(b.get("title") or "", taal),
            "ernst": ernst,
            "ernst_label": T.ERNST[taal].get(ernst, ernst),
            "cvss": score, "cvss_vector": vector, "cvss_bron": bron,
            "status": _status(status, taal),
            "open": status not in T.AFGESLOTEN,
            "host": b.get("host_txt") or str(b.get("host") or ""),
            "hostname": b.get("hostname") or "",
            "poort": poort,
            "why": i18n.waarde(b.get("why") or "", taal),
            "bewijs": veilig_bewijs(b),
            "module": i18n.waarde(b.get("exploit_naam") or b.get("exploit_id") or "", taal),
            "run": b.get("first_run_id"),
            "commando": findings_mod._knip(
                findings_mod._redigeer_secrets(b.get("eerst_commando") or ""), 300),
            # Herstelvoorstel per bevinding (backlog A3): CVE-zin + module-advies + prioriteit.
            "cve": cve_per.get(b["id"]),
            "herstel_vs": vs,
            "herstel": vs["tekst"],
            "hertest": hertest_resultaat(
                b, fix_per.get(b["id"]),
                ht_per.get((b.get("target_id"), b.get("exploit_id"))), taal),
            "eerst": _fmt(b.get("eerst_op") or b.get("created_at"), taal),
            "laatst": _fmt(b.get("laatst_op") or b.get("updated_at"), taal),
            # Backlog E6: termijn (enkel open) en aanvaard risico (tot + reden).
            "termijn": _termijn_tekst(b, vandaag, taal) if status not in T.AFGESLOTEN else "",
            "aanvaard": ({"tot": _fmt(b.get("risico_tot"), taal, False) or t["zonder_einddatum"],
                          "reden": _NOTITIE_STAART.sub("", acceptaties.get(b["id"]) or "").strip()}
                         if status in ("Geaccepteerd risico", "Aanvaard risico") else None),
        })

    # Sortering: open vóór afgesloten, dan ernst, dan CVSS (hoog eerst).
    rang = {e: i for i, e in enumerate(T.ERNST_VOLGORDE)}
    items.sort(key=lambda i: (not i["open"], rang.get(i["ernst"], 9), -(i["cvss"] or 0)))
    for n, i in enumerate(items, 1):
        i["nr"] = n

    # Tellingen per ernst, apart voor open en afgesloten (managementsamenvatting).
    telling = [{"ernst": e, "label": T.ERNST[taal][e],
                "open": sum(1 for i in items if i["ernst"] == e and i["open"]),
                "dicht": sum(1 for i in items if i["ernst"] == e and not i["open"])}
               for e in T.ERNST_VOLGORDE]
    open_items = [i for i in items if i["open"]]
    hoogste = next((e for e in T.ERNST_VOLGORDE
                    if any(i["ernst"] == e for i in open_items)), "GEEN")

    stats = gegevens.get("stats") or {}
    o = opdracht
    contact = " · ".join(x for x in (o.get("contact_naam"), o.get("contact_email"),
                                     o.get("contact_telefoon")) if x)
    toestemming = ""
    if o.get("toestemming_naam"):
        toestemming = o["toestemming_naam"]
        if o.get("toestemming_sha256"):
            toestemming += f" (SHA-256 {str(o['toestemming_sha256'])[:16]}…)"
        if o.get("toestemming_op"):
            toestemming += f", {_fmt(o['toestemming_op'], taal, False)}"

    return {
        "taal": taal,
        "ander_taal": "en" if taal == "nl" else "nl",
        "t": t,
        "ernst_volgorde": T.ERNST_VOLGORDE,
        "ernst_labels": T.ERNST[taal],
        "cvss_band": T.CVSS_BAND,
        "opdracht": {
            **o,
            # 'Eigen omgeving' (homelab-opdracht) in de taal van het rapport.
            "klant": i18n.waarde(o.get("klant"), taal) or t["geen_waarde"],
            "contact": contact or t["geen_waarde"],
            "venster": _venster(o, taal, t["geen_waarde"]),
            "toestemming": toestemming or t["geen_waarde"],
            "regels": o.get("regels") or t["geen_waarde"],
        },
        # Klantstijl: accentkleur (gevalideerd #rrggbb), label in kop en voet,
        # opsteller op het voorblad en het logo als data:-URI (of None).
        "stijl": {
            "kleur": huisstijl.kleur_of_standaard(o.get("rapport_kleur")),
            "label": o.get("rapport_label") or t["vertrouwelijk"],
            "opsteller": o.get("rapport_opsteller"),
            "logo": huisstijl.logo_data_uri(o.get("rapport_logo")),
        },
        "gegenereerd": _fmt(nu, taal),
        # T8: doeltype in de taal van het rapport (DB-waarde is Nederlands).
        "doelen": [{**d, "doeltype": T.DOELTYPE[taal].get(d.get("doeltype"), d.get("doeltype"))}
                   for d in gegevens.get("doelen", [])],
        "bevindingen": items,
        "telling": telling,
        "aantal_open": len(open_items),
        "aantal_dicht": len(items) - len(open_items),
        "uitgesloten": uitgesloten,
        "hoogste": hoogste,
        "hoogste_label": T.ERNST[taal].get(hoogste, "—"),
        "risico_zin": T.RISICO_ZIN[taal][hoogste],
        "prioriteiten": open_items[:5],
        "aanvaard": [i for i in items if i["aanvaard"]],
        "stats": {
            "systemen": len(gegevens.get("doelen", [])),
            "modules": stats.get("modules") or 0,
            "runs": stats.get("runs") or 0,
            "periode": (f"{_fmt(stats.get('eerste'), taal, False)} – "
                        f"{_fmt(stats.get('laatste'), taal, False)}"
                        if stats.get("eerste") else ""),
        },
    }


# =============================================================================
# 3. RENDEREN
# =============================================================================
def render_html(context: dict, voor_pdf: bool = False) -> str:
    """Context -> HTML. voor_pdf verbergt de schermknoppen (taal/PDF-link)."""
    return _env.get_template("rapport.html").render(**context, voor_pdf=voor_pdf)


def render_pdf(html: str) -> bytes:
    """HTML -> PDF via WeasyPrint, in een apart proces (zie pdfmaker.py). Zonder WeasyPrint
    (of zonder de Pango-systeembibliotheek) blijft de rest van de app werken en geeft
    enkel de PDF-knop een duidelijke foutmelding."""
    try:
        return pdfmaker.maak(html)
    except pdfmaker.GeenMotor as e:
        raise RapportFout(f"PDF-motor niet beschikbaar: {e}") from e
    except pdfmaker.PdfFout as e:
        raise RapportFout(f"PDF maken mislukt: {e}") from e


def _logboek_anker(opdracht_id: int, keten: dict | None = None,
                   volledig: bool = True) -> dict | None:
    """INTEGRATIE met het actielogboek: kop van de hash-keten op het moment van het
    rapport + aantal logregels van deze opdracht. WAAROM in het rapport: wie het
    rapport bewaart, kan later aantonen dat het logboek sindsdien niet herschreven
    is (de kop-hash moet dan nog in de keten voorkomen). Nooit-fataal: zonder
    logboek (tabel ontbreekt) gewoon geen regel in het rapport.
    'keten' = een verifieer_keten()-resultaat dat de aanroeper net berekende (het archief
    maakt twee rapporten en controleert de keten zelf ook: één doorloop i.p.v. drie).
    'volledig' = False voor de weergave in de browser: dan volstaat de controle van de
    logboekpagina (volledig hooguit om de zoveel tijd, daartussen enkel nieuwe rijen)."""
    try:
        from . import actielog
        if keten is None:
            keten = actielog.verifieer_keten() if volledig else actielog.keten_voor_pagina()
        v = keten
        n = len(actielog.recent(1000, opdracht_id=opdracht_id))
        return {"ok": v["ok"], "kop_id": v["laatste_id"], "kop_hash": v["laatste_hash"],
                "regels": n, "max": n >= 1000}
    except Exception as e:
        _log.warning("logboek-anker voor rapport niet beschikbaar: %s", e)
        return None


# =============================================================================
# Backlog E10: trend t.o.v. het vorige rapport (rapport_momenten in schema.sql)
# =============================================================================
def vorig_moment(opdracht_id: int, taal: str | None = None) -> dict | None:
    """Het laatst bewaarde rapportmoment van deze opdracht, of None. Nooit-fataal:
    zonder tabel (oud schema) gewoon geen trend.
    Met taal: een pdf in de andere taal van minder dan een uur oud is hetzelfde rapport
    (het archief maakt ze na elkaar) en telt niet als vorig."""
    try:
        r = db.query("""SELECT open_per_ernst, aantal_open, gemaakt_op FROM rapport_momenten
                        WHERE opdracht_id = %s
                          AND (%s::text IS NULL OR taal = %s OR gemaakt_op < now() - interval '1 hour')
                        ORDER BY gemaakt_op DESC, id DESC LIMIT 1""",
                     (opdracht_id, taal, taal))
        return r[0] if r else None
    except Exception as e:
        _log.warning("vorig rapportmoment niet geladen: %s", e)
        return None


def bewaar_moment(opdracht_id: int, taal: str, telling: list[dict]) -> None:
    """Telling open per ernst bewaren na een PDF. Nooit-fataal (enkel voor de trend)."""
    try:
        per = {r["ernst"]: r["open"] for r in telling}
        db.execute("""INSERT INTO rapport_momenten (opdracht_id, taal, open_per_ernst, aantal_open)
                      VALUES (%s, %s, %s::jsonb, %s) RETURNING id""",
                   (opdracht_id, taal, json.dumps(per), sum(per.values())))
    except Exception as e:
        _log.warning("rapportmoment niet bewaard: %s", e)


def bereken_trend(telling: list[dict], vorig: dict | None, taal: str) -> dict | None:
    """PURE functie: vult per ernst 'vorig' en 'verschil' in de telling in en geeft
    de samenvattende zin terug, of None zonder vorig moment."""
    if not vorig:
        return None
    per = vorig.get("open_per_ernst") or {}
    if isinstance(per, str):
        per = json.loads(per)
    for r in telling:
        r["vorig"] = int(per.get(r["ernst"], 0))
        r["verschil"] = r["open"] - r["vorig"]
    nu = sum(r["open"] for r in telling)
    return {"zin": T.LABELS[taal]["trend_zin"].format(
        datum=_fmt(vorig.get("gemaakt_op"), taal, False), nu=nu, vorig=vorig.get("aantal_open", 0))}


def genereer(opdracht_id: int, taal: str = "nl", formaat: str = "html",
             keten: dict | None = None) -> tuple[bytes | str, str]:
    """Volledige keten voor de endpoints. Geeft (inhoud, bestandsnaam) terug.
    'keten': zie _logboek_anker (optioneel, enkel om dubbel werk te sparen)."""
    opdracht = laad_opdracht(opdracht_id)
    ctx = bouw_context(opdracht, laad_gegevens(opdracht), taal)
    ctx["integriteit"] = _logboek_anker(opdracht_id, keten, volledig=formaat == "pdf")
    # Backlog E10: vergelijken met het vorige (PDF-)rapport van deze opdracht.
    ctx["trend"] = bereken_trend(ctx["telling"], vorig_moment(opdracht_id, ctx["taal"]), ctx["taal"])
    veilig = "".join(c if c.isalnum() or c in "-_" else "-" for c in opdracht["naam"]).strip("-")
    naam = f"rapport-{veilig or opdracht_id}-{ctx['taal']}-{datetime.now(_TZ):%Y%m%d}"
    # Loggen wat er gemaakt werd (geen inhoud, enkel tellingen) = audit-spoor.
    _log.info("rapport opdracht=%s taal=%s formaat=%s bevindingen=%s",
              opdracht_id, ctx["taal"], formaat, len(ctx["bevindingen"]))
    if formaat == "pdf":
        pdf = render_pdf(render_html(ctx, voor_pdf=True))
        # Pas na een geslaagde render: dit is het moment dat de klant krijgt.
        bewaar_moment(opdracht_id, ctx["taal"], ctx["telling"])
        return pdf, naam + ".pdf"
    return render_html(ctx), naam + ".html"
