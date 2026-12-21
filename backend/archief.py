# =============================================================================
# backend/archief.py  -  Opdracht-archief: alles van één opdracht in één zip
# =============================================================================
# WAT:   Bouwt een zip per opdracht met: rapport (NL + EN, HTML en waar mogelijk
#        PDF), de bevindingen met hun volledige opvolg-historiek, de runs, de
#        opdracht-audit, het actielogboek van deze opdracht (met hashes), het
#        toestemmingsdocument en een MANIFEST met de SHA-256 van elk bestand.
# WAAROM: bij een echte klantopdracht moet je na afloop één dossier kunnen
#        overhandigen/bewaren dat op zichzelf bewijst wat er afgesproken was, wat
#        er gedaan is en wat er gevonden is. Het manifest + de kop-hash van het
#        actielogboek maken latere wijzigingen aantoonbaar.
# VEILIG: puur LEZEN uit de database. Geen ruwe aanval-output (kan gevoelige
#        data bevatten) en geen serverpaden in de zip; commando's gaan door de
#        secret-redactie. Het downloaden zelf wordt in het actielogboek gezet.
# =============================================================================
from __future__ import annotations

import hashlib
import io
import re
import zipfile
from datetime import datetime, timezone

from . import db, jsonveilig
from .config import config
from . import findings as findings_mod
from .logging_setup import log

_log = log("archief")


def _json(data) -> bytes:
    # Q1: altijd geldige JSON (geen NaN/Infinity), zie jsonveilig.
    return jsonveilig.dumps(data, indent=2).encode("utf-8")


def _actielog_regels(opdracht_id: int) -> list[dict]:
    """Alle actielog-regels van deze opdracht (zelfde filter als /logboek?opdracht=),
    oudste eerst. Apart van actielog.recent(): dat is begrensd voor de UI."""
    return db.query(
        """SELECT * FROM action_log
           WHERE run_id IN (SELECT id FROM attack_runs WHERE engagement_id = %s)
              OR target_id IN (SELECT id FROM targets WHERE engagement_id = %s)
           ORDER BY id""",
        (opdracht_id, opdracht_id),
    )


# O6: kolommen met een pad op de box. Nooit in het archief.
_SERVERPADEN = ("toestemming_bestand", "rapport_logo")


def _fout(wat: str, e: Exception) -> str:
    """Regel voor FOUTEN.txt. O6: enkel het soort fout, niet de tekst: die kan een
    serverpad, een DB-melding of een stuk configuratie bevatten, en het archief gaat
    naar de klant. De volledige fout staat in de containerlog."""
    _log.warning("archief: %s mislukt: %s", wat, e)
    from . import rapport
    if isinstance(e, rapport.RapportFout):
        # Onze eigen, leesbare melding ("PDF-motor niet beschikbaar"), zonder wat er
        # na de eerste ':' komt (daar staat de ruwe fout van de bibliotheek).
        return f"{wat}: {str(e).split(':')[0][:120]}"
    return f"{wat}: niet gelukt ({type(e).__name__}, details in de log van de orchestrator)"


def _tweetalig(regels: list[str]) -> bytes:
    """Tekstbestand voor de klant in beide rapporttalen: eerst Nederlands, dan Engels.
    WAAROM (tweetaligheid 16-12): het archief bevat het rapport in NL én EN; de uitleg
    erbij hoort niet enkel Nederlands te zijn. Vertaald via de sjablonen in web/locales."""
    from . import i18n
    nl = "\n".join(r.rstrip("\n") for r in regels)
    en = "\n".join(str(i18n.reden(r, "en")).rstrip("\n") for r in regels)
    tekst = nl if en == nl else f"{nl}\n\n--- English ---\n{en}"
    return (tekst + "\n").encode("utf-8")


def bouw(opdracht_id: int) -> tuple[bytes, str]:
    """Geeft (zip-bytes, bestandsnaam). Werpt rapport.RapportFout bij een onbekende
    opdracht. Onderdelen die niet lukken (bv. geen PDF-motor) komen als korte
    uitleg in FOUTEN.txt i.p.v. het hele archief te laten mislukken."""
    from . import rapport, actielog

    opdracht = rapport.laad_opdracht(opdracht_id)           # werpt bij onbekend id
    eng = db.query("SELECT * FROM engagements WHERE id = %s", (opdracht_id,))
    eng = eng[0] if eng else {}
    bestanden: dict[str, bytes] = {}
    fouten: list[str] = []

    # 4 (vooraf). Gegevens één keer laden: ook nodig om te beslissen over de PDF's.
    gegevens = rapport.laad_gegevens(opdracht)
    n_bev = len(gegevens["bevindingen"])
    # U10: bij een grote opdracht geen PDF's in het archief (zie ARCHIEF_PDF_MAX_BEVINDINGEN).
    pdf_mag = n_bev <= config.ARCHIEF_PDF_MAX_BEVINDINGEN
    if not pdf_mag:
        fouten.append(f"rapport (pdf): niet in dit archief, de opdracht heeft {n_bev} bevindingen "
                      f"(grens {config.ARCHIEF_PDF_MAX_BEVINDINGEN}). De HTML-rapporten zitten er wel "
                      "in; maak de PDF apart via Rapport.")

    # De hele hash-keten één keer controleren en die uitkomst overal gebruiken (rapport-
    # anker NL, EN en logboek/keten.json). WAAROM: elke controle loopt ALLE logregels af;
    # drie keer na elkaar maakte een groot archief merkbaar trager, zonder meerwaarde.
    try:
        keten = actielog.verifieer_keten()
    except Exception as e:
        keten = None
        fouten.append(_fout("actielogboek (keten)", e))

    # 1. Rapporten. HTML altijd; PDF enkel als WeasyPrint er is en de opdracht niet te groot is.
    for taal in ("nl", "en"):
        try:
            html, _ = rapport.genereer(opdracht_id, taal, "html", keten=keten)
            bestanden[f"rapport/rapport-{taal}.html"] = html.encode("utf-8")
        except Exception as e:
            fouten.append(_fout(f"rapport {taal} (html)", e))
        if not pdf_mag:
            continue
        try:
            pdf, _ = rapport.genereer(opdracht_id, taal, "pdf", keten=keten)
            bestanden[f"rapport/rapport-{taal}.pdf"] = pdf
        except Exception as e:
            fouten.append(_fout(f"rapport {taal} (pdf)", e))

    # 2. Opdracht (zonder serverpad van het toestemmingsbestand) + audit-trail.
    # O6: ook rapport_logo is een serverpad (sinds A1/#50); het archief gaat naar de
    # klant, dus geen enkel pad van de box erin. Zelfde lijst als de JSON-API.
    bestanden["opdracht/opdracht.json"] = _json(
        {k: v for k, v in eng.items() if k not in _SERVERPADEN})
    bestanden["opdracht/opdracht-historiek.json"] = _json(db.query(
        "SELECT * FROM engagement_events WHERE engagement_id = %s ORDER BY created_at",
        (opdracht_id,)))

    # 3. Toestemmingsdocument zelf (als het er is), onder zijn oorspronkelijke naam.
    # S7: verdwenen, onleesbaar of intussen weggehaald (tussen controle en lezen) =
    # geen crash. De zip komt er, met een duidelijke vermelding in FOUTEN.txt én een
    # ONTBREEKT.txt op de plek van het document, met de naam en de SHA-256 die bij de
    # upload vastgelegd werden (zo kan de klant zijn eigen exemplaar ernaast leggen).
    # I7: ook oude rijen (van vóór de opschoning bij upload) door dezelfde filter,
    # zodat geen zip-item ooit '..' of een backslash-pad bevat.
    from .engagements import veilige_bestandsnaam
    pad = eng.get("toestemming_bestand")
    if pad:
        naam = veilige_bestandsnaam(eng.get("toestemming_naam"))
        try:
            with open(pad, "rb") as fh:
                bestanden[f"opdracht/toestemming/{naam}"] = fh.read()
        except OSError as e:
            reden = ("staat in de DB maar niet meer op schijf"
                     if isinstance(e, (FileNotFoundError, IsADirectoryError, NotADirectoryError))
                     else f"kon niet gelezen worden ({type(e).__name__})")
            _log.warning("archief opdracht=%s: toestemmingsdocument %s: %s", opdracht_id, reden, e)
            fouten.append(f"toestemmingsdocument {reden}")
            sha = str(eng.get("toestemming_sha256") or "").strip()
            sha_txt = sha if re.fullmatch(r'[0-9a-f]{64}', sha) else 'onbekend'
            bestanden["opdracht/toestemming/ONTBREEKT.txt"] = _tweetalig([
                "Het toestemmingsdocument van deze opdracht zat niet in dit archief: "
                f"het {reden}.\n"
                f"Oorspronkelijke naam: {naam}\n"
                f"SHA-256 bij upload: {sha_txt}\n"
                "Leg het exemplaar van de klant ernaast en controleer de SHA-256.\n"])

    # 4. Doelen, bevindingen (+ opvolg-historiek) en runs van deze opdracht.
    bestanden["data/doelen.json"] = _json(gegevens["doelen"])
    fids = [b["id"] for b in gegevens["bevindingen"]]
    bestanden["data/bevindingen.json"] = _json(gegevens["bevindingen"])
    bestanden["data/bevinding-historiek.json"] = _json(db.query(
        "SELECT * FROM finding_events WHERE finding_id = ANY(%s) ORDER BY created_at",
        (fids,)) if fids else [])
    runs = db.query(
        """SELECT r.id, r.target_id, host(t.ip) AS ip, r.exploit_id, r.status, r.is_hertest,
                  r.started_at, r.finished_at, r.command, r.snapshot_id, r.afbreek_reden
           FROM attack_runs r LEFT JOIN targets t ON t.id = r.target_id
           WHERE r.engagement_id = %s ORDER BY r.id""", (opdracht_id,))
    for r in runs:  # commando's kunnen credentials bevatten (brute-checks)
        r["command"] = findings_mod._redigeer_secrets(r.get("command") or "")
    bestanden["data/runs.json"] = _json(runs)

    # 5. Actielogboek van deze opdracht, één JSON per regel (incl. hashes), plus de
    #    toestand van de hele keten nu (kop-id + kop-hash).
    try:
        regels = _actielog_regels(opdracht_id)
        bestanden["logboek/actielog.jsonl"] = "".join(
            jsonveilig.dumps(dict(r)) + "\n" for r in regels
        ).encode("utf-8")
        bestanden["logboek/keten.json"] = _json(keten if keten is not None else actielog.verifieer_keten())
    except Exception as e:
        fouten.append(_fout("actielogboek", e))

    if fouten:
        bestanden["FOUTEN.txt"] = _tweetalig(fouten)

    # 6. Manifest: SHA-256 per bestand. Wie het archief later controleert, rekent
    #    elke hash na (sha256sum -c MANIFEST.sha256 in de uitgepakte map).
    manifest = "".join(f"{hashlib.sha256(inhoud).hexdigest()}  {naam}\n"
                       for naam, inhoud in sorted(bestanden.items()))
    bestanden["MANIFEST.sha256"] = manifest.encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for naam, inhoud in sorted(bestanden.items()):
            z.writestr(naam, inhoud)
    veilig = "".join(c if c.isalnum() or c in "-_" else "-" for c in opdracht["naam"]).strip("-")
    stempel = datetime.now(timezone.utc).strftime("%Y%m%d")
    data = buf.getvalue()
    _log.info("archief opdracht=%s: %s bestanden, %s bytes, %s fouten",
              opdracht_id, len(bestanden), len(data), len(fouten))
    return data, f"archief-{veilig or opdracht_id}-{stempel}.zip"
