# =============================================================================
# backend/externescores.py  -  Eigen benadering van de "externe" scores (TLS + headers)
# =============================================================================
# WAT:   Twee cijfers per web-run, berekend uit wat de lichte web-check al meet:
#          - tls:     A+ .. F, in de geest van SSL Labs (protocollen, certificaat, HSTS);
#          - headers: score 0-100+ en cijfer A+ .. F, in de geest van Mozilla
#                     Observatory (CSP, HSTS, framing, nosniff, referrer, cookies).
#        Komt in oordeel['scores'] van de run (geen schemawijziging) en dus ook in de
#        wekelijkse lichte webscan per domein.
# WAAROM (Jonas 14-12): de box moet deze scores zelf wekelijks meten zodat ze in de
#        README's bijgehouden kunnen worden. GEEN externe dienst (SSL Labs/Observatory
#        zouden je domeinnamen te zien krijgen): alles lokaal, vanaf de box.
# LET OP: een benadering, geen kopie van hun algoritme. De regels staan hieronder
#        expliciet zodat een verschil met de echte diensten uit te leggen is. Alle
#        redenen/regels zijn VASTE Nederlandse teksten (vertaald via w.<tekst>).
# =============================================================================
from __future__ import annotations

import re

# Observatory-achtige cijfergrenzen (score -> cijfer), hoogste eerst.
_GRENZEN = ((100, "A+"), (90, "A"), (85, "A-"), (80, "B+"), (70, "B"), (65, "B-"),
            (60, "C+"), (50, "C"), (45, "C-"), (40, "D+"), (30, "D"), (25, "D-"))


def _cijfer(score: int) -> str:
    for grens, c in _GRENZEN:
        if score >= grens:
            return c
    return "F"


def _hsts_jaren(hsts: str) -> int | None:
    """max-age in seconden uit een HSTS-header, of None als hij ontbreekt/onleesbaar is."""
    m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts or "", re.I)
    return int(m.group(1)) if m else None


def tls_score(tls: dict | None, hsts: str = "", op_ip: bool = False) -> dict | None:
    """SSL-Labs-achtig cijfer uit webpentest.tls_info(). None = geen HTTPS getest.
    Regels (eerste die past, dan 'plafond'):
      geen TLS-verbinding -> F; certificaat verlopen -> F; niet vertrouwd -> T
      (SSL Labs: 'trust issues'); onderhandelt < TLS 1.2 -> F;
      aanvaardt nog TLS 1.0/1.1 -> plafond B; anders A, en A+ met HSTS >= 6 maanden
      (niet op een IP: browsers negeren HSTS daar)."""
    if tls is None:
        return None
    redenen: list[str] = []
    if tls.get("fout"):
        return {"cijfer": "F", "redenen": ["geen TLS-verbinding"]}
    if (tls.get("dagen_geldig") is not None) and tls["dagen_geldig"] < 0:
        return {"cijfer": "F", "redenen": ["certificaat verlopen"]}
    if tls.get("protocol") in ("SSLv3", "TLSv1", "TLSv1.1"):
        return {"cijfer": "F", "redenen": ["onderhandelt een protocol ouder dan TLS 1.2"]}
    if tls.get("verify_fout"):
        return {"cijfer": "T", "redenen": ["certificaat niet vertrouwd"]}
    cijfer = "A"
    if tls.get("oude_protocollen"):
        cijfer = "B"
        redenen.append("aanvaardt nog TLS 1.0/1.1")
    if tls.get("oude_protocollen_onbekend"):
        redenen.append("TLS 1.0/1.1 niet te testen met de lokale OpenSSL")
    sec = _hsts_jaren(hsts)
    if cijfer == "A" and not op_ip and sec is not None and sec >= 15552000:
        cijfer = "A+"
    elif cijfer == "A" and not op_ip:
        redenen.append("geen HSTS van minstens 6 maanden (anders A+)")
    return {"cijfer": cijfer, "redenen": redenen}


def headers_score(headers: dict, https: bool, op_ip: bool = False,
                  cookies: list[tuple[str, set[str], str]] | None = None) -> dict:
    """Observatory-achtige score: start 100, aftrek/bonus per header. headers = dict met
    kleine-letter-sleutels (zoals Antwoord.headers). cookies = webpentest._cookies()."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    score, regels = 100, []

    def pas(delta: int, tekst: str) -> None:
        # [delta, vaste tekst]: de tekst is een vaste NL-waarde zodat de UI hem via |_w
        # (w.<tekst> in web/locales) in elke taal toont. Geen servergegevens erin.
        nonlocal score
        score += delta
        regels.append([delta, tekst])

    csp = h.get("content-security-policy", "")
    if not csp:
        pas(-25, "geen Content-Security-Policy")
    else:
        bronnen = ""
        for d in csp.split(";"):
            d = d.strip().lower()
            if d.startswith("script-src "):
                bronnen = d
                break
            if d.startswith("default-src ") and not bronnen:
                bronnen = d
        if "'unsafe-inline'" in bronnen or "'unsafe-eval'" in bronnen or " * " in f" {bronnen} ":
            pas(-20, "CSP laat unsafe-inline/unsafe-eval/* toe in script-src")
        elif "default-src 'none'" in csp.lower() or "default-src 'self'" in csp.lower():
            pas(5, "strikte CSP (default-src 'none' of 'self')")
    if https and not op_ip:
        sec = _hsts_jaren(h.get("strict-transport-security", ""))
        if sec is None:
            pas(-20, "geen Strict-Transport-Security")
        elif sec < 15552000:
            pas(-10, "HSTS korter dan 6 maanden")
    elif not https:
        pas(-20, "geen HTTPS")
    if not h.get("x-frame-options") and "frame-ancestors" not in csp.lower():
        pas(-20, "geen X-Frame-Options of frame-ancestors")
    elif "frame-ancestors" in csp.lower():
        pas(5, "framing beperkt via CSP frame-ancestors")
    if h.get("x-content-type-options", "").lower() != "nosniff":
        pas(-5, "geen X-Content-Type-Options: nosniff")
    rp = h.get("referrer-policy", "").lower()
    if rp in ("no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"):
        pas(5, "privé Referrer-Policy")
    elif rp in ("unsafe-url", "no-referrer-when-downgrade"):
        pas(-5, "onveilige Referrer-Policy")
    for _naam, vlaggen, _ in cookies or []:
        if "secure" not in vlaggen and https:
            pas(-20, "cookie zonder Secure")
            break
    return {"score": score, "cijfer": _cijfer(score), "regels": regels}


def bereken(tls: dict | None, headers: dict, https: bool, op_ip: bool,
            cookies: list | None = None) -> dict:
    """Beide scores samen, zoals ze in oordeel['scores'] komen."""
    return {"tls": tls_score(tls if https else None,
                             (headers or {}).get("strict-transport-security", ""), op_ip),
            "headers": headers_score(headers, https, op_ip, cookies)}
