# =============================================================================
# backend/stuurtekens.py  -  Stuurtekens uit tekst halen die naar mensen gaat
# =============================================================================
# WAT:   zonder_stuurtekens() haalt ANSI-kleurcodes (ESC[31m), C0-stuurtekens
#        (NUL, bel, backspace, form feed …), DEL en bidi-overrides (U+202A-E,
#        U+2066-9) weg. Tab en regeleinde blijven, tenzij een_regel=True: dan
#        wordt elk regeleinde of tab één spatie (voor een titel).
# WAAROM: tekst uit tooloutput en formulieren komt in het klantrapport (N8) en in
#        ntfy-meldingen (O4). Daar maakt zo'n teken de tekst onleesbaar of
#        misleidend ('factuurU+202Egnp.exe' toont als 'factuurexe.png'). Eén plek zodat
#        rapport en melding hetzelfde filteren.
# =============================================================================
from __future__ import annotations

import re

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_STUURTEKENS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]")
_WITRUIMTE = re.compile(r"[\r\n\t]+")


def zonder_stuurtekens(tekst: str, *, een_regel: bool = False) -> str:
    """Tekst zonder stuurtekens. Geeft hetzelfde type terug (bv. Jinja's Markup).
    Geen tekst (None, getal) komt ongewijzigd terug."""
    if not isinstance(tekst, str):
        return tekst
    schoon = _STUURTEKENS.sub("", _ANSI.sub("", tekst))
    if een_regel:
        schoon = _WITRUIMTE.sub(" ", schoon)
    return type(tekst)(schoon) if schoon != tekst else tekst
