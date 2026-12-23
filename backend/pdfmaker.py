# =============================================================================
# backend/pdfmaker.py  -  HTML -> PDF in een eigen proces
# =============================================================================
# WAT:   'python -m backend.pdfmaker' leest HTML van stdin en schrijft de PDF naar
#        stdout. maak() start dat proces en geeft de PDF terug.
# WAAROM een apart proces: WeasyPrint rekent bij een groot rapport tientallen seconden
#        en gebruikt daarbij honderden MB. In het webproces hield dat de rest op (één
#        Python-interpreter) en bleef het geheugen daarna bezet. Een proces geeft alles
#        terug zodra het stopt, en is na een tijdslimiet echt te beëindigen.
# VEILIG: het proces krijgt geen geheimen mee (minimale omgeving) en haalt niets op:
#        enkel data:-URI's (het logo) zijn toegelaten.
# =============================================================================
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

GEEN_MOTOR = 3                  # exitcode: WeasyPrint of Pango ontbreekt
MAX_SEC = 14 * 60               # net onder rapportjob.MAX_BEZIG_SEC
_ROOT = Path(__file__).resolve().parent.parent
_OMGEVING = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "XDG_CACHE_HOME", "FONTCONFIG_PATH",
             "FONTCONFIG_FILE", "LD_LIBRARY_PATH", "SYSTEMROOT", "TZ")


class GeenMotor(RuntimeError):
    """WeasyPrint of een van zijn bibliotheken ontbreekt."""


class PdfFout(RuntimeError):
    """Het maken van de PDF mislukte."""


def render(html: str) -> bytes:
    """De eigenlijke omzetting, in dit proces."""
    try:
        from weasyprint import HTML
    except Exception as e:      # ImportError of OSError (ontbrekende libpango)
        raise GeenMotor(str(e)) from e
    # Nooit een netwerk- of bestandsadres, ook niet als er ooit iets ongeëscapet in de
    # HTML komt.
    from weasyprint.urls import URLFetcher
    return HTML(string=html, base_url=str(_ROOT / "web" / "templates"),
                url_fetcher=URLFetcher(allowed_protocols=("data",))).write_pdf()


def maak(html: str, max_sec: float = MAX_SEC) -> bytes:
    """HTML -> PDF in een apart proces. GeenMotor of PdfFout als het niet lukt."""
    try:
        p = subprocess.run([sys.executable, "-m", "backend.pdfmaker"], input=html.encode("utf-8"),
                           capture_output=True, cwd=_ROOT, timeout=max_sec,
                           env={k: os.environ[k] for k in _OMGEVING if k in os.environ})
    except subprocess.TimeoutExpired as e:      # run() heeft het proces al beëindigd
        raise PdfFout(f"pdf maken duurde langer dan {int(max_sec // 60)} min") from e
    laatste = (p.stderr.decode("utf-8", "replace").strip().splitlines() or [""])[-1][:300]
    if p.returncode == GEEN_MOTOR:
        raise GeenMotor(laatste)
    if p.returncode != 0 or not p.stdout.startswith(b"%PDF"):
        # Een negatieve code is een signaal; -9 is meestal de geheugengrens van de container.
        raise PdfFout(laatste or f"het pdf-proces stopte met code {p.returncode}")
    return p.stdout


def main() -> int:
    try:
        pdf = render(sys.stdin.buffer.read().decode("utf-8"))
    except GeenMotor as e:
        print(e, file=sys.stderr)
        return GEEN_MOTOR
    sys.stdout.buffer.write(pdf)
    return 0


if __name__ == "__main__":
    sys.exit(main())
