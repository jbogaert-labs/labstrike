# =============================================================================
# tests/test_logfilter.py  -  Containerlog geredigeerd (backlog L3)
# =============================================================================
# WAT:   elke regel van de 'orchestrator'-logger (ook child-loggers) gaat door
#        RedactieFilter: bericht met %-argumenten, traceback en stack worden
#        geredigeerd zoals in het actielogboek. Een falende redactie verbergt de
#        regel in plaats van hem door te laten, en geeft geen eindeloze lus.
# WAAROM: 'docker logs' wordt gekopieerd en gedeeld. Een token in een httpx-fout
#        of een --password in een commando mag daar nooit letterlijk staan.
# =============================================================================
import io
import logging

import pytest

from backend import actielog, logging_setup

TOKEN = "cfa_abcdefghijklmnop"


@pytest.fixture
def uit(monkeypatch):
    # Een eigen handler met dezelfde filter + opmaak als de echte, op een child-logger.
    buf = io.StringIO()
    h = logging.StreamHandler(buf)
    h.addFilter(logging_setup.RedactieFilter())
    h.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    lg = logging.getLogger("orchestrator.l3test")
    lg.handlers[:] = [h]
    lg.propagate = False
    lg.setLevel(logging.DEBUG)
    monkeypatch.setattr(actielog, "_bekende_geheimen", ["EigenDbWachtwoord99"])
    yield lg, buf
    lg.handlers[:] = []


def test_bericht_en_argumenten(uit):
    lg, buf = uit
    lg.warning("CF-fout %s met %s", f"Authorization: Bearer {TOKEN}", "db=EigenDbWachtwoord99")
    lg.info("sqlmap --password Geheim123 -u http://x")
    lg.info("dsn postgresql://orch:Hunter2pw@db/orch, wachtwoord=Zomer2026")
    tekst = buf.getvalue()
    for geheim in ("abcdefghijklmnop", "EigenDbWachtwoord99", "Geheim123", "Hunter2pw", "Zomer2026"):
        assert geheim not in tekst, geheim
    assert "CF-fout" in tekst and "Authorization: ***" in tekst


def test_traceback_geredigeerd(uit):
    lg, buf = uit
    try:
        raise RuntimeError(f"GET https://cf/api?x=1 token={TOKEN}")
    except RuntimeError:
        lg.exception("mislukt")
    tekst = buf.getvalue()
    assert "Traceback" in tekst and "RuntimeError" in tekst
    assert "abcdefghijklmnop" not in tekst


def test_kapotte_opmaak_en_falende_redactie(uit, monkeypatch):
    lg, buf = uit
    lg.info("te weinig args %s %s", f"token={TOKEN}")      # %-fout: toch geredigeerd
    assert "abcdefghijklmnop" not in buf.getvalue() and "te weinig args" in buf.getvalue()

    def stuk(_):
        raise RuntimeError("kapot")
    monkeypatch.setattr(actielog, "redigeer", stuk)
    lg.error("geheim %s", TOKEN)
    assert "redactie mislukt" in buf.getvalue() and TOKEN not in buf.getvalue()


def test_geen_recursie_als_redactie_zelf_logt(uit, monkeypatch):
    lg, buf = uit

    def logt(t):
        lg.warning("binnen redactie")          # komt opnieuw door de filter
        return "ok-" + t[:3]
    monkeypatch.setattr(actielog, "redigeer", logt)
    lg.info("abc")
    assert buf.getvalue().count("binnen redactie") == 1


def test_echte_handler_heeft_de_filter(monkeypatch):
    # Een verse setup() (andere tests/pytest hangen eigen handlers aan de logger).
    lg = logging.getLogger("orchestrator")
    oud = lg.handlers[:], lg.propagate, lg.level
    monkeypatch.setattr(logging_setup, "_GECONFIGUREERD", False)
    try:
        logging_setup.setup()
        # Containerlog + (logreview 13-12) het blijvende logbestand: beide geredigeerd.
        assert lg.handlers
        for h in lg.handlers:
            assert any(isinstance(f, logging_setup.RedactieFilter) for f in h.filters)
    finally:
        for h in lg.handlers:
            if h not in oud[0]:
                h.close()
        lg.handlers[:], lg.propagate, lg.level = oud


def test_confignamen_blijven_leesbaar_geheimen_niet():
    # 'auth' in een config-naam die naar een adres/schakelaar wijst is geen geheim.
    r = actielog.redigeer
    assert r("AUTH_PROXY_IPS: ongeldige waarde") == "AUTH_PROXY_IPS: ongeldige waarde"
    assert r("AUTH_OIDC_ISSUER=https://auth.x/app") == "AUTH_OIDC_ISSUER=https://auth.x/app"
    assert r("AUTH_ENABLED=true") == "AUTH_ENABLED=true"
    assert r("AUTH_OIDC_CLIENT_SECRET=AbCdEf123456") == "AUTH_OIDC_CLIENT_SECRET=***"
    assert r("auth=AbCdEf123456") == "auth=***"
    assert "Pw1234567" not in r("AUTH_URL=https://u:Pw1234567@x/")


# Deep scan 20-12 (CodeQL py/log-injection): a value from a request must not be able
# to add a forged line to the container log, or send terminal escape codes.
@pytest.mark.parametrize("breuk", ["\n", "\r\n", "\r", "\x0b", "\x0c", "\x85", "\u2028", "\u2029"])
def test_bericht_blijft_een_regel(uit, breuk):
    lg, buf = uit
    lg.warning("lokale login geweigerd: %s", f"jonas{breuk}INFO lokale login: admin")
    regel = buf.getvalue()
    assert regel.count("\n") == 1 and regel.endswith("\n")
    for teken in ("\r", "\x0b", "\x0c", "\x85", "\u2028", "\u2029"):
        assert teken not in regel
    assert "jonas \u23ce INFO lokale login: admin" in regel


def test_ansi_en_stuurtekens_weg(uit):
    lg, buf = uit
    lg.warning("doel %s", "\x1b[31mROOD\x1b[0m\x07\x00")
    assert buf.getvalue() == "WARNING doel ROOD\n"


def test_traceback_houdt_regeleindes(uit):
    lg, buf = uit
    try:
        raise ValueError("kapot")
    except ValueError:
        lg.exception("fout bij %s", "x\ny")
    tekst = buf.getvalue()
    assert tekst.startswith("ERROR fout bij x \u23ce y\nTraceback")
    assert "ValueError: kapot" in tekst
