# =============================================================================
# tests/test_termijnen_tijdgrenzen.py  -  Termijnen rond zomertijd en jaargrens (M6)
# =============================================================================
# WAT:   (1) SLA-termijn: een bevinding van net na middernacht Brusselse tijd (maar
#            nog de vorige dag in UTC) telt vanaf de Brusselse dag, ook in de nacht
#            van de zomertijd en op oudejaarsavond; 'over'/'bijna'/'ok' over de
#            jaargrens;
#        (2) aanvaard risico: maximum over de jaargrens en in een schrikkeljaar;
#        (3) weekoverzicht: maandag 08:00 Brusselse tijd in winter- en zomertijd,
#            weekgrenzen als lokale middernacht (23 en 25 uur in de omschakelweek),
#            en de week van 1 januari.
# WAAROM: de box draait in UTC, de beheerder leest in Brusselse tijd. Een termijn die een
#        dag verschuift, maakt een bevinding te vroeg of te laat "over termijn".
# =============================================================================
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from backend import findings, sla, weekoverzicht
from backend.config import config

BE = ZoneInfo("Europe/Brussels")
BELEID = {"KRITIEK": 7, "HOOG": 30}


def _utc(*a):
    return datetime(*a, tzinfo=timezone.utc)


@pytest.mark.parametrize("created, vervalt", [
    (_utc(2026, 12, 31, 23, 30), date(2027, 1, 8)),    # 1-1 00:30 Brussel (+1)
    (_utc(2026, 12, 31, 22, 30), date(2027, 1, 7)),    # 31-12 23:30 Brussel
    (_utc(2026, 3, 28, 23, 30), date(2026, 4, 5)),     # 29-3 00:30 Brussel, nacht van de zomertijd
    (_utc(2026, 3, 29, 22, 30), date(2026, 4, 6)),     # 30-3 00:30 Brussel (+2)
    (_utc(2026, 10, 24, 22, 30), date(2026, 11, 1)),   # 25-10 00:30 Brussel (+2), wintertijd die nacht
    (datetime(2026, 12, 31, 23, 30), date(2027, 1, 7)),  # naïef = al lokale tijd
])
def test_sla_telt_vanaf_de_brusselse_dag(created, vervalt):
    t = sla.termijn({"severity": "KRITIEK", "created_at": created}, date(2027, 1, 1), BELEID)
    assert t["vervalt"] == vervalt and t["bron"] == "sla"


@pytest.mark.parametrize("vandaag, rest, staat", [
    (date(2026, 12, 25), 14, "ok"), (date(2027, 1, 5), 3, "bijna"),
    (date(2027, 1, 8), 0, "bijna"), (date(2027, 1, 9), -1, "over")])
def test_staat_over_de_jaargrens(vandaag, rest, staat):
    t = sla.termijn({"severity": "KRITIEK", "deadline": date(2027, 1, 8)}, vandaag, BELEID)
    assert (t["rest"], t["staat"]) == (rest, staat)
    # Een deadline als tijdstip (UTC) telt als Brusselse dag.
    t2 = sla.termijn({"deadline": _utc(2027, 1, 7, 23, 30)}, vandaag, BELEID)
    assert t2["vervalt"] == date(2027, 1, 8)


def test_risico_maximum_over_jaargrens_en_schrikkeljaar(monkeypatch):
    monkeypatch.setattr(config, "RISICO_MAX_DAGEN", 365)
    p = findings._parse_risico_tot
    assert p("", date(2026, 12, 31)) == (date(2027, 12, 31), None)
    assert p("2027-12-31", date(2026, 12, 31)) == (date(2027, 12, 31), None)
    assert "hooguit 365 dagen" in p("2028-01-01", date(2026, 12, 31))[1]
    # 2028 is een schrikkeljaar: 29-02 is geldig, 365 dagen na 01-03-2027 is 29-02-2028.
    assert p("", date(2027, 3, 1)) == (date(2028, 2, 29), None)
    assert p("2028-02-29", date(2027, 6, 1)) == (date(2028, 2, 29), None)
    assert "ongeldige" in p("2027-02-29", date(2026, 12, 31))[1]
    assert "toekomst" in p("2026-12-31", date(2026, 12, 31))[1]


@pytest.mark.parametrize("utc, verwacht", [
    (_utc(2026, 11, 30, 6, 59), False), (_utc(2026, 11, 30, 7, 0), True),    # winter: +1
    (_utc(2026, 3, 30, 5, 59), False), (_utc(2026, 3, 30, 6, 0), True),      # zomer: +2
    (_utc(2026, 3, 29, 23, 0), False),                                       # = maandag 01:00 Brussel
    (_utc(2026, 11, 29, 23, 30), False),                                     # = maandag 00:30 Brussel
])
def test_weekoverzicht_maandag_acht_uur_brusselse_tijd(monkeypatch, utc, verwacht):
    monkeypatch.setattr(config, "WEEKOVERZICHT_DAG", 0)
    monkeypatch.setattr(config, "WEEKOVERZICHT_UUR", 8)
    assert weekoverzicht.is_tijd(utc) is verwacht


def test_weekgrenzen_zijn_lokale_middernacht():
    # Week met de omschakeling naar zomertijd (zondag 29-03-2026): 167 uur lang.
    # (Echte duur = in UTC rekenen; Python trekt twee tijden in dezelfde zone als
    # wandklok af. De DB krijgt de tijden met hun offset, dus rekent wel echt.)
    def utc(d):
        return weekoverzicht._grens(d).astimezone(timezone.utc)
    van, tot = weekoverzicht._grens(date(2026, 3, 23)), weekoverzicht._grens(date(2026, 3, 30))
    assert utc(date(2026, 3, 30)) - utc(date(2026, 3, 23)) == timedelta(hours=167)
    assert van.astimezone(timezone.utc).hour == 23 and tot.astimezone(timezone.utc).hour == 22
    # Naar wintertijd (25-10-2026): 169 uur.
    assert utc(date(2026, 10, 26)) - utc(date(2026, 10, 19)) == timedelta(hours=169)
    # De week van 1 januari 2027 (vrijdag) begint op maandag 28-12-2026.
    assert weekoverzicht.week_start(date(2027, 1, 1)) == date(2026, 12, 28)
    assert weekoverzicht.week_start(date(2027, 1, 4)) == date(2027, 1, 4)
