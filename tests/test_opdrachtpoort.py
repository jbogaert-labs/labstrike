# =============================================================================
# tests/test_opdrachtpoort.py  -  De opdracht-poort (poort 1b) volledig getest (F1)
# =============================================================================
# WAT:   (1) zonder DB: elke weigerreden van waarom_niet() in volgorde, het
#            dagvenster (ook over middernacht, in Brusselse tijd), toestemming,
#            scope-invoer en de activeervoorwaarden;
#        (2) met test-DB: opslaan (validatie, actieve opdracht niet wijzigbaar),
#            activeren (altijd hooguit één actief, events), stoppen, doel koppelen,
#            check_run() en het toestemmingsdocument.
#        (3) F6: de inhoud van het toestemmingsdocument moet bij de extensie
#            passen, en het bestand staat met rechten 600 op de schijf;
#        (4) F8: nu_open() voor de banner; (5) G3: oude bestanden dichtzetten.
# WAAROM: dit is de poort die bij een klantopdracht beslist of er iets mag draaien.
#        Ze stond op 43 % dekking; elke tak hoort een test te hebben die faalt als
#        iemand de poort per ongeluk opent.
# =============================================================================
import os
import uuid
from datetime import datetime, time, timedelta, timezone

import pytest

from backend import engagements
from backend.config import config
from backend.scope import ScopeError

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")

NU = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)  # 13:00 Brusselse tijd


def _opdracht(**kw) -> dict:
    """Een opdracht die alles toelaat; elke test zet er één ding fout in."""
    e = {"id": 7, "naam": "Klant X", "toestemming_sha256": "ab" * 32,
         "toestemming_bestand": "/x/toestemming.pdf", "venster_start": None,
         "venster_eind": None, "dag_start": None, "dag_eind": None,
         "scope_subnets": ["10.0.50.0/24"], "scope_uitsluiten": ["10.0.50.9/32"],
         "max_destructiveness": "intrusive", "eigen_omgeving": False,
         "contact_naam": "Piet"}
    e.update(kw)
    return e


DOEL = {"ip": "10.0.50.10", "engagement_id": 7}


# -----------------------------------------------------------------------------
# (1) Zonder DB
# -----------------------------------------------------------------------------
def test_alles_in_orde_geeft_geen_reden():
    assert engagements.waarom_niet(_opdracht(), DOEL, "read-only", NU) is None
    assert engagements.waarom_niet(_opdracht(), DOEL, "intrusive", NU) is None


@pytest.mark.parametrize("opdracht, doel, destr, stuk", [
    (None, DOEL, "read-only", "geen actieve opdracht"),
    (_opdracht(toestemming_sha256=None), DOEL, "read-only", "geen toestemmingsdocument"),
    (_opdracht(venster_start=NU + timedelta(hours=1)), DOEL, "read-only", "nog niet begonnen"),
    (_opdracht(venster_eind=NU), DOEL, "read-only", "is verlopen"),  # einde = exclusief
    (_opdracht(dag_start=time(19, 0), dag_eind=time(7, 0)), DOEL, "read-only", "buiten het dagvenster"),
    (_opdracht(), {"ip": "10.0.50.10", "engagement_id": 8}, "read-only", "hoort niet bij"),
    (_opdracht(), {"ip": "10.0.50.10", "engagement_id": None}, "read-only", "hoort niet bij"),
    (_opdracht(), {"ip": "geen-ip", "engagement_id": 7}, "read-only", "ongeldig IP"),
    (_opdracht(), {"ip": "10.0.50.9", "engagement_id": 7}, "read-only", "is uitgesloten"),
    (_opdracht(), {"ip": "10.0.51.10", "engagement_id": 7}, "read-only", "buiten de scope"),
    (_opdracht(), DOEL, "exploit", "maximaal 'intrusive'"),
    (_opdracht(max_destructiveness=None), DOEL, "intrusive", "maximaal 'read-only'"),
])
def test_elke_weigerreden(opdracht, doel, destr, stuk):
    reden = engagements.waarom_niet(opdracht, doel, destr, NU)
    assert reden and stuk in reden, reden


def test_volgorde_grof_naar_fijn():
    # Verlopen én buiten scope: de grofste reden (verlopen) komt eerst, zodat de
    # melding zegt wat je eerst moet oplossen.
    e = _opdracht(venster_eind=NU - timedelta(days=1))
    assert "verlopen" in engagements.waarom_niet(e, {"ip": "10.0.0.1", "engagement_id": 1}, "exploit", NU)


def test_uitsluiten_gaat_voor_op_scope():
    # Het uitgesloten IP valt BINNEN de scope; uitsluiten moet winnen.
    e = _opdracht(scope_subnets=["10.0.50.0/24"], scope_uitsluiten=["10.0.50.0/28"])
    assert "uitgesloten" in engagements.waarom_niet(e, {"ip": "10.0.50.3", "engagement_id": 7}, "read-only", NU)


def test_foute_scoperegel_is_niet_in_scope():
    # Een typfout in de DB mag de poort niet laten crashen en niets openzetten.
    e = _opdracht(scope_subnets=["10.0.50.0/33"], scope_uitsluiten=[])
    assert "buiten de scope" in engagements.waarom_niet(e, DOEL, "read-only", NU)


@pytest.mark.parametrize("start, eind, uur_be, binnen", [
    (time(9), time(17), 13, True),
    (time(9), time(17), 17, False),     # einde exclusief
    (time(9), time(17), 8, False),
    (time(22), time(6), 23, True),      # over middernacht
    (time(22), time(6), 3, True),
    (time(22), time(6), 6, False),
    (time(22), time(6), 12, False),
])
def test_dagvenster(start, eind, uur_be, binnen):
    # December: Brussel = UTC+1.
    nu = datetime(2026, 12, 2, uur_be - 1, 0, tzinfo=timezone.utc)
    assert engagements.in_dagvenster({"dag_start": start, "dag_eind": eind}, nu) is binnen


def test_dagvenster_zomertijd_in_brusselse_tijd():
    # Juli: Brussel = UTC+2. 07:30 UTC = 09:30 Brussel: binnen 09-17.
    e = {"dag_start": time(9), "dag_eind": time(17)}
    assert engagements.in_dagvenster(e, datetime(2026, 7, 1, 7, 30, tzinfo=timezone.utc))
    assert not engagements.in_dagvenster(e, datetime(2026, 7, 1, 6, 30, tzinfo=timezone.utc))


def test_half_dagvenster_is_altijd():
    assert engagements.in_dagvenster({"dag_start": time(9), "dag_eind": None}, NU)


@pytest.mark.parametrize("e, ok", [
    ({"toestemming_sha256": "x", "toestemming_bestand": "/p"}, True),
    ({"toestemming_sha256": "x", "toestemming_bestand": None}, False),
    ({"eigen_omgeving": True, "toestemming_notitie": "mijn lab"}, True),
    ({"eigen_omgeving": True, "toestemming_notitie": "   "}, False),
    # Een notitie volstaat NIET voor een klantopdracht.
    ({"eigen_omgeving": False, "toestemming_notitie": "mondeling ok"}, False),
])
def test_toestemming(e, ok):
    assert engagements.toestemming_ok(e) is ok


def test_scope_invoer_normaliseert_en_weigert_rommel():
    assert engagements._netten_uit_tekst("10.0.50.7, 10.0.60.1/24\n;") == [
        "10.0.50.7/32", "10.0.60.0/24"]
    with pytest.raises(ValueError, match="geen geldig"):
        engagements._netten_uit_tekst("10.0.50.0/24 klant.example")


def test_opdracht_kan_scope_enkel_beperken(monkeypatch):
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16", "rommel"])
    engagements.valideer_scope(["10.0.50.0/24", "10.0.1.1/32"])
    for te_ruim in (["10.0.0.0/8"], ["192.0.0.0/8"], ["::1/128"]):
        with pytest.raises(ValueError, match="globale scope"):
            engagements.valideer_scope(te_ruim)


@pytest.mark.parametrize("wijziging, stuk", [
    ({"scope_subnets": []}, "geen scope"),
    ({"toestemming_sha256": None}, "vereist voor een klantopdracht"),
    ({"contact_naam": "  "}, "geen contactpersoon"),
    ({"venster_eind": datetime.now(timezone.utc) - timedelta(minutes=1)}, "al voorbij"),
    ({"scope_subnets": ["10.0.0.0/8"]}, "globale scope"),
])
def test_activeervoorwaarden(monkeypatch, wijziging, stuk):
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16"])
    assert engagements.waarom_niet_activeerbaar(_opdracht()) is None
    reden = engagements.waarom_niet_activeerbaar(_opdracht(**wijziging))
    assert reden and stuk in reden, reden


def test_eigen_omgeving_zonder_contact_en_met_notitie(monkeypatch):
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16"])
    e = _opdracht(eigen_omgeving=True, contact_naam=None, toestemming_sha256=None,
                  toestemming_notitie="mijn lab")
    assert engagements.waarom_niet_activeerbaar(e) is None


# -----------------------------------------------------------------------------
# (2) Met test-DB
# -----------------------------------------------------------------------------
@pytest.fixture
def herstel_actief():
    """Zet na de test dezelfde opdracht terug actief als ervoor (of geen), zodat
    andere tests in dezelfde DB niet merken dat hier geactiveerd is."""
    from backend import db
    voor = engagements.actief()
    yield
    if voor:
        with db.connect() as conn, conn.cursor() as cur:
            cur.execute("UPDATE engagements SET actief = (id = %s)", (voor["id"],))
            conn.commit()
    else:
        db.execute("UPDATE engagements SET actief = FALSE WHERE actief RETURNING id")


def _velden(**kw):
    v = {"naam": f"F1 {uuid.uuid4().hex[:8]}", "klant": "Test bv", "scope_subnets": "10.0.250.0/28",
         "scope_uitsluiten": "10.0.250.1", "max_destructiveness": "read-only",
         "contact_naam": "Piet", "venster_start": "", "venster_eind": "",
         "dag_start": "", "dag_eind": ""}
    v.update(kw)
    return v


@db_nodig
@pytest.mark.parametrize("fout, stuk", [
    ({"naam": "  "}, "naam is verplicht"),
    ({"scope_subnets": "x.y"}, "geen geldig"),
    ({"scope_subnets": "8.8.8.0/24"}, "globale scope"),
    ({"max_destructiveness": "alles"}, "onbekende destructiviteit"),
    ({"venster_start": "2026-12-02T10:00", "venster_eind": "2026-12-02T09:00"}, "vóór het begin"),
    ({"dag_start": "09:00"}, "volledig in"),
])
def test_opslaan_weigert_foute_invoer(fout, stuk):
    with pytest.raises(ValueError, match=stuk):
        engagements.opslaan(_velden(**fout))


@db_nodig
def test_opslaan_bewaart_brusselse_tijd_en_logt():
    eid = engagements.opslaan(_velden(venster_start="2026-12-02T09:00", dag_start="19:00",
                                      dag_eind="07:00"), door="ui:test")
    e = engagements.get(eid)
    assert e["scope_subnets"] == ["10.0.250.0/28"] and e["scope_uitsluiten"] == ["10.0.250.1/32"]
    assert e["venster_start"] == datetime(2026, 12, 2, 8, 0, tzinfo=timezone.utc)  # 09:00 BE = 08:00 UTC
    assert e["dag_start"] == time(19) and not e["actief"]
    ev = engagements.events(eid)
    assert ev[0]["actie"] == "aangemaakt" and ev[0]["door"] == "ui:test"


@db_nodig
def test_activeren_houdt_er_hooguit_een_actief(herstel_actief, tmp_path, monkeypatch):
    from backend import db
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    a = engagements.opslaan(_velden())
    b = engagements.opslaan(_velden())

    # Zonder toestemming kan een klantopdracht niet actief worden; er verandert niets.
    voor = engagements.actief()
    with pytest.raises(ValueError, match="toestemmingsdocument"):
        engagements.activeer(a)
    assert engagements.actief() == voor

    for eid in (a, b):
        engagements.bewaar_toestemming(eid, "getekend.pdf", b"%PDF-1.7 test " + str(eid).encode())
    engagements.activeer(a, door="ui:test")
    engagements.activeer(b, door="ui:test")
    actief = db.query("SELECT id FROM engagements WHERE actief")
    assert [r["id"] for r in actief] == [b]
    assert any(e["actie"] == "gestopt" and "automatisch" in e["details"] for e in engagements.events(a))

    # Een actieve opdracht is niet te wijzigen en haar document niet te vervangen.
    with pytest.raises(ValueError, match="zet ze eerst stop"):
        engagements.opslaan(_velden(naam="ander"), eid=b)
    with pytest.raises(ValueError, match="eerst stop"):
        engagements.bewaar_toestemming(b, "nieuw.pdf", b"%PDF-")

    engagements.stop(b, door="ui:test")
    assert engagements.actief() is None
    assert engagements.events(b)[0]["actie"] == "gestopt"


@db_nodig
def test_check_run_en_doel_koppelen(herstel_actief, tmp_path, monkeypatch):
    from backend import db
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    eid = engagements.opslaan(_velden())
    engagements.bewaar_toestemming(eid, "ok.pdf", b"%PDF-1.7 check_run")
    ip = "10.0.250.6"
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'f1') ON CONFLICT (ip) "
                     "DO UPDATE SET engagement_id = NULL RETURNING id", (ip,))["id"]
    engagements.activeer(eid)
    doel = lambda: db.query("SELECT * FROM targets WHERE id = %s", (tid,))[0]  # noqa: E731

    with pytest.raises(ScopeError, match="hoort niet bij"):
        engagements.check_run(doel(), "read-only")
    engagements.koppel_doel(tid, eid, door="ui:test")
    assert engagements.check_run(doel(), "read-only")["id"] == eid
    with pytest.raises(ScopeError, match="maximaal 'read-only'"):
        engagements.check_run(doel(), "intrusive")

    engagements.koppel_doel(tid, None)
    assert doel()["engagement_id"] is None
    with pytest.raises(ValueError, match="onbekende opdracht"):
        engagements.koppel_doel(tid, 999999)
    engagements.stop(eid)
    with pytest.raises(ScopeError, match="geen actieve opdracht"):
        engagements.check_run(doel(), "read-only")


@db_nodig
@pytest.mark.parametrize("naam, inhoud, stuk", [
    ("script.sh", b"#!/bin/sh", "niet toegestaan"),
    ("geen-extensie", b"x", "niet toegestaan"),
    ("leeg.pdf", b"", "leeg bestand"),
])
def test_toestemming_weigert(tmp_path, monkeypatch, naam, inhoud, stuk):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    eid = engagements.opslaan(_velden())
    with pytest.raises(ValueError, match=stuk):
        engagements.bewaar_toestemming(eid, naam, inhoud)
    assert not os.path.exists(tmp_path / "opdrachten" / str(eid))


@db_nodig
def test_toestemming_te_groot_en_padtruc(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(engagements, "MAX_DOC_BYTES", 10)
    eid = engagements.opslaan(_velden())
    with pytest.raises(ValueError, match="groter"):
        engagements.bewaar_toestemming(eid, "groot.pdf", b"%PDF-" + b"x" * 10)
    # De originele naam bepaalt nooit het pad op de schijf.
    sha = engagements.bewaar_toestemming(eid, "../../etc/passwd.pdf", b"%PDF-ok")
    bestanden = os.listdir(tmp_path / "opdrachten" / str(eid))
    assert bestanden == [f"toestemming-{sha[:16]}.pdf"]
    with pytest.raises(ValueError, match="onbekende opdracht"):
        engagements.bewaar_toestemming(999999, "x.pdf", b"%PDF-")


# -----------------------------------------------------------------------------
# (3) Backlog F6: inhoud moet bij de extensie passen, bestand krijgt rechten 600
# -----------------------------------------------------------------------------
@pytest.mark.parametrize("ext, inhoud, ok", [
    (".pdf", b"%PDF-1.7\n...", True),
    (".pdf", b"<html><script>alert(1)</script>", False),   # HTML als .pdf
    (".pdf", b"MZ\x90\x00", False),                         # .exe hernoemd
    (".png", b"\x89PNG\r\n\x1a\n....", True),
    (".jpg", b"\xff\xd8\xff\xe0", True),
    (".jpeg", b"%PDF-", False),
    (".docx", b"PK\x03\x04....", True),
    (".msg", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", True),
    (".msg", b"PK\x03\x04", False),
    (".txt", "Akkoord, getekend — Piet".encode("utf-8"), True),
    (".eml", b"From: a@b\r\nSubject: ok\r\n\r\nakkoord", True),
    (".txt", b"tekst\x00binair", False),
    (".exe", b"MZ", False),                                  # onbekende extensie: nooit
])
def test_inhoud_past_bij_extensie(ext, inhoud, ok):
    assert engagements.inhoud_past(ext, inhoud) is ok


@db_nodig
def test_toestemming_met_verkeerde_inhoud_geweigerd_en_600(tmp_path, monkeypatch):
    import stat
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    eid = engagements.opslaan(_velden())
    with pytest.raises(ValueError, match="geen geldig .pdf-bestand"):
        engagements.bewaar_toestemming(eid, "contract.pdf", b"<html>nep</html>")
    assert engagements.get(eid)["toestemming_sha256"] is None

    sha = engagements.bewaar_toestemming(eid, "contract.pdf", b"%PDF-1.7 echt")
    map_ = tmp_path / "opdrachten" / str(eid)
    pad = map_ / f"toestemming-{sha[:16]}.pdf"
    assert stat.S_IMODE(os.stat(pad).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(map_).st_mode) == 0o700
    # Opnieuw hetzelfde bestand: blijft 600 (chmod dekt een bestaand bestand).
    os.chmod(pad, 0o644)
    engagements.bewaar_toestemming(eid, "contract.pdf", b"%PDF-1.7 echt")
    assert stat.S_IMODE(os.stat(pad).st_mode) == 0o600


# -----------------------------------------------------------------------------
# (4) Backlog F8: "draait er nu iets?" en wanneer gaat het weer open
# -----------------------------------------------------------------------------
def _utc(dag, uur, minuut=0):
    return datetime(2026, 12, dag, uur, minuut, tzinfo=timezone.utc)  # december: BE = UTC+1


@pytest.mark.parametrize("wijziging, nu, open_, reden, opent_om", [
    ({}, _utc(2, 12), True, None, None),
    ({"toestemming_sha256": None}, _utc(2, 12), False, "toestemming", None),
    ({"venster_eind": _utc(2, 12)}, _utc(2, 12), False, "voorbij", None),
    # Nog niet begonnen: opent bij de start.
    ({"venster_start": _utc(3, 8)}, _utc(2, 12), False, "nog niet begonnen", _utc(3, 8)),
    # Dagvenster 19-07 BE: om 13:00 BE dicht, opent vandaag 19:00 BE = 18:00 UTC.
    ({"dag_start": time(19), "dag_eind": time(7)}, _utc(2, 12), False, "dagvenster", _utc(2, 18)),
    # Om 08:00 BE (na het venster): opent ook vandaag om 19:00.
    ({"dag_start": time(19), "dag_eind": time(7)}, _utc(2, 7), False, "dagvenster", _utc(2, 18)),
    # Dagvenster 09-17 BE, om 18:00 BE: opent morgen 09:00 BE = 08:00 UTC.
    ({"dag_start": time(9), "dag_eind": time(17)}, _utc(2, 17), False, "dagvenster", _utc(3, 8)),
    # Start in de toekomst, op een moment buiten het dagvenster: eerste opening ná de start.
    ({"venster_start": _utc(3, 6), "dag_start": time(9), "dag_eind": time(17)}, _utc(2, 12),
     False, "nog niet begonnen", _utc(3, 8)),
    # Het einde valt vóór de volgende opening: gaat niet meer open.
    ({"venster_eind": _utc(2, 15), "dag_start": time(19), "dag_eind": time(7)}, _utc(2, 12),
     False, "niet meer open", None),
])
def test_nu_open(wijziging, nu, open_, reden, opent_om):
    st = engagements.nu_open(_opdracht(**wijziging), nu)
    assert st["open"] is open_
    assert (reden is None and st["reden"] is None) or reden in st["reden"]
    assert st["opent_om"] == opent_om


def test_nu_open_zonder_opdracht():
    assert engagements.nu_open(None)["reden"] == "geen actieve opdracht"


@pytest.mark.parametrize("dag, uur", [(2, 12), (2, 7), (2, 17), (2, 23), (3, 3)])
def test_nu_open_klopt_met_de_poort(dag, uur):
    """Wat de banner zegt, moet overeenkomen met wat de poort beslist: als 'open',
    dan weigert waarom_niet() niet op tijd; op 'opent_om' zelf is het open."""
    e = _opdracht(dag_start=time(19), dag_eind=time(7))
    st = engagements.nu_open(e, _utc(dag, uur))
    reden = engagements.waarom_niet(e, DOEL, "read-only", _utc(dag, uur))
    assert st["open"] is (reden is None)
    if st["opent_om"]:
        assert engagements.waarom_niet(e, DOEL, "read-only", st["opent_om"]) is None


# -----------------------------------------------------------------------------
# (5) Backlog G3: oude bestanden bij het opstarten dichtzetten
# -----------------------------------------------------------------------------
def test_beveilig_opslag(tmp_path, monkeypatch):
    import stat
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    assert engagements.beveilig_opslag() == {"mappen": 0, "bestanden": 0}  # map bestaat niet
    basis = tmp_path / "opdrachten"
    (basis / "3").mkdir(parents=True)
    doc = basis / "3" / "toestemming-abc.pdf"
    doc.write_bytes(b"%PDF-")
    for p, m in ((basis, 0o755), (basis / "3", 0o755), (doc, 0o644)):
        os.chmod(p, m)
    # Een symlink naar elders wordt NIET gevolgd en het doel ervan verandert niet.
    elders = tmp_path / "elders.txt"
    elders.write_text("x")
    os.chmod(elders, 0o644)
    (basis / "3" / "link.txt").symlink_to(elders)

    assert engagements.beveilig_opslag() == {"mappen": 2, "bestanden": 1}
    assert stat.S_IMODE(os.stat(doc).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(basis / "3").st_mode) == 0o700
    assert stat.S_IMODE(os.stat(elders).st_mode) == 0o644
    # Tweede keer: niets meer te doen.
    assert engagements.beveilig_opslag() == {"mappen": 0, "bestanden": 0}
