# =============================================================================
# tests/test_rapport.py  -  Tests voor het rapport per opdracht (geen DB nodig)
# =============================================================================
# WAT:   Test de pure opbouw (bouw_context), de redactie van bewijs, het
#        hertestresultaat en het renderen naar HTML en PDF, met nepgegevens.
# WAAROM zonder DB: het rapport is de laatste stap richting klant; de belangrijkste
#        garanties (geen secrets/response-body in bewijs, juiste tellingen, beide
#        talen) moeten snel en overal te controleren zijn.
# Draaien: pip install -r backend/requirements.txt pytest && pytest -q tests
# =============================================================================
from datetime import datetime, timezone

import pytest

from backend import rapport

NU = datetime(2026, 11, 29, 18, 0, tzinfo=timezone.utc)

OPDRACHT = rapport.normaliseer_opdracht({
    "id": 7, "naam": "Klant X Q4", "klant": "Klant X BV",
    "scope_subnets": ["10.0.5.0/24"], "scope_uitsluiten": ["10.0.5.1/32"],
    "regels": "Geen DoS.\nAlleen buiten kantooruren.",
    "venster_start": datetime(2026, 11, 20, 8, 0, tzinfo=timezone.utc),
    "venster_eind": datetime(2026, 11, 30, 18, 0, tzinfo=timezone.utc),
    "contact_naam": "Piet", "contact_email": "piet@example.com",
    "toestemming_naam": "toestemming.pdf", "toestemming_sha256": "ab" * 32,
    "toestemming_pad": "/app/results/opdrachten/7/geheim.pdf",
})


def _bev(**kw):
    """Basis-bevinding zoals laad_gegevens() ze teruggeeft; kw overschrijft."""
    b = {"id": "F-00000001", "target_id": 1, "host_txt": "10.0.5.10", "hostname": "web1",
         "port": 22, "proto": "tcp", "service": "ssh", "severity_txt": "HOOG",
         "title": "SSH: zwakke inloggegevens", "why": "Inloggen lukt.",
         "evidence": "Account found: admin:Geheim123 - Valid credentials",
         "status_txt": "Bevestigd", "exploit_id": "EXP-ssh-weakcreds", "categorie": "network",
         "exploit_naam": "SSH brute", "default_score": 8.1, "ai_score": None,
         "first_run_id": 11, "last_seen_run": 11, "eerst_commando": "nmap --script ssh-brute 10.0.5.10",
         "eerst_op": NU, "laatst_op": NU}
    b.update(kw)
    return b


def _gegevens(bevindingen, fixes=(), hertests=()):
    return {"doelen": [{"id": 1, "ip": "10.0.5.10", "hostname": "web1", "rol": "web",
                        "doeltype": "productie"}],
            "bevindingen": list(bevindingen), "fixes": list(fixes),
            "hertests": list(hertests),
            "stats": {"runs": 12, "modules": 4, "eerste": NU, "laatste": NU}}


def test_wachtwoord_nooit_in_rapport():
    ctx = rapport.bouw_context(OPDRACHT, _gegevens([_bev()]), "nl", NU)
    html = rapport.render_html(ctx)
    assert "Geheim123" not in html
    assert "admin:***" in html


def test_web_bewijs_enkel_type_en_pad():
    # Een oudere web-rij met response-body erin: die inhoud mag er nooit uit.
    b = _bev(id="F-00000002", exploit_id="EXP-web-git-config-leak", categorie="web",
             title="Web: blootgestelde .git-repository",
             evidence="GET /.git/config 200\n[core]\npassword = supersecret\n<html>body</html>")
    bewijs = rapport.veilig_bewijs(b)
    assert bewijs.startswith("type:")
    assert "/.git/config" in bewijs
    assert "supersecret" not in bewijs and "<html>" not in bewijs


def test_toestemmingspad_niet_in_rapport():
    ctx = rapport.bouw_context(OPDRACHT, _gegevens([]), "nl", NU)
    html = rapport.render_html(ctx)
    assert "geheim.pdf" not in html and "toestemming.pdf" in html


def test_tellingen_sortering_en_uitsluiting():
    bev = [
        _bev(id="F-a", severity_txt="MIDDEL", default_score=5.0),
        _bev(id="F-b", severity_txt="KRITIEK", default_score=9.8),
        _bev(id="F-c", severity_txt="HOOG", status_txt="Opgelost"),
        _bev(id="F-d", severity_txt="KRITIEK", status_txt="Vals positief"),
    ]
    ctx = rapport.bouw_context(OPDRACHT, _gegevens(bev), "nl", NU)
    assert [i["id"] for i in ctx["bevindingen"]] == ["F-b", "F-a", "F-c"]
    assert ctx["aantal_open"] == 2 and ctx["aantal_dicht"] == 1
    assert ctx["uitgesloten"] == 1
    assert ctx["hoogste"] == "KRITIEK"


def test_cvss_bron_volgorde():
    ctx = rapport.bouw_context(OPDRACHT, _gegevens([
        _bev(id="F-1", cvss_score=9.1, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
        _bev(id="F-2", ai_score=6.5),
        _bev(id="F-3"),
    ]), "en", NU)
    bron = {i["id"]: (i["cvss"], i["cvss_bron"]) for i in ctx["bevindingen"]}
    assert bron == {"F-1": (9.1, "CVSS v3.1"), "F-2": (6.5, "AI"), "F-3": (8.1, "module")}


def test_hertestresultaat():
    opgelost = _bev(id="F-x", status_txt="Opgelost", last_seen_run=11)
    nog = _bev(id="F-y", exploit_id="EXP-other", last_seen_run=20)
    ctx = rapport.bouw_context(OPDRACHT, _gegevens(
        [opgelost, nog],
        fixes=[{"finding_id": "F-x", "beschrijving": "wachtwoord vervangen",
                "verified_run_id": 19, "verified_op": NU}],
        hertests=[{"id": 20, "target_id": 1, "exploit_id": "EXP-other", "finished_at": NU}],
    ), "nl", NU)
    ht = {i["id"]: i["hertest"] for i in ctx["bevindingen"]}
    assert ht["F-x"]["soort"] == "opgelost" and "#19" in ht["F-x"]["tekst"]
    assert "wachtwoord vervangen" in ht["F-x"]["fix"]
    assert ht["F-y"]["soort"] == "aanwezig" and "#20" in ht["F-y"]["tekst"]


@pytest.mark.parametrize("taal,kop,ernst", [("nl", "Managementsamenvatting", "Hoog"),
                                             ("en", "Executive summary", "High")])
def test_beide_talen(taal, kop, ernst):
    ctx = rapport.bouw_context(OPDRACHT, _gegevens([_bev()]), taal, NU)
    html = rapport.render_html(ctx)
    assert kop in html and ernst in html
    assert rapport.T.HERSTEL_PER_MODULE["EXP-ssh-weakcreds"][taal] in html


def test_html_escaping():
    ctx = rapport.bouw_context(OPDRACHT, _gegevens([_bev(title="<script>alert(1)</script>")]), "nl", NU)
    assert "<script>alert(1)" not in rapport.render_html(ctx)


def test_pdf_render():
    pytest.importorskip("weasyprint")
    ctx = rapport.bouw_context(OPDRACHT, _gegevens([_bev()]), "nl", NU)
    pdf = rapport.render_pdf(rapport.render_html(ctx, voor_pdf=True))
    assert pdf[:5] == b"%PDF-" and len(pdf) > 5000


def test_score_nul_bij_echte_bevinding_wordt_weggelaten():
    # Read-only recon-module heeft basisscore 0.0; naast ernst Middel misleidt dat.
    ctx = rapport.bouw_context(OPDRACHT, _gegevens([_bev(severity_txt="MIDDEL", default_score=0)]), "nl", NU)
    assert ctx["bevindingen"][0]["cvss"] is None


def test_gerichte_hertest_gaat_voor():
    """Integratie opvolgen -> rapport: de uitkomst van de hertest-knop op de bevinding
    zelf is specifieker dan 'laatste hertest met dezelfde module'."""
    from backend import rapport
    b = {"status_txt": "Opgelost", "hertest_resultaat": "opgelost", "hertest_run_id": 77,
         "hertest_at": None, "last_seen_run": 5}
    r = rapport.hertest_resultaat(b, None, {"id": 99, "finished_at": None}, "nl")
    assert r["soort"] == "opgelost" and "#77" in r["tekst"]
    b2 = {"status_txt": "Bevestigd", "hertest_resultaat": "nog aanwezig", "hertest_run_id": 78}
    assert rapport.hertest_resultaat(b2, None, None, "en")["soort"] == "aanwezig"


# --- Backlog E6: termijn en aanvaard risico in het rapport --------------------

def test_termijn_en_aanvaard_risico(monkeypatch):
    from datetime import date, timedelta
    from backend.config import config
    monkeypatch.setattr(config, "SLA_DAGEN", "KRITIEK=7,HOOG=30")
    bev = [
        # Open, SLA: 30 dagen na 25-10 = 24-11, dus 5 dagen over op 29-11.
        _bev(id="F-sla", created_at=datetime(2026, 10, 25, 12, tzinfo=timezone.utc)),
        # Open met handmatige deadline: gaat voor de SLA.
        _bev(id="F-dl", deadline=date(2026, 12, 9), created_at=NU),
        # Aanvaard risico: tot + reden zonder de technische staart uit de audit.
        _bev(id="F-acc", status_txt="Geaccepteerd risico", risico_tot=date(2027, 3, 1),
             created_at=NU - timedelta(days=400)),
        _bev(id="F-acc2", status_txt="Geaccepteerd risico", risico_tot=None, created_at=NU),
        # Gesloten: geen termijn.
        _bev(id="F-dicht", status_txt="Opgelost", created_at=datetime(2026, 1, 1, tzinfo=timezone.utc)),
    ]
    geg = _gegevens(bev)
    geg["acceptaties"] = {"F-acc": "klant vervangt server in Q1 [aanvaard tot 01-03-2027] [bulk: 3]"}
    ctx = rapport.bouw_context(OPDRACHT, geg, "nl", NU)
    per = {i["id"]: i for i in ctx["bevindingen"]}
    assert per["F-sla"]["termijn"] == "SLA 24-11-2026 · 5 dag(en) over termijn"
    assert per["F-dl"]["termijn"] == "deadline 09-12-2026 · nog 10 dag(en)"
    assert per["F-acc"]["termijn"] == "" and per["F-dicht"]["termijn"] == ""
    assert per["F-acc"]["aanvaard"] == {"tot": "01-03-2027", "reden": "klant vervangt server in Q1"}
    assert per["F-acc2"]["aanvaard"] == {"tot": "zonder einddatum", "reden": ""}
    assert sorted(i["id"] for i in ctx["aanvaard"]) == ["F-acc", "F-acc2"]
    html = rapport.render_html(ctx)
    assert "Aanvaarde risico&#39;s" in html and "klant vervangt server in Q1" in html
    assert "[bulk" not in html and "5 dag(en) over termijn" in html
    en = rapport.render_html(rapport.bouw_context(OPDRACHT, geg, "en", NU))
    assert "Accepted risks" in en and "2026-11-24 · 5 day(s) overdue" in en


# --- Backlog E10: trend t.o.v. het vorige rapport ----------------------------

def test_trend_puur():
    bev = [_bev(id="F-k1", severity_txt="KRITIEK"), _bev(id="F-k2", severity_txt="KRITIEK"),
           _bev(id="F-h1", severity_txt="HOOG")]
    ctx = rapport.bouw_context(OPDRACHT, _gegevens(bev), "nl", NU)
    assert rapport.bereken_trend(ctx["telling"], None, "nl") is None
    vorig = {"open_per_ernst": {"KRITIEK": 3, "HOOG": 1, "MIDDEL": 2}, "aantal_open": 6,
             "gemaakt_op": datetime(2026, 10, 1, 9, tzinfo=timezone.utc)}
    ctx["trend"] = rapport.bereken_trend(ctx["telling"], vorig, "nl")
    per = {r["ernst"]: r for r in ctx["telling"]}
    assert (per["KRITIEK"]["open"], per["KRITIEK"]["vorig"], per["KRITIEK"]["verschil"]) == (2, 3, -1)
    assert per["MIDDEL"]["verschil"] == -2 and per["HOOG"]["verschil"] == 0
    assert ctx["trend"]["zin"] == "Vergeleken met het rapport van 01-10-2026: 3 open bevinding(en), toen 6."
    html = rapport.render_html(ctx)
    assert "Vorig rapport" in html and "(-1)" in html and "(-2)" in html


@pytest.mark.skipif(__import__("os").environ.get("ORCH_TEST_DB") != "1", reason="test-DB nodig")
def test_trend_moment_bewaard_na_pdf(monkeypatch):
    from backend import db
    oid = db.execute("INSERT INTO engagements (naam, scope_subnets, max_destructiveness) "
                     "VALUES ('trend-test', ARRAY['10.0.99.0/24'], 'read-only') RETURNING id")["id"]
    assert rapport.vorig_moment(oid) is None
    monkeypatch.setattr(rapport, "render_pdf", lambda html: b"%PDF-nep")
    rapport.genereer(oid, "nl", "html")                       # HTML bewaart niets
    assert rapport.vorig_moment(oid) is None
    rapport.genereer(oid, "nl", "pdf")
    m = rapport.vorig_moment(oid)
    assert m and m["aantal_open"] == 0 and set(m["open_per_ernst"]) >= {"KRITIEK", "HOOG"}
    html, _ = rapport.genereer(oid, "nl", "html")
    assert "Vergeleken met het rapport van" in html
