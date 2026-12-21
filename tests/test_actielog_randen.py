# =============================================================================
# tests/test_actielog_randen.py  -  Randen van het actielogboek (backlog J6)
# =============================================================================
# WAT:   zonder DB (nep-db, nep-app):
#        (1) schrijven: DB weg -> streng = ActielogFout (handeling geweigerd),
#            niet-streng = None; met ACTIELOG_STRENG uit wordt streng afgezwakt;
#            details als tekst blijft tekst; crasht de redactie, dan wordt het
#            veld volledig verborgen (nooit de ruwe tekst);
#        (2) verifiëren: lege keten is in orde; een verwijderde rij, een gewijzigde
#            rij en een DB-fout tijdens de controle worden elk gemeld met de reden;
#        (3) recent(): filters en grenzen komen als parameters in de SQL;
#        (4) middleware: JSON en formulieren (geheime velden ***), te grote of
#            onleesbare body, run_id uit het formulier, een route die crasht
#            (FOUT in het logboek, de fout gaat door), en een logfout die de
#            response niet laat falen; actor-terugval als auth faalt.
# WAAROM: het logboek is het bewijs van wat er gebeurde. Elk randgeval moet
#        fail-closed zijn waar het moet (geen aanval zonder spoor) en mag elders
#        de app nooit laten vallen. actielog.py stond op 87 %.
# =============================================================================
from datetime import datetime, timezone

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.testclient import TestClient

from backend import actielog


def _weg(*a, **k):
    raise RuntimeError("DB weg")


# ---------------------------------------------------------------- (1) schrijven
def test_db_weg_streng_weigert(monkeypatch):
    monkeypatch.setattr(actielog.db, "execute", _weg)
    monkeypatch.setattr(actielog, "STRENG", True)
    with pytest.raises(actielog.ActielogFout, match="geweigerd"):
        actielog.log_actie("aanval.start", streng=True)
    assert actielog.log_actie("iets") is None


def test_db_weg_streng_afgezwakt(monkeypatch):
    monkeypatch.setattr(actielog.db, "execute", _weg)
    monkeypatch.setattr(actielog, "STRENG", False)
    assert actielog.log_actie("aanval.start", streng=True) is None


def test_details_als_tekst_en_redactie(monkeypatch):
    gezien = []
    monkeypatch.setattr(actielog.db, "execute", lambda sql, rij: gezien.append(rij) or {"id": 1})
    actielog.log_actie("x", details="token=Geheim99 vrije tekst")
    assert gezien[0][7] == "token=*** vrije tekst"


def test_redactie_crasht_dan_alles_verborgen(monkeypatch):
    class Stuk:
        def sub(self, *a):
            raise RuntimeError("regex stuk")
    monkeypatch.setattr(actielog, "_PATRONEN", [(Stuk(), "")])
    assert actielog.redigeer("password=Geheim") == "*** (redactie mislukt)"


def test_url_schema_na_dubbelpunt_blijft_staan():
    assert actielog.redigeer("auth: //idp.lan/pad") == "auth: //idp.lan/pad"


# ---------------------------------------------------------------- (2) verifiëren
def _rij(i, prev, **kw):
    r = {"id": i, "ts": datetime(2026, 11, 30, 12, 0, i, tzinfo=timezone.utc), "prev_hash": prev,
         "actor": "test", "actie": "x", "doel": None, "target_id": None, "run_id": None,
         "commando": None, "resultaat": f"r{i}", "details": None}
    r.update(kw)
    r["hash"] = actielog.reken_hash(r)
    return r


def _keten(n=3):
    rijen, vorige = [], actielog.GENESIS
    for i in range(1, n + 1):
        r = _rij(i, vorige)
        rijen.append(r)
        vorige = r["hash"]
    return rijen


def _nep_query(monkeypatch, rijen):
    def query(sql, params):
        na, limiet = params
        return [r for r in rijen if r["id"] > na][:limiet]
    monkeypatch.setattr(actielog.db, "query", query)


def test_lege_keten_is_in_orde(monkeypatch):
    _nep_query(monkeypatch, [])
    v = actielog.verifieer_keten()
    assert v["ok"] and v["aantal"] == 0 and v["laatste_hash"] == actielog.GENESIS


def test_intacte_keten_in_kleine_batches(monkeypatch):
    _nep_query(monkeypatch, _keten(5))
    v = actielog.verifieer_keten(batch=2)
    assert v["ok"] and v["aantal"] == 5 and v["laatste_id"] == 5


def test_verwijderde_rij_gevonden(monkeypatch):
    k = _keten(3)
    _nep_query(monkeypatch, [k[0], k[2]])
    v = actielog.verifieer_keten()
    assert not v["ok"] and v["breuk_id"] == 3 and "prev_hash" in v["reden"]


def test_gewijzigde_rij_gevonden(monkeypatch):
    k = _keten(3)
    k[1] = dict(k[1], resultaat="achteraf aangepast")
    _nep_query(monkeypatch, k)
    v = actielog.verifieer_keten()
    assert not v["ok"] and v["breuk_id"] == 2 and "gewijzigd" in v["reden"]


def test_db_fout_tijdens_controle(monkeypatch):
    monkeypatch.setattr(actielog.db, "query", _weg)
    v = actielog.verifieer_keten()
    assert not v["ok"] and v["breuk_id"] is None and "DB weg" in v["reden"]


# ---------------------------------------------------------------- (3) recent
def test_recent_filters_als_parameters(monkeypatch):
    gezien = []
    monkeypatch.setattr(actielog.db, "query", lambda sql, p: gezien.append((sql, p)) or [])
    actielog.recent(5000, voor_id=10, target_id=2, run_id=3, actie="aanval%", actor="ui:%jonas",
                    opdracht_id=4)
    sql, p = gezien[0]
    assert "engagement_id" in sql and "id < %s" in sql and "LIKE %s" in sql
    # Geen eigen jokers: sinds O9 wordt '%' letterlijk gezocht (ge-escaped) in plaats
    # van weggelaten; enkel de afsluitende '%' is een joker. Limiet begrensd op 1000.
    assert "ESCAPE" in sql
    assert p == (4, 4, 10, 2, 3, "aanval\\%%", "ui:\\%jonas%", 1000)
    actielog.recent(0)
    assert gezien[1] == ("SELECT * FROM action_log ORDER BY id DESC LIMIT %s", (1,))


# ---------------------------------------------------------------- (4) middleware
@pytest.fixture
def app_met_log(monkeypatch):
    regels = []
    monkeypatch.setattr(actielog, "log_actie", lambda actie, **k: regels.append((actie, k)))
    # Login uit: deze tests gaan over het ontleden van velden, niet over anonieme clients.
    monkeypatch.setattr(actielog.config, "AUTH_ENABLED", False)
    app = FastAPI()

    @app.post("/runs/{rid}/iets")
    async def run_iets(rid: int):
        return RedirectResponse("/runs?ok=1", status_code=303)

    @app.post("/form")
    async def form(request: Request):
        await request.body()
        return {"ok": True}

    @app.post("/crash")
    async def crash():
        raise ValueError("kapot")

    app.add_middleware(actielog.ActieLogMiddleware)
    return TestClient(app, raise_server_exceptions=False), regels


def test_middleware_formulier_met_geheim_en_run_id(app_met_log):
    c, regels = app_met_log
    c.post("/form", data={"run_id": "77", "wachtwoord": "Geheim1", "naam": "x"})
    actie, k = regels[-1]
    assert actie == "http.POST" and k["run_id"] == 77
    assert k["details"]["velden"] == {"run_id": "77", "wachtwoord": "***", "naam": "x"}


@pytest.mark.parametrize("body, ctype, verwacht", [
    (b'{"token": "abc", "target_id": 5}', "application/json", {"token": "***", "target_id": 5}),
    (b"[1, 2]", "application/json", {"json": "(geen object)"}),
    (b"{kapot", "application/json", {"body": "(niet leesbaar)"}),
    (b"x" * (64 * 1024 + 1), "application/x-www-form-urlencoded", None),
    (b"tekst", "text/plain", None),
])
def test_middleware_bodyvormen(app_met_log, body, ctype, verwacht):
    c, regels = app_met_log
    c.post("/form", content=body, headers={"content-type": ctype})
    assert regels[-1][1]["details"]["velden"] == verwacht


def test_middleware_pad_geeft_run_id_en_redirect(app_met_log):
    c, regels = app_met_log
    c.post("/runs/12/iets", follow_redirects=False)
    k = regels[-1][1]
    assert k["run_id"] == 12 and k["resultaat"] == "HTTP 303 -> /runs?ok=1"


def test_middleware_route_crasht(app_met_log):
    c, regels = app_met_log
    r = c.post("/crash")
    assert r.status_code == 500
    assert regels[-1][1]["resultaat"] == "FOUT: ValueError: kapot"


def test_middleware_logfout_laat_response_niet_falen(monkeypatch, app_met_log):
    c, _ = app_met_log
    monkeypatch.setattr(actielog, "log_actie", _weg)
    assert c.post("/form", data={"a": "b"}).status_code == 200


def test_actor_terugval_als_auth_faalt(monkeypatch):
    from backend import auth
    monkeypatch.setattr(auth, "actor_uit_scope", _weg)
    monkeypatch.setattr(actielog.config, "ACTIELOG_PROXY_HEADERS", True)
    assert actielog._actor_uit_scope({}, {"remote-user": "jonas"}) == "ui:jonas"
    monkeypatch.setattr(actielog.config, "ACTIELOG_PROXY_HEADERS", False)
    assert actielog._actor_uit_scope({}, {"remote-user": "jonas"}) == "ui"


# ---------------------------------------------------------------- (5) Nederlands
@pytest.mark.parametrize("tekst, verwacht", [
    ("wachtwoord=Zomer2024", "wachtwoord=***"),
    ("--wachtwoord Zomer2024", "--wachtwoord ***"),
    ("smb_geheim: Zomer2024", "smb_geheim: ***"),
    ("wachtzin='lange zin hier'", "wachtzin=***"),
    # Een pad naar een bestand is geen geheim en blijft leesbaar.
    ("wachtwoord_bestand=/config/x", "wachtwoord_bestand=/config/x"),
    ("geheim_pad=/run/secrets/a", "geheim_pad=/run/secrets/a"),
])
def test_nederlandse_geheime_sleutels(tekst, verwacht):
    # Backlog J6: 'wachtwoord' werd niet als geheime sleutel herkend.
    assert actielog.redigeer(tekst) == verwacht
