# =============================================================================
# tests/test_uiterlijk.py  -  Huisstijl van de app en de thema's donker en licht
# =============================================================================
# WAT:   (1) thema.css: elke tekstkleur haalt 4,5:1 (licht: op elk vlak; donker: op de
#            neutrale vlakken), de twee lichte blokken zijn gelijk en geen enkel sjabloon
#            heeft nog een losse kleur;
#        (2) een eigen accentkleur: knoptekst, links en randen blijven leesbaar;
#        (3) uploads: type aan de eerste bytes, grootte, en een SVG wordt geweigerd;
#        (4) de routes: enkel een beheerder wijzigt, uitzetten bewaart de foto, elk
#            onderdeel apart terug te zetten, en zonder keuze verandert er niets.
# WAAROM: een kleur die op één scherm onleesbaar is, valt pas op als iemand dat scherm in
#        dat thema opent.
# =============================================================================
import os
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend import auth, main, uiterlijk as u
from backend.config import config

WORTEL = Path(__file__).resolve().parents[1]
CSS = (WORTEL / "web/static/thema.css").read_text(encoding="utf-8")
db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="test-DB nodig")
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 32
JPG = b"\xff\xd8\xff\xe0" + b"\0" * 32
WEBP = b"RIFF\x20\0\0\0WEBPVP8 " + b"\0" * 32
SVG = b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"


def _blok(begin: str) -> dict[str, str]:
    return dict(re.findall(r"--([a-z0-9-]+): (#[0-9a-f]{6});", CSS.split(begin, 1)[1].split("}", 1)[0]))


DONKER = _blok("\n:root {")
LICHT = _blok(':root[data-thema="licht"] {')


def _is_vlak(naam: str) -> bool:
    return "-vlak" in naam or naam in ("pagina", "kaart", "knop")


def _is_tekst(naam: str) -> bool:
    return "-tekst" in naam or naam.split("-")[0] in ("tekst", "gedempt", "zwak", "link")


# ---------------------------------------------------------------- (1) thema.css
def test_beide_modi_kennen_dezelfde_kleuren():
    assert set(DONKER) == set(LICHT) and LICHT == _blok(':root[data-thema="systeem"] {')


def test_licht_elke_tekst_op_elk_vlak():
    vlakken = [k for n, k in LICHT.items() if _is_vlak(n)]
    # Ook op het paneel van 90% boven een zwarte foto.
    vlakken.append(u.meng(LICHT["pagina"], "#000000", 0.9))
    mis = [(n, v) for n, k in LICHT.items() if _is_tekst(n) for v in vlakken if u.contrast(k, v) < 4.5]
    assert not mis


def test_donker_elke_tekst_op_de_neutrale_vlakken():
    vlakken = [DONKER["pagina"], DONKER["kaart"], u.meng(DONKER["pagina"], "#ffffff", 0.9)]
    mis = [(n, v) for n, k in DONKER.items() if _is_tekst(n) and n != "zwak" for v in vlakken if u.contrast(k, v) < 4.5]
    assert not mis
    assert u.contrast(DONKER["zwak"], DONKER["pagina"]) >= 4.5


@pytest.mark.parametrize("modus", [DONKER, LICHT])
def test_tekst_op_knoppen(modus):
    assert u.contrast(modus["accent-op"], modus["accent"]) >= 4.5
    assert all(u.contrast(modus["stop-op"], modus[s]) >= 4.5 for s in ("stop", "stop-2", "stop-3"))


def test_de_code_en_het_stylesheet_kennen_dezelfde_grenzen():
    assert u.STANDAARD_ACCENT == DONKER["accent"]
    assert u.PAGINA == {"donker": DONKER["pagina"], "licht": LICHT["pagina"]}
    assert u.LASTIGSTE_VLAK["donker"] == max((k for n, k in DONKER.items() if _is_vlak(n) and n != "rood-vlak-5"),
                                             key=u.luminantie)
    assert u.LASTIGSTE_VLAK["licht"] == min((k for n, k in LICHT.items() if _is_vlak(n)), key=u.luminantie)


@pytest.mark.parametrize("pad", sorted((WORTEL / "web/templates").glob("*.html")), ids=lambda p: p.name)
def test_geen_losse_kleur_in_een_sjabloon(pad):
    if pad.name == "rapport.html":
        pytest.skip("het klantrapport heeft zijn eigen stijl")
    tekst = re.sub(r"\{#.*?#\}", "", pad.read_text(encoding="utf-8"), flags=re.S)
    los = [k for k in re.findall(r"#[0-9a-fA-F]{3,8}\b(?!;)|#[0-9a-fA-F]{6};", tekst)
           if re.fullmatch(r"#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8});?", k) and k != "#111827"]
    assert not los
    onbekend = set(re.findall(r"var\(--([a-z0-9-]+)\)", tekst)) - set(DONKER) - {"accent-waas"}
    assert not onbekend
    if "<style>" in tekst:
        assert "thema_kop()" in tekst and 'data-thema="{{ ui_thema() }}"' in tekst


# ---------------------------------------------------------------- (2) eigen accentkleur
KLEUREN = ["#000000", "#ffffff", "#ffff00", "#0000ff", "#ff0000", "#1f6feb", "#7a7a7a", "#00ff7f", "#2b0a3d"]


@pytest.mark.parametrize("kleur", KLEUREN)
def test_eigen_kleur_blijft_leesbaar(kleur):
    assert u.contrast(u.knoptekst(kleur), kleur) >= 4.5
    for modus, thema in (("donker", DONKER), ("licht", LICHT)):
        link = u.leesbaar(kleur, modus)
        vlakken = [k for n, k in thema.items() if _is_vlak(n) and n != "rood-vlak-5"]
        assert min(u.contrast(link, v) for v in vlakken) >= 4.5
        assert u.contrast(thema["tekst"], u.meng(kleur, thema["pagina"], 0.22)) >= 4.5     # selectie


def test_goede_kleur_blijft_onaangeroerd_en_grens_van_de_knoptekst():
    assert u.leesbaar("#9ecbff", "donker") == "#9ecbff" and u.leesbaar("#0b3a80", "licht") == "#0b3a80"
    assert u.knoptekst("#777777") == "#0b0d11" and u.knoptekst("#707070") == "#ffffff"
    assert u.meng("#ffffff", "#000000", 0.22) == "#383838"


@pytest.mark.parametrize("fout", ["", "rood", "#12345", "#1234567", "#12345g", "#fff;}body{display:none", None])
def test_enkel_een_echte_kleur(fout):
    assert u.geldige_kleur(fout) is None
    with pytest.raises(u.UiterlijkFout):
        u.zet_accent(fout, "ik")


# ---------------------------------------------------------------- (3) uploads
def test_type_aan_de_eerste_bytes():
    assert [u.beeldtype(b) for b in (PNG, JPG, WEBP)] == ["image/png", "image/jpeg", "image/webp"]
    assert not any(u.beeldtype(b) for b in (SVG, b"GIF89a....", b"RIFF\0\0\0\0WAVE", b"<html>", b""))


@pytest.mark.parametrize("deel, inhoud, sleutel", [
    ("logo", SVG, "stijl.fout.type"), ("achtergrond", b"\xef\xbb\xbf" + SVG, "stijl.fout.type"),
    ("logo", b"", "stijl.fout.leeg"), ("logo", PNG + b"\0" * 1024 * 1024, "stijl.fout.groot_logo"),
    ("achtergrond", PNG + b"\0" * 5 * 1024 * 1024, "stijl.fout.groot_achtergrond"),
    ("favicon", PNG, "stijl.fout.onbekend")])
def test_geweigerde_upload_raakt_de_database_niet(monkeypatch, deel, inhoud, sleutel):
    monkeypatch.setattr(u.db, "execute", lambda *a: pytest.fail("mag niet bewaard worden"))
    with pytest.raises(u.UiterlijkFout, match=re.escape(sleutel)):
        u.zet_beeld(deel, inhoud, "ik")


# ---------------------------------------------------------------- (4) routes
@pytest.fixture
def c(monkeypatch):
    from backend import db
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    db.execute("DELETE FROM app_uiterlijk")
    u.wis_cache()
    yield TestClient(main.app, follow_redirects=False)
    db.execute("DELETE FROM app_uiterlijk")
    u.wis_cache()


def _upload(c, deel, inhoud, naam="x.png", soort="image/png"):
    return c.post(f"/beheer/huisstijl/beeld/{deel}", files={"bestand": (naam, inhoud, soort)}).headers["location"]


@db_nodig
def test_zonder_keuze_verandert_er_niets(c):
    pagina = c.get("/").text
    assert 'data-thema="donker"' in pagina and "/huisstijl" not in pagina.replace("/beheer/huisstijl", "")
    assert c.get("/huisstijl.css").text == "" and c.get("/huisstijl/logo").status_code == 404


@db_nodig
def test_accent_logo_en_achtergrond(c):
    assert "ok=1" in c.post("/beheer/huisstijl/accent", data={"kleur": "#FFCC00"}).headers["location"]
    assert "ok=1" in _upload(c, "logo", WEBP) and "ok=1" in _upload(c, "achtergrond", JPG)
    css = c.get("/huisstijl.css").text
    assert "--accent: #ffcc00; --accent-op: #0b0d11;" in css and "/huisstijl/achtergrond?v=" in css
    assert "90%" in css and "82%" in css and "blur(12px)" in css
    r = c.get("/huisstijl/logo?v=1")
    assert r.content == WEBP and r.headers["content-type"] == "image/webp"
    assert r.headers["x-content-type-options"] == "nosniff"
    pagina = c.get("/runs").text
    assert "/huisstijl/logo?v=" in pagina and "/huisstijl.css?v=" in pagina
    # Uitzetten bewaart de foto; terug aan toont ze weer.
    c.post("/beheer/huisstijl/achtergrond-stand", data={"aan": "0"})
    assert "achtergrond" not in c.get("/huisstijl.css").text and c.get("/huisstijl/achtergrond").content == JPG
    c.post("/beheer/huisstijl/achtergrond-stand", data={"aan": "1"})
    assert "/huisstijl/achtergrond" in c.get("/huisstijl.css").text
    # Elk onderdeel apart terug.
    c.post("/beheer/huisstijl/standaard/accent")
    assert "--accent" not in c.get("/huisstijl.css").text and c.get("/huisstijl/logo").status_code == 200
    for deel in ("logo", "achtergrond"):
        c.post(f"/beheer/huisstijl/standaard/{deel}")
        assert c.get(f"/huisstijl/{deel}").status_code == 404
    assert c.get("/huisstijl.css").text == ""


@db_nodig
def test_svg_met_een_png_naam_wordt_geweigerd(c):
    assert "stijl.fout.type" in _upload(c, "logo", SVG)
    assert "stijl.fout.groot_logo" in _upload(c, "logo", PNG + b"\0" * 1024 * 1024)
    assert c.get("/huisstijl/logo").status_code == 404


@db_nodig
def test_enkel_een_beheerder_wijzigt(c, monkeypatch):
    from backend import uiterlijk_web
    monkeypatch.setattr(uiterlijk_web, "_mag_wijzigen", lambda r: False)
    for pad, data in (("accent", {"kleur": "#ffcc00"}), ("achtergrond-stand", {"aan": "0"}), ("standaard/logo", {})):
        assert "stijl.geen_rechten" in c.post(f"/beheer/huisstijl/{pad}", data=data).headers["location"]
    assert "stijl.geen_rechten" in _upload(c, "logo", PNG)
    assert u.instellingen() == u._leeg()
    assert "<fieldset disabled" in c.get("/beheer/huisstijl").text


@db_nodig
def test_thema_per_gebruiker(c):
    r = c.post("/thema", data={"thema": "licht", "terug": "//kwaad.example"})
    assert r.headers["location"] == "/" and "thema=licht" in r.headers["set-cookie"]
    assert 'data-thema="licht"' in c.get("/runs").text
    assert "set-cookie" not in c.post("/thema", data={"thema": "<script>"}).headers


def test_open_paden_zonder_login():
    assert {"/huisstijl.css", "/huisstijl/logo", "/huisstijl/achtergrond"} <= auth.OPEN_PADEN
    assert not any(p.startswith("/beheer") for p in auth.OPEN_PADEN)
    assert auth.THEMA_PAD in auth._ALLEEN_LEZEN_TOEGELATEN


def test_database_weg_geeft_de_standaardstijl(monkeypatch):
    def weg(*a):
        raise RuntimeError("weg")
    monkeypatch.setattr(u.db, "query", weg)
    u.wis_cache()
    try:
        assert u.instellingen() == u._leeg() and u.css() == "" and u.logo_url() == ""
    finally:
        u.wis_cache()


@pytest.mark.parametrize("terug,pad", [("/targets/4?x=1", "/targets/4?x=1"), ("//a.example", "/"), ("/\\a.example", "/"),
                                       ("/\t/a.example", "/"), ("https://a.example/", "/"), ("", "/")])
def test_terug_blijft_op_deze_site(terug, pad):
    from backend.uiterlijk_web import eigen_pad
    assert eigen_pad(terug) == pad


# ------------------------------------------------ loginpagina en andere losse pagina's
def test_losse_pagina_zonder_keuze_heeft_niets_extra(monkeypatch):
    from backend import foutpagina
    monkeypatch.setattr(u, "instellingen", u._leeg)
    tekst = foutpagina.pagina("T", "<p>x</p>", 400).body.decode()
    assert "stylesheet" not in tekst and "<img" not in tekst and 'data-thema="donker"' in tekst
    # Elke kleur heeft een eigen waarde als terugval.
    assert not re.findall(r"var\(--[a-z0-9-]+\)", tekst)


def test_losse_pagina_werkt_ook_als_de_huisstijl_stuk_is(monkeypatch):
    from backend import foutpagina

    def stuk():
        raise RuntimeError("stuk")
    monkeypatch.setattr(u, "losse_pagina", stuk)
    r = foutpagina.pagina("T", "<p>x</p>", 500)
    assert r.status_code == 500 and "<p>x</p>" in r.body.decode()


@db_nodig
def test_loginpagina_volgt_thema_kleur_en_logo(c):
    c.post("/beheer/huisstijl/accent", data={"kleur": "#ffcc00"})
    _upload(c, "logo", PNG)
    c.cookies.set("thema", "licht")
    tekst = c.get("/auth/aanmelden").text
    assert 'data-thema="licht"' in tekst and "/static/thema.css?v=" in tekst and "/huisstijl.css?v=" in tekst
    assert 'class="logo" src="/huisstijl/logo?v=' in tekst
    assert "/static/thema.css" in auth.OPEN_PADEN
