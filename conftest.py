# =============================================================================
# conftest.py  -  Gedeelde pytest-hulp voor tests/ en backend/tests/
# =============================================================================
# WAT:   maakt vóór elke test het ontdubbel-geheugen van ntfy leeg.
# WAAROM: ntfy.py onthoudt (in het geheugen van het proces) welke meldingen het
#        laatste uur al gingen. Zonder reset zou een test die dezelfde bevinding
#        meldt als een eerdere test 'ontdubbeld' krijgen, afhankelijk van de volgorde.
# =============================================================================
import os

import pytest

# Publieke repo (20-12): de testadressen komen uit het voorbeeldnet 10.0.0.0/16 i.p.v.
# 192.168.x (de lekscan weert 192.168-adressen). De standaard-scope van de app is
# 192.168.0.0/16; zet die in de tests op het voorbeeldnet, vóór backend.config laadt,
# zodat 'binnen de standaard-scope' hetzelfde blijft betekenen. Een test die een andere
# scope wil, zet SCOPE_ALLOWED_SUBNETS zelf (monkeypatch).
os.environ.setdefault("SCOPE_ALLOWED_SUBNETS", "10.0.0.0/16")
# De tests rekenen met zomer- en wintertijd in Brussel; een nieuwe installatie start op UTC.
os.environ.setdefault("TIMEZONE", "Europe/Brussels")


@pytest.fixture(autouse=True)
def _ntfy_ontdubbel_leeg():
    from backend import ntfy
    ntfy.vergeet_alles()
    yield


@pytest.fixture(autouse=True)
def _meldproblemen_in_geheugen():
    """Probleemregister (meldproblemen.py) standaard in het geheugen.
    WAAROM: veel tests vervangen db.execute/db.query door nep-functies; het register
    zou daar anders op botsen. Tests voor de echte DB-opslag zetten zelf DbOpslag()."""
    from backend import meldproblemen
    oud = meldproblemen._opslag
    meldproblemen.zet_opslag(meldproblemen.GeheugenOpslag())
    yield
    meldproblemen.zet_opslag(oud)


@pytest.fixture(autouse=True)
def _standaardtaal_nl(monkeypatch):
    """Meertaligheid (13-12): de bestaande tests controleren Nederlandse schermteksten.
    De app staat standaard op Engels (APP_TAAL=en, publieke release); in de tests zetten
    we de standaardtaal op nl, zodat die tests blijven zeggen wat ze bedoelden. Tests
    voor Engels (bv. tests/test_over.py, tests/test_vertalingen.py) zetten zelf 'en'."""
    from backend import i18n
    from backend.config import config
    monkeypatch.setattr(config, "APP_TAAL", "nl")
    # Ook het config-object dat i18n vasthoudt: test_sessiecookie herlaadt backend.config,
    # waarna 'config' hierboven een nieuw object is en i18n nog het oude gebruikt.
    monkeypatch.setattr(i18n.config, "APP_TAAL", "nl")
    monkeypatch.setenv("APP_TAAL", "nl")


@pytest.fixture(autouse=True)
def _lichte_scans_lus_uit(monkeypatch):
    """Autonome lichte scans (backend/lichtescans.py, 13-12) staan standaard AAN; in de
    tests mag de achtergrond-lus nooit starten (TestClient draait de lifespan, en de lus
    zou dan in het venster de test-DB bevragen). Tests van de lus zetten dit zelf."""
    from backend.config import config
    monkeypatch.setattr(config, "LICHTE_SCANS_ENABLED", False)


@pytest.fixture(autouse=True)
def _eigen_projecten_testmanifest(monkeypatch):
    """Publieke repo (20-12): config/eigen-projecten.json staat niet in git (namen en
    repo's van de beheerder). Zonder dat bestand gebruiken de tests het voorbeeldmanifest
    in tests/data, zodat ze overal hetzelfde draaien (CI, verse clone, de box)."""
    from pathlib import Path
    from backend import eigenprojecten
    if not eigenprojecten.MANIFEST_PAD.exists():
        monkeypatch.setattr(eigenprojecten, "MANIFEST_PAD",
                            Path(__file__).resolve().parent / "tests" / "data" / "eigen-projecten.json")


@pytest.fixture(autouse=True)
def _fase_cache_leeg():
    """The dashboard keeps the coverage per phase for half a minute; a test must see its own rows."""
    import sys
    main = sys.modules.get("backend.main")
    if main is not None:
        main._fase_cache.clear()
    yield
