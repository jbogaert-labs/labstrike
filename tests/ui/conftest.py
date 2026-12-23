# =============================================================================
# tests/ui/conftest.py  -  Gedeeld door de browsertests: één app, één browser
# =============================================================================
import os
import socket
import subprocess
import sys
import time
import urllib.request

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _vrije_poort() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def basis():
    poort = _vrije_poort()
    env = dict(os.environ)
    # Standaardstand: AUTH_ENABLED niet gezet = 'auto'; zonder OIDC-config vergrendeld.
    for k in ("AUTH_ENABLED", "AUTH_OIDC_ISSUER", "AUTH_OIDC_CLIENT_ID", "AUTH_PROXY_IPS"):
        env.pop(k, None)
    # PT-01: zonder account is er enkel een instelpagina. Eén lokaal beheeraccount
    # (in de wegwerp-test-DB) met een API-token; de browser stuurt dat token mee.
    import secrets
    from backend import db, lokale_accounts
    db.execute("DELETE FROM lokale_gebruikers WHERE naam = 'rooktest'")
    lokale_accounts.aanmaken("rooktest", secrets.token_urlsafe(24), "beheer")
    global _TOKEN
    _TOKEN = lokale_accounts.token_maken("rooktest", "ui-rooktest")["token"]
    env.update(SCHEDULER_ENABLED="false", AI_SWEEP_INTERVAL_MIN="0", CF_SYNC_INTERVAL_MIN="0",
               WEEKOVERZICHT_ENABLED="false", CVE_ENRICH_ENABLED="false", RESULTS_BEWAAR_DAGEN="0",
               # Meertaligheid (13-12): de app staat standaard op Engels; deze rooktest
               # controleert de Nederlandse teksten (zie ook conftest.py).
               APP_TAAL="nl")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.main:app",
                             "--host", "127.0.0.1", "--port", str(poort)],
                            cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    url = f"http://127.0.0.1:{poort}"
    try:
        for _ in range(60):
            try:
                urllib.request.urlopen(url + "/health", timeout=1)
                break
            except urllib.error.HTTPError:
                break          # 503 = draait, maar iets 'ongezond' (bv. threads uit): goed genoeg
            except Exception:
                time.sleep(0.5)
        else:
            pytest.fail("orchestrator start niet")
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        # Kill-switch terug uit in de test-DB, zodat andere tests niet stilvallen.
        from backend import db, scheduler
        scheduler.set_killswitch(False, door="ui-rooktest")
        db.execute("UPDATE lokale_gebruikers SET uitgeschakeld = TRUE WHERE naam = 'rooktest'")


@pytest.fixture(scope="session")
def browser():
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        pad = os.environ.get("PW_CHROMIUM")
        b = p.chromium.launch(executable_path=pad) if pad else p.chromium.launch()
        yield b
        b.close()


_TOKEN = ""


@pytest.fixture
def pagina(browser):
    """Nieuwe pagina die elke console-fout en elke JS-fout verzamelt. Een CSP-
    overtreding verschijnt als console-fout ('Refused to execute ...').
    Ingelogd via het API-token van het rooktest-account (PT-01)."""
    ctx = browser.new_context(extra_http_headers={"Authorization": f"Bearer {_TOKEN}"})
    p = ctx.new_page()
    p.fouten = []
    # 'Failed to load resource' zegt niet WELKE; die vangen we via 'response' met URL.
    p.on("console", lambda m: m.type == "error" and not m.text.startswith("Failed to load resource")
         and p.fouten.append(m.text))
    p.on("pageerror", lambda e: p.fouten.append(str(e)))
    # favicon.ico: de browser vraagt die zelf op; geen fout van onze pagina's.
    p.on("response", lambda r: r.status >= 400 and not r.url.endswith("/favicon.ico")
         and p.fouten.append(f"HTTP {r.status} {r.url}"))
    yield p
    ctx.close()
