# =============================================================================
# backend/dbscope.py  -  Harde scope-poort voor de database-pentestmodule
# =============================================================================
# WAT:   Beslist of een DB-host (PostgreSQL/Patroni of MariaDB/Galera) door de
#        database-pentestmodule aangesproken MAG worden. Enkel kale IP-adressen
#        die in DBPENTEST_ALLOWLIST (IP of CIDR) vallen.
# WAAROM: dezelfde opzet als de webmodule (backend/webscope.py), maar strenger:
#        DB-clusters horen niet publiek te staan, dus enkel PRIVÉ-adressen, en geen
#        hostnamen (geen DNS = geen DNS-rebinding en geen verrassingen).
# VEILIG:
#   - Fail-safe: lege allowlist = alles geweigerd.
#   - De AI-server (host van OLLAMA_URL, via webscope._ALTIJD_NOOIT) wordt altijd
#     geweigerd; SCOPE_NEVER_TOUCH wint ook altijd.
#   - Elke verbinding (TCP, TLS, HTTP) gaat opnieuw door controleer_host
#     (dbpentest.Net), niet enkel bij het starten.
# =============================================================================
from __future__ import annotations

from .config import config
from .webscope import _ALTIJD_NOOIT, _in_netten, _ip


class DbScopeError(ValueError):
    """Een DB-doel valt buiten de scope. ValueError zodat de web-laag er een nette
    foutmelding van maakt."""


def controleer_host(host: str) -> str:
    """Geeft het genormaliseerde IP terug of gooit DbScopeError.
    Volgorde: geldig IP -> nooit-aanraken (AI-box + SCOPE_NEVER_TOUCH) -> geen
    loopback/multicast/link-local -> privé-adres -> in DBPENTEST_ALLOWLIST."""
    ip = _ip((host or "").strip())
    if ip is None:
        raise DbScopeError(f"geen geldig IP-adres: {host!r} (hostnamen worden bewust niet aanvaard)")
    net = _in_netten(ip, list(_ALTIJD_NOOIT) + list(config.SCOPE_NEVER_TOUCH))
    if net:
        raise DbScopeError(f"{ip} valt op de nooit-aanraken-lijst ({net})")
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        raise DbScopeError(f"{ip} is geen geldig doeladres")
    if not ip.is_private:
        # Een DB-cluster op een publiek adres testen we niet: dat is ofwel een tikfout,
        # ofwel niet van de beheerder.
        raise DbScopeError(f"{ip} is geen privé-adres")
    if not _in_netten(ip, config.DBPENTEST_ALLOWLIST):
        raise DbScopeError(f"{ip} staat niet in DBPENTEST_ALLOWLIST")
    return str(ip)


def controleer_hosts(hosts) -> list[str]:
    """Controleert een lijst (of komma-/spatie-gescheiden tekst) van clusterleden.
    Eén fout adres = alles geweigerd. Uniek, volgorde behouden, max 9 leden."""
    if isinstance(hosts, str):
        hosts = hosts.replace(",", " ").split()
    uit: list[str] = []
    for h in hosts or []:
        ip = controleer_host(h)
        if ip not in uit:
            uit.append(ip)
    if not uit:
        raise DbScopeError("geen hosts opgegeven")
    if len(uit) > 9:
        raise DbScopeError("hooguit 9 clusterleden per doel")
    return uit
