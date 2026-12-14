# =============================================================================
# backend/webscope.py  -  Harde scope-poort voor de web-pentestmodule (URL-doelen)
# =============================================================================
# WAT:   Beslist of een URL (https://media.example.com/...) of een host door de
#        web-pentestmodule aangesproken MAG worden. Twee soorten doelen:
#          1. een hostnaam die op WEBPENTEST_ALLOWLIST staat ('example.com' exact,
#             '*.example.com' = elk subdomein);
#          2. een kaal IP dat op WEBPENTEST_LAN_VIPS staat (eigen LAN-VIP's).
#        Daarbovenop, ALTIJD: geen enkel (opgelost) adres mag in SCOPE_NEVER_TOUCH of
#        op de AI-box vallen, en een hostnaam die naar een PRIVÉ-adres wijst moet
#        naar een LAN-VIP van de lijst wijzen.
# WAAROM: de bestaande scope.py werkt op doel-IP's binnen SCOPE_ALLOWED_SUBNETS (en
#        ONLY_PRIVATE_RANGES). Jonas' webapps gaan via Cloudflare online en lossen dus
#        op naar publieke IP's; die zou scope.py terecht weigeren. Daarom een aparte,
#        even strenge poort: wat niet expliciet op de lijst staat = geweigerd.
# VEILIG:
#   - Fail-safe: lege allowlist = alles geweigerd; lege VIP-lijst = geen IP-doel.
#   - De AI-server (host van OLLAMA_URL, als dat een IP is) wordt altijd geweigerd,
#     naast SCOPE_NEVER_TOUCH. Zet het IP van de AI-server ook in SCOPE_NEVER_TOUCH.
#   - DNS-rebinding: elke HTTP-hop (ook elke redirect) gaat opnieuw door deze poort,
#     met een verse DNS-opzoeking (webpentest._Client). Een domein dat plots naar
#     de AI-box of een vreemd LAN-adres wijst, wordt op dat moment geweigerd.
#   - Geen gebruikersnaam/wachtwoord in de URL (http://a@b-truc), enkel http/https.
# =============================================================================
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlsplit

from .config import config

def _ai_hosts() -> list[str]:
    """IP-adres van de AI-server (host van OLLAMA_URL als dat een letterlijk IP is). WAAROM: de machine waarop het taalmodel draait mag nooit een doel zijn, ook
    niet als SCOPE_NEVER_TOUCH leeg of fout is. Publieke release (13-12): dit vervangt het
    vroegere hardgecodeerde adres van één installatie."""
    uit = []
    host = urlsplit(str(getattr(config, "OLLAMA_URL", "") or "")).hostname or ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return uit
    uit.append(host + ("/128" if ":" in host else "/32"))
    return uit


class _AltijdNooit:
    """Harde nooit-aanraken-lijst van de web- en db-modules: de AI-server (zie _ai_hosts).
    De aanroepers voegen SCOPE_NEVER_TOUCH er altijd aan toe. Wordt bij elk gebruik opnieuw opgebouwd, zodat een
    test of herladen config meteen geldt. Gedraagt zich als een tuple (list(...), in)."""

    def _lijst(self) -> tuple[str, ...]:
        return tuple(_ai_hosts())

    def __iter__(self):
        return iter(self._lijst())

    def __contains__(self, x):
        return x in self._lijst()

    def __len__(self):
        return len(self._lijst())


_ALTIJD_NOOIT = _AltijdNooit()
_HOSTNAAM = re.compile(r"[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))*")


class WebScopeError(ValueError):
    """Een web-doel valt buiten de scope. ValueError-subklasse zodat de web-laag er
    een nette 400 van kan maken."""


def _norm_host(host: str) -> str:
    """Kleine letters, punt achteraan weg, IDN naar punycode. Lege of rare host = fout."""
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        raise WebScopeError("lege hostnaam")
    try:
        h = h.encode("idna").decode("ascii")
    except UnicodeError:
        raise WebScopeError(f"ongeldige hostnaam: {host!r}")
    # Enkel letters, cijfers, '-' en '.' (na punycode), geen lege labels. WAAROM: een
    # stuurteken of spatie in een hostnaam is altijd een fout of een truc.
    if not _HOSTNAAM.fullmatch(h):
        raise WebScopeError(f"ongeldige hostnaam: {host!r}")
    return h


def host_op_allowlist(host: str, allowlist: list[str] | None = None) -> bool:
    """True als de hostnaam op de allowlist staat. '*.x' = elk subdomein van x
    (niet x zelf), 'x' = exact x. Geen andere jokertekens: 'a*b' telt niet."""
    lijst = config.WEBPENTEST_ALLOWLIST if allowlist is None else allowlist
    h = _norm_host(host)
    for regel in lijst:
        regel = regel.strip().lower().rstrip(".")
        if not regel:
            continue
        if regel.startswith("*."):
            basis = regel[2:]
            # Strikt '.basis' als achtervoegsel: 'evil-example.com' valt er dus niet onder.
            if basis and "*" not in basis and h.endswith("." + basis):
                return True
        elif "*" not in regel and h == regel:
            return True
    return False


def _in_netten(ip: ipaddress._BaseAddress, netten) -> str | None:
    """Het eerste net uit de lijst waar het IP in valt, of None. Een foute regel =
    fail-closed: we doen alsof het IP erin valt (liever weigeren dan raken)."""
    for net in netten:
        try:
            if ip in ipaddress.ip_network(net, strict=False):
                return net
        except ValueError:
            return net
    return None


def _ip(waarde: str):
    """Tekst -> IP-object (IPv4-in-IPv6 terug naar IPv4), of None als het geen IP is."""
    try:
        ip = ipaddress.ip_address(waarde.strip("[]"))
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip


def controleer_adres(ip_tekst: str, via_host: str = "") -> None:
    """Controleert één (opgelost) adres. Gooit WebScopeError als het verboden is:
    AI-box/nooit-aanraken altijd; een privé-adres enkel als het een LAN-VIP is.
    via_host = de hostnaam waarvoor het opgelost werd (enkel voor de foutmelding)."""
    ip = _ip(ip_tekst)
    if ip is None:
        raise WebScopeError(f"ongeldig adres: {ip_tekst!r}")
    wie = f"{via_host} -> {ip}" if via_host else str(ip)
    net = _in_netten(ip, list(_ALTIJD_NOOIT) + list(config.SCOPE_NEVER_TOUCH))
    if net:
        raise WebScopeError(f"{wie} valt op de nooit-aanraken-lijst ({net})")
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        raise WebScopeError(f"{wie} is geen geldig doeladres")
    if ip.is_private and not _in_netten(ip, config.WEBPENTEST_LAN_VIPS):
        # Een (sub)domein dat naar een willekeurig LAN-toestel wijst, mag niet: enkel
        # de eigen VIP's. Zo kan een DNS-record de module niet op de AI-box of de
        # firewall richten.
        raise WebScopeError(f"{wie} is een privé-adres dat niet in WEBPENTEST_LAN_VIPS staat")


def los_op(host: str) -> list[str]:
    """DNS-opzoeking (A + AAAA), uniek en gesorteerd. Los zodat tests het vervangen."""
    try:
        info = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as e:
        raise WebScopeError(f"{host} lost niet op: {e}")
    return sorted({str(i[4][0]).split("%", 1)[0] for i in info})


def controleer_host(host: str, oplosser=None) -> list[str]:
    """Controleert een host (naam of IP) volledig en geeft de adressen terug.
    - IP: moet een LAN-VIP zijn (en niet op de nooit-lijst);
    - naam: moet op de allowlist staan, en ELK opgelost adres moet de adrescontrole
      halen (één fout adres = weigeren: we kiezen niet zelf een 'goed' adres)."""
    ip = _ip(host or "")
    if ip is not None:
        if not _in_netten(ip, config.WEBPENTEST_LAN_VIPS):
            raise WebScopeError(f"{ip} staat niet in WEBPENTEST_LAN_VIPS (eigen LAN-VIP's)")
        controleer_adres(str(ip))
        return [str(ip)]
    naam = _norm_host(host)
    if not host_op_allowlist(naam):
        raise WebScopeError(f"{naam} staat niet op WEBPENTEST_ALLOWLIST")
    adressen = (oplosser or los_op)(naam)
    if not adressen:
        raise WebScopeError(f"{naam} lost niet op")
    for a in adressen:
        controleer_adres(a, via_host=naam)
    return adressen


def normaliseer_url(url: str) -> tuple[str, str]:
    """Maakt van invoer een nette basis-URL 'schema://host[:poort]' en geeft
    (basis_url, host) terug. Zonder schema = https. Gooit WebScopeError bij onzin.
    WAAROM enkel de basis: de module kiest zelf welke paden ze test; een pad of
    query uit de invoer zou de test ongemerkt naar een andere plek sturen."""
    ruw = (url or "").strip()
    if not ruw:
        raise WebScopeError("geen URL opgegeven")
    if len(ruw) > 300:
        raise WebScopeError("URL te lang")
    if "://" not in ruw:
        ruw = "https://" + ruw
    try:
        d = urlsplit(ruw)
        poort = d.port
    except ValueError:
        raise WebScopeError(f"ongeldige URL: {url!r}")
    if d.scheme not in ("http", "https"):
        raise WebScopeError("enkel http:// of https://")
    if d.username or d.password or "@" in d.netloc:
        raise WebScopeError("geen gebruikersnaam/wachtwoord in de URL")
    if not d.hostname:
        raise WebScopeError(f"geen host in URL: {url!r}")
    ip = _ip(d.hostname)
    host = str(ip) if ip is not None else _norm_host(d.hostname)
    host_url = f"[{host}]" if ip is not None and ip.version == 6 else host
    basis = f"{d.scheme}://{host_url}" + (f":{poort}" if poort else "")
    return basis, host


def controleer_url(url: str, oplosser=None) -> tuple[str, str]:
    """normaliseer_url + controleer_host in één stap. Geeft (basis_url, host)."""
    basis, host = normaliseer_url(url)
    controleer_host(host, oplosser=oplosser)
    return basis, host
