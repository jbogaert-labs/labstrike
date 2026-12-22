# =============================================================================
# backend/scope.py  -  Harde scope-controle vóór elke aanval
# =============================================================================
# WAT:   Beslist of een doel-IP aangevallen MAG worden. Dit is een vangnet in
#        code, bovenop de in_scope-vlag per target in de database.
# WAAROM: Dit systeem valt actief aan. Eén verkeerd IP mag nooit geraakt worden.
#        De AI roept dit NIET aan en kan het niet omzeilen: de orchestrator
#        checkt dit zelf vóór hij de engine start.
# =============================================================================
import ipaddress

from .config import config


class ScopeError(Exception):
    """Gegooid als een doel buiten scope valt. De orchestrator blokkeert dan."""


def check_in_scope(ip_str: str) -> None:
    """
    Werpt ScopeError als het IP niet aangevallen mag worden. Doet niets (= oké)
    als het IP binnen scope valt. Controles, in volgorde:
      1. geldig IP?
      2. (optioneel) enkel privé-adressen (RFC1918)?
      3. niet op de 'nooit aanraken'-lijst?
      4. binnen minstens één toegestaan subnet?
    """
    # 1. Enkel tekst of een ipaddress-object. ip_address() aanvaardt ook een getal
    #    (167772161 = 10.0.0.1) en zelfs True (= 0.0.0.1): zo'n waarde is altijd
    #    een fout ergens anders en mag nooit als doel-IP doorgaan.
    if isinstance(ip_str, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        ip_str = str(ip_str)
    if not isinstance(ip_str, str):
        raise ScopeError(f"Ongeldig IP-adres: {ip_str!r}")
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        raise ScopeError(f"Ongeldig IP-adres: {ip_str!r}")
    # Een IPv6-zone ('fe80::1%eth0') kiest een netwerkkaart op de attacker: dat
    # hoort niet in een doel. Weigeren in plaats van stil afknippen.
    if isinstance(ip, ipaddress.IPv6Address) and ip.scope_id:
        raise ScopeError(f"IPv6-adres met zone niet toegestaan: {ip_str!r}")
    # IPv4-in-IPv6 ('::ffff:10.0.0.5') is hetzelfde toestel als het IPv4-adres.
    # Zonder omzetting zou de nooit-aanraken-regel '10.0.0.5' er niet op passen
    # (IPv6 valt nooit in een IPv4-netwerk). Dus eerst terug naar IPv4.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped

    # 1b. PT-20 (security review 21-12): deze klassen zijn nooit een doel, wat de
    #     configuratie ook zegt. Python's is_private telt loopback en link-local
    #     (169.254/16, o.a. cloud-metadata) als "privé"; hier expliciet geweigerd.
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise ScopeError(f"{ip} is een loopback-, link-local-, multicast- of gereserveerd adres")

    # 2. Alleen privé-adressen (vangnet tegen een typfout naar een publiek IP).
    if config.ONLY_PRIVATE_RANGES and not ip.is_private:
        raise ScopeError(f"{ip} is geen privé-adres en ONLY_PRIVATE_RANGES staat aan")

    # 3. Harde 'nooit aanraken'-lijst (pfsync, uplink, Kali zelf, ...).
    for net in config.SCOPE_NEVER_TOUCH:
        try:
            if ip in ipaddress.ip_network(net, strict=False):
                raise ScopeError(f"{ip} valt in de nooit-aanraken-lijst ({net})")
        except ValueError:
            # Fail-closed: een tikfout in de nooit-aanraken-lijst zou anders het
            # beschermde toestel stil onbeschermd laten. Liever niets aanvallen.
            raise ScopeError(f"foute regel in SCOPE_NEVER_TOUCH ({net!r}): alles geblokkeerd")

    # 3b. PT-08 (security review 21-12): de harde lijst (AI-server + eigen adressen
    #     van de orchestrator) gold enkel voor de web-, db- en infra-poorten, niet voor
    #     catalogusaanvallen. Nu voor elke poort, los van SCOPE_NEVER_TOUCH.
    from .webscope import harde_nooit
    for net in harde_nooit():
        try:
            verboden = ip in ipaddress.ip_network(net, strict=False)
        except ValueError:   # fail-closed, zoals bij SCOPE_NEVER_TOUCH
            raise ScopeError(f"foute regel in SCOPE_HOST_ADDRESSES ({net!r}): alles geblokkeerd")
        if verboden:
            raise ScopeError(f"{ip} is de AI-server of de orchestrator zelf (harde nooit-aanraken-lijst)")

    # 4. Moet binnen minstens één toegestaan subnet vallen.
    for net in config.SCOPE_ALLOWED_SUBNETS:
        try:
            if ip in ipaddress.ip_network(net, strict=False):
                return  # oké, binnen scope
        except ValueError:
            continue
    raise ScopeError(f"{ip} valt buiten alle toegestane subnetten (SCOPE_ALLOWED_SUBNETS)")


def waarom_geblokkeerd(ip_str: str) -> str | None:
    """Geeft de reden terug waarom dit IP door de scope-poort geweigerd zou worden,
    of None als het binnen scope valt. Exception-vrije variant van check_in_scope,
    bedoeld voor een opstart-sanity-check (zie main._waarschuw_scope_mismatch): zo
    kan je in één oogopslag zien of een target per ongeluk in_scope staat terwijl de
    harde poort het toch zou blokkeren (bv. de AI-box op de nooit-aanraken-lijst)."""
    try:
        check_in_scope(ip_str)
        return None
    except ScopeError as e:
        return str(e)


def in_nooit_aanraken(ip_str) -> bool:
    """True als dit IP in SCOPE_NEVER_TOUCH valt (of de lijst onleesbaar is).
    WAT: enkel stap 3 van check_in_scope, zonder de subnet-check.
    WAAROM: bevindingen van een doel dat nu op de nooit-aanraken-lijst staat (bv. een
    oud wegwerp-lab) mogen niet meer meetellen in dashboard, rapport of metrics. De
    volledige scope-check is daarvoor te breed: een klantdoel buiten de eigen
    toegestane subnetten moet in zijn opdrachtrapport wel blijven meetellen."""
    if ip_str is None:
        return False
    try:
        ip = ipaddress.ip_address(str(ip_str).split("/")[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    for net in config.SCOPE_NEVER_TOUCH:
        try:
            if ip in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            return True   # fail-safe: foute regel = niet meetellen, zoals de scope-poort
    return False


def telt_in_kerncijfers(f: dict) -> bool:
    """Webcheck 20-12 point 2: the one rule for "does this open finding count in the
    dashboard, the report and /metrics?". The dashboard and /metrics only counted
    findings on a target that is in scope, the report also counted findings without
    a target or on a target taken out of scope (dashboard "0", report "5 open").
    Now all three use this rule: a linked target that is in scope (tgt_in_scope)
    and not excluded by finding_telt_mee. Findings outside it stay visible on the
    dashboard under "orphaned / out of scope" and on the target page."""
    return bool(f.get("target_id")) and bool(f.get("tgt_in_scope")) and finding_telt_mee(f)


def finding_telt_mee(f: dict) -> bool:
    """Eén regel voor 'telt deze open bevinding mee in de kerncijfers?' (webcheck 13-12
    punt 1). Gedeeld door dashboard, rapport en metrics zodat ze dezelfde telling
    geven. Verwacht de doelvelden tgt_gearchiveerd en tgt_ip (via een JOIN op targets).
    Niet mee: gearchiveerd doel of doel in de nooit-aanraken-lijst. Er wordt NIETS in
    de database gesloten; de bevindingen blijven als historiek op de doelpagina."""
    if f.get("tgt_gearchiveerd"):
        return False
    return not in_nooit_aanraken(f.get("tgt_ip"))
