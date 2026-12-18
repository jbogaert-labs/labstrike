# Wireshark-plugin `pentest.lua`

Een Lua-postdissector voor Wireshark en tshark die elk pakket langs de detectieregels van
de infra-module **Verkeer (Wireshark)** haalt (zie `docs/infra-pentest.md`). Wat de module
rapporteert, zie je in Wireshark terug op exact dezelfde pakketten.

> Enkel voor verkeer van je eigen netwerk of met schriftelijke toestemming. De plugin leest
> enkel wat Wireshark al ontleedde, verstuurt niets en zet nooit een wachtwoord, hash,
> cookie of community in een veld: enkel *dat* er iets in klare tekst ging.

## Installeren in Wireshark (desktop)

1. Zoek je persoonlijke pluginmap: **Help > About Wireshark > Folders > Personal Lua Plugins**
   (Linux meestal `~/.local/lib/wireshark/plugins/`, Windows `%APPDATA%\Wireshark\plugins\`,
   macOS `~/.local/lib/wireshark/plugins/`).
2. Kopieer `pentest.lua` daarheen en herlaad de Lua-plugins (**Analyze > Reload Lua Plugins**,
   Ctrl+Shift+L) of herstart Wireshark.
3. Open een vangst. Handige filters:

| Filter | Toont |
|---|---|
| `pentest` | elk pakket met een bevinding |
| `pentest.ernst == "hoog"` | enkel de hoge (ook `kritiek`, `middel`, `laag`, `info`) |
| `pentest.check == "llmnr"` | één regel (id's: zie hieronder) |
| `pentest.host == 10.0.20.10` | bevindingen over één host (als tekst: `pentest.host == "10.0.20.10"`) |

**Analyze > Expert Information**, groep *Security*, toont alle bevindingen per ernst.

## tshark

```bash
# Overzicht per pakket
tshark -n -X lua_script:pentest.lua -r vangst.pcapng -Y pentest \
  -T fields -E occurrence=a -E aggregator='|' \
  -e frame.number -e pentest.check -e pentest.ernst -e pentest.host -e pentest.poort -e pentest.detail

# De lijst met regels (id, ernst, titel)
tshark -X lua_script:pentest.lua -X lua_script1:--regels -r vangst.pcapng -c 1 -q
```

Met de stack (`docker compose up -d`) zit tshark met de plugin in de container
`pentest-wireshark`:

```bash
docker cp vangst.pcapng pentest-wireshark:/tmp/v.pcapng
docker exec pentest-wireshark tshark -n -X lua_script:/opt/pentest/pentest.lua -r /tmp/v.pcapng -Y pentest
docker exec pentest-wireshark rm -f /tmp/v.pcapng
```

tshark laadt geen Lua-plugins als het als root draait; de container draait als niet-root.

## Regels

| Id | Ernst | Wat |
|---|---|---|
| `telnet-klaretekst` | hoog | Telnet-sessie |
| `rsh-rlogin` | hoog | rsh/rlogin |
| `ftp-login-klaretekst` | hoog | FTP `PASS` zonder TLS |
| `ftp-klaretekst` | middel | FTP zonder TLS |
| `http-basic-klaretekst` | hoog | `Authorization: Basic` via http |
| `http-wachtwoord-klaretekst` | hoog | POST-formulier met een wachtwoordveld via http |
| `http-cookie-klaretekst` | laag | `Set-Cookie` via http |
| `mail-login-klaretekst` | hoog | POP3 USER/PASS, IMAP LOGIN/AUTHENTICATE, SMTP AUTH zonder TLS |
| `smtp-klaretekst` | laag | SMTP `MAIL FROM` zonder STARTTLS |
| `snmp-v1v2c` | middel (hoog bij `public`/`private`) | SNMP-community in klare tekst |
| `ldap-simple-bind` | hoog | LDAP simple bind zonder TLS |
| `tls-oud-protocol` | middel (hoog bij SSLv3) | Server Hello met TLS 1.0/1.1 of SSL |
| `tls-zwakke-cipher` | middel | Server Hello met RC4, NULL, EXPORT, (3)DES, anon, MD5 |
| `smbv1` | middel | SMB1 |
| `smb-signing-niet-vereist` | laag | SMB2 Negotiate Response zonder *signing required* |
| `ntlmv1` | hoog | NTLMv1-antwoord (24 bytes) |
| `kerberos-rc4` | laag | AS-REP/TGS-REP met etype 23 |
| `llmnr` | middel | LLMNR-vraag |
| `nbns` | middel | NBNS-vraag |
| `mdns` | info | mDNS |
| `wpad` | middel | DNS/NBNS-vraag naar `wpad` |
| `dns-axfr` | hoog | AXFR-antwoord met records |
| `dhcp-meerdere-servers` | hoog | DHCP Offer/ACK van een tweede server |
| `arp-dubbel-ip` | hoog | hetzelfde IP met een ander MAC-adres |
| `ipv6-ra` | info | IPv6 Router Advertisement |
| `ipv6-ra-meerdere` | middel | RA van een tweede router |
| `cdp-lldp` | laag | CDP/LLDP |
| `routing-auth-klaretekst` | middel (hoog bij HSRP `cisco`) | HSRP/VRRP/OSPF/RIP met wachtwoord in klare tekst |
| `db-wachtwoord-klaretekst` | hoog | PostgreSQL password-bericht zonder TLS |
| `db-zonder-tls` | middel | leesbare MySQL/MariaDB- of PostgreSQL-sessie |
| `vnc-klaretekst` | middel | VNC/RFB |
| `rdp-standaard-beveiliging` | middel | RDP zonder TLS/NLA |
| `ssh-v1` | hoog | SSH protocol 1 |
| `tftp` | laag | TFTP |
| `syslog-klaretekst` | info | syslog over UDP |

Een nieuwe regel: voeg hem toe in `REGELS` van `pentest.lua` én in `CATALOGUS` van
`backend/infra_verkeer.py` (met fixadvies en vertaling in `web/locales/*.json`), en een
voorbeeldpakket in `tests/data/maak_verkeer_pcap.py`. `tests/test_infra_verkeer.py` bewaakt
dat de drie gelijk lopen.
