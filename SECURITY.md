# Security policy

> 🇳🇱 Nederlands hieronder.

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

- Use GitHub's **private vulnerability reporting** ("Security" tab → "Report a vulnerability")
  on this repository.
- Include: affected version (see *About & updates* in the app), steps to reproduce,
  impact, and any proof of concept. Leave out real hostnames, IPs, tokens or customer data.
- You will get an acknowledgement within **7 days** and a status update at least every
  **14 days** until the issue is resolved.
- Please give us reasonable time to release a fix before public disclosure (coordinated
  disclosure, normally up to 90 days). We credit reporters in the release notes unless
  you prefer otherwise.

## Supported versions

Only the **latest release** receives security fixes. Update via *About & updates*
(one-click update with backup and rollback) or through ClusterForge.

## Reviews

The code is checked by a separate AI-assisted security review and by scanners in CI. No human third
party has audited this project yet.

## Scope

In scope: this application (web UI, API, update scripts, Docker setup).
Out of scope: findings that require an already compromised host, the documented residual
risks in `docs/architectuur.md`, and attacks the tool performs against targets you configured
yourself.

---

## Een kwetsbaarheid melden (NL)

Open **geen publieke issue**. Gebruik de privé-melding van GitHub (tabblad "Security" →
"Report a vulnerability"). Vermeld versie, stappen, impact, en laat echte hostnamen, IP's,
tokens en klantgegevens weg. Nog geen enkele externe persoon heeft dit project geaudit. Je krijgt binnen 7 dagen een ontvangstbevestiging en
minstens om de 14 dagen een stand van zaken. Enkel de nieuwste release krijgt fixes.
