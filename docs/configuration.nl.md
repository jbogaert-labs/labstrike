# Configuratie

Alle instellingen staan als omgevingsvariabelen in `config/config.env`. Geheimen nooit
daar: enkel het pad naar een 600-bestand (sleutels die eindigen op `_FILE`).

De volledige referentie, gegenereerd uit de code, staat in
[`docs/configuratie.md`](https://github.com/jbogaert-labs/pentest/blob/main/docs/configuratie.md).
De belangrijkste: `APP_TAAL`, `SCOPE_ALLOWED_SUBNETS`, `SCOPE_NEVER_TOUCH`, `AUTH_ENABLED`,
`UPDATE_BEHEER`, `UPDATE_RELEASES_URL`, `DOCS_URL`, `KOFFIE_URL`.
