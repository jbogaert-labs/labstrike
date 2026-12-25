# Contributing

Thanks for wanting to help. This project is a hobby project maintained by one person, so
please keep changes small and focused. Issues and pull requests in English or Dutch are both fine.

> ⚖️ This tool attacks systems. Contributions that weaken a safety gate (scope, never-touch
> list, production = read-only, snapshot before destructive steps, kill switch, action log)
> will not be merged. Never test against systems you do not own or have no written
> permission for.

## Questions, ideas and bugs

- Questions and ideas: [Discussions](https://github.com/orgs/jbogaert-labs/discussions).
- Bugs: open an issue with the bug template. Redact IP addresses, host names and tokens
  from logs before you paste them.
- Security vulnerabilities: **never** in a public issue, see [SECURITY.md](SECURITY.md).

## Development setup

```bash
git clone https://github.com/jbogaert-labs/labstrike.git && cd labstrike
pip install -r backend/requirements.txt pytest ruff
python -m pytest -q tests backend/tests     # DB tests are skipped without a database
```

Running the full suite with a throwaway PostgreSQL, the browser smoke test and coverage is
described in [docs/testen.md](docs/testen.md) (Dutch). The stack itself:
`cp config/config.env.example config/config.env && docker compose up -d --build`.

## Before you open a pull request

Run what CI runs (`.github/workflows/ci.yml`):

```bash
ruff check --select F backend tests scripts
python scripts/configref.py --controle       # docs/configuratie.md up to date
python scripts/detectieregels.py --controle  # docs/detectieregels.md up to date
python scripts/namespace.py                  # all repo/image links use NAMESPACE
shellcheck -S warning docs/install.sh
mkdocs build --strict
python -m pytest -q tests backend/tests
```

CI also runs [gitleaks](https://github.com/gitleaks/gitleaks) (`.gitleaks.toml`).

## Rules

- **Tests** for every change in behaviour; a new detection rule needs a test with real
  (redacted) tool output, see [docs/detectieregel-toevoegen.md](docs/detectieregel-toevoegen.md).
- **Comments** say *what* and *why*, especially around a safety gate.
- **No secrets, real IP addresses or host names** in code, tests, docs or screenshots. Use
  example values (`10.0.0.0/16`, `example.com`, the demo net `10.20.30.0/24`).
- **Defaults stay safe and neutral:** empty scope, features that reach out are off until
  configured, nothing destructive by default.
- **UI text** goes into `web/locales/en.json` and `nl.json`, see [docs/vertalen.md](docs/vertalen.md).
- **Public docs** are `docs/<page>.md` (English) plus `docs/<page>.nl.md` (Dutch).
- **CHANGELOG.md**: add a line under *Unreleased*.
- **Repo/image owner**: never hard-code it; it lives in `NAMESPACE`
  (`python scripts/namespace.py --zet <org>` rewrites all links).

## License

By contributing you agree that your contribution is licensed under the
[GNU AGPL-3.0](LICENSE), like the rest of the project.
