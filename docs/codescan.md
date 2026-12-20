# Code scan of own repositories and images

The code-scan module runs the public security scanners that our CI uses against the
**source code and published container images of our own projects**, on demand, and bundles
the results per project. It prepares the next round of hardening: one overview per project
of leaked secrets, vulnerable dependencies, risky code patterns and repository hygiene.

- UI: **Code scan of own repositories and images** (`/codescan`) on the dashboard.
- API: `GET /api/codescan`, `GET /api/codescan/runs/{id}` (JSON), `GET /codescan/runs/{id}.md` (Markdown).
- CLI on the server: `docker compose exec orchestrator python -m backend.codescan --status`,
  `--project <slug>` (repeatable) or `--all`.
- Code: `backend/codescan.py` (scope, commands, parsers, de-duplication, runs),
  `backend/codescan_web.py` (routes), `Dockerfile.codescan` (the scanners).

## Scanners

| Tool | Runs on | What it finds | Severity |
|---|---|---|---|
| gitleaks | repository, full git history | secrets (API keys, tokens, private keys) | high |
| Semgrep | repository | risky code patterns (SAST), rule set `CODESCAN_SEMGREP_CONFIG` | ERROR high, WARNING medium, INFO low |
| Trivy | repository (`fs`) and every image | known vulnerabilities in dependencies, misconfigurations (Dockerfile, compose, IaC) | as reported |
| Grype | repository (`dir:`) and every image | known vulnerabilities (second opinion) | as reported |
| pip-audit | each `requirements*.txt` | Python advisories (PyPA / OSV) | medium unless Trivy/Grype report the same CVE higher |
| npm audit | each `package-lock.json` | npm advisories | as reported |
| govulncheck | each `go.mod` | Go advisories, ranked by reachability | high = vulnerable function is called, low = package imported, info = module only |
| OpenSSF Scorecard | the GitHub repository | branch protection, pinned actions, token permissions, ... | Scorecard risk level when a check scores below 5/10, low for 5-9 |

Findings that several tools report for the same package and version (shared CVE, GHSA,
PYSEC or GO id) are merged into one finding that lists every tool and keeps the highest
severity. A run stores, per tool, its status (`ok`, `partly`, `error`, `skipped`,
`not applicable`), the number of targets and findings, and a short note.

## Projects and scope

A project is:

- **this platform** (slug `pentest`): `CODESCAN_PLATFORM_REPO` and `CODESCAN_PLATFORM_IMAGES`;
- every entry of `config/eigen-projecten.json`: its `repo`, plus an optional list `images`, e.g.
  `"images": ["ghcr.io/<owner>/<app>:latest"]`.

Only these targets are scanned:

- repositories at `https://github.com/<owner>/<name>` whose owner is in `CODESCAN_EIGENAARS`;
- images that start with one of `CODESCAN_IMAGE_PREFIXEN` (for example `ghcr.io/<owner>/`).

Anything else is shown as out of scope and never reaches a command. A project with no
target in scope cannot be started.

## Safety

- **No server is touched.** The scanners read a git clone and query GitHub, the container
  registry and public advisory databases (semgrep.dev for the rule set, the Trivy and Grype
  vulnerability databases, PyPI/OSV, the npm registry, the Go vulnerability database).
  Production systems are never scanned by this module, so it needs no scan window.
- The `codescan` container is **not on the host network**, runs as a non-root user without
  capabilities, with a read-only filesystem. Only `/data` (a named volume with the
  vulnerability databases, module caches and the temporary clone) and `/tmp` are writable.
- Every command is written to the **action log before it runs** (`codescan.start` /
  `codescan.einde`), is bounded by `timeout` (`CODESCAN_TIMEOUT_MIN`) and stops on the
  STOP button or kill switch. One code scan runs at a time; the clone is deleted after
  every run, also when it fails or is stopped.
- **No secret values are stored**: gitleaks runs with `--redact` and only rule, file, line
  and commit are kept; Semgrep code snippets are dropped.
- The optional **GitHub token** (`CODESCAN_GITHUB_TOKEN_FILE`, read-only, mode 600) is passed
  in the environment of the single command that needs it (git clone of a private
  repository, Scorecard). It never appears in a command line, the action log or the clone's
  `.git/config`. Without a token, Scorecard is skipped and only public repositories can be cloned.

## Setup on the server

1. Build and start the container: `docker compose up -d --build codescan`.
2. Optional: put a read-only GitHub token (fine-grained, *Contents: read* and
   *Metadata: read* on the repositories to scan) in a file with mode 600 and set
   `CODESCAN_GITHUB_TOKEN_FILE` in `config.env`.
3. Add `images` to the projects in `config/eigen-projecten.json` that publish images.
4. Open `/codescan` and click **Scan now** for a project, or use the CLI.

The first run downloads the vulnerability databases into the `codescan-data` volume and
takes a few minutes longer. The code-scan container is part of the server stack
(`docker-compose.yml`) only: the plugin and one-line installs have no Docker socket in the
orchestrator, so the page shows the container as missing there.

## Configuration

| Key | Default | Meaning |
|---|---|---|
| `CODESCAN_CONTAINER` | `pentest-codescan` | container with the scanners |
| `CODESCAN_TOOLS` | all eight | scanners a run uses |
| `CODESCAN_EIGENAARS` | `jbogaert-labs` | GitHub owners whose repositories may be scanned |
| `CODESCAN_IMAGE_PREFIXEN` | `ghcr.io/jbogaert-labs/` | image prefixes that may be scanned |
| `CODESCAN_PLATFORM_REPO` | this repository | repository of project `pentest` (empty = leave out) |
| `CODESCAN_PLATFORM_IMAGES` | orchestrator, db, scanner | images of project `pentest` |
| `CODESCAN_TIMEOUT_MIN` | `20` | maximum minutes per scanner |
| `CODESCAN_SEMGREP_CONFIG` | `p/default` | Semgrep rule set |
| `CODESCAN_GIT_DIEPTE` | `0` | clone depth, 0 = full history |
| `CODESCAN_GITHUB_TOKEN_FILE` | empty | read-only GitHub token for Scorecard and private repositories |

## Updating a scanner

All versions are pinned in `Dockerfile.codescan` (base images by digest, Go tools by module
version, Python tools by hash in `deploy/codescan-requirements.txt`). Change the version,
rebuild, and let CI run the smoke test (`codescan-image` job). The header of
`deploy/codescan-requirements.txt` shows how to regenerate the hashes.
