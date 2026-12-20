# Backlog

Planned work, bugs and ideas are tracked as
[GitHub Issues](https://github.com/jbogaert-labs/pentest/issues). What has shipped is listed
per release in [CHANGELOG.md](CHANGELOG.md).

This file used to hold the internal work list from before the project moved to this
repository. All of its items are done and are covered by the 0.9.0 release notes, so the
list itself was removed to keep one source of truth.

## How work is picked up

- One change per pull request, with a green CI run (tests, leak scan, image builds).
- Security fixes go first, then bugs, then improvements to existing features.
- Destructive behaviour is never switched on by default: `SCHEDULER_INCLUDE_DESTRUCTIVE`
  stays `false` and every attack keeps its scope, target-type, permission and snapshot
  gates.
- No secrets, real IP addresses or hostnames in the repository; CI checks this on every
  pull request (`scripts/publiek-scan.sh`).

To propose something, open an issue with the *Feature request* or *Bug report* template.
