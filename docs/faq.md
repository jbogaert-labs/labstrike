# FAQ

**Does it send data anywhere?** No telemetry. Only the services you configure; the
release check only on request. See PRIVACY.md.

**Can it break my systems?** Destructive tests only run on targets marked as throwaway
clones, after an automatic snapshot, inside the scope. Production targets are scan-only.
The red **STOP** button halts everything, also without sign-in.

**The dashboard says "locked".** No sign-in is configured yet. Create a local account
(see [Install](install.md)) or configure OIDC.

**The AI verdict stays empty.** Ollama must be reachable from the container and the
model name must match `ollama list` exactly. Set `AI_ENABLED=false` to run without AI.

**How do I add a language?** Copy `web/locales/en.json`, translate, open a PR.

**Where are the logs?** `docker compose logs orchestrator`; every action is also in the
immutable action log (`/logboek`).

**Something crashed. How do I report it?** Open *Admin > Crash reports*. Unexpected errors
are stored there (redacted, only on your server). Press **Export crash log**, read the file,
then **Report a bug on GitHub**: the form already holds the version and the error; drag the
exported file into the issue. Nothing is sent automatically. Turn it off with
`CRASH_RAPPORT=false` or on that page.
