# Privacy & telemetry

> 🇳🇱 Nederlands hieronder.

**There is no telemetry.** The app does not phone home, does not collect usage
statistics and does not send anything about your installation to the developer.

The app only makes outbound connections that **you configure**:

| Connection | When | What is sent |
|---|---|---|
| GitHub Releases (`UPDATE_RELEASES_URL`) | Only when an admin presses **Check now** on *About & updates* | A plain GET request (no data about your installation) |
| NVD / FIRST EPSS (`CVE_ENRICH_ENABLED`) | Only if enabled | Product/version as CPE and CVE IDs, never hosts or IPs |
| ntfy (`NTFY_URL`) | Only if a token is configured | Finding summaries, no IP addresses |
| ClusterForge (`CLUSTERFORGE_*`) | Only if configured | Inventory reads and findings for your own nodes |
| Ollama (`OLLAMA_URL`) | Only if `AI_ENABLED` | Findings for the local LLM; stays on your network |
| SSO provider (`AUTH_OIDC_*`) | Only if configured | Standard OpenID Connect sign-in |

**Crash reports** (*Admin > Crash reports*) stay on your server (`results/crashes/`,
redacted). Nothing is uploaded: an administrator downloads the export, reviews it and decides
whether to attach it to a GitHub issue. The "Report a bug" link only opens a pre-filled form
in your browser (version, install type, error title).

The language preference is stored in a cookie in your browser (`taal`), the session in a
signed cookie. Secrets live in `600` files on the host, never in the database or logs.

---

**Geen telemetrie.** De app maakt enkel uitgaande verbindingen die jij instelt (tabel
hierboven). De release-check gebeurt alleen als een beheerder op **Nu controleren** drukt.
Crashrapporten (*Beheer > Crashrapporten*) blijven op je server en worden nooit verstuurd;
een beheerder downloadt de export zelf en beslist of hij die aan een GitHub-issue hangt.
De taalkeuze staat in een cookie in je browser; geheimen in 600-bestanden op de host.
