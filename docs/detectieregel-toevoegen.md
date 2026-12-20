# Adding a new detection rule

A detection rule decides when the output of an nmap script becomes a finding. This page is
the step-by-step guide. A new **attack module** (a row in the catalogue) has its own guide
in `docs/runbook.md` (§11, "Adding a new exploit"). If that module uses a new NSE script,
follow this page afterwards.

The files and tests between backticks are checked in CI (`tests/test_detectieregel_doc.py`).
If one disappears, that test fails.

> **Rule of thumb:** a rule without real output as a test does not go in. Two rules once
> searched for text that nmap never writes and therefore never fired (SMB signing, RDP NLA).
> You only see that with real output.

## 1. Collect real output

Run the script yourself against a disposable clone with `-oX` and copy the `output`
attribute of the `<script>` element. You need at least two:

- **a case that must fire:** the vulnerable or bad configuration;
- **a case that must stay silent:** the safe configuration, "nothing found" or a script
  error (`ERROR: Script execution failed`).

Use the output exactly as it is, with its whitespace and line endings. Do not make up text.

## 2. Write the test first

Add an entry to `GEVALLEN` in `tests/test_nmap_echte_uitvoer.py`:

```python
"my-script": (OUTPUT_THAT_FIRES, "Title of the finding", OUTPUT_THAT_STAYS_SILENT),
```

Run `pytest tests/test_nmap_echte_uitvoer.py`. The test
`test_elke_regel_heeft_een_voorbeeld` (every rule has an example) now fails, because the
rule does not exist yet. That is expected.

## 3. Write the rule

Add a key to `RULES` in `backend/findings.py` (the key is the script id):

| Field | What | Watch out |
|---|---|---|
| `match` | Regular expression (case-insensitive) that must match the output | As narrow as possible. Search for text that nmap really writes. |
| `negeer` | Expression that suppresses the finding, or `None` | Must not also appear in the bad output. `required` once also matched `not required`. |
| `titel` | Fixed title, `Group: problem` | Never anything from the output: the title determines the finding's id. |
| `severity` | `KRITIEK`, `HOOG`, `MIDDEL`, `LAAG`, `INFO` (critical, high, medium, low, info), or `None` | `None` = derived from the attack module's score. |
| `why` | Why this is a problem, plus the fix | Appears literally in the customer report. |
| `web_redact` | `True` for a web script | Then only "type + path" is stored, never the content. |

The evidence always goes through redaction (passwords, tokens and community strings become
`***`). If the script writes out passwords it found, also add a case to the password test in
`tests/test_nmap_echte_uitvoer.py`.

The rule's title and `why` text are Dutch source text: add their English translation to
`web/locales/en.json` (key `w.<Dutch text>`), see [translating](vertalen.md).
`tests/test_tweetaligheid.py` fails when it is missing.

## 4. Check that the test really proves something

- `pytest tests/test_nmap_echte_uitvoer.py` is green now.
- Break the `match` temporarily (for example a typo). The test must turn red. If it stays
  green, it does not test the rule.
- Remove the `negeer` temporarily. If the test with the safe output turns red, the
  `negeer` does its job.

## 5. Generate the documentation

```bash
python scripts/detectieregels.py
```

This rewrites `docs/detectieregels.md` from the code. Commit it along with the change. CI
runs `python scripts/detectieregels.py --controle` and fails if you forget.

## 6. After deploying

On a disposable clone:

1. Run the attack module with the script by hand from the target page.
2. Open the run (`/runs/{run_id}`) and compare the raw output with your example.
3. Check that the finding arrives with the right title and severity, and with redacted
   evidence.

If something still goes wrong at a customer, follow `docs/bevinding-betwisten.md`.
