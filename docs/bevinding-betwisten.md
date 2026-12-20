# Disputing a finding

This page is for the moment someone says: "this is not right". That can be the customer, a
colleague or yourself during triage. Follow the four steps in order and do not skip any:
each step can already give the answer.

The routes, files and statuses between backticks are checked in CI
(`tests/test_betwisten_doc.py`). If one disappears, that test fails.

Statuses are shown as the English interface labels them, followed by the value stored in
the database and used by the API (for example *False positive*, `Vals positief`).

> **Rule of thumb:** a finding never disappears silently. Every status change is recorded
> with name, time and note in the finding's audit trail and in the action log (`/logboek`).
> *Resolved* can only be set by a retest, never by a person.

## 1. Which rule produced this finding?

Every finding comes from one detection rule. Look up the title in
`docs/detectieregels.md`. For every rule it lists:

- which nmap script or tool it comes from;
- when it fires;
- when it deliberately stays silent (for example `NOT VULNERABLE` or `LIKELY VULNERABLE`).

The rules themselves are in `backend/findings.py`. If you suspect a rule is too broad, first
look at the examples in `tests/test_nmap_echte_uitvoer.py`. For every rule it contains real
output that must fire and output that must stay silent.

## 2. What did the tool really say?

Open the target at `/targets/{target_id}`. In the findings table, "Last seen" links to the
run (`/runs/{run_id}`). The run page shows:

- the exact command that ran;
- the raw output (`.log` or `.xml`); for large output only the last part.

Compare the raw output with the rule from step 1. Watch out for two things:

- **The evidence in the finding is redacted.** Passwords, tokens and community strings
  appear as `***`. For web tools (nikto, sqlmap) only the type and the path are stored,
  never the response body. That is not a bug: the raw output on the run page is the source.
- **The IP must match.** A finding for an IP other than the target is ignored and logged
  during processing. If you still see another IP, report it as a bug.

## 3. Retest: is it still there?

Click "↻ retest" in the findings table (`POST /findings/{finding_id}/hertest`). This runs
only the check of this finding again, through all gates. On production that is only allowed
read-only. The result appears in the "Follow-up" column:

| Result | Meaning |
|---|---|
| still present (`nog aanwezig`) | The check shows the finding again. |
| resolved (`opgelost`) | The target is reachable and the check no longer finds it. |
| undecided (`onbeslist`) | Not seen, but not confirmed gone either. The target was not confirmed reachable, it was a web tool without XML, or the output could not be processed. A retest then never closes anything. |
| blocked (`geblokkeerd`) | A gate refused (scope, target type, permission, time window). Nothing ran. |
| failed (`mislukt`) | The run itself failed. See the run page. |

Is the result *still present* and does the customer disagree? Then it is not a false
positive but a discussion about severity or risk. Go to step 4 with *Accepted risk*, not
with *False positive*.

## 4. Record the decision

Change the status in the "Triage" column (`POST /findings/{finding_id}/status`). Always
write a note: who said what, and why.

| Status | When | Note required? |
|---|---|---|
| False positive (`Vals positief`) | The rule fired, but the problem does not exist (steps 1 and 2 show why). | Not required, but strongly recommended |
| Accepted risk (`Geaccepteerd risico`) | The problem is real, but the customer deliberately accepts it. Give an end date. | Yes |
| Out of scope (`Buiten scope`) | The target or service is not part of the engagement. | Yes |
| To verify (`Te verifiëren`) | Reopen: back on the pile. | No |

What happens next:

- **Work list and score.** *False positive*, *Accepted risk* and *Out of scope* close the
  finding. It disappears from the work list and no longer counts in the score.
- **Report.** *False positive* and *Out of scope* are only counted in the report, not
  described.
- **Found again.** A later scan that finds the same finding again does **not** reopen a
  *False positive*. Only *Fixed* (`Gefixt`) and *Resolved* (`Opgelost`) go back to
  *To verify* when the problem comes back.
- **Duplicate.** If it is a copy of another finding, use
  `POST /findings/{finding_id}/dubbel` instead of *False positive*. Work then continues on
  the main finding.

## 5. Was the rule wrong?

If the finding is a false positive because the rule is too broad, you do not want to repeat
this for every customer. Open an issue. Add the real output to
`tests/test_nmap_echte_uitvoer.py` as an example that must stay silent, and adjust the rule
in `backend/findings.py`. Then run `python scripts/detectieregels.py` so that
`docs/detectieregels.md` is updated as well.
