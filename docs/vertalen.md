# Translating

All UI text lives in `web/locales/<language>.json`. English (`en.json`) is the source for
new languages. To add a language, copy `en.json` to for example `de.json`, translate the
values, set `"taal.naam"` to the language's own name and open a pull request. Nothing else
is needed: the language appears in the language picker automatically. A test checks that
every file has all keys and the same `{placeholders}`.

## How it works

- **Default language per installation**: `APP_TAAL` (default `en`).
- **Language per user**: the language picker at the top right of every page (stored in a
  cookie for one year). It also works in locked mode and for read-only accounts.
- **In code**: never hard-code text in new screens. In templates use `{{ _t('key') }}` or,
  for text with markup from the translation file, `{{ _th('key', name=value) }}` (values
  are escaped). In Python use `i18n.t('key', language, name=value)`.
- **Missing translation**: first the default language, then English, then the key itself
  (visible, so it gets noticed).

## Text that comes from the backend

The backend writes its messages, finding titles and reasons in Dutch; those Dutch
sentences are the translation keys.

- **Findings and fixed messages**: titles and fix advice of all findings (web, infra,
  database) use keys of the form `w.<Dutch text>`. Dashboard messages after an action use
  `i18n.sjabloon`: the Dutch sentence with `{fields}` is the key.
- **Free-form reasons**: a reason is a Dutch sentence with values filled in. The locale
  files hold the template with `{v0}`, `{v1}`, … (or named fields), and `i18n.reden()`
  recognises the filled-in sentence, translates the fixed parts and puts the values back.
  A reason made of several sentences (for example the watchdog reason) is translated
  sentence by sentence. For every new `raise ValueError(f"...")` or `reden=f"..."`, add the
  template to both locale files.
- **One sentence, one f-string**: never glue a sentence together with `+` or `+=`
  (`"No rights for: " + list`); write a single f-string so `i18n.reden()` recognises it
  as a whole.
- **In templates** always show backend text with the `|_w` filter.
- **ntfy messages** use the host's language (`APP_TAAL`); the Markdown download of web,
  infra and database runs, the report and the export use the user's or report's language.

## What is checked

- `tests/test_tweetaligheid.py` fails when a new check has no English translation.
- `tests/test_vertaling_ntfy_md.py` checks the ntfy and Markdown sentences.
- `tests/test_vertalingen.py` checks that all locale files have the same keys and
  placeholders.

## Deliberately not translated

Container log lines, metric and label names of `/metrics`, enum values in the database and
the API, and user input itself.
