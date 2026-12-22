"""MkDocs hook: every page starts with a short note for people who used the one-line install.

WHY: the pages are written for the source stack, while most readers install with one command.
A hook keeps the note in one place and out of the Markdown files, which are also read on
GitHub. tests/test_docs_site.py checks that every published page gets it.
"""
import re

NOTE = {
    "en": """!!! tip "Installed with the one-line command?"
    - Settings are in `/opt/pentest/.env` (Windows: `%USERPROFILE%\\pentest\\.env`), not in
      `config/config.env`. Apply a change with `docker compose up -d` in that folder.
      [These variables work there]({config}#one-line-install).
    - Update by running the install command again.
    - The Docker socket is not mounted. Anything that needs the attacker container, the scheduler or
      snapshots is part of the [full stack]({install}#from-source-full-stack).
""",
    "nl": """!!! tip "Geïnstalleerd met het commando van één regel?"
    - De instellingen staan in `/opt/pentest/.env` (Windows: `%USERPROFILE%\\pentest\\.env`), niet in
      `config/config.env`. Pas een wijziging toe met `docker compose up -d` in die map.
      [Deze variabelen werken daar]({config}#installatie-met-een-regel).
    - Bijwerken doe je door het installatiecommando opnieuw te draaien.
    - De Docker-socket is niet gemount. Wat de aanvalscontainer, de planner of snapshots nodig heeft,
      hoort bij de [volledige stack]({install}#vanaf-de-broncode-volledige-stack).
""",
}


def on_page_markdown(markdown, page, config, files):
    # The language of the site being built: an English-only page on the Dutch site gets the Dutch note.
    lang = "nl" if str(config["theme"]["language"]) == "nl" else "en"
    note = NOTE[lang].format(config="configuration.md", install="install.md")
    # Directly below the first heading; a page without one gets the note on top.
    kop = re.search(r"^# .+$", markdown, re.M)
    i = kop.end() if kop else 0
    return f"{markdown[:i]}\n\n{note}\n{markdown[i:].lstrip()}"
