# Een nieuwe detectieregel toevoegen

Een detectieregel beslist wanneer de uitvoer van een nmap-script een bevinding wordt. Deze
pagina is het stappenplan. Een nieuwe **aanvalsmodule** (een rij in de catalogus) heeft
een eigen stappenplan in `docs/runbook.md` (§11, "Nieuwe exploit toevoegen"). Heeft die module
een nieuw NSE-script, dan volg je daarna deze pagina.

De bestanden en tests tussen backticks worden in CI nagekeken
(`tests/test_detectieregel_doc.py`). Verdwijnt er een, dan faalt die test.

> **Vuistregel:** een regel zonder echte uitvoer als test komt er niet in. Twee regels
> zochten ooit tekst die nmap nooit schrijft en gingen daardoor nooit af (SMB-signing,
> RDP-NLA). Dat zie je enkel met echte uitvoer.

## 1. Verzamel echte uitvoer

Draai het script zelf op een wegwerp-kloon (VLAN 250) met `-oX` en kopieer het
`output`-attribuut van het `<script>`-element. Je hebt er minstens twee nodig:

- **een geval dat moet afgaan:** de kwetsbare of slechte configuratie;
- **een geval dat stil moet blijven:** de veilige configuratie, "niets gevonden" of een
  scriptfout (`ERROR: Script execution failed`).

Gebruik de uitvoer zoals ze is, met de witruimte en regeleindes. Verzin geen tekst.

## 2. Schrijf eerst de test

Voeg in `tests/test_nmap_echte_uitvoer.py` een regel toe aan `GEVALLEN`:

```python
"mijn-script": (UITVOER_DIE_AFGAAT, "Titel van de bevinding", UITVOER_DIE_STIL_BLIJFT),
```

Draai `pytest tests/test_nmap_echte_uitvoer.py`. De test
`test_elke_regel_heeft_een_voorbeeld` faalt nu, want de regel bestaat nog niet. Zo hoort het.

## 3. Schrijf de regel

Voeg in `backend/findings.py` een sleutel toe aan `RULES` (de sleutel is de script-id):

| Veld | Wat | Let op |
|---|---|---|
| `match` | Reguliere expressie (hoofdletterongevoelig) die op de uitvoer moet passen | Zo smal mogelijk. Zoek tekst die nmap écht schrijft. |
| `negeer` | Expressie die de bevinding tegenhoudt, of `None` | Mag niet ook in de slechte uitvoer staan. `required` ving ooit `not required` mee af. |
| `titel` | Vaste titel, `Groep: probleem` | Nooit iets uit de uitvoer: de titel bepaalt het id van de bevinding. |
| `severity` | `KRITIEK`, `HOOG`, `MIDDEL`, `LAAG`, `INFO`, of `None` | `None` = afgeleid uit de score van de aanvalsmodule. |
| `why` | Waarom dit een probleem is, plus de fix | Komt letterlijk in het rapport voor de klant. |
| `web_redact` | `True` voor een webscript | Dan wordt enkel "type + pad" bewaard, nooit de inhoud. |

Het bewijs gaat altijd door de redactie (wachtwoorden, tokens, community-strings worden
`***`). Schrijft het script gevonden wachtwoorden weg, voeg dan in
`tests/test_nmap_echte_uitvoer.py` ook een geval toe aan de wachtwoord-test.

## 4. Controleer dat de test echt iets bewijst

- `pytest tests/test_nmap_echte_uitvoer.py` is nu groen.
- Maak de `match` tijdelijk kapot (bv. een tikfout). De test moet rood worden. Blijft hij
  groen, dan test hij de regel niet.
- Haal de `negeer` tijdelijk weg. Wordt de test met de veilige uitvoer rood, dan doet de
  `negeer` zijn werk.

## 5. Genereer de documentatie

```bash
python scripts/detectieregels.py
```

Dat herschrijft `docs/detectieregels.md` uit de code. Commit die mee. CI draait
`python scripts/detectieregels.py --controle` en wordt rood als je dit vergeet.

## 6. Na de uitrol

De uitrol doet de orchestrator-sessie. Daarna, op een wegwerp-kloon:

1. Draai de aanvalsmodule met het script handmatig vanaf de doelpagina.
2. Open de run (`/runs/{run_id}`) en vergelijk de ruwe output met je voorbeeld.
3. Kijk of de bevinding binnenkomt met de juiste titel en ernst, en met geredigeerd bewijs.

Gaat er toch iets mis bij een klant, volg dan `docs/bevinding-betwisten.md`.
