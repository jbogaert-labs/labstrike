# Een bevinding betwisten

Deze pagina is voor het moment dat iemand zegt: "dit klopt niet". Dat kan de klant zijn,
een collega of jijzelf bij de triage. Volg de vier stappen in volgorde. Sla er geen over:
elke stap kan het antwoord al geven.

De routes, bestanden en statussen tussen backticks worden in CI nagekeken
(`tests/test_betwisten_doc.py`). Verdwijnt er een, dan faalt die test.

> **Vuistregel:** een bevinding verdwijnt nooit stil. Elke statuswijziging komt met
> naam, tijd en notitie in de audit van de bevinding en in het actielogboek (`/logboek`).
> "Opgelost" kan enkel een hertest zetten, nooit een mens.

## 1. Welke regel gaf deze bevinding?

Elke bevinding komt uit één detectieregel. Zoek de titel op in
`docs/detectieregels.md`. Daar staat per regel:

- uit welk nmap-script of welke tool ze komt;
- wanneer ze afgaat;
- wanneer ze bewust stil blijft (bv. `NOT VULNERABLE` of `LIKELY VULNERABLE`).

De regels zelf staan in `backend/findings.py`. Twijfel je of de regel te ruim is, kijk
dan eerst naar de voorbeelden in `tests/test_nmap_echte_uitvoer.py`. Daar staat per
regel echte uitvoer die moet afgaan en uitvoer die stil moet blijven.

## 2. Wat zei de tool echt?

Open het doel via `/targets/{target_id}`. In de bevindingentabel staat bij "Laatst
gezien" een link naar de run (`/runs/{run_id}`). Die runpagina toont:

- het exacte commando dat draaide;
- de ruwe output (`.log` of `.xml`), bij een grote output enkel het laatste stuk.

Vergelijk de ruwe output met de regel uit stap 1. Let op twee dingen:

- **Het bewijs in de bevinding is geredigeerd.** Wachtwoorden, tokens en community-strings
  staan er als `***`. Bij web-tools (nikto, sqlmap) staan er enkel het type en het pad,
  nooit de response-body. Dat is geen fout: de ruwe output op de runpagina is de bron.
- **Het IP moet kloppen.** Een bevinding voor een ander IP dan het doel wordt bij het
  verwerken genegeerd en gelogd. Zie je toch een ander IP, meld dat dan als bug.

## 3. Hertest: is het er nog?

Klik in de bevindingentabel op "↻ hertest" (`POST /findings/{finding_id}/hertest`). Dat
draait enkel de check van deze bevinding opnieuw, langs alle poorten. Op productie mag
dat enkel read-only. De uitslag komt in de kolom "Opvolgen":

| Uitslag | Betekenis |
|---|---|
| `nog aanwezig` | De check toont de bevinding opnieuw aan. |
| `opgelost` | Doel bereikbaar en de check vindt ze niet meer. |
| `onbeslist` | Niet gezien, maar ook niet bevestigd weg. Het doel was niet bevestigd bereikbaar, het was een web-tool zonder XML, of de uitvoer kon niet verwerkt worden. Een hertest sluit dan nooit iets. |
| `geblokkeerd` | Een poort weigerde (scope, doeltype, toestemming, venster). Er draaide niets. |
| `mislukt` | De run zelf faalde. Zie de runpagina. |

Is de uitslag `nog aanwezig` en is de klant het daar niet mee eens? Dan is het geen
"vals positief" maar een discussie over de ernst of het risico. Ga dan naar stap 4 met
`Geaccepteerd risico`, niet met `Vals positief`.

## 4. Vastleggen

Pas de status aan in de kolom "Triage" (`POST /findings/{finding_id}/status`). Schrijf
altijd een notitie: wie zei wat, en waarom.

| Status | Wanneer | Notitie verplicht? |
|---|---|---|
| `Vals positief` | De regel ging af, maar het probleem bestaat niet (stap 1 en 2 tonen waarom). | Niet verplicht, wel sterk aangeraden |
| `Geaccepteerd risico` | Het probleem is echt, maar de klant aanvaardt het bewust. Geef een einddatum. | Ja |
| `Buiten scope` | Het doel of de dienst hoort niet bij de opdracht. | Ja |
| `Te verifiëren` | Heropenen: terug op de stapel. | Nee |

Wat er daarna gebeurt:

- **Werklijst en score.** `Vals positief`, `Geaccepteerd risico` en `Buiten scope` sluiten
  de bevinding. Ze verdwijnt uit de werklijst en telt niet meer mee in de score.
- **Rapport.** `Vals positief` en `Buiten scope` worden in het rapport enkel geteld, niet
  beschreven.
- **Opnieuw gevonden.** Een volgende scan die dezelfde bevinding opnieuw vindt, heropent
  een `Vals positief` **niet**. Enkel `Gefixt` en `Opgelost` gaan terug naar
  `Te verifiëren` als het probleem terugkomt.
- **Dubbel.** Is het een kopie van een andere bevinding, gebruik dan
  `POST /findings/{finding_id}/dubbel` in plaats van `Vals positief`. Het werk loopt dan
  verder op de hoofdbevinding.

## 5. Was de regel fout?

Is de bevinding vals positief omdat de regel te ruim is, dan wil je dat niet bij elke klant
opnieuw doen. Maak er een backlogpunt van. Voeg de echte uitvoer toe aan
`tests/test_nmap_echte_uitvoer.py` als voorbeeld dat stil moet blijven, en pas de regel aan
in `backend/findings.py`. Draai daarna `python scripts/detectieregels.py` zodat
`docs/detectieregels.md` mee verandert.
