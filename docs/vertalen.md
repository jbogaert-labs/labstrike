# Vertalen / Translating

> English: all UI text lives in `web/locales/<language>.json`. English (`en.json`) is the
> source. To add a language, copy `en.json` to e.g. `de.json`, translate the values, set
> `"taal.naam"` to the language's own name, and open a PR. Nothing else is needed: the
> language appears in the language picker automatically. A test checks every file has all
> keys and the same `{placeholders}`.

- **Standaardtaal per installatie**: `APP_TAAL` (standaard `en`, voor de publieke release).
- **Taal per gebruiker**: de taalkiezer rechtsboven op elke pagina (bewaard in een cookie,
  1 jaar). Werkt ook in de vergrendelde stand en voor alleen-lezen-accounts.
- **In code**: nooit tekst hardcoden in nieuwe schermen. In templates `{{ _t('sleutel') }}`
  of, voor tekst met opmaak uit het vertaalbestand, `{{ _th('sleutel', naam=waarde) }}`
  (waarden worden ge-escapet). In Python `i18n.t('sleutel', taal, naam=waarde)`.
- **Ontbreekt een vertaling**: eerst de standaardtaal, dan Engels, dan de sleutel zelf
  (zichtbaar, zodat het opvalt).
- **Stand van zaken (14-12)**: alle schermen (templates) lopen via de vertaalbestanden.
  Ook vertaald: titels en fixadvies van alle bevindingen (web, infra, database; sleutels
  `w.<Nederlandse tekst>`), het oordeel, de dashboardmeldingen na een actie
  (`i18n.sjabloon`: de NL-zin met `{velden}` is de sleutel) en de foutpagina's 403/413/500.
  `tests/test_tweetaligheid.py` kleurt rood als een nieuwe check geen Engelse vertaling heeft.
- **Ronde 3 (14-12)**: ook vertaald: ntfy-meldingen (in de taal van de box, `APP_TAAL`),
  de Markdown-download van web-, infra- en database-runs (taal van de gebruiker) en vrije
  foutredenen uit de backend. Een reden is een NL-zin met ingevulde waarden; in de
  locales staat het sjabloon met `{v0}`, `{v1}`... (of benoemde velden) en `i18n.reden()`
  herkent de ingevulde zin, vertaalt de vaste delen en zet de waarden terug. Nieuwe
  `raise ValueError(f"...")` of `reden=f"..."`: zet het sjabloon in beide locales.
  `tests/test_vertaling_ntfy_md.py` controleert de ntfy- en Markdown-zinnen.
- **Ronde 4 (16-12, v0.9.1)**: titels/uitleg van alle detectieregels, de exploit-catalogus
  (naam + beschrijving uit de seeds), infra-velden en -notities, login- en foutpagina's
  (`auth.*`), de CLI's (in `APP_TAAL`), het rapport en de export (titel, uitleg, module in de
  rapporttaal) en het herstelvoorstel op de doelpagina. Regel: plak geen zin aan elkaar met
  `+` of `+=` (`"Geen rechten voor: " + lijst`); schrijf één f-string, dan herkent
  `i18n.reden()` hem als geheel. Toon backendtekst in een template altijd met `|_w`.
- **Ronde 5 (17-12, v0.9.2)**: de laatste plekken waar een template backendtekst zonder
  `|_w` toonde (ernst in het run-verschil en de vergelijking, waarschuwingen bij het
  vergelijken, scanprofiel, trigger, afbreekreden, opdracht-events, foutmelding en
  "nu dicht"-reden op Opdrachten, CF-patchstatus, release-check) en de 404-teksten van de
  web-, infra- en databasemodule. `i18n.reden()` vertaalt nu ook een reden die uit
  meerdere zinnen bestaat (watchdog) zin per zin.
- **Bewust Nederlands/ongewijzigd**: logregels in de containerlog, metric- en labelnamen van
  `/metrics`, enum-waarden in de database en de API, en de gebruikersinvoer zelf.
- **Nog Nederlands**: de interne
  ontwikkeldocs in `docs/*.md` zonder `.nl.md`-tegenhanger. De publieke documentatie
  (`docs/<pagina>.md` + `<pagina>.nl.md`) is volledig tweetalig.
