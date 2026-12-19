# FAQ

**Stuurt het gegevens door?** Geen telemetrie; enkel naar diensten die je zelf instelt,
de release-check alleen op vraag. Zie PRIVACY.md.

**Kan het mijn systemen stukmaken?** Destructieve tests enkel op wegwerp-klonen, na een
automatische snapshot, binnen de scope. Productie = enkel scans. De rode **STOP** legt
alles stil, ook zonder login.

**Het dashboard is "vergrendeld".** Er is nog geen login: maak een lokaal account of stel
OIDC in.

**Het AI-oordeel blijft leeg.** Ollama moet bereikbaar zijn en de modelnaam moet exact
overeenkomen met `ollama list`. `AI_ENABLED=false` werkt zonder AI.

**Een taal toevoegen?** Kopieer `web/locales/en.json`, vertaal en open een PR.

**Er crashte iets. Hoe meld ik dat?** Open *Beheer > Crashrapporten*. Onverwachte fouten
staan daar (geredigeerd, enkel op je server). Druk op **Crashlog exporteren**, lees het
bestand na en druk op **Bug melden op GitHub**: het formulier bevat al de versie en de
fout; sleep het bestand in het issue. Er wordt niets automatisch verstuurd. Uitzetten kan
met `CRASH_RAPPORT=false` of op die pagina.
