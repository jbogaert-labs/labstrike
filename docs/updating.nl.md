# Updaten

Open **Over & updates** (rechtsboven op elke pagina). **Nu controleren** kijkt één keer
naar de releasebron (geen telemetrie) en toont de release-notes.

- **Zonder ClusterForge**: een beheerder drukt op **Bijwerken naar vX.Y.Z**: back-up,
  update, healthcheck en automatische rollback bij een fout. Eenmalig op de host de
  path-unit installeren (zie [`docs/updaten.md`](https://github.com/jbogaert-labs/pentest/blob/main/docs/updaten.md)).
- **Beheerd door ClusterForge** (enkel met `UPDATE_BEHEER=clusterforge`): de knop is geblokkeerd; werk bij in ClusterForge
  (Specificatie → Wijzigen… → Versie → Toepassen). De pagina toont de exacte stappen.
