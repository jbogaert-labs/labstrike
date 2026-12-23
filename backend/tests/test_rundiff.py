# =============================================================================
# backend/tests/test_rundiff.py  -  Tests voor run-verschillen + ntfy-melding
# =============================================================================
# WAT:   Test de pure diff-logica (nieuw/weg/erger), de severity-drempel, de opmaak
#        van de melding, het bundelen per cyclus en het versturen naar ntfy — ZONDER
#        database of netwerk (db en httpx worden vervangen door stubs).
# WAAROM: de kernbelofte is "alleen een melding als er iets veranderde"; dat moet
#        aantoonbaar kloppen zonder een draaiende stack.
# Draaien: python -m unittest discover -s backend/tests -t .
# =============================================================================
import os
import tempfile
import unittest
from unittest import mock

from backend import meldproblemen, ntfy, rundiff
from backend.config import config


def f(fid, sev="MIDDEL", title="t", port=22):
    return {"id": fid, "severity": sev, "title": title, "port": port, "proto": "tcp"}


class TestBereken(unittest.TestCase):
    def test_niets_veranderd_is_leeg(self):
        voor = {"F-1": {"status": "Bevestigd", "severity": "MIDDEL"}}
        v = rundiff.bereken(voor, [f("F-1")], [])
        self.assertTrue(rundiff.is_leeg(v))

    def test_nieuw_erger_weg(self):
        voor = {
            "F-oud": {"status": "Te verifiëren", "severity": "LAAG"},
            "F-terug": {"status": "Opgelost", "severity": "HOOG"},
        }
        gezien = [f("F-nieuw", "HOOG"), f("F-oud", "KRITIEK"), f("F-terug", "HOOG")]
        v = rundiff.bereken(voor, gezien, [f("F-weg", "MIDDEL")])
        self.assertEqual([i["id"] for i in v["nieuw"]], ["F-nieuw", "F-terug"])
        self.assertTrue(v["nieuw"][1]["teruggekeerd"])
        self.assertEqual(v["erger"][0]["id"], "F-oud")
        self.assertEqual(v["erger"][0]["was"], "LAAG")
        self.assertEqual([i["id"] for i in v["weg"]], ["F-weg"])

    def test_menselijke_beslissing_geen_verschil(self):
        # Vals positief / geaccepteerd risico opnieuw zien (zelfs ernstiger) = geen melding.
        voor = {"F-1": {"status": "Geaccepteerd risico", "severity": "LAAG"}}
        self.assertTrue(rundiff.is_leeg(rundiff.bereken(voor, [f("F-1", "HOOG")], [])))

    def test_minder_erg_is_geen_verschil(self):
        voor = {"F-1": {"status": "Bevestigd", "severity": "HOOG"}}
        self.assertTrue(rundiff.is_leeg(rundiff.bereken(voor, [f("F-1", "LAAG")], [])))

    def test_dubbele_bevinding_een_keer(self):
        v = rundiff.bereken({}, [f("F-1"), f("F-1")], [])
        self.assertEqual(len(v["nieuw"]), 1)

    def test_drempel(self):
        v = {"nieuw": [f("a", "INFO"), f("b", "HOOG")], "weg": [f("c", "LAAG")], "erger": []}
        g = rundiff.filter_min_severity(v, "MIDDEL")
        self.assertEqual([i["id"] for i in g["nieuw"]], ["b"])
        self.assertEqual(g["weg"], [])


class TestMelding(unittest.TestCase):
    """Opmaak van het probleem 'bevindingen op doel X' (meldproblemen.py)."""

    def test_titel_en_markering(self):
        maak = meldproblemen.tekst_bevindingen("kloon-12")
        items = {"a": {**f("a", "HOOG", "Zwakke SSH")}, "b": {**f("b", "MIDDEL")}}
        titel, tekst = maak(items, ["a"], {"herhalingen": 0})
        self.assertEqual(titel, "LabStrike: 2 open bevindingen op kloon-12")
        self.assertIn("+ nieuw [HOOG] Zwakke SSH :22/tcp", tekst)
        self.assertIn("• open [MIDDEL] t :22/tcp", tekst)
        self.assertEqual(meldproblemen.prio_voor_severity("HOOG"), ntfy.PRIO_DEGRADED)

    def test_lange_melding_afgekapt(self):
        maak = meldproblemen.tekst_bevindingen("x")
        items = {str(i): f(str(i)) for i in range(60)}
        _, tekst = maak(items, [], {"herhalingen": 3})
        self.assertLessEqual(len(tekst.splitlines()), meldproblemen.MAX_REGELS + 2)
        self.assertIn("meer", tekst.splitlines()[-2])
        self.assertIn("3x opnieuw gezien", tekst.splitlines()[-1])


class TestVerwerkEnBundel(unittest.TestCase):
    """verwerk_run met een gestubde DB: geen verschil -> geen DB-rij en geen melding;
    binnen gebundeld() -> precies één melding voor meerdere runs/doelen."""

    def setUp(self):
        self.inserts = []
        self.db = mock.patch.object(rundiff, "db")
        dbm = self.db.start()
        dbm.query.return_value = []
        dbm.execute.side_effect = lambda sql, p=(): (
            self.inserts.append(p) or {"id": len(self.inserts)} if "INSERT" in sql else None)
        self.verstuur = mock.patch.object(rundiff.ntfy, "verstuur").start()
        mock.patch.object(rundiff.ntfy, "enabled", return_value=True).start()
        # Geen actieve opdracht: rundiff vraagt die buiten de gestubde db om op. Zonder
        # deze stub hing de titel af van de test-DB (de UI-rooktest maakt 'Homelab'
        # actief aan -> '[opdracht #N] ...'), dus rood afhankelijk van de testvolgorde.
        mock.patch("backend.engagements.actief", return_value=None).start()

    def tearDown(self):
        mock.patch.stopall()

    def test_geen_verschil_geen_melding(self):
        voor = {"F-1": {"status": "Bevestigd", "severity": "MIDDEL"}}
        rundiff.verwerk_run({"id": 1, "ip": "10.0.0.1"}, 5, voor, [f("F-1")], [])
        self.assertEqual(self.inserts, [])
        self.verstuur.assert_not_called()

    def test_los_run_meldt_meteen(self):
        rundiff.verwerk_run({"id": 1, "ip": "10.0.0.1"}, 5, {}, [f("F-1")], [])
        self.assertEqual(len(self.inserts), 1)
        self.verstuur.assert_called_once()

    def test_bundel_een_melding_per_doel(self):
        # Centraal meldsysteem: één probleem (= één melding) per doel, ook al draaiden
        # er meerdere runs op dat doel binnen de cyclus.
        with rundiff.gebundeld():
            with rundiff.gebundeld():  # genest (hertest binnen cyclus)
                rundiff.verwerk_run({"id": 1, "ip": "10.0.0.1"}, 5, {}, [f("F-1")], [])
            rundiff.verwerk_run({"id": 1, "ip": "10.0.0.1"}, 6, {}, [f("F-2")], [])
            rundiff.verwerk_run({"id": 2, "ip": "10.0.0.2"}, 7, {}, [f("F-3")], [])
            self.verstuur.assert_not_called()
        self.assertEqual(self.verstuur.call_count, 2)
        per_id = {c[1]["probleem_id"]: c[0][0] for c in self.verstuur.call_args_list}
        self.assertEqual(per_id["pentest-doel-1"], "LabStrike: 2 open bevindingen op doel #1")
        self.assertEqual(per_id["pentest-doel-2"], "LabStrike: 1 open bevinding op doel #2")

    def test_onder_drempel_geen_melding(self):
        with mock.patch.object(config, "NTFY_MIN_SEVERITY", "HOOG"):
            rundiff.verwerk_run({"id": 1, "ip": "10.0.0.1"}, 5, {}, [f("F-1", "LAAG")], [])
        self.verstuur.assert_not_called()


class TestNtfy(unittest.TestCase):
    def test_uit_zonder_url(self):
        with mock.patch.object(config, "NTFY_URL", ""), mock.patch.object(config, "NTFY_TOPIC", "t"):
            self.assertFalse(ntfy.enabled())
            with self.assertRaises(ntfy.NtfyError):
                ntfy.verstuur("a", "b")

    def test_post_met_token_uit_bestand(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("tk_geheim\n")
        os.chmod(fh.name, 0o600)
        antwoord = mock.Mock(status_code=200)
        with mock.patch.object(config, "NTFY_URL", "https://ntfy.lan/"), \
             mock.patch.object(config, "NTFY_TOPIC", "pentest"), \
             mock.patch.object(config, "NTFY_TOKEN_FILE", fh.name), \
             mock.patch.object(ntfy.httpx, "post", return_value=antwoord) as post:
            ntfy.verstuur("Titel → é", "tekst")
        os.unlink(fh.name)
        url = post.call_args[0][0]
        kw = post.call_args[1]
        self.assertEqual(url, "https://ntfy.lan")
        self.assertEqual(kw["json"]["topic"], "pentest")
        self.assertEqual(kw["headers"]["Authorization"], "Bearer tk_geheim")

    def test_fout_zonder_url_in_tekst(self):
        with mock.patch.object(config, "NTFY_URL", "https://ntfy.lan"), \
             mock.patch.object(config, "NTFY_TOPIC", "geheim-topic"), \
             mock.patch.object(config, "NTFY_TOKEN", "tk_x"), \
             mock.patch.object(ntfy.httpx, "post", return_value=mock.Mock(status_code=403)):
            with self.assertRaises(ntfy.NtfyError) as ctx:
                ntfy.verstuur("a", "b")
        self.assertNotIn("geheim-topic", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
