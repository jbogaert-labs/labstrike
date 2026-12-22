# =============================================================================
# tests/test_engine_randen.py  -  Randen van de aanval-engine (backlog J4)
# =============================================================================
# WAT:   zonder docker en zonder DB (nep-container, nep-actielogboek):
#        (1) docker-socket weg en container weg geven EngineError, met een
#            'aanval.einde'-regel die de fout noemt (zodat het spoor sluit);
#        (2) nmap: de XML gaat met -oX in de container en wordt uitgelezen; een
#            mislukt of leeg uitlezen geeft xml_pad=None, nooit een crash; de
#            tijdelijke XML in de container wordt opgeruimd;
#        (3) exitcode ≠ 0 en een leeg stdout/stderr komen netjes terug; de
#            time-out van de scheduler wordt begrensd tussen 30 s en ATTACK_TIMEOUT;
#        (4) het statuslampje: draaiend, gestopt, socket weg.
# WAAROM: de runner rekent erop dat ELKE engine-fout als EngineError komt; anders
#        crasht de run en ruimt hij de snapshot niet op. engine.py stond op 86 %.
# =============================================================================
from types import SimpleNamespace

import pytest

from backend import engine
from backend.config import config

IP = "10.0.250.159"


class NepContainer:
    def __init__(self, exit_code=0, stdout=b"ok", stderr=b"", xml=b"<nmaprun/>", xml_exit=0,
                 cat_kapot=False, status="running"):
        self.cmds, self.status = [], status
        self.exit_code, self.stdout, self.stderr = exit_code, stdout, stderr
        self.xml, self.xml_exit, self.cat_kapot = xml, xml_exit, cat_kapot

    def exec_run(self, cmd, demux=False):
        self.cmds.append(cmd[-1])
        if demux:
            return SimpleNamespace(exit_code=self.exit_code, output=(self.stdout, self.stderr))
        if cmd[-1].startswith("cat "):
            if self.cat_kapot:
                raise RuntimeError("exec weg")
            return SimpleNamespace(exit_code=self.xml_exit, output=self.xml)
        return SimpleNamespace(exit_code=0, output=b"")


@pytest.fixture
def omgeving(monkeypatch, tmp_path):
    logregels = []
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(config, "ATTACK_TIMEOUT", 600)
    monkeypatch.setattr(engine.actielog, "log_actie",
                        lambda actie, **k: logregels.append((actie, k)) or len(logregels))
    return SimpleNamespace(logregels=logregels, pad=tmp_path)


def _met_container(monkeypatch, c):
    monkeypatch.setattr(engine, "_get_client",
                        lambda: SimpleNamespace(containers=SimpleNamespace(get=lambda n: c)))


# ---------------------------------------------------------------- (1) fouten
def test_docker_socket_weg_geeft_engine_error(monkeypatch):
    def geen():
        raise RuntimeError("socket weg")
    monkeypatch.setattr(engine, "_client", None)
    monkeypatch.setattr(engine.docker, "from_env", geen)
    with pytest.raises(engine.EngineError, match="docker-socket"):
        engine._get_client()


def test_container_weg_sluit_het_spoor(monkeypatch, omgeving):
    def weg(n):
        raise RuntimeError("404 No such container")
    monkeypatch.setattr(engine, "_get_client", lambda: SimpleNamespace(containers=SimpleNamespace(get=weg)))
    with pytest.raises(engine.EngineError, match="niet bruikbaar"):
        engine.run_attack(IP, None, "nmap {ip}", target_id=1, run_id=2)
    acties = [a for a, _ in omgeving.logregels]
    assert acties == ["aanval.start", "aanval.einde"]
    assert "FOUT" in omgeving.logregels[1][1]["resultaat"]


def test_socket_weg_tijdens_run_blijft_engine_error(monkeypatch, omgeving):
    def stuk():
        raise engine.EngineError("geen verbinding met de docker-socket: x")
    monkeypatch.setattr(engine, "_get_client", stuk)
    with pytest.raises(engine.EngineError, match="docker-socket"):
        engine.run_attack(IP, None, "nmap {ip}")


# ---------------------------------------------------------------- (2) nmap-XML
def test_nmap_xml_wordt_uitgelezen_en_opgeruimd(monkeypatch, omgeving):
    c = NepContainer()
    _met_container(monkeypatch, c)
    res = engine.run_attack(IP, None, "nmap -sV {ip}")
    assert "-oX /tmp/orch_" in c.cmds[0]
    assert res["xml_pad"] and open(res["xml_pad"], "rb").read() == b"<nmaprun/>"
    assert c.cmds[-1].startswith("rm -f /tmp/orch_")


@pytest.mark.parametrize("kw", [{"xml_exit": 1}, {"xml": b"  \n"}, {"cat_kapot": True}],
                         ids=["cat-faalt", "lege-xml", "exec-weg"])
def test_xml_ophalen_mislukt_geeft_geen_pad(monkeypatch, omgeving, kw):
    _met_container(monkeypatch, NepContainer(**kw))
    res = engine.run_attack(IP, None, "nmap {ip}")
    assert res["xml_pad"] is None and res["exit_code"] == 0


def test_geen_nmap_geen_xml(monkeypatch, omgeving):
    c = NepContainer()
    _met_container(monkeypatch, c)
    res = engine.run_attack(IP, 80, "nikto -h {ip} -p {port}")
    assert res["xml_pad"] is None and "-oX" not in c.cmds[0]
    # Na afloop enkel nog het eigen pid-bestand wissen.
    pid = c.cmds[0].split()[3].rstrip(";")
    assert c.cmds[1:] == [f"rm -f {pid}"]
    assert res["commando"] == f"nikto -h {IP} -p 80"


# ---------------------------------------------------------------- (3) uitkomst
def test_exitcode_en_lege_uitvoer(monkeypatch, omgeving):
    _met_container(monkeypatch, NepContainer(exit_code=124, stdout=None, stderr=None))
    res = engine.run_attack(IP, None, "sqlmap -u http://{ip}/")
    assert res["exit_code"] == 124 and res["stdout"] == "" and res["stderr"] == ""
    assert "# exit: 124" in open(res["logpad"]).read()
    assert omgeving.logregels[-1][1]["resultaat"] == "exit 124"


@pytest.mark.parametrize("max_sec, verwacht", [(None, 600), (5, 30), (120, 120), (9999, 600)])
def test_time_out_begrensd(monkeypatch, omgeving, max_sec, verwacht):
    c = NepContainer()
    _met_container(monkeypatch, c)
    engine.run_attack(IP, None, "curl http://{ip}/", max_sec=max_sec)
    assert f"exec timeout -k 10 {verwacht} " in c.cmds[0]   # PT-04: via pid-bestand + exec


# ---------------------------------------------------------------- (4) lampje
@pytest.mark.parametrize("status, verwacht", [("running", True), ("exited", False)])
def test_attacker_bereikbaar(monkeypatch, status, verwacht):
    _met_container(monkeypatch, NepContainer(status=status))
    assert engine.attacker_bereikbaar() is verwacht


def test_attacker_onbereikbaar_bij_socketfout(monkeypatch):
    def stuk():
        raise engine.EngineError("weg")
    monkeypatch.setattr(engine, "_get_client", stuk)
    assert engine.attacker_bereikbaar() is False
