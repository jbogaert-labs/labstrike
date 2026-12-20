# =============================================================================
# tests/test_ntfy_grenzen.py  -  ntfy met Unicode en lange tekst (backlog Q3)
# =============================================================================
# WAT:   (1) titel en tekst worden afgekapt op BYTES (UTF-8), niet op tekens, en
#            nooit midden in een teken; afgekapt = ' …' achteraan;
#        (2) Unicode in titel (–, é, emoji) gaat ongeschonden mee (JSON, geen header);
#        (3) een onleesbare NTFY_URL of een token met tekens die niet in een header
#            passen, worden een NtfyError (niet-fataal voor de aanroeper).
# WAAROM: ntfy telt zijn grens (4 KB) in bytes. 3800 emoji zijn ~15 KB: de melding
#        kwam dan als bijlage of helemaal niet aan. En een andere fout dan NtfyError
#        kon een aanroeper verrassen die enkel NtfyError verwacht.
# =============================================================================
import httpx
import pytest

from backend import ntfy
from backend.config import config


@pytest.fixture
def gestuurd(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "NTFY_URL", "https://ntfy.test")
    monkeypatch.setattr(config, "NTFY_TOPIC", "orch")
    monkeypatch.setattr(config, "NTFY_TOKEN_FILE", str(tmp_path / "geen-token"))
    # ntfy 8/12: zonder token staat melden uit; een token uit de omgeving volstaat.
    monkeypatch.setattr(config, "NTFY_TOKEN", "tk_test")
    payloads = []

    def post(url, json=None, headers=None, **k):
        payloads.append({"json": json, "headers": headers})
        return httpx.Response(200)
    monkeypatch.setattr(ntfy.httpx, "post", post)
    return payloads


@pytest.mark.parametrize("teken", ["\U0001f525", "株", "é", "a"])
def test_tekst_op_bytes_afgekapt(gestuurd, teken):
    ntfy.verstuur("t", teken * 5000)
    m = gestuurd[0]["json"]["message"]
    assert len(m.encode("utf-8")) <= ntfy.MAX_BERICHT_BYTES
    assert m.endswith(" …") and set(m[:-2]) == {teken}   # geen half teken


def test_korte_tekst_ongewijzigd_en_unicode_titel(gestuurd):
    ntfy.verstuur("Opdracht #3 – café \U0001f525", "kort")
    j = gestuurd[0]["json"]
    assert j["title"] == "Opdracht #3 – café \U0001f525" and j["message"] == "kort"


def test_titel_op_bytes(gestuurd):
    ntfy.verstuur("\U0001f525" * 100, "x")
    t = gestuurd[0]["json"]["title"]
    assert len(t.encode("utf-8")) <= 200 and t.endswith(" …")


def test_onleesbare_url_is_ntfyerror(monkeypatch):
    monkeypatch.setattr(config, "NTFY_URL", "http://[kapot")
    monkeypatch.setattr(config, "NTFY_TOPIC", "orch")
    with pytest.raises(ntfy.NtfyError) as e:
        ntfy.verstuur("t", "x")
    assert "kapot" not in str(e.value)


def test_token_met_rare_tekens_is_ntfyerror(monkeypatch, tmp_path):
    token = tmp_path / "token"
    token.write_text("tk_é–\U0001f525", encoding="utf-8")
    monkeypatch.setattr(config, "NTFY_URL", "http://127.0.0.1:9")
    monkeypatch.setattr(config, "NTFY_TOPIC", "orch")
    monkeypatch.setattr(config, "NTFY_TOKEN_FILE", str(token))
    with pytest.raises(ntfy.NtfyError):
        ntfy.verstuur("t", "x")
