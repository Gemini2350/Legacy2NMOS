"""Lawo devices over Ember+: their senders are read from the device, SDP
included, and become NMOS senders of an NMOS device of their own. The SDP and
the tree layout are those of an A__mic8 (firmware 4.3.1.2)."""
import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import engine as engine_mod
from legacy2nmos import lawo as lawo_mod
from legacy2nmos.config import Config
from legacy2nmos.engine import Engine
from legacy2nmos.sdp import parse_sdp

# as the device writes it: two legs, the second one not in use
DEVICE_SDP = (
    "v=0\r\no=- 1736362462289383 0 IN IP4 192.168.97.130\r\ns=Lawo-a-Mic2-TX1\r\nt=0 0\r\n"
    "a=group:DUP primary secondary\r\na=clock-domain:PTPv2 0\r\n"
    "m=audio 5004 RTP/AVP 98\r\nc=IN IP4 239.99.12.1/31\r\n"
    "a=source-filter: incl IN IP4 239.99.12.1 192.168.97.130\r\n"
    "a=rtpmap:98 L24/48000/2\r\na=ptime:1\r\na=mid:primary\r\n"
    "m=audio 5004 RTP/AVP 98\r\nc=IN IP4 0.0.0.0\r\na=sendonly\r\n"
    "a=rtpmap:98 L24/48000/2\r\na=ptime:1\r\na=mid:secondary\r\n")


def test_unused_second_leg_is_dropped():
    sdp = lawo_mod.primary_sdp(DEVICE_SDP)
    assert "0.0.0.0" not in sdp and "a=group" not in sdp and "a=mid" not in sdp
    assert sdp.count("m=audio") == 1
    parsed = parse_sdp(sdp)
    assert (parsed["ip"], parsed["port"], parsed["ch"]) == ("239.99.12.1", 5004, 2)
    assert parsed["src_ip"] == "192.168.97.130"


def test_two_live_legs_stay_as_they_are():
    both = DEVICE_SDP.replace("c=IN IP4 0.0.0.0", "c=IN IP4 239.99.13.1/31")
    assert lawo_mod.primary_sdp(both) == both


class _Resp:
    text = ""
    status_code = 201


def found(senders):
    return {"identity": {"product": "A__mic8 (985/01)", "company": "Lawo AG",
                         "role": "Lawo-a-Mic-2"},
            "interfaces": ["strm0"], "receivers": [],
            "sources": [{"name": "micline0", "channels": 8}], "outputs": [],
            "senders": senders}


def sender(sdp=DEVICE_SDP):
    return {"interface": "strm0", "stream": "Lawo-a-Mic2-TX1", "sender": "s_Lawo-a-Mic2-TX1",
            "label": "Lawo-a-Mic2-TX1", "sdp": lawo_mod.primary_sdp(sdp),
            "multicast": "239.99.12.1", "rtp_port": 5004,
            "inputs": ["micline0/0", "micline0/1"], "disabled": False}


@pytest.fixture
def engine(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(Config({"auto_registrar": False, "registrar": "http://registry.invalid/x",
                       "lawo_devices": [{"host": "192.168.97.130", "port": 9000,
                                         "label": "192.168.97.130"}]}))
    e.posts = []
    monkeypatch.setattr(engine_mod.requests, "post",
                        lambda url, json=None, timeout=0: e.posts.append(json) or _Resp())
    monkeypatch.setattr(engine_mod.requests, "delete", lambda url, timeout=0: _Resp())
    e._node, e._device = e._build_node(), e._build_device()
    e._node_registered = True
    e.on_device = [sender()]
    monkeypatch.setattr(e.lawo, "read", lambda host, port: found(e.on_device))
    return e


def lawo_streams(e):
    return [s for s in e.streams.values() if s["origin"] == "lawo"]


def test_sender_of_the_device_becomes_an_nmos_sender_of_its_own_device(engine):
    engine._scan_lawo()
    (s,) = lawo_streams(engine)
    assert (s["name"], s["mcast"], s["port"]) == ("Lawo-a-Mic2-TX1", "239.99.12.1", 5004)
    assert s["lawo"]["sender"] == "s_Lawo-a-Mic2-TX1"
    did = s["device_id"]
    assert did != engine.config["device_id"]
    device = engine._devices[did]
    assert device["label"] == "Lawo-a-Mic-2"            # the device's own name
    assert device["senders"] == [s["sender_id"]]
    tags = device["tags"]
    assert tags["urn:x-nmos:tag:asset:manufacturer/v1.0"] == ["Lawo AG"]
    assert tags["urn:x-nmos:tag:asset:product/v1.0"] == ["A__mic8 (985/01)"]


def test_the_sender_keeps_its_id_when_the_device_writes_a_new_sdp(engine):
    engine._scan_lawo()
    before = lawo_streams(engine)[0]["sender_id"]
    engine.on_device = [sender(DEVICE_SDP.replace("1736362462289383 0", "1736362462289383 1"))]
    engine._scan_lawo()
    (s,) = lawo_streams(engine)
    assert s["sender_id"] == before


def test_sap_announcement_of_the_same_stream_adds_nothing(engine):
    engine._scan_lawo()
    engine._ingest(DEVICE_SDP.replace("s=Lawo-a-Mic2-TX1", "s=announced"), origin="sap")
    assert len(engine.streams) == 1
    assert lawo_streams(engine)[0]["name"] == "Lawo-a-Mic2-TX1"


def test_a_sender_deleted_on_the_device_goes(engine):
    engine._scan_lawo()
    engine.on_device = []
    engine._scan_lawo()
    assert not engine.streams and not engine._devices


def test_a_device_that_does_not_answer_keeps_its_senders(engine, monkeypatch):
    engine._scan_lawo()

    def dead(host, port):
        raise OSError("timed out")
    monkeypatch.setattr(engine.lawo, "read", dead)
    engine._scan_lawo()
    assert len(lawo_streams(engine)) == 1
    assert engine.lawo.as_api()["devices"][0]["online"] is False


def test_removing_the_device_removes_its_senders(engine):
    engine._scan_lawo()
    engine.lawo.on_change = lambda: None
    engine.lawo.remove_device("192.168.97.130", 9000)
    engine._scan_lawo()
    assert not engine.streams


def test_deleting_the_sender_in_the_gui_deletes_it_on_the_device(engine, monkeypatch):
    engine._scan_lawo()
    calls = []
    monkeypatch.setattr(engine.lawo, "delete_sender",
                        lambda *a: calls.append(a) or (True, "ok"))
    engine.remove_stream(lawo_streams(engine)[0]["hash"], suppress=True)
    assert calls == [("192.168.97.130", 9000, "strm0", "Lawo-a-Mic2-TX1", "s_Lawo-a-Mic2-TX1")]


def test_the_label_on_the_device_is_the_name(engine):
    engine.on_device = [dict(sender(), label="Stage Mics 1/2")]
    engine._scan_lawo()
    assert lawo_streams(engine)[0]["name"] == "Stage Mics 1/2"


def test_error_of_the_device_is_read_out_of_its_answer():
    answer = ('{"code":17,"error":{"device":"strm0","message":"Stream already exists on '
              'output audio interface.","stream":"x"},"message":"File exists","version":1}')
    failed = lawo_mod.LawoManager._failed
    assert failed((False, [answer])) == "Stream already exists on output audio interface."
    assert failed((True, [""])) == ""            # what an A__mic8 answers when it worked


def test_a_channel_the_device_does_not_have_is_refused_here(engine, monkeypatch):
    # the device itself takes micline0/8 of 8 inputs without an error
    monkeypatch.setattr(engine.lawo, "io", lambda host, port: {
        "interfaces": ["strm0"], "sources": [{"name": "micline0", "channels": 8}]})
    made = []
    monkeypatch.setattr(engine.lawo, "create_sender", lambda *a: made.append(a) or (True, "ok"))
    ok, msg = engine.create_lawo_sender("192.168.97.130", 9000, "Mics", "micline0", 8, 2,
                                        "239.99.12.250")
    assert not ok and "8 channels" in msg and not made
    ok, _ = engine.create_lawo_sender("192.168.97.130", 9000, "Stage Mics 7/8", "micline0", 7, 2,
                                      "239.99.12.250")
    assert ok
    assert made == [("192.168.97.130", 9000, "strm0", "Stage_Mics_7_8", "micline0", 7, 2,
                     "239.99.12.250", 5004, "Stage Mics 7/8")]
