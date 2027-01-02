"""Cymatic / Archwave devices (HTTP + JSON): the device's streams are NMOS
senders, its output channels NMOS receivers — two in a row by default, how many
is set per device. An IS-05 activation writes the SDP and a stream channel to
each output channel. Objects as a Cymatic uT24 (firmware 4078) answers."""
import copy

import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import engine as engine_mod
from legacy2nmos import ui_state
from legacy2nmos.config import Config
from legacy2nmos.engine import Engine

HOST = "192.168.97.126"


def sdp(name, mcast, channels=8):
    return (f"v=0\r\no=- 15 0 IN IP4 {HOST}\r\ns={name}\r\nt=0 0\r\n"
            f"m=audio 5004 RTP/AVP 98\r\nc=IN IP4 {mcast}/1\r\n"
            f"a=rtpmap:98 L24/48000/{channels}\r\na=ptime:1\r\n")


OTHER = sdp("Lawo-a-Mic2-TX1", "239.99.12.1", 2).replace(HOST, "192.168.97.130")


class _Resp:
    text = ""
    status_code = 201

    def __init__(self, body=None):
        self.body = body

    def json(self):
        return self.body

    def raise_for_status(self):
        pass


class Box:
    """The device: answers GET, takes POST."""

    def __init__(self):
        self.outputs = [{"name": f"Channel {n + 1}", "streamPath": "", "manualSDP": "",
                         "manualSDPChannel": 1} for n in range(8)]
        self.status = [0] * 8
        self.general = {"name": "Player-B", "currentIPaddress": HOST,
                        "MACaddress": "00:07:F5:49:00:B3",
                        "playoutDelay": {"min": 1, "max": 24000, "msPerSample": 0.0208333,
                                         "delayInSamples": 480},
                        "PTP": {"ipTTL": 64}}
        self.posts = []

    def get(self, url, timeout=0):
        path = url.split(HOST, 1)[1]
        if path == "/sw_versions":
            return _Resp({"ArchwaveVER": {"application": {"version": "revision 4078"}}})
        body = {
            "/status": {"sources": [{"status": 2, "SDP": sdp("Cymatic Stream 1-8", "239.69.31.4")}],
                        "outputs": [{"status": s, "SDP": o["manualSDP"]}
                                    for s, o in zip(self.status, self.outputs)],
                        "manufacturer": "cymatic audio", "model": "uT24_AudioLan",
                        "PTP": {"state": "SLAVE"}},
            "/sources": {"sources": [{"name": "Cymatic Stream 1-8", "streamEnable": True,
                                      "multicastAddress": "239.69.31.4:5004", "RTPTTL": 64}]},
            "/outputs": {"outputs": copy.deepcopy(self.outputs)},
            "/general": {"config": copy.deepcopy(self.general)},
        }[path]
        return _Resp({"ArchwaveAES67": dict(body, version=1)})

    def post(self, url, json=None, timeout=0):
        path, body = url.split(HOST, 1)[1], json["ArchwaveAES67"]
        self.posts.append(path)
        if path == "/outputs":
            self.outputs = copy.deepcopy(body["outputs"])
        if path == "/general":
            self.general = copy.deepcopy(body["config"])
        return _Resp()


@pytest.fixture
def engine(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(Config({"auto_registrar": False, "registrar": "http://registry.invalid/x",
                       "cymatic_devices": [{"host": HOST, "label": HOST}]}))
    e.box, e.posts = Box(), []

    def post(url, json=None, timeout=0, **kw):
        if HOST in url:
            return e.box.post(url, json=json)
        e.posts.append(json)
        return _Resp()
    # the gateway's modules share one `requests`
    monkeypatch.setattr(engine_mod.requests, "post", post)
    monkeypatch.setattr(engine_mod.requests, "get", e.box.get)
    monkeypatch.setattr(engine_mod.requests, "delete", lambda url, timeout=0: _Resp())
    monkeypatch.setattr(e.cymatic, "on_change", lambda: None)
    e._node, e._device = e._build_node(), e._build_device()
    e._node_registered = True
    return e


def receivers(e):
    return sorted((r for r in e.receivers.receivers.values() if r.cymatic),
                  key=lambda r: r.cymatic["first"])


def activate(e, rx, text, **leg):
    e.receivers.patch_staged(rx.nmos_id, {
        "master_enable": True, "activation": {"mode": "activate_immediate"},
        "transport_file": {"data": text, "type": "application/sdp"},
        "transport_params": [leg]})


def test_streams_are_senders_and_channel_pairs_are_receivers(engine):
    engine._scan_cymatic()
    (stream,) = engine.streams.values()
    assert (stream["origin"], stream["name"]) == ("cymatic", "Cymatic Stream 1-8")
    rxs = receivers(engine)
    assert [(r.label, r.channels) for r in rxs] == [
        ("Player-B RX 1-2", 2), ("Player-B RX 3-4", 2),
        ("Player-B RX 5-6", 2), ("Player-B RX 7-8", 2)]
    devices = {p["data"]["id"]: p["data"] for p in engine.posts if p["type"] == "device"}
    own = devices[engine._receiver_device_id(rxs[0])]
    assert own["label"] == "Player-B" and len(own["receivers"]) == 4
    assert stream["sender_id"] in own["senders"]
    assert own["tags"]["urn:x-nmos:tag:asset:manufacturer/v1.0"] == ["cymatic audio"]
    assert own["tags"]["urn:x-nmos:tag:asset:instance-id/v1.0"] == ["00:07:f5:49:00:b3"]


def test_activation_writes_sdp_and_channel_to_each_output(engine):
    engine._scan_cymatic()
    rx = receivers(engine)[1]                       # channels 3-4
    activate(engine, rx, OTHER)
    outs = engine.box.outputs
    assert [(o["manualSDP"] == OTHER, o["manualSDPChannel"]) for o in outs[2:4]] == [
        (True, 1), (True, 2)]
    assert not any(o["manualSDP"] for o in outs[:2] + outs[4:])
    assert engine.receivers.state[rx.nmos_id]["last_ack"] is True
    engine.receivers.patch_staged(rx.nmos_id, {"master_enable": False,
                                               "activation": {"mode": "activate_immediate"}})
    assert not any(o["manualSDP"] for o in engine.box.outputs)


def test_a_mono_stream_feeds_only_the_first_channel(engine):
    engine._scan_cymatic()
    rx = receivers(engine)[0]
    activate(engine, rx, sdp("Mono", "239.1.1.1", 1))
    assert [bool(o["manualSDP"]) for o in engine.box.outputs[:2]] == [True, False]


def test_status_and_a_connection_made_on_the_device(engine):
    engine.box.outputs[0]["manualSDP"] = OTHER      # made in the device's own page
    engine.box.status[0] = 4
    engine._scan_cymatic()
    rx = receivers(engine)[0]
    state = engine.receivers.state[rx.nmos_id]
    assert state["summary"]["active"] and state["summary"]["mcast"] == "239.99.12.1"
    assert state["stream_health"] == "no_audio"
    engine.box.status[0] = 5
    engine._scan_cymatic()
    assert state["stream_health"] == "connected"
    engine.box.outputs[0]["manualSDP"] = ""
    engine.box.status[0] = 0
    engine._scan_cymatic()
    assert not engine.receivers.state[rx.nmos_id]["summary"]["active"]


def test_link_offset_is_the_devices_playout_delay(engine):
    engine._scan_cymatic()
    rx = receivers(engine)[0]
    assert engine.receivers._link_offset_of(rx)[0] == 10000          # 480 samples
    activate(engine, rx, OTHER, ext_link_offset_delay=5000)
    assert engine.box.general["playoutDelay"]["delayInSamples"] == 240
    assert all(r.cymatic["delay"]["samples"] == 240 for r in receivers(engine))


def test_channels_per_receiver_is_set_per_device(engine):
    engine._scan_cymatic()
    pair = receivers(engine)[0].nmos_id
    engine.cymatic.set_group(HOST, 8)
    engine._scan_cymatic()
    (rx,) = receivers(engine)
    assert (rx.label, rx.channels, rx.nmos_id) == ("Player-B RX 1-8", 8, pair)
    assert ui_state.build(engine)["cymatic"]["devices"][0]["rx_group"] == 8
    with pytest.raises(ValueError):
        engine.cymatic.set_group(HOST, 0)


def test_a_receiver_name_is_kept_in_the_gateway(engine):
    engine._scan_cymatic()
    rx = receivers(engine)[0]
    assert engine.rename_receiver(rx.nmos_id, "Playback L/R")
    assert receivers(engine)[0].label == "Playback L/R"
    assert engine.box.posts == []                   # nothing written to the device
    assert engine.remove_receiver(rx.nmos_id) is False


def test_ui_state_and_no_dante_receivers(engine):
    engine._scan_cymatic()
    state = ui_state.build(engine)
    assert state["dante"]["receivers"] == []
    (d,) = state["cymatic"]["devices"]
    assert d["online"] and d["model"] == "uT24_AudioLan" and len(d["receivers"]) == 4
    assert d["receivers"][0]["first"] == 1 and d["delay"]["samples"] == 480


def test_a_removed_device_takes_its_senders_and_receivers_along(engine):
    engine._scan_cymatic()
    engine.cymatic.remove_device(HOST)
    engine._scan_cymatic()
    assert not engine.streams and not receivers(engine)
