"""IS-05 ext_link_offset_delay on the Dante receivers = the device's AES67
receive latency (setting 0x8321), written before the stream is connected."""
import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import dante
from legacy2nmos.dante_devices import DanteDevice
from legacy2nmos.receivers import LINK_OFFSET, ReceiverManager

SDP = ("v=0\r\no=- 1 1 IN IP4 10.0.0.2\r\ns=Test\r\nc=IN IP4 239.69.1.1/32\r\n"
       "t=0 0\r\nm=audio 5004 RTP/AVP 97\r\na=rtpmap:97 L24/48000/2\r\n")
LIMITS = (1_000_000, 10_979_167)


class Device:
    """What the AVIO did on 2026-12-18: a latency outside its limits is
    ignored, and the reply carries the value in force."""

    def __init__(self, ns=2_000_000):
        self.ns, self.order = ns, []

    def read(self, ip, **kw):
        return self.ns, *LIMITS

    def write(self, ip, ns, **kw):
        self.order.append(("latency", ns))
        if LIMITS[0] <= ns <= LIMITS[1]:
            self.ns = ns
        return self.ns

    def send(self, ip, pkt, **kw):
        self.order.append(("command", pkt[6:8].hex()))
        return pkt[:8] + b"\x00\x01"


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    rm = ReceiverManager(config_mod.Config({"auto_registrar": False}), lambda m: None)
    rx = rm.add("RX", "10.0.0.5", 1, 2)
    rm.devices = [DanteDevice(name="AVIO", ip="10.0.0.5", aes67_enabled=True, reachable=True,
                              aes67_latency_us=2000, aes67_latency_min_us=1000,
                              aes67_latency_max_us=10979)]
    device = Device()
    monkeypatch.setattr(dante, "read_aes67_latency", device.read)
    monkeypatch.setattr(dante, "set_aes67_latency", device.write)
    monkeypatch.setattr(dante, "send", device.send)
    monkeypatch.setattr(dante, "read_aes67_prefix", lambda ip, **k: 69)
    return rm, rx.nmos_id, device


def connect(rm, rid, **leg):
    body = {"master_enable": True, "activation": {"mode": "activate_immediate"},
            "transport_file": {"data": SDP, "type": "application/sdp"}}
    if leg:
        body["transport_params"] = [leg]
    rm.patch_staged(rid, body)


def test_offered_with_the_limits_of_the_device(setup):
    rm, rid, _ = setup
    # nothing staged by a controller: the device's own setting is shown
    assert rm.staged_view(rid)["transport_params"] == [{LINK_OFFSET: 2000}]
    assert rm.active_view(rid)["transport_params"] == [{LINK_OFFSET: 2000}]
    assert rm.constraints(rid) == [{LINK_OFFSET: {"minimum": 1000, "maximum": 10979}}]
    # ... and follows the device while nothing is staged
    rm.devices[0].aes67_latency_us = 3000
    assert rm.staged_view(rid)["transport_params"] == [{LINK_OFFSET: 3000}]
    # the stored state is not touched by the view
    assert rm.staged(rid)["transport_params"] == [{}]


def test_not_offered_without_a_latency_from_the_device(setup):
    rm, rid, _ = setup
    rm.devices[0].reachable = False
    assert rm.staged_view(rid)["transport_params"] == [{}]
    assert rm.constraints(rid) == [{}]
    with pytest.raises(ValueError, match="reports no AES67 latency"):
        rm.patch_staged(rid, {"transport_params": [{LINK_OFFSET: 3000}]})


def test_values_the_device_cannot_be_given_are_refused(setup):
    rm, rid, device = setup
    for bad, why in ((20000, "outside what the device takes: 1000 to 10979"),
                     (999, "outside"), (0, "outside"), ("auto", "not offered"),
                     (2.5, "whole number"), (True, "whole number"), (None, "whole number")):
        with pytest.raises(ValueError, match=why):
            rm.patch_staged(rid, {"transport_params": [{LINK_OFFSET: bad}]})
    assert rm.staged(rid)["transport_params"] == [{}] and device.order == []
    # both limits are inside
    rm.patch_staged(rid, {"transport_params": [{LINK_OFFSET: 10979}]})
    rm.patch_staged(rid, {"transport_params": [{LINK_OFFSET: 1000, "multicast_ip": "239.69.1.1"}]})
    assert rm.staged_view(rid)["transport_params"] == \
        [{LINK_OFFSET: 1000, "multicast_ip": "239.69.1.1"}]
    # every parameter /staged shows has its constraint
    assert rm.constraints(rid) == [{"multicast_ip": {},
                                    LINK_OFFSET: {"minimum": 1000, "maximum": 10979}}]
    assert device.order == []           # staging alone writes nothing


def test_written_before_the_stream_is_connected(setup):
    rm, rid, device = setup
    connect(rm, rid, **{LINK_OFFSET: 3000})
    assert device.order[0] == ("latency", 3_000_000)
    assert [c for c in device.order[1:] if c[0] == "command"] and \
        all(c[0] == "command" for c in device.order[1:])
    state = rm.state[rid]
    assert state["last_result"][0]["step"] == "set AES67 latency 3 ms"
    assert state["last_result"][0]["hex"] == "2809001400e411010000010183210010002dc6c0"
    assert state["last_ack"] is True
    assert rm.active_view(rid)["transport_params"][0][LINK_OFFSET] == 3000
    # the same value again: nothing is written
    device.order.clear()
    connect(rm, rid, **{LINK_OFFSET: 3000})
    assert ("latency", 3_000_000) not in device.order
    assert rm.state[rid]["last_result"][0]["step"] == "AES67 latency 3 ms (already set)"


def test_without_a_staged_value_the_device_is_left_alone(setup):
    rm, rid, device = setup
    device.ns = 4_000_000                       # set on the device by hand
    connect(rm, rid)
    assert all(c[0] == "command" for c in device.order)
    assert not any("latency" in s["step"] for s in rm.state[rid]["last_result"])
    # the running connection keeps the delay it was made with, whatever the
    # device is set to afterwards
    rm.devices[0].aes67_latency_us = 6000
    assert rm.active_view(rid)["transport_params"][0][LINK_OFFSET] == 4000
    assert rm.staged_view(rid)["transport_params"][0][LINK_OFFSET] == 6000


def test_a_value_the_device_does_not_take_shows_in_the_result(setup, monkeypatch):
    rm, rid, device = setup
    # the device's limits moved since the last scan: the value passes the
    # check, the device ignores it
    monkeypatch.setattr(device, "write", lambda ip, ns, **k: device.ns)
    monkeypatch.setattr(dante, "set_aes67_latency", device.write)
    connect(rm, rid, **{LINK_OFFSET: 9000})
    first = rm.state[rid]["last_result"][0]
    assert first["step"] == "set AES67 latency 9 ms" and first["ack"] is False
    assert rm.state[rid]["last_ack"] is False
    # active tells what the connection really runs with
    assert rm.active_view(rid)["transport_params"][0][LINK_OFFSET] == 2000
