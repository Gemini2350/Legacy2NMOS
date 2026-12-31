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


# ---------------------------------------------------------------------------
# IS-05 PATCH is a merge, not a replace (v1.26.1)
# ---------------------------------------------------------------------------
def sdp_for(mcast, src="10.0.0.2", port=5004):
    return (f"v=0\r\no=- 1 1 IN IP4 {src}\r\ns=T\r\nc=IN IP4 {mcast}/32\r\n"
            f"t=0 0\r\nm=audio {port} RTP/AVP 97\r\na=rtpmap:97 L24/48000/2\r\n")


def take(rm, rid, sdp=None, **legfields):
    body = {"master_enable": True, "activation": {"mode": "activate_immediate"}}
    if sdp is not None:
        body["transport_file"] = {"data": sdp, "type": "application/sdp"}
    if legfields:
        body["transport_params"] = [legfields]
    return rm.patch_staged(rid, body)


def test_case1_staged_link_offset_survives_a_take_without_it(setup):
    rm, rid, device = setup
    # stage only, no activation
    rm.patch_staged(rid, {"transport_params": [{LINK_OFFSET: 3000}]})
    assert device.order == []
    # a take that does NOT carry the link offset still applies the staged one
    take(rm, rid, sdp_for("239.69.1.1"))
    assert ("latency", 3_000_000) in device.order
    assert rm.active_view(rid)["transport_params"][0][LINK_OFFSET] == 3000


def test_case2_patching_only_link_offset_keeps_the_address(setup):
    rm, rid, _ = setup
    take(rm, rid, sdp_for("239.69.1.1"))
    rm.patch_staged(rid, {"transport_params": [{LINK_OFFSET: 4000}]})   # stage only
    leg = rm.staged_view(rid)["transport_params"][0]
    assert leg["multicast_ip"] == "239.69.1.1" and leg["destination_port"] == 5004
    assert leg[LINK_OFFSET] == 4000
    assert rm.active_view(rid)["transport_params"][0]["multicast_ip"] == "239.69.1.1"


def test_case3_a_new_sdp_changes_the_active_address(setup):
    rm, rid, _ = setup
    take(rm, rid, sdp_for("239.69.1.1"))
    assert rm.state[rid]["summary"]["mcast"] == "239.69.1.1"
    take(rm, rid, sdp_for("239.69.2.2", src="10.0.0.3", port=5006))
    assert rm.state[rid]["summary"]["mcast"] == "239.69.2.2"
    leg = rm.active_view(rid)["transport_params"][0]
    assert (leg["multicast_ip"], leg["source_ip"], leg["destination_port"]) == \
        ("239.69.2.2", "10.0.0.3", 5006)


def test_case4_patching_only_multicast_connects_the_new_address(setup):
    rm, rid, _ = setup
    take(rm, rid, sdp_for("239.69.1.1"))
    # a take that carries only a new multicast_ip (no transport_file)
    take(rm, rid, None, multicast_ip="239.69.9.9")
    assert rm.state[rid]["summary"]["mcast"] == "239.69.9.9"
    # source and port are kept from the earlier SDP
    leg = rm.active_view(rid)["transport_params"][0]
    assert (leg["source_ip"], leg["destination_port"]) == ("10.0.0.2", 5004)


def test_staging_does_not_change_active(setup):
    rm, rid, _ = setup
    take(rm, rid, sdp_for("239.69.1.1"))
    rm.patch_staged(rid, {"transport_params": [{"multicast_ip": "239.69.5.5"}]})  # stage only
    assert rm.active_view(rid)["transport_params"][0]["multicast_ip"] == "239.69.1.1"
    assert rm.staged_view(rid)["transport_params"][0]["multicast_ip"] == "239.69.5.5"


def test_manual_latency_clears_a_staged_link_offset(setup):
    rm, rid, device = setup
    rm.patch_staged(rid, {"transport_params": [{LINK_OFFSET: 3000}]})   # staged by a controller
    rm.clear_staged_link_offset("10.0.0.5")       # what the engine does after a manual set
    assert LINK_OFFSET not in rm.state[rid]["staged"]["transport_params"][0]
    device.ns = 6_000_000          # device set to 6 ms by hand
    device.order.clear()
    take(rm, rid, sdp_for("239.69.1.1"))           # take without a link offset
    assert ("latency", 3_000_000) not in device.order   # old staged value not re-applied


def test_a_new_latency_connects_only_that_running_receiver_again(setup, monkeypatch):
    rm, rid, device = setup
    other = rm.add("Other", "10.0.0.5", 3, 2).nmos_id
    cleared = []
    monkeypatch.setattr(dante, "clear_subscription",
                        lambda ip, ch: cleared.append(ch) or True)
    connect(rm, rid)
    connect(rm, other)
    assert cleared == []                       # first connections: nothing to take down
    # a controller takes a new latency on the first receiver only
    connect(rm, rid, **{LINK_OFFSET: 4000})
    assert device.ns == 4_000_000
    assert cleared == [1, 2]                   # its two channels, not those of the other
    assert rm.state[rid]["summary"]["active"] and rm.state[other]["summary"]["active"]
    # the same latency again: the stream is left running
    connect(rm, rid, **{LINK_OFFSET: 4000})
    assert cleared == [1, 2]
