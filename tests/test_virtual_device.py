"""A virtual device: one NMOS receiver that connects receivers on several
Dante devices together — a left and a right loudspeaker on one stereo stream."""
import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import dante, is12, ui_state
from legacy2nmos import receivers as receivers_mod
from legacy2nmos.config import Config
from legacy2nmos.engine import Engine
from tests.test_defaults_and_registry import dev

SDP = ("v=0\r\no=- 123456 123456 IN IP4 10.0.0.9\r\ns=Stereo\r\nc=IN IP4 239.69.1.1/32\r\n"
       "t=0 0\r\nm=audio 5004 RTP/AVP 97\r\na=rtpmap:97 L24/48000/2\r\n"
       "a=source-filter: incl IN IP4 239.69.1.1 10.0.0.9\r\n")
ACTIVATE = {"sender_id": "5e4d3c2b-0000-4000-8000-000000000001", "master_enable": True,
            "activation": {"mode": "activate_immediate"},
            "transport_file": {"data": SDP, "type": "application/sdp"}}


@pytest.fixture
def pair(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(Config({"auto_registrar": False}))
    e.receivers.devices = [dev("10.0.0.11", "Speaker-L"), dev("10.0.0.12", "Speaker-R")]
    left = e.receivers.add("Left", "10.0.0.11", 1, 1)
    right = e.receivers.add("Right", "10.0.0.12", 1, 1)
    e.receivers.set_stream_channels(right.nmos_id, [2])
    sent = []           # (device, stream channel per Dante channel, multicast)

    def translate(rx, sdp, send=False):
        sent.append((rx.dante_device_ip, rx.sources(), sdp.multicast_ip, sdp.channels))
        return [{"step": "map", "hex": "", "ack": rx.label != "refuses", "required": True}]
    monkeypatch.setattr(receivers_mod, "translate", translate)
    monkeypatch.setattr(e.receivers, "_sync_prefix", lambda *a: None)
    monkeypatch.setattr(e.receivers, "_sync_link_offset", lambda *a: (None, None))
    cleared = []
    monkeypatch.setattr(dante, "clear_subscription",
                        lambda ip, ch, *a: cleared.append((ip, ch)) or True)
    return e, left, right, sent, cleared


def test_one_patch_connects_both_speakers(pair):
    e, left, right, sent, cleared = pair
    v = e.add_virtual_device("Stereo pair", [left.nmos_id, right.nmos_id])
    assert v.channels == 2 and v.dante_device_ip == ""      # takes a 2-channel stream

    e.receivers.patch_staged(v.nmos_id, dict(ACTIVATE))
    # each device got the stream, each takes its own channel of it
    assert sent == [("10.0.0.11", [1], "239.69.1.1", 2), ("10.0.0.12", [2], "239.69.1.1", 2)]
    for rid in (v.nmos_id, left.nmos_id, right.nmos_id):
        assert e.receivers.subscription(rid) == {"sender_id": ACTIVATE["sender_id"],
                                                 "active": True}
    state = e.receivers.state[v.nmos_id]
    assert state["last_ack"] is True
    assert [s["step"] for s in state["last_result"]] == ["Left: map", "Right: map"]
    assert e.receivers.active_view(v.nmos_id)["transport_params"][0]["multicast_ip"] == \
        "239.69.1.1"

    # as healthy as the worst member
    e.receivers.state[left.nmos_id]["stream_health"] = "connected"
    e.receivers.state[right.nmos_id]["stream_health"] = "no_audio"
    e.receivers._update_virtual()
    assert state["stream_health"] == "no_audio"
    e.receivers.state[right.nmos_id]["stream_health"] = "connected"
    e.receivers._update_virtual()
    assert state["stream_health"] == "connected"

    # disconnecting it disconnects both
    e.receivers.patch_staged(v.nmos_id, {"master_enable": False,
                                         "activation": {"mode": "activate_immediate"}})
    assert cleared == [("10.0.0.11", 1), ("10.0.0.12", 1)]
    for rid in (v.nmos_id, left.nmos_id, right.nmos_id):
        assert e.receivers.subscription(rid)["active"] is False
    assert state["stream_health"] == "none"


def test_a_member_that_fails_shows(pair):
    e, left, right, sent, cleared = pair
    e.receivers.rename(right.nmos_id, "refuses")
    v = e.add_virtual_device("Stereo pair", [left.nmos_id, right.nmos_id])
    e.receivers.patch_staged(v.nmos_id, dict(ACTIVATE))
    assert e.receivers.state[v.nmos_id]["last_ack"] is False
    assert e.receivers.state[left.nmos_id]["last_ack"] is True


def test_virtual_device_is_its_own_nmos_device(pair):
    e, left, right, sent, cleared = pair
    v = e.add_virtual_device("Stereo pair", [left.nmos_id, right.nmos_id])
    did = e._receiver_device_id(v)
    assert did not in (e._receiver_device_id(left), e._receiver_device_id(right),
                       e.config["device_id"])
    assert did == e._receiver_device_id(v)                   # stays the same
    members = e._device_members()
    assert members[did]["receivers"] == [v.nmos_id]
    assert members[e._receiver_device_id(left)]["receivers"] == [left.nmos_id]
    resource = e._build_receiver(v)
    assert resource["device_id"] == did
    assert resource["description"] == "2ch -> Left, Right"
    assert resource["caps"]["constraint_sets"][0][
        "urn:x-nmos:cap:format:channel_count"] == {"minimum": 2, "maximum": 8}
    device = e._build_dante_device(did, "", [], [v.nmos_id])
    assert device["label"] == "Stereo pair"
    assert device["description"] == "Virtual device: Left, Right"
    # its BCP-008 monitor is listed under that device only
    server = is12.Is12Server(e, e.config)
    labels = [m["userLabel"] for m in server._root_members(did) if m["oid"] >= 10]
    assert labels == ["Monitor Stereo pair"]
    # the state tells the UI what it is made of
    shown = {r["nmos_id"]: r for r in ui_state.build(e)["dante"]["receivers"]}
    assert shown[v.nmos_id]["members"] == [left.nmos_id, right.nmos_id]
    assert shown[left.nmos_id]["members"] == []


def test_virtual_device_is_stored_and_follows_its_members(pair):
    e, left, right, sent, cleared = pair
    v = e.add_virtual_device("Stereo pair", [left.nmos_id, right.nmos_id])
    again = Engine(Config.load())
    assert again.receivers.get(v.nmos_id).members == [left.nmos_id, right.nmos_id]
    assert again._receiver_device_id(again.receivers.get(v.nmos_id)) == e._receiver_device_id(v)
    # a member that is removed leaves it; the virtual device itself goes alone
    e.remove_receiver(right.nmos_id)
    assert e.receivers.get(v.nmos_id).members == [left.nmos_id]
    assert Engine(Config.load()).receivers.get(v.nmos_id).members == [left.nmos_id]
    e.remove_receiver(v.nmos_id)
    assert e.receivers.get(v.nmos_id) is None and e.receivers.get(left.nmos_id) is not None


def test_what_cannot_be_a_virtual_device(pair):
    e, left, right, sent, cleared = pair
    v = e.add_virtual_device("Stereo pair", [left.nmos_id])
    for label, members in (("", [right.nmos_id]), ("X", []), ("X", ["nope"]),
                           ("X", [v.nmos_id]), ("X", [left.nmos_id])):
        with pytest.raises(ValueError):
            e.add_virtual_device(label, members)
    with pytest.raises(ValueError):
        e.set_receiver_channels(v.nmos_id, [1])
    assert e.receivers.virtual_of(left.nmos_id) is v and e.receivers.virtual_of("x") is None


def test_a_mono_stream_on_a_pair_is_a_fault_on_the_second_speaker(pair):
    """Seen live: a 1-channel stream patched to a stereo pair. The speaker that
    takes stream channel 2 gets nothing subscribed — that used to read as
    "no status" in BCP-008, it is a fault."""
    e, left, right, sent, cleared = pair
    v = e.add_virtual_device("Stereo pair", [left.nmos_id, right.nmos_id])
    mono = dict(ACTIVATE, transport_file={"data": SDP.replace("48000/2", "48000/1"),
                                          "type": "application/sdp"})
    e.receivers.patch_staged(v.nmos_id, mono)
    for d in e.receivers.devices:
        d.rx_status, d.rx_flow = ({1: 10}, {1: 0}) if d.ip == "10.0.0.11" else ({1: 0}, {1: 0})
    e.receivers._update_stream_health()

    states = e.receivers.state
    assert states[left.nmos_id]["stream_health"] == "connected"
    assert states[right.nmos_id]["stream_health"] == "no_channel"
    assert states[v.nmos_id]["stream_health"] == "no_channel"
    status, message = is12._monitor_status(states[right.nmos_id])["stream"]
    assert status == is12.UNHEALTHY and "1 channel" in message
    # a stream that has the channel is judged by the device again
    e.receivers.patch_staged(v.nmos_id, dict(ACTIVATE))
    e.receivers._update_stream_health()
    assert states[right.nmos_id]["stream_health"] == "none"


def test_caps_say_what_stream_a_receiver_needs(pair, monkeypatch):
    e, left, right, sent, cleared = pair
    count = "urn:x-nmos:cap:format:channel_count"
    rate = "urn:x-nmos:cap:format:sample_rate"

    def caps(rx):
        resource = e._build_receiver(rx)["caps"]
        assert resource["media_types"] == ["audio/L24", "audio/L16"]
        (only,) = resource["constraint_sets"]
        assert only["urn:x-nmos:cap:format:sample_depth"] == {"enum": [16, 24]}
        assert "urn:x-nmos:cap:format:packet_time" not in only      # not verified
        return only

    # the left speaker takes stream channel 1: a mono stream is enough;
    # the right one takes channel 2 and needs a stream that has it
    assert caps(left)[count] == {"minimum": 1, "maximum": 8}
    assert caps(right)[count] == {"minimum": 2, "maximum": 8}
    v = e.add_virtual_device("Stereo pair", [left.nmos_id, right.nmos_id])
    assert caps(v)[count] == {"minimum": 2, "maximum": 8}
    # a two-channel receiver takes a mono stream too: it plays on its first channel
    both = e.receivers.add("Both", left.dante_device_ip, 1, 2)
    assert both.sources() == [1, 2]
    assert caps(both)[count] == {"minimum": 1, "maximum": 8}
    e.receivers.remove(both.nmos_id)

    # the sample rate is the one the device runs at, 48 kHz while unknown
    assert caps(left)[rate] == {"enum": [{"numerator": 48000, "denominator": 1}]}
    posted = []
    monkeypatch.setattr(e, "_on_receiver_status", posted.append)
    e._sync_receiver_caps()
    assert posted == []                                      # nothing changed
    e.receivers.devices[0].sample_rate = 96000
    e._sync_receiver_caps()
    assert sorted(posted) == sorted([left.nmos_id, v.nmos_id])
    assert caps(left)[rate] == {"enum": [{"numerator": 96000, "denominator": 1}]}
    assert caps(v)[rate] == {"enum": [{"numerator": 48000, "denominator": 1},
                                      {"numerator": 96000, "denominator": 1}]}

    # other stream channels on a member: the virtual device needs more too
    posted.clear()
    e.set_receiver_channels(right.nmos_id, [4])
    assert v.nmos_id in posted
    assert caps(v)[count] == {"minimum": 4, "maximum": 8}


def test_members_of_a_virtual_device_are_one_natural_group(pair, monkeypatch):
    """BCP-002-01: the group is named like the virtual device, each receiver
    has its own role in it, and the scope is the node (they sit on two devices)."""
    e, left, right, sent, cleared = pair
    hint = "urn:x-nmos:tag:grouphint/v1.0"
    assert hint not in e._build_receiver(left)["tags"]
    v = e.add_virtual_device("Studio: Pair", [left.nmos_id, right.nmos_id])
    assert e._build_receiver(left)["tags"][hint] == ["Studio- Pair:Left:node"]
    assert e._build_receiver(right)["tags"][hint] == ["Studio- Pair:Right:node"]
    assert hint not in e._build_receiver(v)["tags"]          # the group, not a member
    asset = "urn:x-nmos:tag:asset:"
    device = e._build_dante_device(e._receiver_device_id(v), "", [], [v.nmos_id])
    assert device["tags"][asset + "function/v1.0"] == ["Virtual device"]
    assert device["tags"][asset + "instance-id/v1.0"] == [device["id"]]
    # a new name of the virtual device reaches its members; equal names get a number
    posted = []
    monkeypatch.setattr(e, "_on_receiver_status", posted.append)
    e.rename_receiver(v.nmos_id, "Pair")
    assert set(posted) == {v.nmos_id, left.nmos_id, right.nmos_id}
    e.receivers.rename(right.nmos_id, "Left")
    assert e._build_receiver(left)["tags"][hint] == ["Pair:Left 1:node"]
    assert e._build_receiver(right)["tags"][hint] == ["Pair:Left 2:node"]
    e.remove_receiver(v.nmos_id)
    assert hint not in e._build_receiver(left)["tags"]
