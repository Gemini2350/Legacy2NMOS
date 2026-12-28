"""IS-08 Channel Mapping API: which channel of the stream goes to which Dante
channel of a receiver — asked of a running server, as a controller does."""
import http.client
import json
import socket
import threading

import pytest

from legacy2nmos import channelmap
from legacy2nmos import config as config_mod
from legacy2nmos import receivers as receivers_mod
from legacy2nmos.config import Config
from legacy2nmos.engine import Engine
from legacy2nmos.httpd import make_server
from tests.test_defaults_and_registry import dev
from tests.test_virtual_device import ACTIVATE

BASE = "/x-nmos/channelmapping/v1.0"


@pytest.fixture
def cm(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    monkeypatch.setattr(channelmap, "_last",
                        {"activation": dict(channelmap.NO_ACTIVATION), "count": 0})
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    e = Engine(Config({"auto_registrar": False, "http_port": port}))
    e.receivers.devices = [dev("10.0.0.11", "Speaker-L"), dev("10.0.0.12", "Speaker-R")]
    left = e.receivers.add("Left", "10.0.0.11", 1, 2)
    right = e.receivers.add("Right", "10.0.0.12", 3, 1)
    sent = []

    def translate(rx, sdp, send=False):
        sent.append((rx.label, rx.sources()))
        return [{"step": "map", "hex": "", "ack": True, "required": True}]
    monkeypatch.setattr(receivers_mod, "translate", translate)
    monkeypatch.setattr(e.receivers, "_sync_prefix", lambda *a: None)
    monkeypatch.setattr(e.receivers, "_sync_link_offset", lambda *a: (None, None))
    server = make_server(e, e.config)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def request(method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
        conn.request(method, BASE + path, body=data,
                     headers={"Content-Type": "application/json"} if data else {})
        r = conn.getresponse()
        raw = r.read()
        conn.close()
        return r.status, (json.loads(raw) if raw else None), \
            {k.lower(): v for k, v in r.getheaders()}
    request.engine, request.left, request.right, request.sent = e, left, right, sent
    yield request
    server.shutdown()
    server.server_close()


def post(cm, action, mode="activate_immediate"):
    return cm("POST", "/map/activations", {"activation": {"mode": mode}, "action": action})[:2]


def test_inputs_and_outputs_of_the_receivers(cm):
    lin, lout = "in-" + cm.left.nmos_id, "out-" + cm.left.nmos_id
    rin, rout = "in-" + cm.right.nmos_id, "out-" + cm.right.nmos_id
    assert sorted(cm("GET", "/inputs")[1]) == sorted([lin + "/", rin + "/"])
    assert sorted(cm("GET", "/outputs")[1]) == sorted([lout + "/", rout + "/"])
    assert sorted(cm("GET", f"/inputs/{lin}")[1]) == \
        ["caps/", "channels/", "parent/", "properties/"]
    assert sorted(cm("GET", f"/outputs/{lout}")[1]) == \
        ["caps/", "channels/", "properties/", "sourceid/"]

    # the Input is the stream of the receiver, the Output its Dante channels
    assert cm("GET", f"/inputs/{lin}/parent")[1] == {"id": cm.left.nmos_id, "type": "receiver"}
    assert cm("GET", f"/inputs/{lin}/caps")[1] == {"reordering": True, "block_size": 1}
    assert cm("GET", f"/inputs/{lin}/channels")[1][:2] == \
        [{"label": "Stream ch 1"}, {"label": "Stream ch 2"}]
    assert cm("GET", f"/outputs/{rout}/channels")[1] == [{"label": "Dante RX 3"}]
    assert cm("GET", f"/outputs/{lout}/properties")[1]["name"] == "Speaker-L RX 1-2"
    assert cm("GET", f"/outputs/{lout}/sourceid")[1] is None
    # only its own receiver's stream — or nothing
    assert cm("GET", f"/outputs/{lout}/caps")[1] == {"routable_inputs": [lin, None]}

    status, io, headers = cm("GET", "/io")
    assert status == 200 and headers["access-control-allow-origin"] == "*"
    assert set(io) == {"inputs", "outputs"}
    assert set(io["inputs"][lin]) == {"properties", "parent", "channels", "caps"}
    assert set(io["outputs"][lout]) == {"properties", "source_id", "channels", "caps"}

    for path in ("/inputs/nope", f"/inputs/{lin}/sourceid", f"/outputs/{lout}/parent",
                 "/map/active/nope", "/nothing"):
        status, body, _ = cm("GET", path)
        assert status == 404 and body == {"code": 404, "error": "not found", "debug": None}


def test_the_active_map_is_the_channel_map(cm):
    lin, lout = "in-" + cm.left.nmos_id, "out-" + cm.left.nmos_id
    rin, rout = "in-" + cm.right.nmos_id, "out-" + cm.right.nmos_id
    cm.engine.set_receiver_channels(cm.right.nmos_id, [2])
    assert cm("GET", "/map/active")[1] == {
        "activation": {"mode": None, "requested_time": None, "activation_time": None},
        "map": {lout: {"0": {"input": lin, "channel_index": 0},
                       "1": {"input": lin, "channel_index": 1}},
                rout: {"0": {"input": rin, "channel_index": 1}}}}
    assert list(cm("GET", f"/map/active/{rout}")[1]["map"]) == [rout]
    assert cm("GET", "/map/activations")[1] == {}


def test_an_activation_changes_the_map_and_connects_again(cm):
    lin, lout = "in-" + cm.left.nmos_id, "out-" + cm.left.nmos_id
    cm.engine.receivers.patch_staged(cm.left.nmos_id, dict(ACTIVATE))
    del cm.sent[:]
    # only channel 1 is named: it takes stream channel 2, the other stays
    status, body = post(cm, {lout: {"0": {"input": lin, "channel_index": 1}}})
    assert status == 200 and list(body) == ["1"]
    assert body["1"]["activation"]["mode"] == "activate_immediate"
    assert body["1"]["activation"]["requested_time"] is None
    assert body["1"]["action"] == {lout: {"0": {"input": lin, "channel_index": 1}}}
    assert cm.left.stream_channels == [2, 2]
    assert cm.sent == [("Left", [2, 2])]            # the running connection, made again

    # unrouted: silence on that Dante channel
    assert post(cm, {lout: {"1": {"input": None, "channel_index": None}}})[0] == 200
    active = cm("GET", "/map/active")[1]
    assert active["map"][lout] == {"0": {"input": lin, "channel_index": 1},
                                   "1": {"input": None, "channel_index": None}}
    assert active["activation"]["mode"] == "activate_immediate"
    assert cm.engine.receivers.receivers[cm.left.nmos_id].stream_channels == [2, 0]

    # the same map again: nothing is connected again
    del cm.sent[:]
    assert post(cm, {lout: active["map"][lout]})[0] == 200
    assert cm.sent == []
    assert cm("GET", "/map/activations")[1] == {}   # immediate ones are never pending


def test_what_is_refused_changes_nothing(cm):
    lin, lout = "in-" + cm.left.nmos_id, "out-" + cm.left.nmos_id
    rin, rout = "in-" + cm.right.nmos_id, "out-" + cm.right.nmos_id
    ok = {"input": lin, "channel_index": 1}
    for action in (
            {"out-nope": {"0": ok}},                                  # no such Output
            {lout: {"2": ok}},                                        # no such channel
            {lout: {"00": ok}},
            {lout: {"0": {"input": rin, "channel_index": 0}}},        # another receiver's stream
            {lout: {"0": {"input": lin, "channel_index": None}}},     # half null
            {lout: {"0": {"input": None, "channel_index": 0}}},
            {lout: {"0": {"input": lin, "channel_index": 99}}},
            {lout: {"0": {"input": lin, "channel_index": True}}},
            {lout: {"0": {"input": lin}}},
            # one good and one bad Output: the whole request is refused
            {rout: {"0": {"input": rin, "channel_index": 1}},
             lout: {"0": {"input": "x", "channel_index": 0}}},
    ):
        status, body = post(cm, action)
        assert status == 400 and body["code"] == 400 and body["debug"] is None, action
    assert post(cm, {lout: {"0": ok}}, "activate_scheduled_relative")[0] == 400
    assert post(cm, {lout: {"0": ok}}, "sometime")[0] == 400
    assert cm("POST", "/map/activations", b"{not json")[0] == 400
    assert cm("POST", "/map/activations", {"activation": {"mode": "activate_immediate"}})[0] == 400
    assert cm("POST", "/io", {})[0] == 404
    assert cm("DELETE", "/map/activations/1")[0] == 404
    assert cm.left.stream_channels == [] and cm.right.stream_channels == []
    assert cm("OPTIONS", "/map/activations")[0] == 200


def test_every_device_has_its_own_instance(cm):
    e = cm.engine
    lout, rout = "out-" + cm.left.nmos_id, "out-" + cm.right.nmos_id
    ldev, rdev = e._receiver_device_id(cm.left), e._receiver_device_id(cm.right)
    assert ldev != rdev
    assert cm("GET", f"/{ldev}")[1] == ["inputs/", "outputs/", "map/", "io/"]
    assert cm("GET", f"/{ldev}/outputs")[1] == [lout + "/"]
    assert list(cm("GET", f"/{rdev}/map/active")[1]["map"]) == [rout]
    # the other device's Output is not there
    action = {rout: {"0": {"input": "in-" + cm.right.nmos_id, "channel_index": 1}}}
    status, _, _ = cm("POST", f"/{ldev}/map/activations",
                      {"activation": {"mode": "activate_immediate"}, "action": action})
    assert status == 400 and cm.right.stream_channels == []
    assert cm("POST", f"/{rdev}/map/activations",
              {"activation": {"mode": "activate_immediate"}, "action": action})[0] == 200
    assert cm.right.stream_channels == [2]

    # the device says where its instance is
    controls = e._build_dante_device(ldev, "10.0.0.11", receivers=[cm.left.nmos_id])["controls"]
    href = [c["href"] for c in controls if c["type"] == "urn:x-nmos:control:cm-ctrl/v1.0"]
    assert href == [f"http://{href[0].split('/')[2]}{BASE}/{ldev}/"]

    # a virtual receiver has no channels of its own: its members have
    v = e.add_virtual_device("Pair", [cm.left.nmos_id, cm.right.nmos_id])
    assert "out-" + v.nmos_id + "/" not in cm("GET", "/outputs")[1]
    vdev = e._receiver_device_id(v)
    assert not [c for c in e._build_dante_device(vdev, "")["controls"]
                if c["type"].startswith("urn:x-nmos:control:cm-ctrl")]


# ---- senders: which TX channels of the device a flow carries ----

@pytest.fixture
def flow(cm, monkeypatch):
    """A 2-channel flow of Speaker-L (4 TX channels) carrying TX 1 and 2."""
    from legacy2nmos import dante
    e = cm.engine
    e.receivers.devices[0].tx_channels = 4
    e.receivers.devices[0].tx_names = {1: "Mic L", 2: "Mic R"}
    sdp = e._dante_tx_sdp("10.0.0.11", "239.69.0.11", 5004, 2)
    e.config["flow_channels"]["10.0.0.11|239.69.0.11:5004"] = [1, 2]
    h = e._ingest(sdp, origin="dante-tx")
    stream = e.streams[h]
    stream["source_id"], stream["flow_id"], stream["sender_id"] = e._stream_ids(stream)
    device = []                      # what the device was asked to do
    monkeypatch.setattr(dante, "find_flow", lambda ip, mcast, *a, **k: (7, ""))
    monkeypatch.setattr(dante, "delete_tx_flow",
                        lambda ip, fid, *a, **k: device.append(("delete", fid)) or True)
    monkeypatch.setattr(dante, "create_tx_flow",
                        lambda ip, ch, mcast, port=5004, *a, **k:
                        device.append(("create", list(ch), mcast, port))
                        or (ch != [3, 4], "aes67"))
    cm.stream, cm.device = stream, device
    return cm


def test_a_sender_is_an_output_of_its_device_tx_channels(flow):
    e, s = flow.engine, flow.stream
    did = e._stream_device_id(s)
    tin, out = "in-" + did, "out-" + s["sender_id"]
    io = flow("GET", "/io")[1]
    assert io["inputs"][tin]["parent"] == {"id": None, "type": None}
    assert [c["label"] for c in io["inputs"][tin]["channels"]] == ["Mic L", "Mic R", "TX 3", "TX 4"]
    assert io["outputs"][out]["source_id"] == s["source_id"]
    assert io["outputs"][out]["caps"] == {"routable_inputs": [tin]}      # none unrouted
    assert len(io["outputs"][out]["channels"]) == 2
    assert flow("GET", f"/map/active/{out}")[1]["map"][out] == {
        "0": {"input": tin, "channel_index": 0}, "1": {"input": tin, "channel_index": 1}}
    # in the instance of its own device, next to that device's receivers
    assert out + "/" in flow("GET", f"/{did}/outputs")[1]
    other = e._receiver_device_id(flow.right)
    assert out + "/" not in flow("GET", f"/{other}/outputs")[1]


def test_a_new_map_creates_the_flow_again_and_the_sender_keeps_its_id(flow):
    e, s = flow.engine, flow.stream
    did, ids = e._stream_device_id(s), e._stream_ids(s)
    tin, out = "in-" + did, "out-" + s["sender_id"]
    # stream channel 1 now carries TX 3; channel 2 stays on TX 2
    status, _ = post(flow, {out: {"0": {"input": tin, "channel_index": 2}}})
    assert status == 200
    assert flow.device == [("delete", 7), ("create", [3, 2], "239.69.0.11", 5004)]
    assert e.sender_channels(s) == [3, 2] and s["sender_id"] == ids[2]
    assert e.config["flow_channels"]["10.0.0.11|239.69.0.11:5004"] == [3, 2]
    assert e.streams[s["hash"]] is s
    # the ids are derived the same way after a restart, with the new channels
    s.pop("channels_set")
    assert e._stream_ids(s) == ids
    # back to where it was: nothing is left behind
    assert e.set_sender_channels(s["hash"], [1, 2]) == (True, "ok")
    assert e.config["sender_keys"] == {} and e._stream_ids(s) == ids

    # the same again changes nothing on the device
    del flow.device[:]
    assert post(flow, {out: {"0": {"input": tin, "channel_index": 0}}})[0] == 200
    assert flow.device == []


def test_what_a_flow_cannot_carry(flow):
    e, s = flow.engine, flow.stream
    did = e._stream_device_id(s)
    tin, out = "in-" + did, "out-" + s["sender_id"]
    for entry in ({"input": None, "channel_index": None},              # unrouted
                  {"input": tin, "channel_index": 1},                  # TX 2 twice
                  {"input": tin, "channel_index": 4},                  # no TX 5
                  {"input": "in-" + flow.left.nmos_id, "channel_index": 0}):
        status, body = post(flow, {out: {"0": entry}})
        assert status == 400 and body["code"] == 400, entry
    assert flow.device == [] and e.sender_channels(s) == [1, 2]
    # the device refuses the new flow: the old one is put back, the map stays
    status, body = post(flow, {out: {"0": {"input": tin, "channel_index": 2},
                                     "1": {"input": tin, "channel_index": 3}}})
    assert status == 500 and "restored" in body["error"]
    assert flow.device[-1] == ("create", [1, 2], "239.69.0.11", 5004)
    assert e.sender_channels(s) == [1, 2]

    assert e.set_sender_channels("nope", [1, 2]) is None
    assert e.set_sender_channels(s["hash"], [1])[0] is False
    manual = e.streams[e._ingest(e._dante_tx_sdp("10.9.9.9", "239.1.1.1", 5004, 2), "manual")]
    assert e.sender_channels(manual) is None                 # not a Dante device's flow
    assert e.set_sender_channels(manual["hash"], [2, 1])[0] is False
