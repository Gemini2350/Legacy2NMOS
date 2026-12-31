"""IS-13 Annotation API: label, description and tags over HTTP."""
import json
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import dante, engine as engine_mod
from legacy2nmos.config import Config
from legacy2nmos.dante_devices import DanteDevice
from legacy2nmos.engine import Engine
from legacy2nmos.httpd import make_server

USER = "urn:x-nmos:tag:user:"


class _Resp:
    text = ""

    def __init__(self, status):
        self.status_code = status


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    e = Engine(Config({"auto_registrar": False, "registrar": "http://registry.invalid/x",
                       "http_port": port}))
    posts = []
    monkeypatch.setattr(engine_mod.requests, "post",
                        lambda url, json=None, timeout=0: (posts.append((json or {}).get("type"))
                                                           or _Resp(201 if json else 200)))
    monkeypatch.setattr(engine_mod.requests, "delete", lambda url, timeout=0: _Resp(204))
    get = _Resp(200)
    get.json, get.headers = (lambda: []), {}
    monkeypatch.setattr(engine_mod.requests, "get", lambda url, timeout=0: get)
    e._node, e._device = e._build_node(), e._build_device()
    avio = DanteDevice(name="AVIOUSBC", ip="10.0.0.1", aes67_enabled=True, reachable=True,
                       host="AVIOUSBC-5266a3")
    remote = DanteDevice(name="Stagebox", ip="10.0.0.2", aes67_enabled=True, reachable=True)
    e.receivers.devices = [avio, remote]
    e.receivers.devices_updated = time.time()
    rx = e.receivers.add("AVIO RX", "10.0.0.1", 1, 2)
    e.receivers.add("Stagebox RX", "10.0.0.2", 1, 2)
    e._heartbeat()
    h = e._ingest("v=0\r\no=- 1 2 IN IP4 10.0.0.1\r\ns=AVIOUSBC : 2\r\nc=IN IP4 239.69.1.1/32\r\n"
                  "t=0 0\r\nm=audio 5004 RTP/AVP 97\r\na=rtpmap:97 L24/48000/2\r\n", "dante")
    server = make_server(e, e.config)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}/x-nmos/annotation/v1.0/"

    def call(path, body=None, method=None):
        data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        req = urllib.request.Request(base + path, data=data, method=method or ("PATCH" if data else "GET"),
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read())
    yield e, call, {"rx": rx, "stream": e.streams[h], "avio": avio, "posts": posts,
                    "d1": e._dante_device_id("10.0.0.1"), "d2": e._dante_device_id("10.0.0.2")}
    server.shutdown()
    server.server_close()


def test_tree_and_resources(api):
    e, call, x = api
    assert call("")[1] == ["node/"]
    assert call("node/")[1] == ["self/", "sources/", "flows/", "devices/", "senders/", "receivers/"]
    assert call("node/sources/")[1] == [] and call("node/flows/")[1] == []
    assert sorted(call("node/devices/")[1]) == sorted(
        d + "/" for d in (e.config["device_id"], x["d1"], x["d2"]))
    assert call("node/senders/")[1] == [x["stream"]["sender_id"] + "/"]
    status, node = call("node/self")
    assert status == 200 and set(node) == {"id", "version", "label", "description", "tags"}
    assert node["id"] == e.config["node_id"] and node["label"] == "Legacy2NMOS"
    assert call(f"node/devices/{x['d1']}")[1]["label"] == "AVIOUSBC"
    status, body = call("node/devices/00000000-0000-4000-8000-000000000000")
    assert status == 404 and body == {"code": 404, "error": "not found", "debug": None}
    # the Node advertises the API as a service, href with trailing slash
    (service,) = e._node["services"]
    assert service["type"] == "urn:x-nmos:service:annotation/v1.0"
    assert service["href"].endswith("/x-nmos/annotation/v1.0/")


def test_label_on_a_dante_device_renames_the_device(api, monkeypatch):
    e, call, x = api
    renamed = []
    monkeypatch.setattr(dante, "set_device_name", lambda ip, name: renamed.append((ip, name)) or True)
    x["posts"].clear()
    status, body = call(f"node/devices/{x['d1']}", {"label": "Studio-A"})
    assert status == 200 and body["label"] == "Studio-A" and body["id"] == x["d1"]
    assert renamed == [("10.0.0.1", "Studio-A")] and x["avio"].name == "Studio-A"
    assert "device" in x["posts"]                              # the registry hears of it
    assert e._devices[x["d1"]]["label"] == "Studio-A"
    # a name the Dante device does not take: 500 with the reason, nothing sent
    status, body = call(f"node/devices/{x['d1']}", {"label": "Studio A (links)"})
    assert status == 500 and "invalid name" in body["error"] and len(renamed) == 1
    # the device does not confirm
    monkeypatch.setattr(dante, "set_device_name", lambda ip, name: False)
    status, body = call(f"node/devices/{x['d1']}", {"label": "Other"})
    assert status == 500 and "no acknowledgement" in body["error"] and x["avio"].name == "Studio-A"
    # reset: back to the factory name the device announces over mDNS
    monkeypatch.setattr(dante, "set_device_name", lambda ip, name: renamed.append((ip, name)) or True)
    assert call(f"node/devices/{x['d1']}", {"label": None})[1]["label"] == "AVIOUSBC-5266a3"
    # ... which is not known for a device found across subnets
    status, body = call(f"node/devices/{x['d2']}", {"label": None})
    assert status == 500 and "default name" in body["error"]
    # a device that does not answer cannot be renamed
    x["avio"].reachable = False
    status, body = call(f"node/devices/{x['d1']}", {"label": "Later"})
    assert status == 500 and "does not answer" in body["error"]


def test_label_on_sender_receiver_node_and_own_device(api):
    e, call, x = api
    sid, rid = x["stream"]["sender_id"], x["rx"].nmos_id
    assert call(f"node/senders/{sid}", {"label": "Mic links"})[1]["label"] == "Mic links"
    assert x["stream"]["name"] == "Mic links" and e.config["flow_names"]["239.69.1.1:5004"] == "Mic links"
    assert call(f"node/senders/{sid}", {"label": None})[1]["label"] == "AVIOUSBC : 2"
    assert call(f"node/receivers/{rid}", {"label": "Monitor L/R"})[1]["label"] == "Monitor L/R"
    assert e.receivers.get(rid).label == "Monitor L/R"
    assert call(f"node/receivers/{rid}", {"label": None})[1]["label"] == "AVIOUSBC RX 1-2"
    assert call("node/self", {"label": "Gateway Studio 1"})[1]["label"] == "Gateway Studio 1"
    assert e._node["label"] == "Gateway Studio 1"
    own = e.config["device_id"]
    assert call(f"node/devices/{own}", {"label": "Fremde Streams"})[1]["label"] == "Fremde Streams"
    assert e.node_resources()["devices"][0]["label"] == "Fremde Streams"
    # kept over a restart of the gateway, and reset brings the default back
    again = Engine(Config.load())
    assert again._build_node()["label"] == "Gateway Studio 1"
    assert again._build_device()["label"] == "Fremde Streams"
    assert call("node/self", {"label": None})[1]["label"] == "Legacy2NMOS"


def test_description_and_tags(api):
    e, call, x = api
    rid = x["rx"].nmos_id
    status, body = call(f"node/receivers/{rid}", {
        "description": "Abhöre Regie 1",
        "tags": {USER + "location": ["Regie 1"], USER + "owner": ["Oli", "Tom"]}})
    assert status == 200 and body["description"] == "Abhöre Regie 1"
    assert body["tags"] == {USER + "location": ["Regie 1"], USER + "owner": ["Oli", "Tom"]}
    assert e._build_receiver(x["rx"])["tags"][USER + "location"] == ["Regie 1"]     # IS-04 too
    # one tag reset, one changed, the description untouched
    body = call(f"node/receivers/{rid}", {"tags": {USER + "owner": None,
                                                    USER + "location": ["Regie 2"]}})[1]
    assert body["tags"] == {USER + "location": ["Regie 2"]} and body["description"] == "Abhöre Regie 1"
    # the same on a device, a sender and the node
    for path in (f"node/devices/{x['d1']}", f"node/senders/{x['stream']['sender_id']}", "node/self"):
        body = call(path, {"description": "Notiz", "tags": {USER + "k": ["v"]}})[1]
        own = {k: v for k, v in body["tags"].items() if k.startswith(USER)}
        assert body["description"] == "Notiz" and own == {USER + "k": ["v"]}
    # a sender's notes are kept with its address, so they survive a new sender id
    assert e.config["annotations"]["sender:239.69.1.1:5004"]["description"] == "Notiz"
    # reset everything: what is left is what the receiver inherits from its device
    body = call(f"node/receivers/{rid}", {"description": None, "tags": None})[1]
    assert body["tags"] == {USER + "k": ["v"]}
    assert body["description"].startswith("2ch -> 10.0.0.1")
    assert "receiver:" + rid not in e.config["annotations"]


def test_senders_and_receivers_inherit_the_tags_of_their_device(api):
    e, call, x = api
    rid, sid = x["rx"].nmos_id, x["stream"]["sender_id"]
    x["posts"].clear()
    call(f"node/devices/{x['d1']}", {"tags": {USER + "location": ["Regie 1"],
                                               USER + "rack": ["3"]}})
    # both went to the registry again, with the device's tags
    assert "receiver" in x["posts"] and "sender" in x["posts"]
    assert call(f"node/receivers/{rid}")[1]["tags"] == {USER + "location": ["Regie 1"],
                                                         USER + "rack": ["3"]}
    assert call(f"node/senders/{sid}")[1]["tags"][USER + "location"] == ["Regie 1"]
    # the receiver of the other device has none of it
    other = next(r for r in e.receivers.receivers.values() if r.dante_device_ip == "10.0.0.2")
    assert call(f"node/receivers/{other.nmos_id}")[1]["tags"] == {}
    # a tag of its own with the same name wins; the device keeps its own
    call(f"node/receivers/{rid}", {"tags": {USER + "rack": ["7"]}})
    assert call(f"node/receivers/{rid}")[1]["tags"] == {USER + "location": ["Regie 1"],
                                                         USER + "rack": ["7"]}
    assert call(f"node/devices/{x['d1']}")[1]["tags"][USER + "rack"] == ["3"]
    assert e.config["annotations"]["receiver:" + rid]["tags"] == {USER + "rack": ["7"]}

    # what the UI is told: own tags and inherited ones apart, without the prefix
    from legacy2nmos import ui_state
    state = ui_state.build(e)
    r = next(r for r in state["dante"]["receivers"] if r["nmos_id"] == rid)
    assert r["tags"] == {"rack": ["7"]} and r["device_tags"] == {"location": ["Regie 1"]}
    d = next(d for d in state["dante"]["devices"] if d["ip"] == "10.0.0.1")
    assert d["nmos_id"] == x["d1"] and d["tags"] == {"location": ["Regie 1"], "rack": ["3"]}
    s = next(s for s in state["streams"] if s["sender_id"] == sid)
    assert s["tags"] == {} and s["device_tags"] == {"location": ["Regie 1"], "rack": ["3"]}

    # the UI's editor sends the whole set: what is left out is removed
    assert e.set_notes("receivers", rid, {"description": "Abhöre",
                                          "tags": {"owner": ["Oli", "Tom"], "spare": []}}) == (True, "ok")
    assert e.config["annotations"]["receiver:" + rid] == {
        "description": "Abhöre", "tags": {USER + "owner": ["Oli", "Tom"], USER + "spare": []}}
    assert call(f"node/receivers/{rid}")[1]["tags"][USER + "rack"] == ["3"]      # inherited again
    assert e.set_notes("receivers", rid, {"description": "", "tags": {}}) == (True, "ok")
    assert "receiver:" + rid not in e.config["annotations"]
    ok, message = e.set_notes("devices", "nope", {"tags": {"a": ["b"]}})
    assert not ok and "no such device" in message


def test_what_is_refused(api):
    e, call, x = api
    path = f"node/receivers/{x['rx'].nmos_id}"
    for body, status, words in (
            ({"name": "x"}, 400, "unknown property"),
            ({"label": 5}, 400, "string or null"),
            ({"tags": ["a"]}, 400, "object or null"),
            ({"tags": {USER + "a": "b"}}, 400, "array of strings"),
            ([1], 400, "JSON object"),
            (b"{not json", 400, "not JSON"),
            ({"tags": {"urn:x-nmos:tag:grouphint/v1.0": ["a:b"]}}, 500, "cannot be changed here"),
            ({"label": "x" * 200}, 500, "longer than"),
            ({"tags": {USER + str(i): ["v"] for i in range(20)}}, 500, "more than 16 tags")):
        status_got, answer = call(path, body)
        assert status_got == status and words in answer["error"], (body, answer)
        assert set(answer) == {"code", "error", "debug"} and answer["code"] == status
    assert e.receivers.get(x["rx"].nmos_id).label == "AVIO RX"       # nothing was applied
    assert call("node/flows/00000000-0000-4000-8000-000000000000", {"label": "x"})[0] == 404
    assert call(path, method="OPTIONS")[0] == 200


def test_devices_and_the_node_say_what_they_are(api):
    """BCP-002-02: manufacturer, product, instance identifier and function."""
    e, call, x = api
    asset = "urn:x-nmos:tag:asset:"
    x["avio"].manufacturer, x["avio"].product = "Audinate", "AVIO-USB"
    e.config["device_macs"]["10.0.0.1"] = "00:1d:c1:52:66:a3"
    tags = e._build_dante_device(x["d1"], "10.0.0.1")["tags"]
    assert tags == {asset + "manufacturer/v1.0": ["Audinate"], asset + "product/v1.0": ["AVIO-USB"],
                    asset + "instance-id/v1.0": ["00:1d:c1:52:66:a3"],
                    asset + "function/v1.0": ["Dante device"]}
    # while the device does not answer, what was registered stays
    e._devices[x["d1"]] = {"label": "AVIOUSBC", "tags": dict(tags)}
    x["avio"].reachable, x["avio"].manufacturer = False, ""
    assert e._build_dante_device(x["d1"], "10.0.0.1")["tags"] == tags
    e._devices.pop(x["d1"])
    x["avio"].reachable, x["avio"].manufacturer = True, "Audinate"
    # a device that reports nothing about itself still has every tag, each with one value
    other = e._build_dante_device(x["d2"], "10.0.0.2")["tags"]
    assert sorted(k[len(asset):] for k in other) == [
        "function/v1.0", "instance-id/v1.0", "manufacturer/v1.0", "product/v1.0"]
    assert all(len(v) == 1 and v[0] for v in other.values())
    # the gateway itself: its node and its own device
    node, own = e._build_node()["tags"], e._build_device()["tags"]
    assert node == {asset + "manufacturer/v1.0": ["Gemini2350"],
                    asset + "product/v1.0": ["Legacy2NMOS"],
                    asset + "instance-id/v1.0": [e.config["node_id"]]}
    assert own == {**node, asset + "function/v1.0": ["Gateway"]}
    # a user tag set over IS-13 sits next to them, and they are not inherited
    call(f"node/devices/{x['d1']}", {"tags": {USER + "k": ["v"]}})
    assert set(call(f"node/devices/{x['d1']}")[1]["tags"]) >= {USER + "k", asset + "function/v1.0"}
    assert call(f"node/receivers/{x['rx'].nmos_id}")[1]["tags"] == {USER + "k": ["v"]}
