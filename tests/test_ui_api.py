"""The UI API (/api/...) is the only thing frontend and backend share. These
tests hold its three sides together: the routes the backend answers
(http_api.ROUTES), the routes the frontend calls (ui/app.js) and the routes
documented (docs/ui-api.md) — and send every route through a real server."""
import http.client
import json
import os
import re
import socket
import threading
from types import SimpleNamespace

import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import discovery, http_api, http_nmos, http_ui, ui_state
from legacy2nmos.config import Config
from legacy2nmos.engine import Engine
from legacy2nmos.httpd import make_server
from tests.test_defaults_and_registry import dev

ROOT = os.path.dirname(os.path.dirname(__file__))

# what the engine answers, by method name; everything else answers (True, "ok")
ANSWERS = {
    "add_manual_sdp": "hash-1", "get_sdp": "v=0\r\n",
    "add_receiver": SimpleNamespace(nmos_id="rx-1"),
    "add_virtual_device": SimpleNamespace(nmos_id="rx-1"),
    "refresh_dante_device": True, "rename_receiver": True, "set_receiver_channels": True, "set_stream_name": True,
    "remove_stream": True, "remove_receiver": True, "remove_manual_device": True,
    "metering.decibels": {"10.0.0.1": {"tx": [-20, None], "rx": []}},
    "restart": None, "start": None, "stop": None, "refresh_devices": None,
    "lawo.browse": [{"path": "1"}], "lawo.preamp": {"inputs": []},
    "lawo.set_preamp": {"inputs": []}, "lawo.set_value": None, "lawo.remove_device": True,
    "cymatic.set_group": None, "cymatic.set_ttl": True,
    "cymatic.remove_device": True,
}


class Recorder:
    """Stands in for the engine: notes what the API asks of it."""

    def __init__(self, calls=None, prefix=""):
        self.calls = [] if calls is None else calls
        self._prefix = prefix
        if not prefix:
            for part in ("lawo", "cymatic", "receivers", "metering"):
                setattr(self, part, Recorder(self.calls, part + "."))

    def __getattr__(self, name):
        full = self._prefix + name

        def call(*args, **kwargs):
            self.calls.append((full, args, kwargs))
            return ANSWERS.get(full, (True, "ok"))
        return call


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    monkeypatch.setattr(discovery, "discover_registries", lambda domain: [])
    monkeypatch.setattr(ui_state, "build", lambda engine: {"version": "test"})
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    engine, config = Recorder(), Config({"auto_registrar": False, "http_port": port})
    server = make_server(engine, config)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def request(method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        data = None if body is None else json.dumps(body)
        conn.request(method, path, body=data,
                     headers={"Content-Type": "application/json"} if data else {})
        r = conn.getresponse()
        raw, ctype = r.read(), r.getheader("Content-Type")
        cors = r.getheader("Access-Control-Allow-Origin")
        conn.close()
        return r.status, (json.loads(raw) if ctype == "application/json" else raw.decode()), cors
    request.engine, request.config = engine, config
    yield request
    server.shutdown()
    server.server_close()


# (method, route as in ROUTES, the path asked, body, the answer, what the engine was asked)
CASES = [
    ("GET", "/api/state", "/api/state", None, {"version": "test"}, None),
    ("GET", "/api/config", "/api/config", None, None, None),
    ("GET", "/api/levels", "/api/levels", None,
     {"10.0.0.1": {"tx": [-20, None], "rx": []}}, ("metering.decibels", (), {})),
    ("POST", "/api/config", "/api/config", {"auto_rx": False, "node_id": "x"},
     {"ok": True}, ("restart", (), {})),
    ("GET", "/api/discover", "/api/discover?domain=example.org", None,
     {"domains": ["example.org"], "candidates": []}, None),
    ("POST", "/api/start", "/api/start", None, {"ok": True}, ("start", (), {})),
    ("POST", "/api/stop", "/api/stop", None, {"ok": True}, ("stop", (), {})),
    ("POST", "/api/sdp", "/api/sdp", {"sdp": "v=0"}, {"ok": True, "hash": "hash-1"},
     ("add_manual_sdp", ("v=0",), {})),
    ("GET", "/api/sdp/{hash}", "/api/sdp/abc", None, "v=0\r\n", ("get_sdp", ("abc",), {})),
    ("POST", "/api/stream/{hash}/name", "/api/stream/abc/name", {"name": "Foyer"},
     {"ok": True}, ("set_stream_name", ("abc", "Foyer"), {})),
    ("POST", "/api/stream/{hash}/channels", "/api/stream/abc/channels", {"tx_channels": [2, 1]},
     {"ok": True, "message": "ok"}, ("set_sender_channels", ("abc", [2, 1]), {})),
    ("DELETE", "/api/stream/{hash}", "/api/stream/abc", None, {"ok": True},
     ("remove_stream", ("abc",), {"suppress": True})),
    ("POST", "/api/receivers", "/api/receivers",
     {"label": "RX", "dante_device_ip": "10.0.0.1", "dante_base_channel": 3, "channels": 4},
     {"ok": True, "nmos_id": "rx-1"}, ("add_receiver", ("RX", "10.0.0.1", 3, 4), {})),
    ("POST", "/api/virtual", "/api/virtual", {"label": "Pair", "members": ["a", "b"]},
     {"ok": True, "nmos_id": "rx-1"}, ("add_virtual_device", ("Pair", ["a", "b"], None), {})),
    ("POST", "/api/receiver/{id}/name", "/api/receiver/rx-1/name", {"name": "Stage"},
     {"ok": True}, ("rename_receiver", ("rx-1", "Stage"), {})),
    ("POST", "/api/notes/{kind}/{id}", "/api/notes/receivers/rx-1",
     {"description": "Regie", "tags": {"location": ["Regie 1"]}}, {"ok": True, "message": "ok"},
     ("set_notes", ("receivers", "rx-1",
                    {"description": "Regie", "tags": {"location": ["Regie 1"]}}), {})),
    ("POST", "/api/receiver/{id}/channels", "/api/receiver/rx-1/channels",
     {"stream_channels": [2, 0]}, {"ok": True}, ("set_receiver_channels", ("rx-1", [2, 0]), {})),
    ("DELETE", "/api/receiver/{id}", "/api/receiver/rx-1", None, {"ok": True},
     ("remove_receiver", ("rx-1",), {})),
    ("POST", "/api/devices/refresh", "/api/devices/refresh", {"ip": "10.0.0.1"},
     {"ok": True}, ("refresh_dante_device", ("10.0.0.1",), {})),
    ("POST", "/api/devices/manual", "/api/devices/manual", {"ip": "10.0.0.1"},
     {"ok": True, "message": "ok"}, ("add_manual_device", ("10.0.0.1",), {})),
    ("DELETE", "/api/devices/manual/{ip}", "/api/devices/manual/10.0.0.1", None,
     {"ok": True}, ("remove_manual_device", ("10.0.0.1",), {})),
    ("DELETE", "/api/devices/{ip}", "/api/devices/10.0.0.1", None,
     {"ok": True, "message": "ok"}, ("remove_device", ("10.0.0.1",), {})),
    ("POST", "/api/devices/latency", "/api/devices/latency",
     {"ip": "10.0.0.1", "latency_us": 2000}, {"ok": True, "message": "ok"},
     ("set_device_latency", ("10.0.0.1", 2000), {})),
    ("POST", "/api/devices/ptpv1", "/api/devices/ptpv1", {"ip": "10.0.0.1", "enabled": False},
     {"ok": True, "message": "ok"}, ("set_device_ptpv1", ("10.0.0.1", False), {})),
    ("POST", "/api/devices/aes67", "/api/devices/aes67", {"ip": "10.0.0.1", "enabled": True},
     {"ok": True, "message": "ok"}, ("set_device_aes67", ("10.0.0.1", True), {})),
    ("POST", "/api/devices/reboot", "/api/devices/reboot", {"ip": "10.0.0.1"},
     {"ok": True, "message": "ok"}, ("reboot_device", ("10.0.0.1",), {})),
    ("POST", "/api/devices/identify", "/api/devices/identify", {"ip": "10.0.0.1"},
     {"ok": True, "message": "ok"}, ("set_device_identify", ("10.0.0.1",), {})),
    ("POST", "/api/devices/level", "/api/devices/level",
     {"ip": "10.0.0.1", "channel": 1, "level": 2}, {"ok": True, "message": "ok"},
     ("set_avio_level", ("10.0.0.1", 1, 2), {})),
    ("POST", "/api/devices/preamp", "/api/devices/preamp",
     {"ip": "10.0.0.1", "address": "na2.lab:49280"}, {"ok": True, "message": "ok"},
     ("set_preamp_address", ("10.0.0.1", "na2.lab:49280"), {})),
    ("POST", "/api/devices/rename", "/api/devices/rename", {"ip": "10.0.0.1", "name": "Foyer"},
     {"ok": True, "message": "ok"}, ("rename_device", ("10.0.0.1", "Foyer"), {})),
    ("POST", "/api/devices/tx", "/api/devices/tx",
     {"ip": "10.0.0.1", "channels": [1, 2], "multicast": "239.69.1.1", "name": "Mix"},
     {"ok": True, "message": "ok"},
     ("create_tx_flow", ("10.0.0.1", [1, 2], "239.69.1.1", 5004, "Mix"), {})),
    ("GET", "/api/lawo/browse", "/api/lawo/browse?host=l1&port=9001&path=1.2", None,
     {"elements": [{"path": "1"}]}, ("lawo.browse", ("l1", 9001, "1.2"), {})),
    ("POST", "/api/lawo/sender", "/api/lawo/sender",
     {"host": "l1", "name": "Mics 1-2", "source": "mic0", "multicast": "239.1.2.3"},
     {"ok": True, "message": "ok"},
     ("create_lawo_sender", ("l1", 9000, "Mics 1-2", "mic0", 1, 2, "239.1.2.3", 5004), {})),
    ("POST", "/api/lawo/receiver", "/api/lawo/receiver",
     {"host": "l1", "name": "Monitor", "output": "line0", "first": 3},
     {"ok": True, "message": "ok"},
     ("create_lawo_receiver", ("l1", 9000, "Monitor", "line0", 3, 2), {})),
    ("GET", "/api/lawo/preamp", "/api/lawo/preamp?host=l1&port=9001", None,
     {"inputs": []}, ("lawo.preamp", ("l1", 9001), {})),
    ("POST", "/api/lawo/preamp", "/api/lawo/preamp",
     {"host": "l1", "channel": 2, "what": "mic_gain", "value": 12.5},
     {"inputs": []}, ("lawo.set_preamp", ("l1", 9000, 2, "mic_gain", 12.5), {})),
    ("POST", "/api/lawo/device", "/api/lawo/device", {"host": "l1", "label": "mc2"},
     {"ok": True, "message": "ok"}, ("lawo.add_device", ("l1", 9000, "mc2"), {})),
    ("POST", "/api/lawo/set", "/api/lawo/set",
     {"host": "l1", "port": 9000, "path": "1.2", "value": 3},
     {"ok": True}, ("lawo.set_value", ("l1", 9000, "1.2", 3, "int"), {})),
    ("DELETE", "/api/lawo/device/{host}/{port}", "/api/lawo/device/l1/9001", None,
     {"ok": True}, ("lawo.remove_device", ("l1", "9001"), {})),
    ("POST", "/api/cymatic/device", "/api/cymatic/device", {"host": "c1", "label": "Amp"},
     {"ok": True, "message": "ok"}, ("cymatic.add_device", ("c1", "Amp"), {})),
    ("POST", "/api/cymatic/ttl", "/api/cymatic/ttl", {"host": "c1"},
     {"ok": True, "changed": True}, ("cymatic.set_ttl", ("c1",), {})),
    ("POST", "/api/cymatic/group", "/api/cymatic/group", {"host": "c1", "channels": 4},
     {"ok": True}, ("cymatic.set_group", ("c1", 4), {})),
    ("DELETE", "/api/cymatic/device/{host}", "/api/cymatic/device/amp%201", None,
     {"ok": True}, ("cymatic.remove_device", ("amp 1",), {})),
]


def test_every_route_has_a_case():
    assert sorted((m, r) for m, r, *_ in CASES) == sorted((m, r) for m, r, _ in http_api.ROUTES)


@pytest.mark.parametrize("method, route, path, body, answer, asked", CASES,
                         ids=[f"{c[0]} {c[1]}" for c in CASES])
def test_route_answers_and_asks_the_engine(api, method, route, path, body, answer, asked):
    status, got, cors = api(method, path, body)
    assert status == 200, got
    assert cors is None                    # /api is same-origin only
    if answer is not None:
        assert got == answer
    assert api.engine.calls == ([asked] if asked else [])


def test_preamp_route_sets_gain_and_highpass(api):
    assert api("POST", "/api/devices/preamp", {"ip": "10.0.0.1", "channel": 2, "gain": 30})[0] == 200
    assert api("POST", "/api/devices/preamp",
               {"ip": "10.0.0.1", "channel": 1, "highpass": True})[0] == 200
    assert api("POST", "/api/devices/preamp", {"ip": "10.0.0.1", "channel": 1, "phantom": True})[0] == 200
    assert api("POST", "/api/devices/preamp", {"ip": "10.0.0.1", "channel": 1, "line": False})[0] == 200
    assert api.engine.calls == [("set_preamp", ("10.0.0.1", 2, "gain", 30), {}),
                                ("set_preamp", ("10.0.0.1", 1, "highpass", True), {}),
                                ("set_preamp", ("10.0.0.1", 1, "phantom", True), {}),
                                ("set_preamp", ("10.0.0.1", 1, "line", False), {})]


def test_settings_are_written_only_where_allowed(api):
    before = api.config["node_id"]
    assert api("POST", "/api/config", {"auto_rx": False, "node_id": "x",
                                       "default_aes67_latency_us": 2000})[0] == 200
    assert api.config["auto_rx"] is False and api.config["node_id"] == before
    assert api.config["default_aes67_latency_us"] == 2000
    assert Config.load()["auto_rx"] is False                      # saved
    status, got, _ = api("POST", "/api/config", {"default_aes67_latency_us": "much"})
    assert status == 400 and not got["ok"]
    assert api("GET", "/api/config")[1]["auto_rx"] is False
    assert "receivers" not in api("GET", "/api/config")[1]


def test_what_is_not_a_route(api):
    for method, path in (("GET", "/api/nothing"), ("POST", "/api/nothing"),
                         ("DELETE", "/api/nothing"), ("POST", "/ui/index.html"),
                         ("DELETE", "/x-nmos/node/v1.3/self"), ("PATCH", "/api/config")):
        status, got, _ = api(method, path, {} if method in ("POST", "PATCH") else None)
        assert (status, got) == (404, {"error": "not found"}), (method, path)
    # a request the engine refuses, a body that is not JSON: 400 with the reason
    assert api("POST", "/api/receivers", {"label": "", "dante_device_ip": "x"})[0] == 400
    assert not api.engine.calls


def test_three_parts_share_no_path():
    """UI files, the UI API and the NMOS APIs: each path belongs to one."""
    for path in ("", "/ui", "/ui/app.js", "/favicon.ico"):
        assert http_ui.is_ui(path) and not path.startswith(http_api.PREFIX)
        assert not http_nmos.is_nmos(path)
    for _, route, _ in http_api.ROUTES:
        assert route.startswith(http_api.PREFIX)
        assert not http_ui.is_ui(route) and not http_nmos.is_nmos(route)
    for path in ("/x-nmos/node/v1.3/self", "/x-manifest/senders/1/manifest"):
        assert http_nmos.is_nmos(path) and not http_ui.is_ui(path)


def _matches(literal, route):
    """Does a path written in the frontend ("/api/stream/" + id) fit a route?"""
    pattern = "^" + re.sub(r"\\\{[a-z]+\\\}", "[^/]*", re.escape(route)) + "$"
    return bool(re.match(pattern, literal + ("x" if literal.endswith("/") else ""))
                or any(re.match(pattern, literal + "x/" + tail) for tail in ("name", "channels", "1")))


def test_frontend_calls_only_documented_routes():
    """The frontend reaches the backend through /api alone, and only through
    routes that exist."""
    js = open(os.path.join(ROOT, "legacy2nmos", "ui", "app.js"), encoding="utf-8").read()
    html = open(os.path.join(ROOT, "legacy2nmos", "ui", "index.html"), encoding="utf-8").read()
    assert "/x-nmos" not in js and "/x-manifest" not in js
    assert "/api/" not in html and "/x-nmos" not in html
    called = set(re.findall(r"""["'`](/api/[A-Za-z0-9_/]*)""", js))
    assert len(called) > 20
    routes = [route for _, route, _ in http_api.ROUTES]
    unknown = [c for c in called if not any(_matches(c, r) for r in routes)]
    assert unknown == []
    # ... and every route is one the frontend uses
    unused = [r for r in routes if not any(_matches(c, r) for c in called)]
    assert unused == []


def test_routes_are_documented():
    doc = open(os.path.join(ROOT, "docs", "ui-api.md"), encoding="utf-8").read()
    listed = set(re.findall(r"^\| `(GET|POST|DELETE) (/api/[^`]*)` \|", doc, re.M))
    assert listed == {(m, r) for m, r, _ in http_api.ROUTES}
    for key in http_api.CONFIG_KEYS + ("default_aes67_latency_us",):
        assert f"`{key}`" in doc, key


STATE_KEYS = {"version", "sap_enabled", "dante_enabled", "lawo_enabled", "cymatic_enabled",
              "running", "registry_ok", "registry_error", "registrar", "registrar_source",
              "auto_registrar", "search_domains", "search_domain_source", "registrar_domain",
              "sap_packets", "streams", "dante", "lawo", "cymatic", "log"}
DANTE_KEYS = {"receivers", "devices", "devices_updated", "unanswered", "device_names",
              "announced", "offline"}
RECEIVER_KEYS = {"nmos_id", "label", "dante_device_ip", "dante_base_channel", "channels",
                 "stream_channels", "members",
                 "active", "source", "sender_id", "stream_health", "rx_status_codes",
                 "rx_flow_codes", "last_ack", "last_activation", "last_result",
                 "sender_name", "sender_device", "signal",
                 "description", "tags", "device_tags"}


def test_state_is_what_the_document_says(tmp_path, monkeypatch):
    """GET /api/state: the fields the frontend reads. A field that goes away
    or is renamed breaks the page — this is where it shows first."""
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(Config({"auto_registrar": False}))
    e.receivers.devices = [dev("10.0.0.1", "AVIO")]
    e.receivers.add("RX", "10.0.0.1", 1, 2)
    e.streams["h1"] = {"hash": "h1", "name": "AVIO : 2", "mcast": "239.69.0.1", "port": 5004,
                       "src_ip": "10.0.0.1", "origin": "dante", "registered": True,
                       "external": False, "stale": False, "sender_id": "s-1", "sdp": "v=0\r\n"}
    state = ui_state.build(e)
    assert state == e.state()
    json.dumps(state)                                   # all of it is JSON
    assert set(state) == STATE_KEYS
    assert set(state["dante"]) == DANTE_KEYS
    assert set(state["dante"]["receivers"][0]) == RECEIVER_KEYS
    device = state["dante"]["devices"][0]
    assert {"ip", "name", "mac", "tx_suggest", "aes67_enabled", "reachable", "rx_channels",
            "tx_channels", "clock_sync", "rx_status", "nmos_id", "description", "tags",
            "device_tags"} <= set(device)
    stream = state["streams"][0]
    assert "sdp" not in stream and "signal" in stream and stream["hash"] == "h1"
    assert {"description", "tags", "device_tags"} <= set(stream)
    assert set(state["lawo"]) == set(state["cymatic"]) == {"devices"}
    doc = open(os.path.join(ROOT, "docs", "ui-api.md"), encoding="utf-8").read()
    for key in STATE_KEYS | DANTE_KEYS | RECEIVER_KEYS:
        assert f"`{key}`" in doc, key


def test_channel_map_of_a_receiver(tmp_path, monkeypatch):
    """The map is stored, shown in the state and used at once: a connection
    that is up is made again with it."""
    from legacy2nmos import receivers as receivers_mod
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(Config({"auto_registrar": False}))
    e.receivers.devices = [dev("10.0.0.1", "AVIO")]
    rx = e.receivers.add("Right", "10.0.0.1", 1, 1)
    sent = []
    monkeypatch.setattr(receivers_mod, "translate",
                        lambda r, sdp, send=False: sent.append(r.sources()) or [])
    monkeypatch.setattr(e.receivers, "_sync_prefix", lambda *a: None)
    monkeypatch.setattr(e.receivers, "_sync_link_offset", lambda *a: (None, None))

    assert e.set_receiver_channels(rx.nmos_id, [2]) is True
    assert sent == []                                            # not connected: nothing sent
    assert ui_state.build(e)["dante"]["receivers"][0]["stream_channels"] == [2]
    assert Config.load()["receivers"][0]["stream_channels"] == [2]
    assert Engine(Config.load()).receivers.get(rx.nmos_id).sources() == [2]

    state = e.receivers.state[rx.nmos_id]
    state["summary"]["active"] = True
    state["active"] = {"master_enable": True, "sender_id": "s-1", "transport_file": {},
                       "transport_params": [{"multicast_ip": "239.69.1.1"}]}
    assert e.set_receiver_channels(rx.nmos_id, [1]) is True
    assert sent == [[1]]                                         # connected: made again
    assert Config.load()["receivers"][0]["stream_channels"] == []
    assert e.set_receiver_channels(rx.nmos_id, [1]) is True and sent == [[1]]   # no change
    assert e.set_receiver_channels("nope", [1]) is False
    with pytest.raises(ValueError):
        e.set_receiver_channels(rx.nmos_id, [1, 2])
