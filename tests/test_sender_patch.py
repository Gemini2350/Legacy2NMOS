"""IS-05 sender PATCH: moving a Dante TX flow to a new multicast address
(delete + re-create on the device, same NMOS sender). Devices are mocked."""
import json
import threading
import urllib.error
import urllib.request

import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import dante
from legacy2nmos.config import Config
from legacy2nmos.dante_devices import DanteDevice
from legacy2nmos.engine import Engine, sdp_hash
from legacy2nmos.httpd import make_server

DEV = "192.168.97.144"
SDP = ("v=0\r\no=- 1234 1235 IN IP4 192.168.97.144\r\ns=AVIO-USBC : 2\r\n"
       "i=2 channels: 01, 02\r\nc=IN IP4 239.66.97.144/32\r\nt=0 0\r\n"
       "m=audio 5004 RTP/AVP 97\r\na=rtpmap:97 L24/48000/2\r\n")


@pytest.fixture
def gw(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    cfg = Config({"auto_registrar": False, "http_port": 0})
    e = Engine(cfg)
    e.receivers.devices = [DanteDevice(name="AVIO-USBC", ip=DEV, aes67_enabled=True,
                                       tx_channels=2, rx_channels=2, mcast_prefix=66)]
    h = e._ingest(SDP, origin="sap")
    e.streams[h]["sender_id"] = "sender-1"
    calls = []
    monkeypatch.setattr(dante, "find_flow", lambda ip, mc, *a, **k: (2, SDP))
    monkeypatch.setattr(dante, "tx_channel_numbers", lambda ip, names, *a, **k: [1, 2])
    monkeypatch.setattr(dante, "read_aes67_prefix", lambda ip, **k: 66)
    monkeypatch.setattr(dante, "set_aes67_prefix",
                        lambda ip, p: calls.append(("prefix", ip, p)) or True)
    monkeypatch.setattr(dante, "delete_tx_flow",
                        lambda ip, fid: calls.append(("delete", ip, fid)) or True)
    monkeypatch.setattr(dante, "create_tx_flow",
                        lambda ip, ch, mc, port: calls.append(("create", ip, ch, mc, port))
                        or (True, "aes67"))
    server = make_server(e, cfg)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}/x-nmos/connection/v1.1/single/senders/sender-1"
    yield e, calls, base
    server.shutdown()


def _req(method, url, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as err:
        return err.code, json.load(err)


def test_get_endpoints(gw):
    _, _, base = gw
    assert _req("GET", base + "/staged")[1]["transport_params"][0]["destination_ip"] == "239.66.97.144"
    assert "destination_ip" in _req("GET", base + "/constraints")[1][0]
    assert _req("GET", base + "/")[0] == 200


def test_patch_moves_flow_and_keeps_sender(gw):
    e, calls, base = gw
    # exactly the body Crosspoint's multicast lease manager sends
    status, body = _req("PATCH", base + "/staged", {
        "master_enable": True, "activation": {"mode": "activate_immediate"},
        "transport_params": [{"destination_ip": "239.66.10.20", "destination_port": 5004}]})
    assert status == 200
    assert body["transport_params"][0]["destination_ip"] == "239.66.10.20"
    assert calls == [("delete", DEV, 2), ("create", DEV, [1, 2], "239.66.10.20", 5004)]
    (stream,) = e.streams.values()                      # still one stream ...
    assert stream["sender_id"] == "sender-1"            # ... and the same sender
    assert stream["mcast"] == "239.66.10.20" and "239.66.10.20" in stream["sdp"]
    assert stream["hash"] == sdp_hash(stream["sdp"]) and "moving" not in stream
    assert _req("GET", base + "/active")[1]["transport_params"][0]["destination_ip"] == "239.66.10.20"
    # a late SAP packet for the old address must not resurrect it ...
    assert e._ingest(SDP, origin="sap") is None and len(e.streams) == 1
    # ... and the device's announcement of the new flow updates the same stream
    new_sdp = SDP.replace("239.66.97.144", "239.66.10.20").replace("1234 1235", "777 778")
    e._ingest(new_sdp, origin="sap")
    (stream,) = e.streams.values()
    assert stream["sender_id"] == "sender-1" and stream["sdp"] == new_sdp


def test_patch_into_another_range_leaves_the_device_prefix_alone(gw):
    # A TX flow may use any multicast address; the AES67 prefix only governs
    # what the device receives, so it must not be touched (it would break RX).
    _, calls, base = gw
    status, _ = _req("PATCH", base + "/staged", {
        "activation": {"mode": "activate_immediate"},
        "transport_params": [{"destination_ip": "239.1.2.3", "destination_port": 5004}]})
    assert status == 200
    assert calls == [("delete", DEV, 2), ("create", DEV, [1, 2], "239.1.2.3", 5004)]


def test_patch_without_change_or_activation_touches_nothing(gw):
    _, calls, base = gw
    same = {"activation": {"mode": "activate_immediate"},
            "transport_params": [{"destination_ip": "239.66.97.144", "destination_port": 5004}]}
    assert _req("PATCH", base + "/staged", same)[0] == 200
    staged_only = {"transport_params": [{"destination_ip": "239.66.9.9"}]}
    assert _req("PATCH", base + "/staged", staged_only)[0] == 200
    assert calls == []


def test_patch_rejects_non_multicast(gw):
    _, calls, base = gw
    status, body = _req("PATCH", base + "/staged", {
        "activation": {"mode": "activate_immediate"},
        "transport_params": [{"destination_ip": "10.0.0.1"}]})
    assert status == 400 and calls == []


def test_failed_create_restores_old_flow(gw, monkeypatch):
    e, calls, base = gw
    results = iter([(False, None), (True, "aes67")])       # new fails, old restored
    monkeypatch.setattr(dante, "create_tx_flow",
                        lambda ip, ch, mc, port: calls.append(("create", mc)) or next(results))
    status, body = _req("PATCH", base + "/staged", {
        "activation": {"mode": "activate_immediate"},
        "transport_params": [{"destination_ip": "239.66.10.20", "destination_port": 5004}]})
    assert status == 500 and "restored" in body["error"]
    assert calls == [("delete", DEV, 2), ("create", "239.66.10.20"), ("create", "239.66.97.144")]
    (stream,) = e.streams.values()
    assert stream["mcast"] == "239.66.97.144" and "moving" not in stream


def test_move_is_refused_before_anything_is_deleted(monkeypatch, tmp_path):
    """A mono flow on a device that only takes the classic create command
    cannot be re-created — so it must not be deleted for a move."""
    from legacy2nmos import config as config_mod, dante
    from legacy2nmos.config import Config
    from legacy2nmos.dante_devices import DanteDevice
    from legacy2nmos.engine import Engine
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(Config({"auto_registrar": False}))
    e.receivers.devices = [DanteDevice(name="Stagebox", ip="10.0.0.2", aes67_enabled=True,
                                       reachable=True)]
    deleted = []
    monkeypatch.setattr(dante, "find_flow", lambda ip, mc: (16, "v=0\r\ni=1 channels: In 1\r\n"))
    monkeypatch.setattr(dante, "tx_channel_numbers", lambda ip, names: [1])
    monkeypatch.setattr(dante, "takes_aes67_flow_commands", lambda ip: False)
    monkeypatch.setattr(dante, "delete_tx_flow", lambda ip, fid: deleted.append(fid) or True)
    stream = {"src_ip": "10.0.0.2", "mcast": "239.69.1.1", "port": 5004, "external": False,
              "name": "Stagebox : 16", "hash": "h", "sdp": "v=0"}
    ok, msg = e._move_dante_flow(stream, "239.66.0.51", 5004)
    assert not ok and "cannot be given a new address" in msg and deleted == []
