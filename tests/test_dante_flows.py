"""TX flows are read from the Dante device itself (no SAP needed)."""
import time

import pytest

from legacy2nmos import config as config_mod
from legacy2nmos.config import Config
from legacy2nmos.dante_devices import DanteDevice
from legacy2nmos.engine import Engine

DEV = "192.168.97.148"


def flow_sdp(mcast, name="Neutrik-2In2Out-1 : 16", session="111 112"):
    return (f"v=0\r\no=- {session} IN IP4 {DEV}\r\ns={name}\r\n"
            f"i=2 channels: MIC / LINE Input 1, MIC / LINE Input 2\r\n"
            f"c=IN IP4 {mcast}/32\r\nt=0 0\r\nm=audio 5004 RTP/AVP 97\r\n"
            f"a=rtpmap:97 L24/48000/2\r\n")


@pytest.fixture
def e(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    return Engine(Config({"auto_registrar": False, "sap_enabled": False}))


def device(flows):
    return DanteDevice(name="Neutrik", ip=DEV, aes67_enabled=True, tx_channels=2,
                       rx_channels=2, flows=flows, flows_at=time.time())


def test_flows_become_senders_without_sap(e):
    e.receivers.devices = [device({16: flow_sdp("239.64.60.7")})]
    e._sync_dante_flows()
    (s,) = e.streams.values()
    assert (s["origin"], s["mcast"], s["src_ip"]) == ("dante", "239.64.60.7", DEV)
    # the same answer again changes nothing
    first_hash = s["hash"]
    e.receivers.devices = [device({16: flow_sdp("239.64.60.7")})]
    e._sync_dante_flows()
    assert list(e.streams) == [first_hash]


def test_flow_changed_on_the_device_keeps_the_sender(e):
    e.receivers.devices = [device({16: flow_sdp("239.64.60.7")})]
    e._sync_dante_flows()
    (s,) = e.streams.values()
    s["sender_id"] = "sender-1"
    # renamed in Dante Controller: same address, new session name
    e.receivers.devices = [device({16: flow_sdp("239.64.60.7", name="Stage : 16")})]
    e._sync_dante_flows()
    (s,) = e.streams.values()
    assert s["sender_id"] == "sender-1" and s["name"] == "Stage : 16"


def test_flow_removed_on_the_device_removes_the_sender(e):
    e.receivers.devices = [device({16: flow_sdp("239.64.60.7")})]
    e._sync_dante_flows()
    time.sleep(0.01)
    e.receivers.devices = [device({})]               # device answers: no flows
    e._sync_dante_flows()
    assert e.streams == {}
    # but "could not be asked" (None) or an unreachable device removes nothing
    e.receivers.devices = [device({16: flow_sdp("239.64.60.7")})]
    e._sync_dante_flows()
    e.receivers.devices = [device(None)]
    e._sync_dante_flows()
    assert len(e.streams) == 1


def test_flow_created_after_the_snapshot_survives_it(e):
    stale = device({})                               # asked before the flow existed
    time.sleep(0.01)
    e._ingest(flow_sdp("239.64.60.9"), origin="dante-tx")
    e.receivers.devices = [stale]
    e._sync_dante_flows()
    assert len(e.streams) == 1
    # the next answer contains it and takes it over, same stream
    (h,) = e.streams
    e.streams[h]["sender_id"] = "sender-2"
    e.receivers.devices = [device({17: flow_sdp("239.64.60.9", name="Neutrik : 17")})]
    e._sync_dante_flows()
    (s,) = e.streams.values()
    assert s["origin"] == "dante" and s["sender_id"] == "sender-2"


def test_sap_and_device_do_not_fight_over_a_flow(e):
    e.receivers.devices = [device({16: flow_sdp("239.64.60.7")})]
    e._sync_dante_flows()
    (s,) = e.streams.values()
    h = s["hash"]
    # SAP announces the same flow with a different session line: the device
    # stays authoritative, nothing is re-written
    assert e._ingest(flow_sdp("239.64.60.7", session="999 1000"), origin="sap") == h
    assert list(e.streams) == [h] and e.streams[h]["origin"] == "dante"
    # a flow first known from SAP is taken over by the device's answer
    e.streams.clear()
    e._ingest(flow_sdp("239.64.60.8", session="5 6"), origin="sap")
    e.receivers.devices = [device({16: flow_sdp("239.64.60.8")})]
    e._sync_dante_flows()
    (s,) = e.streams.values()
    assert s["origin"] == "dante"


def test_device_truth_outranks_an_earlier_delete(e):
    e.suppressed.add(("239.64.60.7", 5004))
    assert e._ingest(flow_sdp("239.64.60.7"), origin="sap") is None
    e.receivers.devices = [device({16: flow_sdp("239.64.60.7")})]
    e._sync_dante_flows()
    assert len(e.streams) == 1 and ("239.64.60.7", 5004) not in e.suppressed
