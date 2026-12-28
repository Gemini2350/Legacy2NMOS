"""BCP-008-02 sender monitors: one per sender the gateway registers."""
import time

import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import is12
from legacy2nmos.config import Config
from legacy2nmos.dante_devices import DanteDevice
from legacy2nmos.engine import Engine

TRANSMISSION, ESSENCE, SYNC, OVERALL = (4, 4), (4, 11), (4, 7), (3, 1)


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(Config({"auto_registrar": False}))
    avio = DanteDevice(name="AVIO", ip="10.0.0.1", aes67_enabled=True, reachable=True,
                       clock_sync="locked", clock_role="Follower",
                       clock_gm="20-b0-f7-ff-fe-04-66-bf")
    e.receivers.devices = [avio]
    e.streams["h1"] = {"hash": "h1", "name": "AVIO : 2", "mcast": "239.66.0.47", "port": 5004,
                       "src_ip": "10.0.0.1", "origin": "dante", "registered": True,
                       "external": False, "stale": False, "sender_id": "sender-1",
                       "activated_at": time.time() - 60}
    # a sender another NMOS node already had, and a stream not registered yet: no monitor
    e.streams["h2"] = {"hash": "h2", "name": "Foreign", "mcast": "239.1.1.1", "port": 5004,
                       "src_ip": "10.9.9.9", "origin": "sap", "registered": True,
                       "external": True, "stale": False, "sender_id": "sender-x"}
    e.streams["h3"] = {"hash": "h3", "name": "Pending", "mcast": "239.1.1.2", "port": 5004,
                       "src_ip": "10.9.9.8", "origin": "sap", "registered": False,
                       "external": False, "stale": False, "sender_id": None}
    return e, avio, is12.Is12Server(e, e.config)


def test_sender_gets_a_sender_monitor(setup):
    e, avio, server = setup
    assert list(server.monitors) == ["sender-1"]
    mon = server.monitors["sender-1"]
    assert mon.kind == "sender" and mon.props[(1, 1)] == [1, 2, 2, 2]
    assert mon.props[(1, 7)] == [{"contextNamespace": "x-nmos",
                                  "resource": {"resourceType": "sender", "id": "sender-1"}}]
    assert mon.descriptor()["classId"] == [1, 2, 2, 2]
    assert mon.props[(1, 6)] == "Monitor AVIO : 2"
    # transmitting, clock locked: all green, grandmaster as the sync source
    assert [mon.props[p] for p in (TRANSMISSION, ESSENCE, SYNC, OVERALL)] == [is12.HEALTHY] * 4
    assert mon.props[(4, 8)] == "PTP locked (Follower)"
    assert mon.props[(4, 10)] == "20-b0-f7-ff-fe-04-66-bf"
    # it is listed under the AVIO's NMOS device, not under another one
    d1 = e._dante_device_id("10.0.0.1")

    def monitors(scope):
        return [m["userLabel"] for m in server._root_members(scope) if m["oid"] >= 10]
    assert monitors(d1) == ["Monitor AVIO : 2"] and monitors(e.config["device_id"]) == []
    assert monitors(None) == ["Monitor AVIO : 2"]


def test_sender_monitor_follows_the_stream(setup):
    e, avio, server = setup
    mon = server.monitors["sender-1"]
    # the device stops answering: transmission red at once, with the reason
    avio.reachable = False
    server.sync_senders()
    assert mon.props[TRANSMISSION] == is12.UNHEALTHY and mon.props[OVERALL] == is12.UNHEALTHY
    assert mon.props[(4, 5)] == "the Dante device does not answer"
    assert mon.props[(4, 6)] == 1                              # counted
    # the flow is renamed in Dante Controller: the monitor's label follows
    avio.reachable = True
    e.streams["h1"]["name"] = "Studio A L"
    server.sync_senders()
    assert mon.props[(1, 6)] == "Monitor Studio A L"
    # the clock is lost: sync red
    avio.clock_sync, avio.clock_role = "unlocked", "Listening"
    server.sync_senders()
    assert mon.props[SYNC] == is12.UNHEALTHY and mon.props[(4, 10)] is None
    # a SAP stream of other equipment gets its monitor under the gateway's own device
    e.streams["h3"].update(registered=True, sender_id="sender-3")
    server.sync_senders()
    sap = server.monitors["sender-3"]
    own = e.config["device_id"]
    assert server._device_of("sender-3") == own
    assert [m["userLabel"] for m in server._root_members(own) if m["oid"] >= 10] == \
        ["Monitor Pending"]
    assert sap.props[SYNC] == is12.SYNC_NOT_USED               # no Dante device, no clock
    e.streams["h3"]["stale"] = True
    server.sync_senders()
    assert sap.props[(4, 5)] == "the stream is no longer announced"
    # the sender goes: so does its monitor; receiver monitors are untouched
    rx = e.receivers.add("RX", "10.0.0.1", 1, 2)
    server.sync_monitors(notify=False)
    del e.streams["h1"]
    server.sync_senders()
    assert "sender-1" not in server.monitors and rx.nmos_id in server.monitors
    server.sync_monitors(notify=False)
    assert "sender-3" in server.monitors                        # and the other way round


def test_new_address_is_a_new_activation(setup):
    """A sender that was just created or given a new address is not red while
    things settle (BCP-008-02 has the same status reporting delay)."""
    e, avio, server = setup
    mon = is12.Monitor(50, "sender-1", "AVIO : 2", kind="sender")
    state = server._sender_state(e.streams["h1"])
    state["last_activation"], state["problem"] = 500.0, "the Dante device does not answer"
    mon.update(state, now=500.0)
    assert mon.props[TRANSMISSION] == is12.HEALTHY and mon.props[OVERALL] == is12.HEALTHY
    mon.update(state, now=503.0)
    assert mon.props[TRANSMISSION] == is12.UNHEALTHY
    state["last_activation"] = 510.0                           # moved to a new address
    mon.update(state, now=510.0)
    assert mon.props[OVERALL] == is12.HEALTHY and mon.props[(4, 6)] == 0      # counters reset


def test_sender_monitor_methods(setup):
    e, avio, server = setup
    rx = e.receivers.add("RX", "10.0.0.1", 1, 2)
    server.sync_monitors(notify=False)
    sender, receiver = server.monitors["sender-1"], server.monitors[rx.nmos_id]

    def call(mon, index):
        return server._handle_command({"handle": 1, "oid": mon.oid,
                                       "methodId": {"level": 4, "index": index}})["result"]
    sender.props[(4, 6)] = 3
    assert call(sender, 1) == {"status": 200, "value": []}     # GetTransmissionErrorCounters
    assert call(sender, 2)["status"] == 200 and sender.props[(4, 6)] == 0      # reset is 4m2
    assert call(sender, 3)["status"] == 501
    receiver.props[(4, 6)] = 2
    assert call(receiver, 3)["status"] == 200 and receiver.props[(4, 6)] == 0  # reset is 4m3
    assert call(receiver, 1) == {"status": 200, "value": []}   # GetLostPacketCounters
    assert call(receiver, 2) == {"status": 200, "value": []}   # GetLatePacketCounters
    assert server._handle_command({"handle": 1, "oid": 999,
                                   "methodId": {"level": 4, "index": 2}})["result"]["status"] == 404


def test_get_of_a_null_property(setup):
    """A property whose value is null is answered with null — not mistaken for
    an unknown object. Status messages are null when there is nothing to say."""
    e, avio, server = setup
    mon = server.monitors["sender-1"]

    def get(oid, level, index):
        return server._handle_command({"handle": 1, "oid": oid, "methodId": {"level": 1, "index": 1},
                                       "arguments": {"id": {"level": level, "index": index}}})["result"]
    assert mon.props[(4, 2)] is None                       # linkStatusMessage: nothing to say
    assert get(mon.oid, 4, 2) == {"status": 200, "value": None}
    assert get(1, 1, 7) == {"status": 200, "value": None}  # the root block has no touchpoints
    assert get(999, 4, 2)["status"] == 404
    assert get(mon.oid, 9, 9)["status"] == 502


def test_monitor_keeps_its_oid_when_the_sender_comes_back(setup):
    """A sender that is dropped and registered again (its device missed a
    scan, the flow was set up anew) has the same monitor oid as before: a
    controller subscribed to it keeps getting the status."""
    e, avio, server = setup
    oid = server.monitors["sender-1"].oid
    e.streams["h1"]["registered"] = False
    server.sync_senders(notify=False)
    assert "sender-1" not in server.monitors
    e.streams["h3"].update(registered=True, sender_id="sender-3")      # another one meanwhile
    server.sync_senders(notify=False)
    e.streams["h1"]["registered"] = True
    server.sync_senders(notify=False)
    assert server.monitors["sender-1"].oid == oid
    assert server.monitors["sender-3"].oid not in (oid, 1, 2, 3)
    assert server.monitors["sender-1"].descriptor()["constantOid"] is True
