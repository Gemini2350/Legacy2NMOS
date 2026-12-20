"""Late packets of a Dante receiver as BCP-008 late packet counters.
The packets are real ones: heartbeats from the capture of 2026-12-18
(latepakets.pcapng) and the RX flow answers of the same devices."""
import time

import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import dante, is12
from legacy2nmos.config import Config
from legacy2nmos.dante_devices import DanteDevice, _device
from legacy2nmos.engine import Engine

H = bytes.fromhex

# Glensound Divine, 30 s apart: 777 late packets, then 797, on path 0
HB_GLENSOUND_FIRST = H(
    "fffe00bc0e220000001dc1fffe9584f4417564696e6174650008000110000000001c80010004"
    "00100af500000000264200000000000000000000000000248000000400040af5000000100000"
    "00010010000001440005e047000000000000000000208002000400140af50000000400000004"
    "000000180000626838251c1efdfd00208003000400140af5000000020000001800000000bb80"
    "0000013a00000000001c8004000400100af5000000020000001400000000030900000000")
HB_GLENSOUND_LAST = H(
    "fffe00bc0e490000001dc1fffe9584f4417564696e6174650008000110000000001c80010004"
    "00100b1300000000264400000000000000000000000000248000000400040b13000000100000"
    "000100100000032e0005df6d000000000000000000208002000400140b130000000400000004"
    "000000180000666f3f25201dfdfd00208003000400140b13000000020000001800000000bb80"
    "0000014e00000000001c8004000400100b13000000020000001400000000031d00000000")
HB_NEUTRIK = H(      # Neutrik NA2: 16 paths, all zero
    "fffe00cca938000040d8550ca5c70000417564696e6174650008000110000000005880030004"
    "004cd461000000100000001800000000bb800000003800000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000054800400040048d46100000010000000140000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000")
HB_NO_COUNTS = H(    # the other heartbeat a Neutrik sends: clock only
    "fffe0054a937000040d8550ca5c70000417564696e6174650008000110000000002480000004"
    "0004d4d60000001000000001001000054c8600055cc400000000000000000010800100040004"
    "d4d6000000003cf1")

# RX flow answers (0x3200)
FLOWS_GLENSOUND = H(     # 2 flow slots, flow 1 = RX channels 1+2 from 239.66.0.131
    "27ff0064004232000001020100100000000102020000bb80000000180001000200010030002a"
    "002c00380001000200000802138cef420083000e000108000000004c4b40000300480e00000f"
    "c0a86363000000000001e240000000000000000000000000")
FLOWS_NEUTRIK = H(       # 16 flow slots, flow 1 = RX channels 1+2
    "27ff00800042320000011001002c000000000000000000000000000000000000000000000000"
    "000000000000000102020000bb8000000018000100020001004c004600480054000100020000"
    "0802138cef42004f000e0001080000001443fd00000300640e00000fc0a8635d000000009d86"
    "4a52000000009d864a5300000000")
FLOWS_NONE = H(          # AVIO USB-C without a flow
    "27ff0010004232000001020000000000")


@pytest.fixture(autouse=True)
def _clean():
    dante.LATE_PACKETS.clear()
    yield
    dante.LATE_PACKETS.clear()


def test_heartbeat_late_packets():
    assert dante.parse_late_packets(HB_GLENSOUND_FIRST) == {0: 777, 1: 0}
    assert dante.parse_late_packets(HB_GLENSOUND_LAST) == {0: 797, 1: 0}
    assert dante.parse_late_packets(HB_NEUTRIK) == {i: 0 for i in range(16)}
    # a heartbeat without the record, a cut one, anything else
    assert dante.parse_late_packets(HB_NO_COUNTS) is None
    assert dante.parse_late_packets(HB_GLENSOUND_FIRST[:-4]) is None
    assert dante.parse_late_packets(b"") is None
    assert dante.parse_late_packets(b"\xff\xff" + HB_GLENSOUND_FIRST[2:]) is None

    assert dante.note_heartbeat("10.0.0.1", HB_GLENSOUND_FIRST) is True
    assert dante.note_heartbeat("10.0.0.1", HB_NO_COUNTS) is False      # keeps the counts
    assert dante.late_packets("10.0.0.1") == {0: 777, 1: 0}
    ts, counts = dante.LATE_PACKETS["10.0.0.1"]
    dante.LATE_PACKETS["10.0.0.1"] = (ts - dante.LATE_MAX_AGE - 1, counts)
    assert dante.late_packets("10.0.0.1") is None                       # too old
    assert dante.late_packets("10.9.9.9") is None


def test_rx_flows():
    assert dante.build_rx_flows_query(1, 0x42) == H("27ff00100042320000000001" "00010000")
    assert dante.parse_rx_flows(FLOWS_GLENSOUND) == (2, {1: [1, 2]})
    assert dante.parse_rx_flows(FLOWS_NEUTRIK) == (16, {1: [1, 2]})
    assert dante.parse_rx_flows(FLOWS_NONE) == (2, {})
    assert dante.parse_rx_flows(None) is None
    assert dante.parse_rx_flows(FLOWS_GLENSOUND[:6] + b"\x30\x00" + FLOWS_GLENSOUND[8:]) is None
    # a record cut off behind its header is left out, not misread
    assert dante.parse_rx_flows(FLOWS_GLENSOUND[:0x20]) == (2, {})
    # the device card carries it
    info = {"name": "G", "rx_count": 4, "tx_count": 4, "sample_rate": 48000, "aes67": True,
            "aes67_absent": False, "mcast_prefix": 66, "aes67_latency": None, "rx": [],
            "locked": False, "flows": {}, "tx_names": {},
            "rx_flows": dante.parse_rx_flows(FLOWS_GLENSOUND)}
    dev = _device("10.0.0.1", info)
    assert (dev.rx_flow_slots, dev.rx_flows) == (2, {1: [1, 2]})
    info["rx_flows"] = None
    assert (_device("10.0.0.1", info).rx_flow_slots, _device("10.0.0.1", info).rx_flows) == (0, {})


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(Config({"auto_registrar": False}))
    dev = DanteDevice(name="Glensound", ip="10.0.0.1", aes67_enabled=True, reachable=True,
                      rx_channels=4, rx_flows={1: [1, 2]}, rx_flow_slots=2)
    e.receivers.devices = [dev]
    speaker = e.receivers.add("Speaker", "10.0.0.1", 1, 2)       # channels 1-2: RX flow 1
    spare = e.receivers.add("Spare", "10.0.0.1", 3, 2)           # channels 3-4: no flow
    server = is12.Is12Server(e, e.config)
    server.sync_monitors(notify=False)
    return e, dev, server, speaker, spare


def test_counts_go_to_the_receiver_of_the_flow(setup):
    e, dev, server, speaker, spare = setup
    counters = e.receivers.late_packet_counters
    assert counters(speaker.nmos_id) == []                      # no heartbeat yet
    dante.note_heartbeat("10.0.0.1", HB_GLENSOUND_FIRST)
    (name, count, description), = counters(speaker.nmos_id)
    assert (name, count) == ("primary", 777)
    assert "RX flow 1 of Glensound" in description
    assert counters(spare.nmos_id) == []                        # its channels are on no flow
    assert counters("no-such-receiver") == []

    # a second flow on channels 3-4 is path 1; a second interface follows the
    # flow slots: path index = interface * slots + flow - 1
    dev.rx_flows = {1: [1, 2], 2: [3, 4]}
    dante.LATE_PACKETS["10.0.0.1"] = (time.time(), {0: 5, 1: 7, 2: 11, 3: 13})
    assert [c[:2] for c in counters(speaker.nmos_id)] == [("primary", 5), ("secondary", 11)]
    assert [c[:2] for c in counters(spare.nmos_id)] == [("primary", 7), ("secondary", 13)]

    # nothing is claimed without the flow table, or for a device that is gone
    dev.rx_flow_slots = 0
    assert counters(speaker.nmos_id) == []
    dev.rx_flow_slots, dev.reachable = 2, False
    assert counters(speaker.nmos_id) == []


def test_bcp008_late_packet_counters_and_reset(setup):
    e, dev, server, speaker, spare = setup
    mon = server.monitors[speaker.nmos_id]

    def call(index, monitor=mon):
        return server._handle_command({"handle": 1, "oid": monitor.oid,
                                       "methodId": {"level": 4, "index": index}})["result"]
    assert call(1) == {"status": 200, "value": []}              # GetLostPacketCounters
    assert call(2) == {"status": 200, "value": []}              # nothing reported yet

    dante.note_heartbeat("10.0.0.1", HB_GLENSOUND_FIRST)
    late, = call(2)["value"]
    assert (late["name"], late["value"]) == ("primary", 777)
    assert set(late) == {"name", "value", "description"}        # an NcCounter
    assert call(2, server.monitors[spare.nmos_id])["value"] == []

    # ResetCountersAndMessages: the device counts on, the monitor from here
    assert call(3)["status"] == 200
    assert call(2)["value"][0]["value"] == 0
    dante.note_heartbeat("10.0.0.1", HB_GLENSOUND_LAST)         # 797 on the device
    assert call(2)["value"][0]["value"] == 20

    # the device rebooted and counts from 0 again: no negative count
    dante.LATE_PACKETS["10.0.0.1"] = (time.time(), {0: 3, 1: 0})
    assert call(2)["value"][0]["value"] == 3

    # a new activation resets with the other counters (autoReset is on) ...
    state = dict(e.receivers.state[speaker.nmos_id], summary={"active": True},
                 last_activation=time.time())
    mon.update(state)
    assert call(2)["value"][0]["value"] == 0
    # right after a take the gateway does not know the new RX flow yet: the
    # reset still holds once the flow shows up, also on another path
    dev.rx_flows = {}
    dante.LATE_PACKETS["10.0.0.1"] = (time.time(), {0: 40, 1: 100})
    mon.update(dict(state, last_activation=time.time() + 1))
    assert call(2)["value"] == []
    dev.rx_flows = {2: [1, 2]}
    dante.LATE_PACKETS["10.0.0.1"] = (time.time(), {0: 40, 1: 104})
    assert call(2)["value"][0]["value"] == 4
    dev.rx_flows = {1: [1, 2]}
    assert call(2)["value"][0]["value"] == 0
    # ... and not when the controller switched that off
    mon.props[(4, 14)] = False
    dante.LATE_PACKETS["10.0.0.1"] = (time.time(), {0: 49, 1: 104})
    mon.update(dict(state, last_activation=time.time() + 5))
    assert call(2)["value"][0]["value"] == 9


def test_late_packets_show_in_the_statuses(setup):
    """Late packets are audible: while the device's count grows the connection
    is PartiallyHealthy, and the message carries the number."""
    e, dev, server, speaker, spare = setup
    mon = server.monitors[speaker.nmos_id]
    t0 = time.time()
    state = dict(e.receivers.state[speaker.nmos_id], summary={"active": True},
                 last_activation=t0 - 60, last_ack=True, stream_health="connected")
    CONNECTION, CONNECTION_MSG, CONNECTION_COUNT = (4, 4), (4, 5), (4, 6)

    # the count the device already had is no fault
    dante.note_heartbeat("10.0.0.1", HB_GLENSOUND_FIRST)                # 777
    mon.update(state, now=t0)
    assert (mon.props[CONNECTION], mon.props[(3, 1)]) == (is12.HEALTHY, is12.HEALTHY)

    # 20 more: PartiallyHealthy at once, domain before overall
    dante.note_heartbeat("10.0.0.1", HB_GLENSOUND_LAST)                 # 797
    changes = mon.update(state, now=t0 + 1)
    assert (CONNECTION, is12.PARTIALLY_HEALTHY) in changes
    assert changes[-1] == ((3, 1), is12.PARTIALLY_HEALTHY)
    assert mon.props[CONNECTION_MSG].startswith("20 late packets on the primary interface")
    assert mon.props[(3, 2)] == mon.props[CONNECTION_MSG]
    assert mon.props[CONNECTION_COUNT] == 1
    assert mon.next_check == t0 + 1 + is12.LATE_HOLD

    # more of them: the number in the message moves, the status stays
    dante.LATE_PACKETS["10.0.0.1"] = (time.time(), {0: 800, 1: 0})
    changes = mon.update(state, now=t0 + 2)
    assert changes == [(CONNECTION_MSG, mon.props[CONNECTION_MSG]), ((3, 2), mon.props[(3, 2)])]
    assert mon.props[CONNECTION_MSG].startswith("23 late packets")
    assert mon.props[CONNECTION_COUNT] == 1

    # none for LATE_HOLD: over — reported once it has held for the delay
    over = t0 + 2 + is12.LATE_HOLD
    mon.update(state, now=over)
    assert mon.props[CONNECTION] == is12.PARTIALLY_HEALTHY
    mon.update(state, now=over + mon.props[(3, 3)])
    assert (mon.props[CONNECTION], mon.props[(3, 1)]) == (is12.HEALTHY, is12.HEALTHY)
    assert mon.props[CONNECTION_MSG].startswith("Previously: 23 late packets")

    # the other receiver's flow had none; a reboot (count starts over) is none
    assert server.monitors[spare.nmos_id].update(
        dict(state, last_activation=t0 - 60), now=over) is not None
    assert server.monitors[spare.nmos_id].props[CONNECTION] == is12.HEALTHY
    dante.LATE_PACKETS["10.0.0.1"] = (time.time(), {0: 2, 1: 0})
    mon.update(state, now=over + 20)
    assert mon.props[CONNECTION] == is12.HEALTHY

    # a fresh connection is not amber while the device locks on to the stream
    dante.LATE_PACKETS["10.0.0.1"] = (time.time(), {0: 9, 1: 0})
    mon.update(dict(state, last_activation=over + 30), now=over + 30)
    assert mon.props[CONNECTION] == is12.HEALTHY
    mon.update(dict(state, last_activation=over + 30), now=over + 30 + mon.props[(3, 3)])
    assert mon.props[CONNECTION] == is12.HEALTHY
