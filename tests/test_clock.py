"""Clock status (PTP) of Dante devices and the unicast status subscription.
Except where a test changes a byte, the packets are real ones: the clock
status messages come from the user's capture of 2026-12-07, which contains an
AVIO boot (listening -> synchronising -> locked) and an AVIO that was leader
for a moment."""
import time

import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import dante, is12
from legacy2nmos.dante_devices import DanteDevice, _device
from legacy2nmos.receivers import ReceiverManager

H = bytes.fromhex

LISTENING = H(
    "ffff00dc02af0000001dc1fffe52591b417564696e6174650738002000000000000100060000"
    "009f00000000001dc152591b0000001dc152591b0000001dc152591b00000001003400040000"
    "0294000000030d4000001802000000000000000000000000000000000008000100600c000000"
    "000c009800200003000000681000000000010102010000000002000400070001000202020200"
    "0000000200030003000000030202010000000002000200070003000700b80004001dc1fffe52"
    "591b001dc1fffe52591b001dc1fffe52591b000100000001000000010000")
SYNCING = H(
    "ffff00dc02d70000001dc1fffe52591b417564696e6174650738002000000000000300020000"
    "009f00001d5c001dc152591b0000006074ee26f6000020b0f70466bf00000001003400090000"
    "0294000000030d4000000002000000000000000000000000000000000008000100600c000000"
    "000c009800200003000000681000000000010102010000000002000900070001000202020200"
    "0000000200030003000100030202010000000002000300070003000700b80004001dc1fffe52"
    "591b006074fffeee26f620b0f7fffe0466bf000100000001000000010000")
LOCKED_AVIO = H(
    "ffff00dc02e20000001dc1fffe52591b417564696e6174650738002000000000000300030000"
    "009f00000e71001dc152591b0000006074ee26f6000020b0f70466bf00000001003400090000"
    "0294000000030d4000000002000000000000000000000000000000000000000100600c000000"
    "000c009800200003000000681000000000010102010000000002000900070001000202020200"
    "0000000200030003000100030202010000000002000300070003000700b80004001dc1fffe52"
    "591b006074fffeee26f620b0f7fffe0466bf000100000001000000010000")
LEADER = H(
    "ffff012400ce0000001dc1fffe8f184c417564696e617465073e002000000000000200060000"
    "009d00009603001dc18f184c0000001dc18f184c0000001dc18f184c00000001003400060000"
    "02b4000000030d4000000002000000000000000000000000000000000000000000600c000000"
    "000c009800440003000000681000000000010102010000000001000600070001000202020200"
    "0000000100030003000100030202010000000001000300070003000f00dc0010001dc1fffe8f"
    "184c001dc1fffe8f184c001dc1fffe8f184c00000af600000003000100010000000001010000"
    "0000000000000000000000000001006000410000010000000000000000000000000100000000"
    "0000000000000000000000410000100000000000000000000000")
LOCKED_NEUTRIK = H(
    "ffff00f0064a000040d8550ca5c70000417564696e617465072f002000000000000300030000"
    "007b00003d0f40d8550ca5c70000006074ee26f6000020b0f70466bf00000001003400090000"
    "02b4000000030d400000080200000000000000000000000000000000000000010060000c0000"
    "000c00a800200004000000680010000000010102010000000002000900070000000202020100"
    "0000000200060007000100030102020000000002000300030001000402020200000000020003"
    "00030004000700c8000440d855fffe0ca5c7006074fffeee26f620b0f7fffe0466bf00010000"
    "000100000001000000010000")
QSC = H(
    "ffff00dc691f0000006074fffeee26f7417564696e6174650738002000000000000300030000"
    "00fe00000000006074ee26f60000001c731e000b000020b0f70466bf00000001003400060000"
    "02b400000000000000000802000000000000000000000000000000000000000000600c000000"
    "000c009800200003000000681000000000110102010000000004000600070001001202020200"
    "0000000400030003000000010202010000000000000900000003000700b80004006074fffeee"
    "26f6001c73ffff1e000b20b0f7fffe0466bf000100000001000000010000")

# Capture of 2026-12-18: AES67 devices with PTPv1 switched off — locked over
# their PTPv2 port. A Neutrik NA2 (two interfaces) and a Glensound (AVIO-style
# message, record size written byte-swapped).
PTPV1_OFF_NEUTRIK = H(
    "ffff00f0f4ba000040d8550ca5c70000417564696e617465072f002000000000000300030000"
    "007b00003ca640d8550ca5c70000001c731e000b000020b0f70466bf00000001003400030000"
    "02b4000000030d400000080200000000000000000000000000000000000000010060000c0000"
    "000c00a800200004000000680010000100010102010000000002000300070000000202020100"
    "0000000200090007000100030102020000000002000300030001000402020200000000020003"
    "00030004000700c8000440d855fffe0ca5c7001c73ffff1e000b20b0f7fffe0466bf00010000"
    "000100000001000000010000")
PTPV1_OFF_GLENSOUND = H(
    "ffff00dc0e430000001dc1fffe9584f4417564696e6174650738002000000000000300030000"
    "009f0000267b001dc19584f40000001c731e000b000020b0f70466bf00000001003400030000"
    "0294000000030d4000000802000000000000000000000000000000000000000100600c000000"
    "000c009800200003000000681000000100010102010000000002000300070001000202020200"
    "0000000200030003000000030202010000000002000900070003000700b80004001dc1fffe95"
    "84f4001c73ffff1e000b20b0f7fffe0466bf000100000001000000010000")

MODEL_NEUTRIK = H(    # make/model answer of a Neutrik NA2
    "ffff0170001f000040d8550ca5c70000417564696e617465072f00c0000000004e6575747269"
    "6b00000000000000001000000000000000000000000004020004000000010000000000000002"
    "4e65757472696b2d414700000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000004e41322d494f2d4450524f00000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000001050000000000000000"
    "0000000000000000000000000000000000000000000000000000")
MODEL_QSC = H(    # ... of a QSC Core
    "ffff017082470000006074fffeee26f7417564696e617465073800c000000000515343417564"
    "696f436f72650000000000000000000000000000000000000000000000000000000000000000"
    "5153430000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000512d53595320436f7265203820466c657800000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000002000000000000000000"
    "0000000000000000000000000000000000000000000000000000")

@pytest.fixture(autouse=True)
def clean():
    for table in (dante.CLOCK_STATUS, dante.CLOCK_FIRST, dante.AES67_STATE, dante.MODEL_INFO):
        table.clear()
    yield
    for table in (dante.CLOCK_STATUS, dante.CLOCK_FIRST, dante.AES67_STATE, dante.MODEL_INFO):
        table.clear()


def test_clock_status_through_a_boot():
    states = [(dante.clock_sync(dante.parse_clock_status(p)),
               dante.PTP_PORT_STATES[dante.parse_clock_status(p)["port_state"]])
              for p in (LISTENING, SYNCING, LOCKED_AVIO)]
    assert states == [("unlocked", "Listening"), ("syncing", "Follower"),
                      ("locked", "Follower")]


def test_clock_status_identities():
    c = dante.parse_clock_status(LOCKED_NEUTRIK)
    assert dante.clock_sync(c) == "locked" and not c["preferred"]
    # full EUI-64 from the list at the end of the message
    assert c["clock_id"] == "40-d8-55-ff-fe-0c-a5-c7"
    assert c["parent_id"] == "00-60-74-ff-fe-ee-26-f6"          # the QSC Core
    assert c["grandmaster_id"] == "20-b0-f7-ff-fe-04-66-bf"
    # an AVIO that took over as leader: it follows itself
    lead = dante.parse_clock_status(LEADER)
    assert dante.clock_sync(lead) == "leader" and lead["parent_id"] == lead["clock_id"]
    # QSC Core: leader for Dante's PTPv1, itself locked to the house clock
    # (whose identity is not ff-fe padded)
    q = dante.parse_clock_status(QSC)
    assert dante.clock_sync(q) == "locked" and dante.PTP_PORT_STATES[q["port_state"]] == "Leader"
    assert q["parent_id"] == "00-1c-73-ff-ff-1e-00-0b"
    # anything else is not a clock status
    assert dante.parse_clock_status(b"") is None
    assert dante.parse_clock_status(LOCKED_AVIO[:26] + b"\x10\x07" + LOCKED_AVIO[28:]) is None
    assert dante.clock_sync(None) == ""


def test_ptp_ports_per_version():
    """The port list at the end of the message tells PTPv1 and PTPv2 apart."""
    def versions(packet):
        c = dante.parse_clock_status(packet)
        return (dante.ptp_version_state(c, 1), dante.ptp_version_state(c, 2),
                dante.clock_role(c), dante.clock_sync(c))
    # classic Dante clocking: PTPv1 does the work, PTPv2 is off
    assert versions(LISTENING)[0] == "listening"
    assert versions(SYNCING) == ("follower", "off", "Follower", "syncing")
    assert versions(LOCKED_AVIO) == ("follower", "off", "Follower", "locked")
    assert versions(LEADER) == ("leader", "off", "Leader", "leader")
    # a Neutrik bridging: follows over PTPv1, leads PTPv2
    assert versions(LOCKED_NEUTRIK) == ("follower", "leader", "Follower", "locked")
    # QSC Core: follows the house clock over PTPv2, leads Dante's PTPv1
    assert versions(QSC) == ("leader", "follower", "Follower", "locked")
    # PTPv1 switched off: its ports read Disabled, the clock stays locked over
    # PTPv2 — on two interfaces and with the byte-swapped record size alike
    for packet in (PTPV1_OFF_NEUTRIK, PTPV1_OFF_GLENSOUND):
        assert versions(packet) == ("off", "follower", "Follower", "locked")
    ports = dante.parse_clock_status(PTPV1_OFF_NEUTRIK)["ports"]
    assert [(p["version"], p["interface"], p["state"]) for p in ports] == \
        [(1, 1, 3), (2, 1, 9), (1, 2, 3), (2, 2, 3)]
    # a message without a readable port list: nothing is claimed
    cut = dante.parse_clock_status(LOCKED_AVIO[:0x6C])
    assert cut["ports"] == [] and dante.ptp_version_state(cut, 1) == ""
    assert dante.clock_role(cut) == "Follower"                  # falls back to the first port
    assert dante.ptp_version_state(None, 2) == "" and dante.clock_role(None) == ""


def test_clock_status_expires():
    assert dante.note_clock("10.0.0.5", LOCKED_AVIO) is True
    assert dante.note_clock("10.0.0.5", b"junk") is False
    assert dante.clock_sync(dante.clock_status("10.0.0.5")) == "locked"
    ts, c = dante.CLOCK_STATUS["10.0.0.5"]
    dante.CLOCK_STATUS["10.0.0.5"] = (ts - dante.CLOCK_MAX_AGE - 1, c)
    assert dante.clock_status("10.0.0.5") is None


def test_status_subscription_and_clock_probe():
    mac = H("3c18a009980b")
    meter = dante.build_metering("Neutrik2IN2OUT-2", "192.168.97.100", 0x222F, mac, 0xBB)
    status = dante.build_subscription("Neutrik2IN2OUT-2", "192.168.97.100", 0x222F, mac,
                                      0xBB, dante.CHANNEL_STATUS)
    # only the channel word differs from what Dante Controller sends for metering
    diff = [i for i in range(len(meter)) if meter[i] != status[i]]
    assert len(meter) == len(status) and diff == [55]
    assert meter[54:56] == H("0001") and status[54:56] == H("0002")
    # the clock probe as the reference tool sends it: settings message 0x0021
    # with an empty change mask
    probe = dante.build_probe_clock(mac)
    assert probe.hex() == ("ffff005c00210000" "3c18a009980b" "0000" "417564696e617465"
                           "073a0021" "00000064" + "00" * 60)


def test_remote_device_without_aes67_is_told_apart_once_status_arrives():
    info = {"name": "AvioNeu", "tx_count": 0, "rx_count": 2, "locked": False, "rx": [],
            "sample_rate": 48000, "aes67": False, "aes67_absent": False, "mcast_prefix": 69}
    # other subnet, nothing heard from the device yet: unknown
    assert _device("10.0.0.9", info, manual=True).aes67_supported is None
    # its clock status has just reached us (unicast status channel): the answer
    # to the AES67 probe may still be on its way
    dante.note_clock("10.0.0.9", LOCKED_AVIO)
    assert _device("10.0.0.9", info, manual=True).aes67_supported is None
    # ... two seconds later it has stayed silent on the AES67 probe: no AES67 mode
    dante.CLOCK_FIRST["10.0.0.9"] -= 2.5
    assert _device("10.0.0.9", info, manual=True).aes67_supported is False
    # it answered the AES67 probe with "off": has the mode, can be switched on
    dante.AES67_STATE["10.0.0.9"] = 0x00
    assert _device("10.0.0.9", info, manual=True).aes67_supported is True


def test_clock_reaches_devices_receivers_and_monitors(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    rm = ReceiverManager(config_mod.Config({"auto_registrar": False}), lambda m: None)
    rx = rm.add("RX", "10.0.0.5", 1, 2)
    rm.devices = [DanteDevice(name="AVIO", ip="10.0.0.5", aes67_enabled=True, reachable=True)]
    told, registry = [], []
    rm.add_clock_listener(told.append)
    rm.add_status_listener(registry.append)
    rm.update_clock()
    assert rm.devices[0].clock_sync == "" and told == []        # nothing known yet
    dante.note_clock("10.0.0.5", SYNCING)
    rm.update_clock()
    assert rm.devices[0].clock_sync == "syncing" and told == [rx.nmos_id]
    dante.note_clock("10.0.0.5", LOCKED_AVIO)
    rm.update_clock()
    rm.update_clock()                                            # unchanged: no second call
    d = rm.devices[0]
    assert (d.clock_sync, d.clock_role, d.clock_gm) == \
        ("locked", "Follower", "20-b0-f7-ff-fe-04-66-bf")
    assert told == [rx.nmos_id] * 2 and registry == []          # the registry is left alone
    api = rm.as_api()["devices"][0]
    assert (api["clock_sync"], api["clock_ptpv1"], api["clock_ptpv2"]) == ("locked", "follower", "off")

    # BCP-008: grey while the receiver is inactive, then the clock counts.
    # (Time is passed in: a healthier state is only reported once it has held
    # for the status reporting delay, see test_status_reporting_delay.)
    clock = [1000.0]

    def later(seconds=10):
        clock[0] += seconds
        return mon.update(state, now=clock[0])
    state = rm.state[rx.nmos_id]
    mon = is12.Monitor(10, rx.nmos_id, "RX")
    later()
    assert mon.props[(4, 7)] == is12.SYNC_NOT_USED and mon.props[(4, 10)] is None
    state["summary"]["active"] = True
    state["last_ack"] = True
    state["stream_health"] = "connected"
    later()
    assert mon.props[(4, 7)] == is12.HEALTHY and mon.props[(4, 8)] == "PTP locked (Follower)"
    assert mon.props[(4, 10)] == "20-b0-f7-ff-fe-04-66-bf"
    assert mon.props[(3, 1)] == is12.HEALTHY
    # the device loses its clock: sync and overall go red at once, counted once
    dante.note_clock("10.0.0.5", LISTENING)
    rm.update_clock()
    changes = dict(later(0.1))
    assert mon.props[(4, 7)] == is12.UNHEALTHY and mon.props[(4, 9)] == 1
    assert mon.props[(4, 10)] is None and mon.props[(3, 1)] == is12.UNHEALTHY
    assert "PTP not locked" in changes[(3, 2)]
    # the clock is back and the stream has no packets: the message says so
    state["stream_health"] = "no_audio"
    dante.note_clock("10.0.0.5", LOCKED_AVIO)
    rm.update_clock()
    later(0.1)
    later()                                # the clock recovery has held
    assert mon.props[(4, 7)] == is12.HEALTHY and mon.props[(4, 11)] == is12.UNHEALTHY
    assert mon.props[(4, 12)] == ("Dante RTP flow monitor reports no audio — "
                                  "no RTP packets are arriving at the device")
    assert mon.props[(3, 2)] == mon.props[(4, 12)]
    state["stream_health"] = "connected"
    later(0.1)
    later()
    assert mon.props[(3, 1)] == is12.HEALTHY
    # leader: healthy, source "internal"; no report at all: not used, not a fault
    dante.note_clock("10.0.0.5", LEADER)
    rm.update_clock()
    later()
    assert mon.props[(4, 7)] == is12.HEALTHY and mon.props[(4, 10)] == "internal"
    dante.CLOCK_STATUS.clear()
    rm.update_clock()
    later()
    assert mon.props[(4, 7)] == is12.SYNC_NOT_USED and mon.props[(3, 1)] == is12.HEALTHY


def _rx_state(active=True, health="connected", activation=0.0, ack=True):
    return {"summary": {"active": active, "source": "", "sender_id": None},
            "last_ack": ack, "last_activation": activation, "stream_health": health,
            "clock": {"sync": "", "role": "", "gm": ""}}


def test_status_messages_previously_and_reset():
    """BCP-008 status messages: "Previously: ..." after a recovery, null after
    a reset."""
    STREAM, STREAM_MSG, SYNC_MSG, OVERALL_MSG = (4, 11), (4, 12), (4, 8), (3, 2)
    mon = is12.Monitor(10, "r1", "RX")
    assert all(mon.props[p] is None for p in (STREAM_MSG, SYNC_MSG, OVERALL_MSG, (4, 2), (4, 5)))
    good = _rx_state(health="connected", activation=100.0)
    bad = _rx_state(health="no_audio", activation=100.0)
    mon.update(good, now=110.0)
    assert mon.props[STREAM_MSG] == "RTP flow receiving audio"
    assert mon.props[OVERALL_MSG] is None and mon.props[(4, 2)] is None    # no message: null

    # a problem, then the recovery: what was wrong stays, marked as past
    mon.update(bad, now=120.0)
    problem = mon.props[STREAM_MSG]
    assert "no RTP packets" in problem and mon.props[OVERALL_MSG] == problem
    mon.update(good, now=121.0)
    changes = mon.update(good, now=125.0)                 # held for the reporting delay
    assert mon.props[STREAM] == is12.HEALTHY
    assert mon.props[STREAM_MSG] == "Previously: " + problem
    assert mon.props[OVERALL_MSG] == "Previously: " + problem
    assert (STREAM_MSG, "Previously: " + problem) in changes
    mon.update(good, now=200.0)
    assert mon.props[STREAM_MSG] == "Previously: " + problem      # it stays ...

    # ... until the next problem replaces it
    mon.update(_rx_state(health="warning", activation=100.0), now=210.0)
    assert mon.props[STREAM_MSG] == "Dante subscription warning"
    mon.update(good, now=211.0)
    mon.update(good, now=215.0)
    assert mon.props[STREAM_MSG] == "Previously: Dante subscription warning"

    # ResetCountersAndMessages: every message null — sent as null, not "" —
    # and it stays null while nothing changes
    changes = mon.reset_counters()
    assert (STREAM_MSG, None) in changes and (OVERALL_MSG, None) in changes
    assert all(mon.props[p] is None for p in (STREAM_MSG, SYNC_MSG, OVERALL_MSG, (4, 5)))
    assert mon.update(good, now=220.0) == []
    assert mon.props[STREAM_MSG] is None
    # the next change of a status speaks again, the untouched domains stay quiet
    mon.update(bad, now=230.0)
    assert mon.props[STREAM_MSG] == problem and mon.props[(4, 5)] is None

    # a reset while it is red: null; the recovery still says what it was
    mon.reset_counters()
    mon.update(bad, now=231.0)
    assert mon.props[STREAM_MSG] is None and mon.props[STREAM] == is12.UNHEALTHY
    mon.update(good, now=232.0)
    mon.update(good, now=236.0)
    assert mon.props[STREAM_MSG] == "Previously: " + problem

    # a new activation (autoReset): nothing of the old connection is kept,
    # the new connection's own messages are published
    mon.update(bad, now=240.0)
    mon.update(_rx_state(health="connected", activation=250.0), now=250.0)
    assert mon.props[STREAM] == is12.HEALTHY
    assert mon.props[STREAM_MSG] == "RTP flow receiving audio"            # no "Previously"
    assert mon.props[OVERALL_MSG] is None


def test_status_reporting_delay():
    """BCP-008-01 "Receiver status reporting delay" (3 s by default)."""
    STREAM, STREAM_MSG, STREAM_COUNT = (4, 11), (4, 12), (4, 13)
    mon = is12.Monitor(10, "r1", "RX")
    assert mon.props[(3, 3)] == 3 and mon.props[(4, 14)] is True
    mon.update(_rx_state(active=False), now=100.0)
    assert mon.props[(3, 1)] == is12.INACTIVE and mon.next_check is None

    # A new connection, and the device has no packets yet: not red. Connection
    # and stream go straight to Healthy ...
    fresh = _rx_state(health="no_audio", activation=100.0)
    changes = mon.update(fresh, now=100.0)
    assert mon.props[STREAM] == is12.HEALTHY and mon.props[(4, 4)] == is12.HEALTHY
    assert mon.props[(3, 1)] == is12.HEALTHY and mon.props[STREAM_MSG] is None
    assert changes[-1] == ((3, 1), is12.HEALTHY)          # overall status last
    assert mon.next_check == 103.0
    mon.update(fresh, now=102.9)
    assert mon.props[(3, 1)] == is12.HEALTHY and mon.props[STREAM_COUNT] == 0
    # ... and the real state is reported when the delay has passed
    mon.update(fresh, now=103.0)
    assert mon.props[STREAM] == is12.UNHEALTHY and mon.props[(3, 1)] == is12.UNHEALTHY
    assert "no RTP packets" in mon.props[(3, 2)] and mon.props[STREAM_COUNT] == 1
    assert mon.next_check is None

    # Packets arrive: green only after it has held for the delay
    good = _rx_state(health="connected", activation=100.0)
    mon.update(good, now=110.0)
    assert mon.props[STREAM] == is12.UNHEALTHY and mon.next_check == 113.0
    assert "no RTP packets" in mon.props[STREAM_MSG]      # still the reported state
    mon.update(fresh, now=111.0)                          # ... it did not hold
    mon.update(good, now=112.0)
    mon.update(good, now=114.0)
    assert mon.props[STREAM] == is12.UNHEALTHY and mon.next_check == 115.0
    mon.update(good, now=115.0)
    assert mon.props[STREAM] == is12.HEALTHY and mon.props[(3, 1)] == is12.HEALTHY
    assert mon.props[STREAM_COUNT] == 1                   # recovering is not counted

    # Getting worse is reported at once
    mon.update(fresh, now=120.0)
    assert mon.props[STREAM] == is12.UNHEALTHY and mon.props[STREAM_COUNT] == 2

    # Switching to another sender while it is red: Healthy again at once, the
    # counters and messages start from zero
    again = _rx_state(health="no_audio", activation=130.0)
    mon.update(again, now=130.0)
    assert mon.props[(3, 1)] == is12.HEALTHY and mon.props[STREAM_COUNT] == 0
    mon.update(_rx_state(health="connected", activation=130.0), now=131.0)
    mon.update(_rx_state(health="connected", activation=130.0), now=133.0)
    assert mon.props[(3, 1)] == is12.HEALTHY and mon.props[STREAM_COUNT] == 0   # never was red

    # Disconnecting goes to Inactive at once, also in the middle of the delay
    mon.update(_rx_state(health="no_audio", activation=140.0), now=140.0)
    mon.update(_rx_state(active=False), now=140.5)
    assert mon.props[(3, 1)] == is12.INACTIVE and mon.props[STREAM] == is12.INACTIVE
    assert mon.next_check is None

    # With the delay set to 0 everything is reported as it is
    mon.props[(3, 3)] = 0
    mon.update(_rx_state(health="no_audio", activation=150.0), now=150.0)
    assert mon.props[(3, 1)] == is12.UNHEALTHY
    assert mon.props[STREAM_COUNT] == 0                   # from Inactive: not counted
    mon.update(_rx_state(health="connected", activation=150.0), now=150.1)
    assert mon.props[(3, 1)] == is12.HEALTHY
    mon.update(_rx_state(health="no_audio", activation=150.0), now=150.2)
    assert mon.props[STREAM_COUNT] == 1
    # autoResetCountersAndMessages off: a new connection keeps the counters
    mon.props[(4, 14)] = False
    mon.update(_rx_state(health="connected", activation=160.0), now=160.0)
    assert mon.props[STREAM_COUNT] == 1


def test_status_channel_subscribes_and_hands_packets_on(monkeypatch):
    """Against a stand-in device on loopback: subscription and both probes go
    out, and what comes back on our port is handed on."""
    import socket
    from legacy2nmos.status import StatusChannel
    control = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    control.bind(("127.0.0.1", 0))
    settings = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    settings.bind(("127.0.0.1", 0))
    # the stand-in's ports instead of 8800 / 8700 (taken on a machine with Dante software)
    monkeypatch.setattr(dante, "METERING_PORT", control.getsockname()[1])
    monkeypatch.setattr(dante, "SETTINGS_PORT", settings.getsockname()[1])
    for s in (control, settings):
        s.settimeout(2)
    got = []
    ch = StatusChannel(lambda: [("127.0.0.1", "AVIO")], lambda ip, data: got.append((ip, data)),
                       lambda m: None)
    ch.start()
    try:
        sub, _ = control.recvfrom(200)
        assert sub[:2] == H("1200") and sub[6:8] == H("3010") and b"AVIO" in sub
        port = int.from_bytes(sub[-22:-20], "big")
        assert sub[-24:-22] == H("0002") and sub[-16:-12] == socket.inet_aton("127.0.0.1")
        # the heartbeat channel (late packet counts) is subscribed to alongside
        beat, _ = control.recvfrom(200)
        assert beat[6:8] == H("3010") and beat[-24:-22] == H("0008")
        assert int.from_bytes(beat[-22:-20], "big") == port
        probes = sorted(settings.recvfrom(200)[0][26:28].hex() for _ in range(3))
        assert probes == ["0021", "00c1", "1006"]      # clock, model (once), AES67
        control.sendto(sub, ("127.0.0.1", port))               # the 0x1200 answer: ignored
        settings.sendto(LOCKED_AVIO, ("127.0.0.1", port))      # a status message
        end = time.time() + 2
        while not got and time.time() < end:
            time.sleep(0.05)
        assert got == [("127.0.0.1", LOCKED_AVIO)] and ch.delivers("127.0.0.1")
        # a heartbeat on the same port: its late packet counts are kept, it is
        # not handed on as a status message
        from test_late_packets import HB_GLENSOUND_FIRST
        dante.LATE_PACKETS.clear()
        settings.sendto(HB_GLENSOUND_FIRST, ("127.0.0.1", port))
        end = time.time() + 2
        while "127.0.0.1" not in dante.LATE_PACKETS and time.time() < end:
            time.sleep(0.05)
        assert dante.late_packets("127.0.0.1") == {0: 777, 1: 0} and len(got) == 1
    finally:
        dante.LATE_PACKETS.clear()
        ch.stop()
        control.close()
        settings.close()


def test_ptp_domain_number():
    """Byte 0x55 of the clock status is the PTP domain number."""
    made_up = LISTENING[:0x55] + b"\x05" + LISTENING[0x56:]
    assert dante.parse_clock_status(made_up)["domain"] == 5
    assert dante.clock_sync(dante.parse_clock_status(made_up)) == "unlocked"   # listening
    for unmanaged in (LOCKED_AVIO, LOCKED_NEUTRIK, QSC, LEADER):
        assert dante.parse_clock_status(unmanaged)["domain"] == 0


def test_dante_keyword_is_dropped_from_served_sdp():
    from legacy2nmos.sdp import without_dante_keyword
    # as a Neutrik NA2 reports its flow
    sdp = ("v=0\r\no=- 12797698104 12797698108 IN IP4 192.168.97.148\r\ns=Loop-In : 16\r\n"
           "c=IN IP4 239.64.60.7/32\r\nt=0 0\r\na=keywds:Dante\r\na=recvonly\r\n"
           "m=audio 5004 RTP/AVP 97\r\na=rtpmap:97 L24/48000/2\r\n")
    out = without_dante_keyword(sdp)
    assert "keywds" not in out and out == sdp.replace("a=keywds:Dante\r\n", "")
    # other keywords stay, an SDP without the mark is untouched
    assert without_dante_keyword("a=keywds:studio Dante main\n") == "a=keywds:studio main\n"
    assert without_dante_keyword("a=keywds:studio, main\r\n") == "a=keywds:studio, main\r\n"
    plain = sdp.replace("a=keywds:Dante\r\n", "")
    assert without_dante_keyword(plain) == plain


def test_held_back_status_is_reported_by_itself(tmp_path, monkeypatch):
    """Nothing else happens after a new connection — the server's own ticker
    has to report the real state when the delay is over. Also: the delay and
    the auto reset can be set over IS-12."""
    import threading
    from legacy2nmos.engine import Engine
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    engine = Engine(config_mod.Config({"auto_registrar": False}))
    rx = engine.receivers.add("RX", "10.0.0.5", 1, 2)
    server = is12.Is12Server(engine, engine.config)
    mon = server.monitors[rx.nmos_id]

    def cmd(index, prop, value):
        return server._handle_command({"handle": 1, "oid": mon.oid,
                                       "methodId": {"level": 1, "index": index},
                                       "arguments": {"id": {"level": prop[0], "index": prop[1]},
                                                     "value": value}})["result"]
    assert cmd(1, (3, 3), None) == {"status": 200, "value": 3}
    assert cmd(2, (3, 3), 1)["status"] == 200 and mon.props[(3, 3)] == 1
    assert cmd(2, (3, 3), -1)["status"] == 400 and cmd(2, (3, 3), "soon")["status"] == 400
    assert cmd(2, (4, 14), False)["status"] == 200 and mon.props[(4, 14)] is False
    assert cmd(2, (4, 14), 1)["status"] == 400
    assert cmd(2, (3, 1), 1)["status"] == 405                 # statuses stay read-only

    state = engine.receivers.state[rx.nmos_id]
    state["summary"]["active"] = True
    state["last_ack"] = True
    state["last_activation"] = time.time()
    state["stream_health"] = "no_audio"
    server.receiver_status_changed(rx.nmos_id)
    assert mon.props[(3, 1)] == is12.HEALTHY and mon.next_check is not None
    threading.Thread(target=server._tick, daemon=True).start()
    end = time.time() + 3
    while mon.props[(3, 1)] != is12.UNHEALTHY and time.time() < end:
        time.sleep(0.05)
    assert mon.props[(3, 1)] == is12.UNHEALTHY and mon.next_check is None


def test_aes67_question_mark_is_settled_without_waiting_for_a_scan(tmp_path, monkeypatch):
    """A device in another subnet starts as "AES67 ?". As soon as its status
    reaches us and it has not answered the AES67 probe, the card says
    "no AES67" (and offers no Enable button) — with the next clock message,
    not the next scan."""
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    rm = ReceiverManager(config_mod.Config({"auto_registrar": False}), lambda m: None)
    plain = DanteDevice(name="AvioNeu", ip="192.168.97.196", aes67_enabled=False,
                        reachable=True, via_dns=True, aes67_supported=None)
    capable = DanteDevice(name="AVIO-USBC", ip="192.168.97.144", aes67_enabled=False,
                          reachable=True, via_dns=True, aes67_supported=None)
    rm.devices = [plain, capable]
    rm.update_clock()
    assert plain.aes67_supported is None                       # nothing heard yet
    for d in rm.devices:
        dante.note_clock(d.ip, LOCKED_AVIO)
    dante.AES67_STATE[capable.ip] = 0x00                       # answered: has the mode, off
    rm.update_clock()
    assert plain.aes67_supported is None                       # too early to tell
    for ip in list(dante.CLOCK_FIRST):
        dante.CLOCK_FIRST[ip] -= 2.5
    rm.update_clock()
    assert plain.aes67_supported is False
    assert capable.aes67_supported is None       # left to the rescan its answer triggers


def test_manufacturer_and_model(tmp_path, monkeypatch):
    assert dante.parse_make_model(MODEL_NEUTRIK) == ("Neutrik-AG", "NA2-IO-DPRO")
    assert dante.parse_make_model(MODEL_QSC) == ("QSC", "Q-SYS Core 8 Flex")
    assert dante.parse_make_model(LOCKED_AVIO) is None and dante.parse_make_model(b"") is None
    # the query as the reference tool sends it
    assert dante.build_probe_model(H("3c07544d948c")).hex() == \
        "ffff00200fdb00003c07544d948c0000417564696e617465073100c100000000"
    # ... and it reaches the device card
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    rm = ReceiverManager(config_mod.Config({"auto_registrar": False}), lambda m: None)
    rm.devices = [DanteDevice(name="Loop-In", ip="10.0.0.5", aes67_enabled=True, reachable=True)]
    assert dante.note_model("10.0.0.5", MODEL_NEUTRIK) is True
    assert dante.note_model("10.0.0.5", LOCKED_AVIO) is False
    rm.update_clock()
    api = rm.as_api()["devices"][0]
    assert (api["manufacturer"], api["product"]) == ("Neutrik-AG", "NA2-IO-DPRO")
