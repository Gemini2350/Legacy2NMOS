"""Dante devices are known by their MAC: NMOS ids derived from it, a device
found again on a new address by it, devices of the same name told apart."""
import time
import uuid
from types import SimpleNamespace

import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import dante
from legacy2nmos.config import Config
from legacy2nmos.engine import (IDENTITY_GRACE, Engine, mac_device_id,
                                mac_receiver_id)
from tests.test_defaults_and_registry import _flow_sdp, dev

# Device ids as they are on the wire (@8:16 of status messages and heartbeats),
# with the Ethernet source address of the same frames:
#   docs/metering_avio_dc.pcap       001dc1fffe5266a3  <-  00:1d:c1:52:66:a3 (AVIO)
#   docs/delete_flow_neutrik.pcapng  40d8550ca5c70000  <-  40:d8:55:0c:a5:c7 (Neutrik)
#                                    006074fffeee26f7  <-  00:60:74:ee:26:f7 (QSC)
AVIO, NEUTRIK, QSC = "001dc1fffe5266a3", "40d8550ca5c70000", "006074fffeee26f7"
AVIO_MAC, NEUTRIK_MAC = "00:1d:c1:52:66:a3", "40:d8:55:0c:a5:c7"


def status(device_id, kind=b"\xff\xff"):
    """A status message (ffff) or heartbeat (fffe) of the device with this id."""
    return (kind + b"\x00\x40\x12\x34\x00\x00" + bytes.fromhex(device_id)
            + b"Audinate" + bytes.fromhex("07310020") + bytes(36))


@pytest.fixture(autouse=True)
def no_macs(monkeypatch):
    monkeypatch.setattr(dante, "DEVICE_MAC", {})


@pytest.fixture
def engine(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    return Engine(Config({"auto_registrar": False}))


def heard(ip, device_id, ago=0.0):
    dante.note_device_mac(ip, status(device_id))
    dante.DEVICE_MAC[ip] = (time.time() - ago, dante.DEVICE_MAC[ip][1])


def test_mac_is_read_from_status_messages_and_heartbeats():
    assert dante.parse_device_mac(status(AVIO)) == AVIO_MAC
    assert dante.parse_device_mac(status(AVIO, b"\xff\xfe")) == AVIO_MAC
    assert dante.parse_device_mac(status(NEUTRIK)) == NEUTRIK_MAC
    assert dante.parse_device_mac(status(QSC)) == "00:60:74:ee:26:f7"
    # not a status message, no "Audinate", an id in neither spelling, no id
    assert dante.parse_device_mac(b"\x12\x00" + status(AVIO)[2:]) is None
    assert dante.parse_device_mac(status(AVIO).replace(b"Audinate", b"Audinatx")) is None
    assert dante.parse_device_mac(status("0102030405060708")) is None
    assert dante.parse_device_mac(status("0000000000000000")) is None
    assert dante.parse_device_mac(b"\xff\xff\x00") is None
    # told once: new; again: nothing new; another device on the address: new
    assert dante.note_device_mac("10.0.0.1", status(AVIO))
    assert not dante.note_device_mac("10.0.0.1", status(AVIO, b"\xff\xfe"))
    assert dante.note_device_mac("10.0.0.1", status(NEUTRIK))
    assert dante.device_mac("10.0.0.1") == NEUTRIK_MAC and dante.device_mac("10.0.0.9") == ""
    dante.DEVICE_MAC["10.0.0.1"] = (time.time() - 60, NEUTRIK_MAC)
    assert dante.device_mac("10.0.0.1", 30) == "" and dante.device_mac("10.0.0.1")
    # the heartbeat path feeds it as well
    dante.note_heartbeat("10.0.0.2", status(AVIO, b"\xff\xfe"))
    assert dante.device_mac("10.0.0.2") == AVIO_MAC


def test_ids_of_a_new_device_come_from_its_mac_alone(tmp_path, monkeypatch):
    """Same device -> same ids: on another address, in another installation
    (another node id), after the configuration was lost."""
    def flow(ip):
        return _flow_sdp(ip, "239.69.1.1", "AVIO : 2").replace(
            "t=0 0", "i=2 channels: 01, 02\r\nt=0 0")

    seen = []
    for n, ip in enumerate(("10.0.0.1", "10.237.9.101")):
        monkeypatch.setattr(config_mod, "config_dir", lambda n=n: str(tmp_path / str(n)))
        e = Engine(Config({"auto_registrar": False}))
        avio = dev(ip, "AVIO")
        avio.tx_names = {1: "01", 2: "02"}
        e.receivers.devices = [avio]
        heard(ip, AVIO)
        h = e._ingest(flow(ip), "dante")
        rx = e.add_receiver("AVIO RX 1-2", ip, 1, 2)
        seen.append((e._dante_device_id(ip), e._stream_device_id(e.streams[h]),
                     rx.nmos_id, e._stream_ids(e.streams[h]), e.config["node_id"]))
    (did, sdid, rid, sids, node), other = seen
    assert did == sdid == mac_device_id(AVIO_MAC)
    assert rid == mac_receiver_id(AVIO_MAC, 1, 2)
    assert (did, sdid, rid, sids) == other[:4] and node != other[4]
    assert len({did, rid, *sids}) == 5
    # spelled in capitals it is the same device
    assert mac_device_id(AVIO_MAC.upper()) == did


def test_receiver_id_is_the_same_when_it_is_made_again(engine):
    e = engine
    e.receivers.devices = [dev("10.0.0.1", "AVIO", rx_channels=4)]
    heard("10.0.0.1", AVIO)
    first = e.add_receiver("RX 1-2", "10.0.0.1", 1, 2)
    other = e.add_receiver("RX 3-4", "10.0.0.1", 3, 2)
    twin = e.add_receiver("RX 1-2 again", "10.0.0.1", 1, 2)
    assert first.nmos_id == mac_receiver_id(AVIO_MAC, 1, 2)
    assert len({first.nmos_id, other.nmos_id, twin.nmos_id}) == 3   # never one id twice
    e.remove_receiver(first.nmos_id)
    e.remove_receiver(twin.nmos_id)
    assert e.add_receiver("RX 1-2", "10.0.0.1", 1, 2).nmos_id == first.nmos_id
    # no MAC known: a random id, as before
    e.receivers.devices.append(dev("10.0.0.2", "Silent"))
    a, b = (e.add_receiver("RX", "10.0.0.2", 1, 2), e.add_receiver("RX", "10.0.0.2", 1, 2))
    assert a.nmos_id != b.nmos_id


def test_devices_known_before_keep_the_ids_they_have(tmp_path, monkeypatch):
    """An installation that is updated: nothing a controller knows changes."""
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    node = str(uuid.uuid4())
    old = Config({"auto_registrar": False, "node_id": node,
                  "device_names": {"10.0.0.1": "AVIO", "10.0.0.3": "Flows only"},
                  "device_ids": {"10.0.0.3": "11111111-2222-3333-4444-555555555555"},
                  "receivers": [{"label": "RX", "dante_device_ip": "10.0.0.2",
                                 "dante_base_channel": 1, "channels": 2,
                                 "nmos_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}]})
    before = {ip: str(uuid.uuid5(uuid.UUID(node), "dante-device/" + ip))
              for ip in ("10.0.0.1", "10.0.0.2")}
    heard("10.0.0.1", AVIO)                     # the MAC is there from the start
    e = Engine(old)
    assert e.config["mac_ids"]
    assert e._dante_device_id("10.0.0.1") == before["10.0.0.1"]
    assert e._dante_device_id("10.0.0.2") == before["10.0.0.2"]
    assert e._dante_device_id("10.0.0.3") == "11111111-2222-3333-4444-555555555555"
    # ... and so do its senders: their ids stay under the node id
    assert e._id_namespace(before["10.0.0.1"], "10.0.0.1") == uuid.UUID(node)
    assert list(e.receivers.receivers) == ["aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"]
    # a device that turns up after the update is a new one
    heard("10.0.0.9", NEUTRIK)
    assert e._dante_device_id("10.0.0.9") == mac_device_id(NEUTRIK_MAC)
    # the ids were kept once: a device removed and found again later is new
    again = Engine(Config.load())
    again.config["device_ids"].pop("10.0.0.1")
    assert again._dante_device_id("10.0.0.1") == mac_device_id(AVIO_MAC)


def test_an_id_in_use_never_changes_when_the_mac_comes_late(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(Config({"auto_registrar": False}))
    e.receivers.devices = [dev("10.0.0.1", "AVIO")]
    e.receivers.add("RX", "10.0.0.1", 1, 2)
    did = e._dante_device_id("10.0.0.1")        # no MAC yet: from the address
    assert did == e._address_device_id("10.0.0.1")
    heard("10.0.0.1", AVIO)
    assert e._dante_device_id("10.0.0.1") == did
    e._remember_device_names()
    assert e.config["device_ids"] == {"10.0.0.1": did}
    assert e.config["device_macs"] == {"10.0.0.1": AVIO_MAC}
    # after a restart the MAC is known at once — the id is still the one in use
    again = Engine(Config.load())
    assert again._dante_device_id("10.0.0.1") == did
    # a device whose id does come from the MAC needs nothing written down
    again.receivers.devices = [dev("10.0.0.1", "AVIO"), dev("10.0.0.2", "NA2")]
    again.receivers.add("RX", "10.0.0.2", 1, 2)
    heard("10.0.0.2", NEUTRIK)
    assert again._dante_device_id("10.0.0.2") == mac_device_id(NEUTRIK_MAC)
    again._remember_device_names()
    assert again.config["device_ids"] == {"10.0.0.1": did}
    assert again.config["device_macs"]["10.0.0.2"] == NEUTRIK_MAC


def test_new_device_waits_for_its_mac(engine):
    e = engine
    e.receivers.devices = [dev("10.0.0.1", "AVIO")]
    assert e._identity_settled("10.0.0.1")          # status channel not running
    e.status = SimpleNamespace(_running=True)
    assert not e._identity_settled("10.0.0.1") and e._held == {"10.0.0.1"}
    # its flows and the default receiver wait with it
    e.receivers.devices[0].flows = {1: _flow_sdp("10.0.0.1", "239.69.1.1")}
    e._sync_dante_flows()
    assert not e.streams
    # the first status message tells the MAC: the device is asked again at once
    e._on_conmon("10.0.0.1", status(AVIO))
    assert e._changed == {"10.0.0.1"} and e._rescan.is_set()
    assert e._identity_settled("10.0.0.1") and not e._held
    e._sync_dante_flows()
    assert [e._stream_device_id(s) for s in e.streams.values()] == [mac_device_id(AVIO_MAC)]
    # a device that never tells it goes ahead after the grace time
    assert not e._identity_settled("10.0.0.2")
    e._first_seen["10.0.0.2"] -= IDENTITY_GRACE + 1
    assert e._identity_settled("10.0.0.2") and not e._held
    # the MAC came with a heartbeat first: the next status message takes it up
    assert not e._identity_settled("10.0.0.4")
    dante.note_heartbeat("10.0.0.4", status(QSC, b"\xff\xfe"))
    e._changed.clear()
    e._on_conmon("10.0.0.4", status(QSC))
    assert e._changed == {"10.0.0.4"} and not e._held
    # a status message of a device that is not held back asks for nothing
    e._changed.clear()
    e._on_conmon("10.0.0.3", status(NEUTRIK))
    assert not e._changed


def test_moved_device_is_found_by_its_mac_not_its_name(engine):
    """Two devices called the same: only the one with our MAC is ours."""
    e = engine
    e.receivers.add("RX", "10.237.1.100", 1, 2)
    e.config["device_names"]["10.237.1.100"] = "Dante-POE-Speaker"
    e.config["device_macs"]["10.237.1.100"] = AVIO_MAC
    e._offline = {"10.237.1.100"}
    twin, ours = dev("10.237.9.50", "Dante-POE-Speaker"), dev("10.237.9.101",
                                                              "Dante-POE-Speaker")
    e.receivers.devices = [twin, ours]
    heard("10.237.9.50", NEUTRIK)
    heard("10.237.9.101", AVIO)
    assert e._moved_to("10.237.1.100") == "10.237.9.101"
    # only the twin is there: the same name is not enough
    e.receivers.devices = [twin]
    assert e._moved_to("10.237.1.100") is None
    # a device of that name that never told its MAC is taken by name, as before
    quiet = dev("10.237.9.60", "Dante-POE-Speaker")
    e.receivers.devices = [twin, quiet]
    assert e._moved_to("10.237.1.100") == "10.237.9.60"
    # renamed on the way: found by the MAC all the same
    ours.name = "Foyer"
    e.receivers.devices = [twin, ours]
    assert e._moved_to("10.237.1.100") == "10.237.9.101"
    # the MAC still comes from the old address too: two ports of one device
    heard("10.237.1.100", AVIO)
    assert e._moved_to("10.237.1.100") is None
    # ... heard there long ago: gone from it
    heard("10.237.1.100", AVIO, ago=120)
    assert e._moved_to("10.237.1.100") == "10.237.9.101"

    did = e._dante_device_id("10.237.1.100")
    e._device_moved("10.237.1.100", "10.237.9.101")
    assert [rx.dante_device_ip for rx in e.receivers.receivers.values()] == ["10.237.9.101"]
    assert e.config["device_macs"] == {"10.237.9.101": AVIO_MAC}
    assert e._dante_device_id("10.237.9.101") == did
    assert "10.237.1.100" not in dante.DEVICE_MAC


def test_another_device_on_a_known_address(engine):
    e = engine
    e.receivers.add("RX", "10.0.0.1", 1, 2)
    e.config["device_names"]["10.0.0.1"] = "AVIO"
    e.config["device_macs"]["10.0.0.1"] = AVIO_MAC
    e.receivers.devices = [dev("10.0.0.1", "NA2")]
    assert e._replaced_devices({"10.0.0.1"}) == set()       # nothing heard yet
    heard("10.0.0.1", AVIO)
    assert e._replaced_devices({"10.0.0.1"}) == set()       # the one we know
    heard("10.0.0.1", NEUTRIK)
    assert e._replaced_devices({"10.0.0.1", "10.0.0.2"}) == {"10.0.0.1"}
    # ours is nowhere else: said once, the address goes on with the new device
    assert e._moved_to("10.0.0.1") is None
    e._device_replaced("10.0.0.1")
    e._device_replaced("10.0.0.1")
    assert e.config["device_macs"] == {"10.0.0.1": NEUTRIK_MAC}
    said = [line for line in e.log if "Another Dante device answers on 10.0.0.1" in line]
    assert len(said) == 1 and NEUTRIK_MAC in said[0] and AVIO_MAC in said[0]
    assert e._replaced_devices({"10.0.0.1"}) == set()
    # ours answers from a new address: everything follows it there, and the
    # device that took the old address starts from nothing
    e.config["device_macs"]["10.0.0.1"] = AVIO_MAC
    e.receivers.devices = [dev("10.0.0.1", "NA2"), dev("10.0.0.7", "AVIO")]
    heard("10.0.0.7", AVIO)
    assert e._moved_to("10.0.0.1") == "10.0.0.7"


def test_state_tells_the_mac(engine):
    e = engine
    e.receivers.devices = [dev("10.0.0.1", "AVIO"), dev("10.0.0.2", "Silent")]
    heard("10.0.0.1", AVIO)
    macs = {d["ip"]: d["mac"] for d in e.state()["dante"]["devices"]}
    assert macs == {"10.0.0.1": AVIO_MAC, "10.0.0.2": ""}


def test_commands_go_to_the_control_port_a_device_announces(monkeypatch):
    """A device may announce another control port than 4440 over mDNS."""
    from legacy2nmos import dante, dante_devices
    monkeypatch.setattr(dante, "ARC_PORTS", {})
    asked = []
    monkeypatch.setattr(dante, "probe_aes67", lambda ip: None)
    monkeypatch.setattr(dante, "_send_to",
                        lambda ip, port, pkt, timeout: asked.append((ip, port)) and None)
    service = {"host": "DVS", "addresses": ["10.0.0.50"], "port": 14337, "model": ""}
    assert dante_devices._from_service(service).reachable is False
    assert set(asked) == {("10.0.0.50", 14337)}
    assert dante.arc_port("10.0.0.50") == 4440          # it did not answer there

    dante.note_arc_port("10.0.0.50", 14337)             # as after an answered scan
    del asked[:]
    dante.query_device("10.0.0.50")
    dante.tx_channel_numbers("10.0.0.50", ["1"])
    assert set(asked) == {("10.0.0.50", 14337)}
    dante.note_arc_port("10.0.0.50", 4440)
    assert dante.arc_port("10.0.0.50") == 4440 and not dante.ARC_PORTS
