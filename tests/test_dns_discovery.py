"""Cross-subnet discovery: devices announcing themselves to 'the Domain
Manager' on UDP 8000 (packets captured 2026-12-07)."""
import time

import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import dante, dante_devices
from legacy2nmos.dante_devices import DanteDevice
from legacy2nmos.receivers import ReceiverManager

HELLO_AVIO = bytes.fromhex(
    "1001009402000008001dc1fffe5266a3000002000eef96a55496583dbaf5017f70e5c8ac3aa7"
    "f0a4b15c482aaf79e4c6fc9953abf3d097cc9c314cdb221bd4482523495655b1478cfccab529"
    "18f3898f7c2d58019d8b92f32fa6ff3415a0343f5fce081b7c61bb0b606e283915e8be16c84f"
    "10e7e10a24b35606928789fa7f142dc5a9c21d5e4bb4a8d0f489a16a5b022b095008")

HELLO_QSC = bytes.fromhex(
    "1001009c0e0000080fb2deeb87504668aa4558e0cf5f8ac9020000000eef96a55496583dbaf5"
    "017f70e5c8ac3aa7f0a4b15c482aaf79e4c6fc9953abf3d097cc9c314cdb221bd44825234956"
    "55b1478cfccab52918f3898f7c2d58019d8b92f32fa6ff3415a0343f5fce081b7c61bb0b606e"
    "283915e8be16c84f10e7e10a24b35606928789fa7f142dc5a9c21d5e4bb4a8d0f489a16a5b02"
    "2b095008")


@pytest.fixture(autouse=True)
def clean():
    dante.ANNOUNCED.clear()
    dante.ANSWERED.clear()
    yield
    dante.ANNOUNCED.clear()
    dante.ANSWERED.clear()


def test_announcement_is_recognised_once():
    assert len(HELLO_AVIO) == 148 and HELLO_AVIO[8:16].hex() == "001dc1fffe5266a3"
    assert dante.note_announcement("192.168.97.144", HELLO_AVIO) is True     # new
    assert dante.note_announcement("192.168.97.144", HELLO_AVIO) is False    # known
    assert dante.note_announcement("192.168.11.237", HELLO_QSC) is True
    assert dante.announced_devices() == ["192.168.11.237", "192.168.97.144"]
    # anything else arriving on the port is ignored
    assert dante.note_announcement("10.0.0.9", b"hello") is False
    assert dante.note_announcement("10.0.0.9", HELLO_AVIO[:-1]) is False     # length lie
    assert "10.0.0.9" not in dante.announced_devices()


def test_announcement_finds_a_device_answers_keep_it():
    """Devices announce themselves only for a few minutes: one that keeps
    answering stays, one that is neither heard nor answering is forgotten."""
    old = time.time() - dante.ANNOUNCE_MAX_AGE - 1
    dante.ANNOUNCED["10.0.0.1"] = old
    assert dante.announced_devices() == []                       # forgotten
    assert dante.note_announcement("10.0.0.1", HELLO_AVIO) is True           # new again
    assert dante.announcing_now("10.0.0.1") is True
    # the announcements stop, but it keeps answering: still asked, and a later
    # announcement is nothing new
    dante.ANNOUNCED["10.0.0.1"] = old
    dante.note_alive("10.0.0.1")
    assert dante.announced_devices() == ["10.0.0.1"] and not dante.announcing_now("10.0.0.1")
    assert dante.note_announcement("10.0.0.1", HELLO_AVIO) is False
    # it stops answering as well -> forgotten after the same five minutes
    dante.ANNOUNCED["10.0.0.1"] = dante.ANSWERED["10.0.0.1"] = old
    assert dante.announced_devices() == [] and not dante.ANNOUNCED and not dante.ANSWERED


def _dev(ip, name, **kw):
    return DanteDevice(name=name, ip=ip, aes67_enabled=True, **kw)


def test_announced_devices_join_the_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    rm = ReceiverManager(config_mod.Config({"auto_registrar": False}), lambda m: None)
    monkeypatch.setattr(dante_devices, "discover_aes67_devices",
                        lambda: [_dev("192.168.99.93", "Core", host="Core")])
    asked = []

    def announced(ip):
        asked.append(ip)
        return {"192.168.50.7": _dev(ip, "Remote AVIO", via_dns=True),
                "192.168.11.237": _dev(ip, "Core", via_dns=True),     # 2nd NIC of 'Core'
                "192.168.50.9": None}[ip]                              # no answer
    monkeypatch.setattr(dante_devices, "query_announced_device", announced)
    port = {"192.168.50.9": "refused"}
    monkeypatch.setattr(dante, "control_port_state",
                        lambda ip, **k: port.get(ip, "open"))
    for ip in ("192.168.50.7", "192.168.11.237", "192.168.50.9", "192.168.99.93"):
        dante.ANNOUNCED[ip] = time.time()
    rm.refresh_devices()
    assert [(d.name, d.ip, d.via_dns) for d in rm.devices] ==         [("Core", "192.168.99.93", False), ("Remote AVIO", "192.168.50.7", True)]
    assert "192.168.99.93" not in asked          # already found by mDNS
    # the one that announces itself but cannot be asked is named, with the reason
    assert rm.unanswered == {"192.168.50.9": "refused"}
    assert rm.as_api()["unanswered"] == [{"ip": "192.168.50.9", "reason": "refused"}]

    # The announcements stop after a few minutes (device behaviour): the
    # device stays as long as it answers ...
    old = time.time() - dante.ANNOUNCE_MAX_AGE - 1
    for ip in list(dante.ANNOUNCED):
        dante.ANNOUNCED[ip] = old
    asked.clear()
    rm.refresh_devices()
    assert ("Remote AVIO", "192.168.50.7") in [(d.name, d.ip) for d in rm.devices]
    assert "192.168.50.9" not in asked and rm.unanswered == {}   # never answered: forgotten
    # ... and leaves the list five minutes after its last answer
    for ip in list(dante.ANSWERED):
        dante.ANSWERED[ip] = old
    rm.refresh_devices()
    assert "192.168.50.7" not in [d.ip for d in rm.devices]
    # Nothing is stored: a new gateway process starts without remote devices
    # and learns them from their next announcement.
    assert "dns_devices" not in rm.config.data
    dante.ANNOUNCED.clear()
    dante.ANSWERED.clear()
    rm2 = ReceiverManager(config_mod.Config.load(), lambda m: None)
    asked.clear()
    rm2.refresh_devices()
    assert asked == [] and [d.name for d in rm2.devices] == ["Core"]
    dante.note_announcement("192.168.50.7", HELLO_AVIO)
    rm2.refresh_devices()
    assert ("Remote AVIO", "192.168.50.7") in [(d.name, d.ip) for d in rm2.devices]


def test_refresh_single_device_keeps_how_it_was_found(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    rm = ReceiverManager(config_mod.Config({"auto_registrar": False}), lambda m: None)
    rm.devices = [_dev("192.168.50.7", "Remote AVIO", via_dns=True, model="DIOUSBC"),
                  _dev("192.168.97.148", "Neutrik", host="NA2-DPRO-0ca5c7")]
    answers = {"192.168.50.7": {"name": "Renamed", "tx_count": 2, "rx_count": 2,
                                "locked": False, "sample_rate": 48000, "aes67": False,
                                "mcast_prefix": 69,
                                "rx": [{"number": 1, "status": 14, "rx_status": 257}]}}
    monkeypatch.setattr(dante, "query_device", lambda ip, **k: answers.get(ip))
    monkeypatch.setattr(dante, "probe_aes67", lambda ip: None)
    assert rm.refresh_device("192.168.50.7") is True
    d = rm.devices[0]
    assert (d.name, d.via_dns, d.manual, d.model) == ("Renamed", True, False, "DIOUSBC")
    assert d.rx_status == {1: 14} and d.aes67_supported is None       # other subnet
    assert rm.devices[1].name == "Neutrik"                             # untouched
    # a device that stops answering stays listed, marked unreachable
    answers.clear()
    assert rm.refresh_device("192.168.50.7") is True
    assert rm.devices[0].name == "Renamed" and rm.devices[0].reachable is False
    assert rm.refresh_device("10.9.9.9") is False


def test_pending_reboot_is_tracked_for_remote_devices(tmp_path, monkeypatch):
    from legacy2nmos.engine import Engine
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(config_mod.Config({"auto_registrar": False}))
    e.receivers.devices = [_dev("192.168.50.7", "Remote", via_dns=True)]
    e.receivers.devices[0].aes67_enabled = False
    monkeypatch.setattr(dante, "set_aes67_mode", lambda ip, on: None)
    monkeypatch.setattr(e.receivers, "refresh_devices", lambda: None)
    assert e.state()["dante"]["devices"][0]["aes67_reboot"] is False
    assert e.set_device_aes67("192.168.50.7", True)[0]
    assert e.state()["dante"]["devices"][0]["aes67_reboot"] is True
    e.receivers.devices[0].aes67_enabled = True          # after the reboot
    assert e.state()["dante"]["devices"][0]["aes67_reboot"] is False
    assert "192.168.50.7" not in e._aes67_pending


def test_announced_device_that_stops_answering(tmp_path, monkeypatch):
    """Without a receiver here it is left alone until it announces itself
    again. With one it is asked with every scan — it comes back as soon as it
    answers, also when it never announces itself again."""
    from legacy2nmos.engine import Engine
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(config_mod.Config({"auto_registrar": False}))
    rm = e.receivers
    monkeypatch.setattr(dante_devices, "discover_aes67_devices", lambda: [])
    asked, answers = [], {"192.168.50.7": True, "192.168.50.8": True}

    def announced(ip):
        asked.append(ip)
        return _dev(ip, "Remote " + ip[-1], via_dns=True) if answers.get(ip) else None
    monkeypatch.setattr(dante_devices, "query_announced_device", announced)
    probed = []
    monkeypatch.setattr(dante, "control_port_state",
                        lambda ip, **k: probed.append(ip) or "silent")
    dante.note_announcement("192.168.50.7", HELLO_AVIO)
    dante.note_announcement("192.168.50.8", HELLO_AVIO)
    rm.refresh_devices()
    rm.add("Remote 1+2", "192.168.50.7", 1, 2)              # .8 has no receiver
    e._update_presence()
    assert [d.ip for d in rm.devices] == ["192.168.50.7", "192.168.50.8"] and not e._offline

    # no answer: one more try in the same scan, then both are given up on ...
    answers.clear()
    asked.clear()
    rm.refresh_devices()
    assert sorted(asked) == ["192.168.50.7"] * 2 + ["192.168.50.8"] * 2
    assert rm.devices == [] and rm.gave_up == {"192.168.50.7", "192.168.50.8"}
    assert dante.announced_devices() == []
    # ... and the one with the receiver is offline without another packet
    e._update_presence()
    assert e._offline == {"192.168.50.7"} and probed == []
    # the one with a receiver is asked with every scan, the other is left alone
    asked.clear()
    for _ in range(3):
        rm.refresh_devices()
        e._update_presence()
    assert asked == ["192.168.50.7"] * 3 and probed == []
    assert e._offline == {"192.168.50.7"}

    # it answers again — without announcing itself: back
    answers["192.168.50.7"] = answers["192.168.50.8"] = True
    rm.refresh_devices()
    e._update_presence()
    assert [d.ip for d in rm.devices] == ["192.168.50.7"] and not e._offline
    # the other one comes back with its next announcement
    assert dante.note_announcement("192.168.50.8", HELLO_AVIO) is True
    rm.refresh_devices()
    assert [d.ip for d in rm.devices] == ["192.168.50.7", "192.168.50.8"]
    dante.ANNOUNCED.clear()
    dante.ANSWERED.clear()


def test_device_on_a_new_address_takes_its_receivers_along(tmp_path, monkeypatch):
    from legacy2nmos.engine import Engine
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(config_mod.Config({"auto_registrar": False}))
    rm = e.receivers
    monkeypatch.setattr(dante_devices, "discover_aes67_devices", lambda: [])
    where = {"192.168.50.7": "Remote AVIO"}                # address -> device there
    asked = []

    def announced(ip):
        asked.append(ip)
        return _dev(ip, where[ip], via_dns=True) if ip in where else None
    monkeypatch.setattr(dante_devices, "query_announced_device", announced)
    monkeypatch.setattr(dante_devices, "query_manual_device",
                        lambda ip: _dev(ip, where.get(ip, ip), reachable=ip in where))
    monkeypatch.setattr(dante, "control_port_state",
                        lambda ip, **k: "open" if ip in where else "silent")
    dante.note_announcement("192.168.50.7", HELLO_AVIO)
    rm.refresh_devices()
    rx = rm.add("Remote 1+2", "192.168.50.7", 1, 2)
    e.config["auto_done_rx"] = ["192.168.50.7"]
    e.config["flow_channels"]["192.168.50.7|239.69.1.2:5004"] = [1, 2]
    e._update_presence()
    device_id = e._dante_device_id("192.168.50.7")

    # the device gets an address in another subnet and announces itself from there
    where.clear()
    where["192.168.60.20"] = "Remote AVIO"
    dante.note_announcement("192.168.60.20", HELLO_AVIO)
    rm.refresh_devices()
    e._update_presence()
    assert rx.dante_device_ip == "192.168.60.20"
    assert e.config["receivers"][0]["dante_device_ip"] == "192.168.60.20"
    assert e._dante_device_id("192.168.60.20") == device_id        # same NMOS device
    assert e.config["device_names"] == {"192.168.60.20": "Remote AVIO"}
    assert e.config["auto_done_rx"] == ["192.168.60.20"]           # no second default
    assert e.config["flow_channels"] == {"192.168.60.20|239.69.1.2:5004": [1, 2]}
    assert not e._offline and [d.ip for d in rm.devices] == ["192.168.60.20"]
    # the old address is not asked any more
    asked.clear()
    rm.refresh_devices()
    e._update_presence()
    assert asked == ["192.168.60.20"] and not e._offline

    # another device with the same name that has receivers of its own, or the
    # second port of a device that still answers on the first: nothing moves
    where["192.168.70.1"] = "Remote AVIO"
    dante.note_announcement("192.168.70.1", HELLO_AVIO)
    rm.refresh_devices()            # same name: the second address is not listed
    e._update_presence()
    assert rx.dante_device_ip == "192.168.60.20"


def test_device_with_only_flows_is_followed_one_scan_later(tmp_path, monkeypatch):
    """The usual order: the old address stops answering first, the device
    announces itself from the new one a scan later. A device that only has
    flows here is remembered in between and keeps its NMOS device id — and
    with it the ids of its senders."""
    from legacy2nmos.engine import Engine
    from tests.test_defaults_and_registry import _flow_sdp
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(config_mod.Config({"auto_registrar": False}))
    rm = e.receivers
    monkeypatch.setattr(dante_devices, "discover_aes67_devices", lambda: [])
    where = {"10.237.11.101": "AVIO"}
    monkeypatch.setattr(dante_devices, "query_announced_device",
                        lambda ip: _dev(ip, where[ip], via_dns=True) if ip in where else None)
    probed = []
    monkeypatch.setattr(dante, "control_port_state",
                        lambda ip, **k: probed.append(ip) or "silent")
    dante.note_announcement("10.237.11.101", HELLO_AVIO)
    rm.refresh_devices()
    e._ingest(_flow_sdp("10.237.11.101", "239.111.9.33", "AVIO : 2"), "dante")
    e._update_presence()
    device_id = e._dante_device_id("10.237.11.101")

    where.clear()                                   # scan 1: gone
    rm.refresh_devices()
    e._update_presence()
    assert e._offline == {"10.237.11.101"} and not e.streams
    e._update_presence()                            # stays known, nothing is sent
    assert e._offline == {"10.237.11.101"} and probed == []
    assert not any("answers again" in line for line in e.log)

    where["10.237.9.102"] = "AVIO"                  # scan 2: there it is
    dante.note_announcement("10.237.9.102", HELLO_AVIO)
    rm.refresh_devices()
    e._update_presence()
    assert not e._offline and e._dante_device_id("10.237.9.102") == device_id
    assert e.config["device_names"] == {"10.237.9.102": "AVIO"}
    assert any("moved from 10.237.11.101 to 10.237.9.102" in line for line in e.log)


def test_a_device_with_receivers_is_asked_without_an_announcement(tmp_path, monkeypatch):
    """After a restart a device in another subnet has not announced itself
    yet. One that has a receiver here is asked all the same — it was shown as
    offline while it answered, and stood in the registry under its address."""
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    dante.ANNOUNCED.clear()
    dante.ANSWERED.clear()
    logged = []
    rm = ReceiverManager(config_mod.Config({"auto_registrar": False}), logged.append)
    rm.add("Genelec-R RX 1-2", "192.168.5.5", 1, 2)
    rm.add("Genelec-L RX 1-2", "192.168.5.6", 1, 2)
    monkeypatch.setattr(dante_devices, "discover_aes67_devices", lambda: [])
    answers = {"192.168.5.5": _dev("192.168.5.5", "Genelec-R", via_dns=True)}
    asked = []
    monkeypatch.setattr(dante_devices, "query_announced_device",
                        lambda ip: asked.append(ip) or answers.get(ip))
    monkeypatch.setattr(dante, "control_port_state", lambda ip, **k: "silent")
    rm.refresh_devices()
    assert sorted(asked) == ["192.168.5.5", "192.168.5.6"]
    assert [(d.name, d.ip) for d in rm.devices] == [("Genelec-R", "192.168.5.5")]
    # the one that is off is neither reported as unanswered nor given up on ...
    assert rm.unanswered == {} and rm.gave_up == set()
    # ... and is asked again with the next scan, when it is back
    answers["192.168.5.6"] = _dev("192.168.5.6", "Genelec-L", via_dns=True)
    rm.refresh_devices()
    assert sorted(d.name for d in rm.devices) == ["Genelec-L", "Genelec-R"]
    # it goes off: given up on for this scan (offline at once), asked again after
    del answers["192.168.5.6"]
    rm.refresh_devices()
    assert rm.gave_up == {"192.168.5.6"} and "asked again with every scan" in logged[-1]
    asked.clear()
    rm.refresh_devices()
    assert "192.168.5.6" in asked and rm.gave_up == set()
    dante.ANNOUNCED.clear()
    dante.ANSWERED.clear()


def test_a_device_that_is_not_in_the_scan_keeps_its_name_in_the_registry(tmp_path, monkeypatch):
    from legacy2nmos.engine import Engine
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(config_mod.Config({"auto_registrar": False,
                                  "device_names": {"192.168.5.5": "Genelec-R"}}))
    assert e._build_dante_device("d-1", "192.168.5.5")["label"] == "Genelec-R"
    assert e._build_dante_device("d-2", "192.168.5.9")["label"] == "192.168.5.9"   # never seen


def test_a_device_with_only_senders_is_asked_without_an_announcement(tmp_path, monkeypatch):
    from legacy2nmos.engine import Engine
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    dante.ANNOUNCED.clear()
    dante.ANSWERED.clear()
    # a flow made here before the restart, and one seen in this run
    e = Engine(config_mod.Config({"auto_registrar": False,
                                  "flow_channels": {"192.168.5.8|239.69.5.8:5004": [1, 2]}}))
    e.streams["h"] = {"hash": "h", "origin": "dante", "src_ip": "192.168.5.9"}
    e.streams["sap"] = {"hash": "sap", "origin": "sap", "src_ip": "192.168.5.77"}
    assert e._sender_device_ips() == {"192.168.5.8", "192.168.5.9"}
    monkeypatch.setattr(dante_devices, "discover_aes67_devices", lambda: [])
    asked = []
    monkeypatch.setattr(dante_devices, "query_announced_device",
                        lambda ip: asked.append(ip) or _dev(ip, "Dev " + ip[-1], via_dns=True))
    e.receivers.refresh_devices()
    assert sorted(asked) == ["192.168.5.8", "192.168.5.9"]
    assert sorted(d.ip for d in e.receivers.devices) == ["192.168.5.8", "192.168.5.9"]
    dante.ANNOUNCED.clear()
    dante.ANSWERED.clear()


def test_a_device_whose_flows_were_made_elsewhere_is_remembered(tmp_path, monkeypatch):
    """A flow made in Dante Controller leaves nothing in the configuration but
    this: the address of its device. After a restart the device is asked
    without waiting for its announcement."""
    from legacy2nmos.engine import Engine
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    dante.ANNOUNCED.clear()
    dante.ANSWERED.clear()
    sdp = ("v=0\r\no=- 1 2 IN IP4 192.168.5.8\r\ns=AVIO : 2\r\nc=IN IP4 239.69.5.8/32\r\n"
           "t=0 0\r\nm=audio 5004 RTP/AVP 97\r\na=rtpmap:97 L24/48000/2\r\n")
    e = Engine(config_mod.Config({"auto_registrar": False}))
    with_flow = _dev("192.168.5.8", "AVIO", via_dns=True, reachable=True,
                     flows={2: sdp}, flows_at=time.time())
    without = _dev("192.168.5.9", "Idle", via_dns=True, reachable=True,
                   flows={}, flows_at=time.time())
    e.receivers.devices = [with_flow, without]
    e._sync_dante_flows()
    assert e.config["flow_devices"] == ["192.168.5.8"]

    # a new process: nothing announced, and the device is asked all the same
    e2 = Engine(config_mod.Config.load())
    assert e2._sender_device_ips() == {"192.168.5.8"}
    monkeypatch.setattr(dante_devices, "discover_aes67_devices", lambda: [])
    asked = []
    monkeypatch.setattr(dante_devices, "query_announced_device",
                        lambda ip: asked.append(ip) or with_flow)
    e2.receivers.refresh_devices()
    assert asked == ["192.168.5.8"] and [d.ip for d in e2.receivers.devices] == ["192.168.5.8"]

    # its last flow is deleted: no longer remembered; removing a device forgets it too
    with_flow.flows, with_flow.flows_at = {}, time.time() + 1
    e2._sync_dante_flows()
    assert e2.config["flow_devices"] == []
    e2.config["flow_devices"] = ["192.168.5.8"]
    e2._offline.add("192.168.5.8")
    e2.receivers.devices = []                              # it does not answer any more
    assert e2.remove_device("192.168.5.8")[0] is True
    assert e2.config["flow_devices"] == []
    dante.ANNOUNCED.clear()
    dante.ANSWERED.clear()
