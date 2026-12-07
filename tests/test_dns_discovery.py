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
    """Devices announce themselves only for a few minutes: a silent one is
    still asked (for a day), and one that answers is not 'new' again."""
    old = time.time() - dante.ANNOUNCE_MAX_AGE - 1
    dante.ANNOUNCED["10.0.0.1"] = old
    assert dante.announced_devices() == ["10.0.0.1"]             # still asked
    assert dante.announcing_now("10.0.0.1") is False
    assert dante.note_announcement("10.0.0.1", HELLO_AVIO) is True           # new again
    assert dante.announcing_now("10.0.0.1") is True
    # it keeps answering -> a later announcement is nothing new
    dante.ANNOUNCED["10.0.0.1"] = old
    dante.note_alive("10.0.0.1")
    assert dante.note_announcement("10.0.0.1", HELLO_AVIO) is False
    # neither announced nor answered for a day -> forgotten
    gone = time.time() - dante.ANNOUNCE_KEEP - 1
    dante.ANNOUNCED["10.0.0.1"] = dante.ANSWERED["10.0.0.1"] = gone
    assert dante.announced_devices() == [] and not dante.ANNOUNCED and not dante.ANSWERED
    # known from before a restart: asked again, but not "announcing now"
    dante.remember_announced(["10.0.0.2"])
    assert dante.announced_devices() == ["10.0.0.2"] and not dante.announcing_now("10.0.0.2")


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
    for ip in list(dante.ANNOUNCED):
        dante.ANNOUNCED[ip] = time.time() - dante.ANNOUNCE_MAX_AGE - 1
    asked.clear()
    rm.refresh_devices()
    assert ("Remote AVIO", "192.168.50.7") in [(d.name, d.ip) for d in rm.devices]
    assert "192.168.50.9" not in asked and rm.unanswered == {}   # silent one: short check only
    # ... is remembered over a restart ...
    assert "192.168.50.7" in rm.config["dns_devices"]
    dante.ANNOUNCED.clear()
    dante.ANSWERED.clear()
    rm2 = ReceiverManager(config_mod.Config.load(), lambda m: None)
    rm2.refresh_devices()
    assert ("Remote AVIO", "192.168.50.7") in [(d.name, d.ip) for d in rm2.devices]
    # ... and leaves the list when it stops answering
    port["192.168.50.7"] = "silent"
    rm2.refresh_devices()
    assert "192.168.50.7" not in [d.ip for d in rm2.devices]
    # with the feature switched off nothing is asked
    rm2.config["dns_discovery"] = False
    asked.clear()
    rm2.refresh_devices()
    assert asked == []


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
