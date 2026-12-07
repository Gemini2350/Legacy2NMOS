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
    yield
    dante.ANNOUNCED.clear()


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


def test_announcements_expire():
    dante.ANNOUNCED["10.0.0.1"] = time.time() - dante.ANNOUNCE_MAX_AGE - 1
    assert dante.announced_devices() == []
    assert dante.note_announcement("10.0.0.1", HELLO_AVIO) is True           # new again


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
    for ip in ("192.168.50.7", "192.168.11.237", "192.168.50.9", "192.168.99.93"):
        dante.ANNOUNCED[ip] = time.time()
    rm.refresh_devices()
    assert [(d.name, d.ip, d.via_dns) for d in rm.devices] ==         [("Core", "192.168.99.93", False), ("Remote AVIO", "192.168.50.7", True)]
    assert "192.168.99.93" not in asked          # already found by mDNS
