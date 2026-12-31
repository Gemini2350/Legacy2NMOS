"""Dante channel names from the senders and receivers that use the channels."""
import pytest

from legacy2nmos import channelnames, dante
from legacy2nmos.config import Config
from legacy2nmos.dante_devices import DanteDevice
from legacy2nmos.engine import Engine
from legacy2nmos.receivers import ReceiverMap

H = bytes.fromhex


def test_commands_as_netaudio_builds_them():
    # the bytes netaudio's command builder gives for the same request
    assert dante.build_set_channel_name("tx", 6, "AB").hex() == (
        "27ff001b0000201300000201000000060018000000000000414200")
    assert dante.build_set_channel_name("rx", 2, "AB").hex() == (
        "27ff001700003001000002010002001400000000414200")
    assert dante.build_set_channel_name("rx", 2, "Drums-1").hex() == (
        "27ff001c000030010000020100020014000000004472756d732d3100")
    assert dante.build_set_channel_name("tx", 255, "AB").hex() == (
        "27ff001b0000201300000201000000ff0018000000000000414200")
    # without a name: back to the factory name
    assert dante.build_set_channel_name("tx", 6).hex() == (
        "27ff00180000201300000201000000060018000000000000")
    assert dante.build_set_channel_name("rx", 2).hex() == (
        "27ff001400003001000002010002001400000000")
    for bad in (("tx", 0, "AB"), ("tx", 256, "AB"), ("rx", 1, "A B"), ("rx", 1, "X" * 32),
                ("xx", 1, "AB"), ("rx", 1, "-AB")):
        with pytest.raises(ValueError):
            dante.build_set_channel_name(*bad)


def test_names_from_senders_and_receivers():
    assert channelnames.label("Vox + Gtr (L)") == "Vox-Gtr-L"
    assert channelnames.label("Bühne") == "Buhne"
    assert len(channelnames.label("x" * 40)) == 31
    assert channelnames.base_name("Stagebox-FOH : Drums", "Stagebox-FOH") == "Drums"
    assert channelnames.base_name("Stageboxes", "Stagebox") == "Stageboxes"
    wanted = channelnames.plan(
        "Stagebox",
        [("Stagebox : Drums", [5, 6]), ("Stagebox : 3", [1, 2]),      # flow number: no name
         ("Talkback", [7]), ("Stagebox : Drums", [9, 10]), ("unknown", None)],
        [("Stagebox RX 1-2", 1, 2), ("Left", 3, 1), ("Left", 4, 1)])
    assert wanted == {
        "tx5": "Drums-1", "tx6": "Drums-2", "tx7": "Talkback",
        "tx9": "Drums-ch9", "tx10": "Drums-ch10",                    # name taken already
        "rx1": "RX-1-2-1", "rx2": "RX-1-2-2", "rx3": "Left", "rx4": "Left-ch4"}
    # a long name keeps room for its number
    long = channelnames.plan("D", [("A" * 40, [1, 2])], [])
    assert long == {"tx1": "A" * 29 + "-1", "tx2": "A" * 29 + "-2"}


@pytest.fixture
def engine(tmp_path, monkeypatch):
    from legacy2nmos import config as config_mod
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(Config({"auto_registrar": False}))
    e.receivers.devices = [
        DanteDevice(name="Stagebox", ip="10.0.0.5", aes67_enabled=True, rx_channels=4,
                    tx_channels=8, mcast_prefix=69, reachable=True, host="Stagebox-aabbcc"),
        DanteDevice(name="Legacy", ip="10.0.0.6", aes67_enabled=False, rx_channels=2,
                    tx_channels=2, mcast_prefix=69, reachable=True, host="Legacy-ddeeff")]
    monkeypatch.setattr(e, "_identity_settled", lambda ip: True)
    monkeypatch.setattr(e, "_device_mac", lambda ip: "")
    monkeypatch.setattr(e, "sender_channels", lambda s: s.get("_tx"))
    e.streams = {"h1": {"name": "Stagebox : Drums", "src_ip": "10.0.0.5", "origin": "dante-tx",
                        "_tx": [5, 6]}}
    e.receivers.receivers = {
        "r1": ReceiverMap(nmos_id="r1", label="Left", dante_device_ip="10.0.0.5",
                          dante_base_channel=1, channels=1),
        "r2": ReceiverMap(nmos_id="r2", label="Other", dante_device_ip="10.0.0.6",
                          dante_base_channel=1, channels=2)}
    return e


def test_engine_writes_names_once_and_takes_them_back(engine, monkeypatch):
    sent, refuse = [], set()
    monkeypatch.setattr(dante, "set_channel_name",
                        lambda ip, d, ch, name="": sent.append((ip, d, ch, name))
                        or (d, ch) not in refuse)
    engine._apply_channel_names()                      # option off: nothing
    assert sent == []
    engine.config["name_channels"] = True
    refuse.add(("tx", 6))
    engine._apply_channel_names()
    # only the AES67 device; the refused channel is not remembered as named
    assert sent == [("10.0.0.5", "rx", 1, "Left"), ("10.0.0.5", "tx", 5, "Drums-1"),
                    ("10.0.0.5", "tx", 6, "Drums-2")]
    assert engine.config["channel_names"] == {"Stagebox-aabbcc": {"rx1": "Left", "tx5": "Drums-1"}}
    del sent[:]
    refuse.clear()
    engine._apply_channel_names()                      # nothing new, the refused one waits
    assert sent == []
    # the sender is renamed, the receiver goes
    engine.streams["h1"]["name"] = "Stagebox : Kick"
    del engine.receivers.receivers["r1"]
    engine._apply_channel_names()
    assert sent == [("10.0.0.5", "tx", 5, "Kick-1"), ("10.0.0.5", "tx", 6, "Kick-2"),
                    ("10.0.0.5", "rx", 1, "")]
    assert engine.config["channel_names"] == {"Stagebox-aabbcc": {"tx5": "Kick-1", "tx6": "Kick-2"}}
