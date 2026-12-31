"""Preamp control of a Neutrik NA2-IO-DPRO (bytes from Gain.pcapng) and the
analog level of an AVIO adapter (bytes from Pegelpgel.pcapng)."""
import pytest

from legacy2nmos import dante, neutrik

H = bytes.fromhex


def test_neutrik_commands_as_in_the_capture():
    # DPRO Controller -> NA2, in the order they were sent
    assert neutrik.build_set(1, neutrik.GAIN, 0x0B) == H(
        "3b01001b00000001010012000000040001010400010105000000010b")
    assert neutrik.build_set(1, neutrik.GAIN, 0) == H(
        "3b01001b000000010100120000000400010104000101050000000100")
    assert neutrik.build_set(1, neutrik.HIGHPASS, 1) == H(
        "3b01001b000000010100120000000100010101000101040000000101")
    assert neutrik.build_set(2, neutrik.GAIN, 0x12) == H(
        "3b01001b000000010100120000000400020104000201050000000112")
    assert neutrik.build_set(2, neutrik.HIGHPASS, 0) == H(
        "3b01001b000000010100120000000100020101000201040000000100")
    # Gain2.pcapng: MIC/LINE first (left on MIC = 0), then +48 V
    assert neutrik.build_set(1, neutrik.LINE, 1) == H(
        "3b01001b000000010100120000000800010108000101040000000101")
    assert neutrik.build_set(2, neutrik.LINE, 0) == H(
        "3b01001b000000010100120000000800020108000201040000000100")
    assert neutrik.build_set(1, neutrik.PHANTOM, 1) == H(
        "3b01001b000000010100120000000300010103000101040000000101")
    assert neutrik.build_set(2, neutrik.PHANTOM, 0) == H(
        "3b01001b000000010100120000000300020103000201040000000100")
    # Pad.pcapng: pad of input 1 out, of input 2 in
    assert neutrik.build_set(1, neutrik.PAD, 0) == H(
        "3b01001b000000010100120000000200010102000101040000000100")
    assert neutrik.build_set(2, neutrik.PAD, 1) == H(
        "3b01001b000000010100120000000200020102000201040000000101")
    # Ausgang.pcapng: output 1 muted, unmuted, then the level
    assert neutrik.build_set(1, neutrik.MUTE, 1) == H(
        "3b01001b000000010100120000000500010105000101040000000101")
    assert neutrik.build_set(1, neutrik.MUTE, 0) == H(
        "3b01001b000000010100120000000500010105000101040000000100")
    assert neutrik.build_set(1, neutrik.OUT_LEVEL, 0xB7) == H(
        "3b01001b0000000101001200000007000101070001010600000001b7")
    assert neutrik.build_set(1, neutrik.OUT_LEVEL, 0xFF) == H(
        "3b01001b0000000101001200000007000101070001010600000001ff")
    for bad in ((1, 6, 1), (1, neutrik.PHANTOM, 2), (1, neutrik.MUTE, 2),
                (1, neutrik.OUT_LEVEL, 256),
                (1, neutrik.GAIN, 68), (1, neutrik.HIGHPASS, 2), (0, neutrik.GAIN, 1)):
        with pytest.raises(ValueError):
            neutrik.build_set(*bad)


def test_neutrik_stream_and_response():
    stream = (H("3b01000b0000000401000200")                                   # keep-alive, 2 s
              + H("3b0100140000000301000b0000000400010100010b")                # gain ch1 = 11
              + H("3b01002a00000002010021000000000001040700000008effe0000020001"
                  "0508000000ff020202c6c8fefe")                                # levels
              + H("3b010014000000030100"))                                     # cut off
    pdus, rest = neutrik.split(stream)
    assert [kind for kind, _ in pdus] == [neutrik.KEEPALIVE, neutrik.RESPONSE,
                                          neutrik.NOTIFICATION]
    assert rest == H("3b010014000000030100")
    assert pdus[0][1] == H("0200")
    assert neutrik.parse_response(pdus[1][1]) == (
        neutrik.object_number(1, neutrik.GAIN), 0, b"\x0b")
    assert neutrik.split(b"")[0] == [] and neutrik.parse_response(b"\x00") is None


def test_avio_level_as_dante_controller_sends_it():
    # Pegelpgel.pcapng: Dante Controller -> AVIO-DAO1, levels 1, 2, 5
    mac = H("3c18a009980b")
    assert dante.build_avio_level("out", 1, 1, mac, 0x02D0).hex() == (
        "ffff003402d0cdfa3c18a009980b0000417564696e617465073e100a00000000"
        "00010001000c0010020100000000000100000001")
    assert dante.build_avio_level("out", 1, 2, mac, 0x02D2).hex() == (
        "ffff003402d2cdfa3c18a009980b0000417564696e617465073e100a00000000"
        "00010001000c0010020100000000000100000002")
    assert dante.build_avio_level("out", 1, 5, mac, 0x02D7).hex() == (
        "ffff003402d7cdfa3c18a009980b0000417564696e617465073e100a00000000"
        "00010001000c0010020100000000000100000005")
    for bad in (("in", 1, 0), ("out", 1, 6), ("tx", 1, 1), ("in", 0, 1)):
        with pytest.raises(ValueError):
            dante.build_avio_level(*bad, mac=mac)


def test_avio_announces_its_level():
    # ... and what the AVIO sent to 224.0.0.231:8702 a second after each
    said = H("ffff003406160000001dc1fffe506086417564696e6174650738100b00000000"
             "0000000100080010020100010004001800000002")
    assert dante.parse_avio_level(said) == ("out", 1, 2)
    assert dante.parse_avio_level(said[:-1] + b"\x05") == ("out", 1, 5)
    # the AES67 state message that comes with it is not one
    assert dante.parse_avio_level(H(
        "ffff002406150000001dc1fffe506086417564696e617465073810070000000000030000")) is None
    assert dante.parse_avio_level(said[:-1] + b"\x09") is None and dante.parse_avio_level(b"") is None
    dante.AVIO_LEVEL.pop("10.9.9.9", None)
    assert dante.note_avio_level("10.9.9.9", said) and dante.AVIO_LEVEL.pop("10.9.9.9") == {1: 2}


def test_avio_level_query_as_dante_controller_sends_it(monkeypatch):
    # DVS.pcapng: Dante Controller asks the AVIO-DAO1, which answers with 0x100b
    asked = H("ffff0028000b0b9a3c18a009980b0000417564696e617465073e100a000000000000000000000000")
    assert dante.build_avio_level_query(H("3c18a009980b"), 0x000b, H("0b9a")) == asked
    said = H("ffff0034000100000000000000000000417564696e6174650738100b00000000"
             "0000000100080010020100010004001800000001")
    assert dante.parse_avio_level(said) == ("out", 1, 1)
    sent = []
    monkeypatch.setattr(dante, "send_settings", lambda ip, pkt, **k: sent.append((ip, pkt[24:28])))
    monkeypatch.setattr(dante, "host_mac", lambda *a: H("3c18a009980b"))
    dante.ask_avio_level("10.9.9.9")
    assert sent == [("10.9.9.9", H("073e100a"))]


def test_neutrik_address():
    assert neutrik.parse_address("192.168.97.119:49280") == ("192.168.97.119", 49280)
    assert neutrik.parse_address(" na2-preamp.simplexity.lab ") == ("na2-preamp.simplexity.lab", 49280)
    assert neutrik.parse_address("na2:1234") == ("na2", 1234)
    for bad in ("", "host:port", "a b", "host:0", "host:70000", "-x", "http://x"):
        with pytest.raises(ValueError):
            neutrik.parse_address(bad)


def _device_that_answers(status=0):
    """A TCP server that takes one command and answers like the NA2 did."""
    import socket, threading
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    got = []

    def run():
        conn, _ = srv.accept()
        with conn:
            conn.sendall(H("3b01000b0000000401000200"))               # its keep-alive first
            data = conn.recv(100)
            got.append(data)
            handle, value = data[14:18], data[-1:]
            conn.sendall(H("3b0100140000000301000b000000") + handle + bytes([status]) + b"\x01" + value)
        srv.close()
    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1], got


def test_neutrik_set_value_over_tcp():
    port, got = _device_that_answers()
    assert neutrik.set_value("127.0.0.1", port, 1, neutrik.GAIN, 0x0B) == (True, "ok")
    assert got == [H("3b01001b00000001010012000000040001010400010105000000010b")]
    port, _ = _device_that_answers(status=5)
    ok, msg = neutrik.set_value("127.0.0.1", port, 1, neutrik.HIGHPASS, 1)
    assert not ok and "status 5" in msg
    ok, msg = neutrik.set_value("127.0.0.1", 1, 1, neutrik.GAIN, 1, timeout=0.5)
    assert not ok


def test_engine_preamp(tmp_path, monkeypatch):
    from legacy2nmos import config as config_mod, ui_state
    from legacy2nmos.config import Config
    from legacy2nmos.dante_devices import DanteDevice
    from legacy2nmos.engine import Engine
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(Config({"auto_registrar": False}))
    e.receivers.devices = [DanteDevice(name="Stagebox", ip="10.0.0.5", tx_channels=2,
                                       rx_channels=2, manufacturer="Neutrik-AG", reachable=True,
                                       aes67_enabled=True, mcast_prefix=69)]
    monkeypatch.setattr(e, "_device_mac", lambda ip: "40:d8:55:0c:a5:c7")
    sent = []
    monkeypatch.setattr(neutrik, "set_value",
                        lambda *a: sent.append(a) or (a[4] != 66, "refused"))
    assert e.set_preamp("10.0.0.5", 1, "gain", 20)[0] is False          # no address yet
    assert e.set_preamp_address("10.0.0.5", "not an address")[0] is False
    assert e.set_preamp_address("10.0.0.9", "na2.lab")[0] is False
    assert e.set_preamp_address("10.0.0.5", "na2.lab")[0] is True
    assert e.set_preamp("10.0.0.5", 1, "gain", 20) == (True, "ok")
    assert e.set_preamp("10.0.0.5", 2, "highpass", True) == (True, "ok")
    assert e.set_preamp("10.0.0.5", 1, "gain", 66)[0] is False          # the device refuses
    assert e.set_preamp("10.0.0.5", 1, "gain", 68)[0] is False          # out of range: not sent
    assert e.set_preamp("10.0.0.5", 1, "limiter", 1)[0] is False
    assert e.set_preamp("10.0.0.5", 1, "phantom", True) == (True, "ok")
    assert e.set_preamp("10.0.0.5", 2, "line", True) == (True, "ok")
    assert sent == [("na2.lab", 49280, 1, neutrik.GAIN, 20),
                    ("na2.lab", 49280, 2, neutrik.HIGHPASS, 1),
                    ("na2.lab", 49280, 1, neutrik.GAIN, 66),
                    ("na2.lab", 49280, 1, neutrik.PHANTOM, 1),
                    ("na2.lab", 49280, 2, neutrik.LINE, 1)]
    assert e.set_preamp("10.0.0.5", 1, "mute", True) == (True, "ok")
    assert e.set_preamp("10.0.0.5", 2, "level", 183) == (True, "ok")
    assert sent[-2:] == [("na2.lab", 49280, 1, neutrik.MUTE, 1),
                         ("na2.lab", 49280, 2, neutrik.OUT_LEVEL, 183)]
    assert e.set_preamp("10.0.0.5", 1, "pad", True) == (True, "ok")
    assert sent[-1] == ("na2.lab", 49280, 1, neutrik.PAD, 1)
    assert e.config["preamps"] == {"40:d8:55:0c:a5:c7": {
        "address": "na2.lab",
        "channels": {"1": {"gain": 20, "phantom": True, "pad": True},
                     "2": {"highpass": True, "line": True}},
        "outputs": {"1": {"mute": True}, "2": {"level": 183}}}}


def test_engine_avio_level(tmp_path, monkeypatch):
    from legacy2nmos import config as config_mod
    from legacy2nmos.config import Config
    from legacy2nmos.dante_devices import DanteDevice
    from legacy2nmos.engine import Engine
    assert dante.avio_direction("AVIO-DAO1") == "out" and dante.avio_direction("AVIO-DAI2") == "in"
    assert dante.avio_direction("AVIO-USB") == "" and dante.avio_direction(None) == ""
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(Config({"auto_registrar": False}))
    kw = dict(aes67_enabled=True, mcast_prefix=69, reachable=True, manufacturer="Audinate")
    e.receivers.devices = [
        DanteDevice(name="AVIO-1CH", ip="10.0.0.7", rx_channels=1, tx_channels=0,
                    product="AVIO-DAO1", **kw),
        DanteDevice(name="AVIOUSB", ip="10.0.0.8", rx_channels=2, tx_channels=2,
                    product="AVIO-USB", **kw)]
    monkeypatch.setattr(e, "_device_mac", lambda ip: "00:1d:c1:50:60:86")
    sent = []
    monkeypatch.setattr(dante, "send_settings", lambda ip, pkt, **k: sent.append((ip, pkt)))
    monkeypatch.setattr(dante, "host_mac", lambda ip=None: H("525400000000"))
    assert e.set_avio_level("10.0.0.7", 1, 2) == (True, "+4 dBu sent.")
    assert e.set_avio_level("10.0.0.7", 2, 2)[0] is False          # it has one channel
    assert e.set_avio_level("10.0.0.7", 1, 6)[0] is False
    assert e.set_avio_level("10.0.0.8", 1, 2)[0] is False          # not an analog adapter
    assert len(sent) == 1 and sent[0][0] == "10.0.0.7"
    # the output record, channel 1, level 2 (the sequence number is random)
    assert sent[0][1][:4] + sent[0][1][6:] == H(
        "ffff0034cdfa5254000000000000417564696e617465073e100a00000000"
        "00010001000c0010020100000000000100000002")
    assert e.config["avio_levels"] == {"00:1d:c1:50:60:86": {"1": 2}}
