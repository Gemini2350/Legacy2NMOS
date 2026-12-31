"""Read-path parsers, against responses captured from real devices
(AVIO USB-C, Neutrik NA2, AVIO analog out, QSC Core) on 2026-12-07."""
from legacy2nmos import dante
from legacy2nmos.dante_devices import _device, _model

H = bytes.fromhex

NAME_AVIO = H("27ff00140000100200014156494f2d5553424300")
COUNT_AVIO = H("27ff00300000100000010df90002000200020002000800020002000200010001"
               "00000000000000000000000000000000")
COUNT_ANALOG_OUT = H("27ff00380000100000010ff9000000020000000400080000000200000001"
                     "0001000000000000000000000000000000000000000100000001")
RX_AVIO = H("27ff00550000300000010202000100060034000000000044000000000000000000"
            "020006003400000000004c00000000000000000000bb80010100180400001800180004"
            "3031004c65667400303200526967687400")
RX_CORE = H(
    "27ff017400003000000108080001000600ac0000000000bc00000000000000000002000600ac"
    "0000000000d300000000000000000003000600ac0000000000ea000000000000000000040006"
    "00ac00000000010100000000000000000005000600ac00000000011800000000000000000006"
    "000600ac00000000012f00000000000000000007000600ac0000000001460000000000000000"
    "0008000600ac00000000015d00000000000000000000bb8001010018040000180018000e3031"
    "20536f6674776172652d44616e74652d52582d3100303220536f6674776172652d44616e7465"
    "2d52582d3100303320536f6674776172652d44616e74652d52582d3100303420536f66747761"
    "72652d44616e74652d52582d3100303520536f6674776172652d44616e74652d52582d310030"
    "3620536f6674776172652d44616e74652d52582d3100303720536f6674776172652d44616e74"
    "652d52582d3100303820536f6674776172652d44616e74652d52582d3100")
SETTINGS_AVIO = H(
    "27ff00d4000011000001241f8020009c802100a0002200010023001800240001806000b00062"
    "00010063000302010001820400b4820500b8020a0000020b0000021000100211001002120030"
    "02130010021400100222138c830100bc830600c0830200c4832100c803100010031100100312"
    "00300303000283f000cc06010000030900030209000100000000000000000000000000000000"
    "000000000000bb8000000000000000000000000000000000ef450000000f4240000f4240000f"
    "4240000f424000a7875f001e84800000000500000000")
INFO_AVIO = H(    # 0x1100 / proto 0x2809: AES67 on, prefix 69
    "28090094000011000001171702010001820400688205006c021000100211001000008218000082"
    "198301007083020074830600780310001003110010030300028021007c000000f08060008c0022"
    "00010063000300000064000000650222138c0212003083210090000f4240000f4240000f424000"
    "a7875f000f424000000000000000000000000000000000ef450000001e8480")
INFO_AES67_OFF = H(   # AVIO analog out 455630: mode value 1, has NO AES67 mode
    "28090094000011000001171702010001820400688205006c021000100211001000008218000082"
    "198301007083020074830600780310001003110010030300048021007c00f000008060008c0022"
    "000100630001006400010065006102221 38c0212003083210090000f4240000f4240000f424001"
    "c9c380000f424000000000000000000000000000000000ef450000001e8480".replace(" ", ""))
INFO_NO_AES67 = H(    # QSC Core: no AES67 mode reported
    "28090090000011000001171702010001820400688205006c021000100211001000008218000082"
    "198301007083020074830600780310001003110010030300048021007c00f00000000080600022"
    "000100630000000000640000006502220000021200208321008c000f4240000f4240000f424000"
    "989680000f424000000000000000000000000000000000001e8480")


def test_query_builders():
    assert dante.build_arc_query(0x1002).hex() == "27ff000a000010020000"
    assert dante.build_arc_query(0x1000).hex() == "27ff000a000010000000"
    assert dante.build_rx_channels_query(0).hex() == "27ff0010000030000000000100010000"
    assert dante.build_rx_channels_query(1).hex() == "27ff0010000030000000000100110000"
    assert dante.build_rx_channels_query(2).hex() == "27ff0010000030000000000100210000"


def test_device_name():
    assert dante.parse_device_name(NAME_AVIO) == "AVIO-USBC"
    assert dante.parse_device_name(None) is None
    # an error status is not a name
    assert dante.parse_device_name(H("27ff000a000010020030")) is None


def test_channel_count_and_lock():
    assert dante.parse_channel_count(COUNT_AVIO) == (2, 2, False)
    assert dante.parse_channel_count(COUNT_ANALOG_OUT) == (0, 2, False)
    # the word at @34 is NOT the device lock (an AVIO USB-C has 0x0008 there
    # while Dante Controller shows it unlocked), so it never reads as locked
    flagged = bytearray(COUNT_AVIO)
    flagged[34:36] = b"\x00\x08"
    assert dante.parse_channel_count(bytes(flagged)) == (2, 2, False)
    assert dante.parse_channel_count(b"") is None


def test_rx_channels():
    rx = dante.parse_rx_channels(RX_AVIO)
    assert [(r["number"], r["name"], r["status"]) for r in rx] == [(1, "01", 0), (2, "02", 0)]
    assert rx[0]["tx_channel"] is None and rx[0]["tx_device"] is None
    core = dante.parse_rx_channels(RX_CORE)
    assert len(core) == 8
    assert core[7]["number"] == 8 and core[7]["name"] == "08 Software-Dante-RX-1"


def test_rx_channel_status_fields():
    # record 2 starts at byte 32: +12 rx status, +14 subscription status,
    # +6 / +8 name offsets of the transmitter
    m = bytearray(RX_AVIO)
    m[32 + 12:32 + 14] = (257).to_bytes(2, "big")
    m[32 + 14:32 + 16] = (14).to_bytes(2, "big")
    m[32 + 6:32 + 8] = (0x47).to_bytes(2, "big")       # -> "Left"
    m[32 + 8:32 + 10] = (0x4F).to_bytes(2, "big")      # -> "Right"
    ch2 = dante.parse_rx_channels(bytes(m))[1]
    assert (ch2["rx_status"], ch2["status"]) == (257, 14)
    assert (ch2["tx_channel"], ch2["tx_device"]) == ("Left", "Right")


def test_sample_rate():
    assert dante.parse_sample_rate(SETTINGS_AVIO) == 48000
    assert dante.parse_sample_rate(b"") is None


def test_aes67_mode_and_prefix():
    assert dante.parse_aes67_mode(INFO_AVIO) is True
    assert dante.parse_aes67_mode(INFO_AES67_OFF) is False
    assert dante.parse_aes67_mode(INFO_NO_AES67) is None
    # "no AES67 mode at all" is told by the device itself (value 0) ...
    assert dante.parse_aes67_absent(INFO_NO_AES67) is True
    # ... while "off" (value 1) and "on" (3) say nothing about that
    assert dante.parse_aes67_absent(INFO_AES67_OFF) is False
    assert dante.parse_aes67_absent(INFO_AVIO) is False
    assert dante.parse_aes67_absent(b"") is False
    assert dante.parse_aes67_prefix(INFO_AVIO) == 69
    assert dante.parse_aes67_prefix(INFO_NO_AES67) is None      # lists no 0x8060


def test_aes67_probe_and_state():
    mac = H("3c07544d948c")
    assert dante.build_probe_aes67(mac).hex() == \
        "ffff0024100700003c07544d948c0000417564696e617465073a10060000006400000000"
    dante.AES67_STATE.clear()
    reply = H("ffff00240bd80000001dc1fffe5266a3417564696e617465073810070000000000030000")
    assert dante.note_conmon("10.0.0.1", reply) is True
    assert dante.aes67_state("10.0.0.1") == (True, True)
    pending = bytearray(reply)
    pending[0x21] = 0x02                      # configured, not running yet
    dante.note_conmon("10.0.0.2", bytes(pending))
    assert dante.aes67_state("10.0.0.2") == (False, True)
    # a different message type on the same group is not an AES67 state
    other = H("ffff002400ee000040d8550ca5c70000417564696e617465072f01040000000000000000")
    assert dante.note_conmon("10.0.0.3", other) is False
    assert dante.aes67_state("10.0.0.3") == (None, None)
    dante.AES67_STATE.clear()


def test_aes67_latency_read_and_write():
    # setting 0x8321 with the device's limits 0x8306 / 0x8302, nanoseconds
    assert dante.parse_aes67_latency(INFO_AVIO) == (2_000_000, 1_000_000, 10_979_167)
    assert dante.parse_aes67_latency(b"") is None
    # the write, byte for byte as the AVIO took it on 2026-12-18
    assert dante.build_set_aes67_latency(3_000_000, txid=0x171) == \
        H("28090014017111010000010183210010002dc6c0")
    # the reply to a value the device takes ...
    assert dante.parse_set_aes67_latency(H("28090014017111010001010183210010002dc6c0")) \
        == 3_000_000
    # ... and to 20 ms, above its limit: status OK, but it carries the 3 ms
    # that stay in force (reply of the AVIO, 2026-12-18)
    assert dante.parse_set_aes67_latency(H("2809001401a111010001010183210010002dc6c0")) \
        == 3_000_000
    # a refusal, the reply to another setting, nothing at all
    assert dante.parse_set_aes67_latency(H("2809000a017111010030")) is None
    assert dante.parse_set_aes67_latency(H("2809001400e211010001010180600010ef450000")) is None
    assert dante.parse_set_aes67_latency(None) is None


def test_device_carries_the_latency_in_microseconds():
    info = {"name": "AVIO", "tx_count": 2, "rx_count": 2, "locked": False, "rx": [],
            "sample_rate": 48000, "aes67": True, "mcast_prefix": 66,
            "aes67_latency": (3_000_000, 1_000_000, 10_979_167)}
    d = _device("10.0.0.9", info)
    # the largest value is rounded down: 10 979 µs is still inside the limit
    assert (d.aes67_latency_us, d.aes67_latency_min_us, d.aes67_latency_max_us) == \
        (3000, 1000, 10979)
    # an older answer without the setting
    del info["aes67_latency"]
    assert _device("10.0.0.9", info).aes67_latency_us == 0


def test_device_from_query_result():
    dante.AES67_STATE.clear()
    info = {"name": "AVIO-USBC", "tx_count": 2, "rx_count": 2, "locked": False,
            "rx": [{"number": 1, "status": 14, "rx_status": 256},
                   {"number": 2, "status": 10, "rx_status": 257}],
            "sample_rate": 48000, "aes67": True, "mcast_prefix": 69}
    d = _device("10.0.0.9", info, model="_0000000000455630")
    assert (d.name, d.aes67_enabled, d.rx_status, d.mcast_prefix) == \
        ("AVIO-USBC", True, {1: 14, 2: 10}, 69)
    assert d.rx_flow == {1: 256, 2: 257}
    assert d.model == "455630" and d.reachable and not d.aes67_reboot
    assert d.aes67_supported
    # Not enabled and silent on the AES67 probe (AVIO analog out reports mode
    # value 1, QSC Core none) -> no AES67 feature, nothing to enable.
    for mode in (False, None):
        dev = _device("10.0.0.9", dict(info, aes67=mode))
        assert dev.aes67_supported is False and not dev.aes67_enabled
        # ... but from another subnet the probe answer cannot arrive at all:
        # support is unknown there, not "no"
        remote = _device("10.0.0.9", dict(info, aes67=mode), manual=True)
        assert remote.aes67_supported is None and not remote.aes67_enabled
    # ... unless the device itself says it has no AES67 mode (unicast answer)
    remote = _device("10.0.0.9", dict(info, aes67=None, aes67_absent=True), manual=True)
    assert remote.aes67_supported is False
    # Answered the probe with "off" (neither running nor configured) -> the
    # device has the feature and can be switched on.
    dante.AES67_STATE["10.0.0.9"] = 0x00
    off = _device("10.0.0.9", dict(info, aes67=False))
    assert off.aes67_supported and not off.aes67_enabled and not off.aes67_reboot
    dante.AES67_STATE.clear()
    # configured on the device but not running yet -> reboot required
    dante.AES67_STATE["10.0.0.9"] = 0x02
    info["aes67"] = False
    d = _device("10.0.0.9", info)
    assert d.aes67_enabled and d.aes67_reboot
    dante.AES67_STATE.clear()
    # no answer from the device
    d = _device("10.0.0.9", None, manual=True)
    assert not d.reachable and d.manual and d.name == "10.0.0.9"
    assert not d.aes67_supported
    assert _model("DIOUSBC") == "DIOUSBC"


def test_stream_health_uses_rx_status_for_aes67_flows():
    from legacy2nmos.dante_devices import stream_health
    # AVIO receiving an AES67 flow, green in Dante Controller: 14 / 0x0101
    assert stream_health(14, 0x0101) == "connected"
    # same subscription after the flow was removed: 14 / 0x0100
    assert stream_health(14, 0x0100) == "no_audio"
    assert stream_health(14) == "no_audio"            # rx word unknown
    assert stream_health(10, 0) == "connected"        # Dante-native / Genelec
    assert stream_health(9) == "connected"
    assert stream_health(0, 0) == "none" and stream_health(None) == "none"
    assert stream_health(15, 0x0101) == "no_audio"
    assert stream_health(8) == "warning"


def test_metering_packets():
    # subscribe: byte-exact with Dante Controller (delete_flow_neutrik.pcapng)
    assert dante.build_metering("Neutrik2IN2OUT-2", "192.168.97.100", 0x222F,
                                H("3c18a009980b"), 0xB8).hex() == (
        "1200004e00b83010000000003c18a009980b00000004001c0002001e000a4e65757472696b"
        "32494e324f55542d3200000000000100220001222f00010000c0a86164222f000000000000"
        "222f0000")
    off = dante.build_metering("AVIO-USBC", "10.0.0.1", 5000, H("3c18a009980b"),
                               1, enable=False)
    assert off.endswith(b"\x00" * 20) and len(off) == int.from_bytes(off[2:4], "big")
    # levels as sent by a Neutrik NA2 (2 TX, 2 RX, all silent)
    silent = H("ffff00222b92000040d8550ca5c70000417564696e617465030000020002fefefefe")
    assert dante.parse_metering(silent) == ([254, 254], [254, 254])
    loud = silent[:-4] + bytes([0x20, 0xFE, 0xFE, 0x35])
    assert dante.parse_metering(loud) == ([0x20, 0xFE], [0xFE, 0x35])
    assert dante.parse_metering(silent[:-1]) is None       # truncated
    assert dante.parse_metering(b"\x12\x00\x00\x2e") is None


def test_identify():
    # byte-exact with Dante Controller's "Identify" (Ident.pcapng, 2026-12-31):
    # a settings write (UDP 8700) carrying the 073e control record.
    assert dante.build_identify(H("3c18a00effd9"), 0x8d).hex() == (
        "ffff0020008d00003c18a00effd90000417564696e617465073e006300000064")
    assert dante.IDENTIFY_RECORD == H("073e006300000064")
    pkt = dante.build_identify(H("001dc15027a5"), 0x1234)   # 6-byte controller MAC
    assert len(pkt) == int.from_bytes(pkt[2:4], "big") == 0x20


def test_metering_signal_lookup():
    import time
    from legacy2nmos.metering import Metering
    m = Metering(lambda: [])
    assert m.signal("10.0.0.1", "rx") is None               # nothing reported
    m._levels["10.0.0.1"] = (time.time(), [0x20, 0xFE], [0xFE, 0xFE, 0x40])
    assert m.signal("10.0.0.1", "tx") is True
    assert m.signal("10.0.0.1", "tx", [2]) is False
    assert m.signal("10.0.0.1", "rx", [1, 2]) is False
    assert m.signal("10.0.0.1", "rx", [3]) is True
    assert m.signal("10.0.0.1", "rx", [9]) is None          # channel not reported
    m._levels["10.0.0.1"] = (time.time() - 60, [0x20], [0x20])
    assert m.signal("10.0.0.1", "tx") is None                # stale


def test_levels_in_decibels_and_from_a_heartbeat_by_unicast():
    import time
    from legacy2nmos.metering import Metering
    assert dante.level_db(0x17) == -23 and dante.level_db(0) == 0
    assert dante.level_db(0xFE) is None and dante.level_db(0xFD) is None
    m = Metering(lambda: [("10.0.0.1", "AVIO", 2, 2)])
    m._levels["10.0.0.2"] = (time.time() - 60, [0x20], [])           # stale: left out
    m.feed_heartbeat("10.0.0.9", HEARTBEAT_AVIO)                     # not a device of ours
    assert m.decibels() == {}
    m.feed_heartbeat("10.0.0.1", HEARTBEAT_AVIO)                     # fe fe 17 17
    assert m.decibels() == {"10.0.0.1": {"tx": [None, None], "rx": [-23, -23]}}
    # 0xfd is silence as well (idle channels in Ident.pcapng)
    m._levels["10.0.0.1"] = (time.time(), [0xFE, 0xFE], [0xFD, 0xFD])
    assert m.signal("10.0.0.1", "rx") is False


HEARTBEAT_AVIO = H(     # AVIO USB-C heartbeat while Dante Controller showed RX signal
    "fffe00b80ee20000001dc1fffe5266a3417564696e6174650008000110000000001c80010004"
    "00100d710000ffffdb9b00000000000000000000000000248000000400040d71000000100000"
    "00010010000662520006dace0000000000000000001c8002000400100d710000000200000002"
    "000000180000fefe171700208003000400140d71000000020000001800000000bb8000000038"
    "00000000001c8004000400100d71000000020000001400000001b7bf00000000")


def test_heartbeat_levels():
    # block 0x8002 ends with one level byte per TX, then per RX channel
    assert dante.parse_heartbeat_levels(HEARTBEAT_AVIO, 2, 2) == ([254, 254], [23, 23])
    assert dante.parse_heartbeat_levels(HEARTBEAT_AVIO, 0, 2) == ([], [254, 254])
    assert dante.parse_heartbeat_levels(HEARTBEAT_AVIO, 8, 8) is None      # too few bytes
    assert dante.parse_heartbeat_levels(HEARTBEAT_AVIO, 0, 0) is None      # counts unknown
    assert dante.parse_heartbeat_levels(b"\xff\xff" + HEARTBEAT_AVIO[2:], 2, 2) is None
    assert dante.parse_heartbeat_levels(HEARTBEAT_AVIO[:100], 2, 2) is None


def test_control_port_state():
    """Why a device does not answer: closed port (ICMP), silence, or it answers."""
    import socket
    import threading
    # nothing listens -> the OS rejects the packet with "port unreachable"
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    closed = probe.getsockname()[1]
    probe.close()
    assert dante.control_port_state("127.0.0.1", closed, timeout=0.5) == "refused"
    # a socket that never answers
    mute = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    mute.bind(("127.0.0.1", 0))
    assert dante.control_port_state("127.0.0.1", mute.getsockname()[1], timeout=0.3) == "silent"
    # a device that answers
    def answer():
        for _ in range(2):          # the unanswered packet from above, then ours
            data, addr = mute.recvfrom(100)
            mute.sendto(data, addr)
    t = threading.Thread(target=answer)
    t.start()
    assert dante.control_port_state("127.0.0.1", mute.getsockname()[1], timeout=1.0) == "open"
    t.join()
    mute.close()
