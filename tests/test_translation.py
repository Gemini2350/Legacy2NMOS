"""Offline-Tests: SDP-Parsing und Dante-Uebersetzung gegen Capture-Werte."""
import pytest
from legacy2nmos import dante
from legacy2nmos.dante_sdp import SdpParams, parse_aes67_sdp
from legacy2nmos.translate import ReceiverMap, translate

SDP = (
    "v=0\r\no=- 123456 11 IN IP4 192.168.1.100\r\ns=Dante\r\n"
    "c=IN IP4 239.1.1.1/32\r\nt=0 0\r\nm=audio 5004 RTP/AVP 96\r\n"
    "a=rtpmap:96 L24/48000/2\r\n"
    "a=source-filter: incl IN IP4 239.1.1.1 192.168.1.100\r\na=ptime:1\r\n"
)


def test_sdp_parse():
    p = parse_aes67_sdp(SDP)
    assert p.source_ip == "192.168.1.100"
    assert p.multicast_ip == "239.1.1.1"
    assert p.port == 5004
    assert p.channels == 2
    assert p.sample_rate == 48000


# Byte-exact 0x3410 binds from the real Dante Controller stereo capture
# (rx_stereo.pcap): #32 binds Dante RX channel 1, #126 binds channel 2.
BIND_CH1 = bytes.fromhex(
    "28090024001c341000000000000000000800020100010003000000000000000000000000")
BIND_CH2 = bytes.fromhex(
    "280900240037341000000000000000000800020100020003000000000000000000000000")


def test_bind_matches_capture():
    assert dante.build_bind(1, 0x1c) == BIND_CH1
    assert dante.build_bind(2, 0x37) == BIND_CH2


def test_bind_dest_channel_patch():
    assert dante.build_bind(8)[dante.O_DANTECH:dante.O_DANTECH + 2] == b"\x00\x08"


def test_stereo_sequence_binds_and_maps_each_channel():
    # A 2-channel receiver: one 0x3410 bind PER channel, then one 0x3201 map per
    # channel — previously only the base channel was bound (only ch1 received).
    rx = ReceiverMap("RX 1-2", "192.168.97.101", 1, 2)
    res = translate(rx, parse_aes67_sdp(SDP))
    assert [s["step"] for s in res] == [
        "bind -> dante-ch 1", "bind -> dante-ch 2",
        "map stream-ch 1 -> dante-ch 1", "map stream-ch 2 -> dante-ch 2"]
    bind1, bind2, map1, map2 = (bytes.fromhex(s["hex"]) for s in res)
    assert bind1[dante.O_DANTECH:dante.O_DANTECH + 2] == b"\x00\x01"
    assert bind2[dante.O_DANTECH:dante.O_DANTECH + 2] == b"\x00\x02"
    # maps: dest Dante channel @96:98 and source stream channel @102
    assert map1[dante.O_DESTCH:dante.O_DESTCH + 2] == b"\x00\x01"
    assert map2[dante.O_DESTCH:dante.O_DESTCH + 2] == b"\x00\x02"
    assert map1[dante.O_STREAMCH] == 1 and map2[dante.O_STREAMCH] == 2


def test_map_matches_capture_channel_fields():
    pkt = dante.build_map_channel("192.168.1.100", "239.1.1.1", 5004,
                                  stream_channel=1, dante_channel=1, txid=0x2a,
                                  stream_channels=2)
    assert pkt[dante.O_DESTCH:dante.O_DESTCH + 2] == b"\x00\x01"
    assert pkt[dante.O_STREAMCH] == 1
    assert pkt[dante.O_MCAST:dante.O_MCAST + 4] == bytes([239, 1, 1, 1])


def test_aes67_prefix_write_matches_capture():
    # Byte-exact ground truth from prefix_l.pcap (Dante Controller):
    #   #0 set prefix 99 (0x63), txid 0x00de
    #   #8 set prefix 69 (0x45), txid 0x00e2
    assert dante.build_set_aes67_prefix(99, 0x00de).hex() == \
        "2809001400de11010000010180600010ef630000"
    assert dante.build_set_aes67_prefix(69, 0x00e2).hex() == \
        "2809001400e211010000010180600010ef450000"


def test_create_tx_flow_matches_capture():
    # Byte-exact ground truth from tx_ch.pcap (Dante Controller, AVIO USB),
    # all with multicast 239.69.236.153:5004.
    mc, port = "239.69.236.153", 5004
    assert dante.build_create_tx_flow([1], mc, port, 0x0125).hex() == \
        dante.TPL_2601_1CH.hex()
    ch2 = dante.build_create_tx_flow([2], mc, port, 0x012d)
    assert ch2[96:98] == b"\x00\x02"
    assert dante.build_create_tx_flow([1, 2], mc, port, 0x0137).hex() == \
        dante.TPL_2601_2CH.hex()


def test_create_tx_flow_patches_channels_and_mcast():
    pkt = dante.build_create_tx_flow([3, 4], "239.69.10.20", 5004, 0x0140)
    assert pkt[96:98] == b"\x00\x03" and pkt[98:100] == b"\x00\x04"
    assert pkt[-4:] == bytes([239, 69, 10, 20])


def test_create_tx_flow_rejects_too_many_channels():
    import pytest
    with pytest.raises(ValueError):
        dante.build_create_tx_flow(list(range(1, 10)), "239.69.1.1")      # 9: more than a flow takes


def test_create_tx_flow_classic_matches_capture():
    # Byte-exact 0x2201 (proto 0x2801) create from a real Neutrik capture:
    # 2-channel flow, multicast 239.68.90.190:5004, txid 0x4f.
    assert dante.build_create_tx_flow_classic([1, 2], "239.68.90.190", 5004, 16, 0x4f).hex() == \
        "28010044004f2201000001010010000000100006000000000000000000010002003c" \
        "0001000200280a000000000000000030000000000000000300000802138cef445abe"
    pkt = dante.build_create_tx_flow_classic([1, 2], "239.68.1.2", 5004)
    assert pkt[64:68] == bytes([239, 68, 1, 2]) and pkt[62:64] == b"\x13\x8c"


def test_delete_tx_flow_matches_capture():
    # Byte-exact 0x2202 delete from delete_flow_neutrik.pcapng: flow id 16, txid 0x91.
    assert dante.build_delete_tx_flow(16, 0x91).hex() == \
        "28010010009122020000000100000010"
    # The real device ack — 0x0001 success marker at bytes 8:10.
    ack = bytes.fromhex("2801000a0091220200010000000000000000")
    assert dante._delete_ok(ack) is True
    # An opcode echo without the success word is not an ack.
    assert dante._delete_ok(bytes.fromhex("2801000a009122020030")) is False
    assert dante._delete_ok(None) is False


def test_clear_channel_matches_unsubscribe_capture():
    # Byte-exact 0x3410 bind from unsubscribe_avio.pcapng — the unsubscribe is
    # the bind alone (no 0x3201 map follows). ch1 txid 0x8a, ch2 txid 0x8f.
    assert dante.build_clear_channel(1, 0x8a).hex() == \
        "28090024008a341000000000000000000800020100010003000000000000000000000000"
    assert dante.build_clear_channel(2, 0x8f).hex() == \
        "28090024008f341000000000000000000800020100020003000000000000000000000000"
    # It is exactly the subscribe bind — clearing = bind without a following map.
    assert dante.build_clear_channel(1, 0x8a) == dante.build_bind(1, 0x8a)


def test_settings_packets_match_netaudio_format():
    # AES67 mode + reboot go to UDP 8700; bytes as built by netaudio 0.2.5.
    mac = bytes.fromhex("3c07544d948c")
    assert dante.build_enable_aes67(True, mac).hex() == \
        "ffff002422dc00003c07544d948c0000417564696e617465073410060000006400010001"
    assert dante.build_enable_aes67(False, mac).hex() == \
        "ffff002422dc00003c07544d948c0000417564696e617465073410060000006400010000"
    assert dante.build_reboot(mac).hex() == \
        "ffff0024000000003c07544d948c0000417564696e617465073a00900000006400010000"


def test_set_name_packet_and_validation():
    assert dante.build_set_name("AVIO-USBC").hex() == \
        "27ff00140000100100004156494f2d5553424300"
    assert dante.build_set_name("Test-1").hex() == "27ff0011000010010000546573742d3100"
    for bad in ("", "-abc", "abc-", "a b", "x" * 32, "näme"):
        assert not dante.valid_device_name(bad)
    assert dante.valid_device_name("A") and dante.valid_device_name("x" * 31)


def test_unsubscribe_and_ack_check():
    # 0x3014 as acked live by AVIO and Neutrik (status dropped to 0).
    assert dante.build_unsubscribe(1, 0x81).hex() == "27ff0010008130140000000100000001"
    assert dante.build_unsubscribe(2, 0x82).hex() == "27ff0010008230140000000100000002"
    assert dante.acked(bytes.fromhex("27ff000a008130140001"), 0x3014)
    # Neutrik's answer to the AES67 bind: opcode echoed, but error 0x0030.
    assert not dante.acked(bytes.fromhex("2809000a007134100030"), 0x3410)
    assert dante.acked(bytes.fromhex("28090014008a3410000100000000000001000070"), 0x3410)
    assert not dante.acked(None, 0x3014)


def test_bind_is_optional_map_is_required():
    rx = ReceiverMap(label="t", dante_device_ip="10.0.0.1", dante_base_channel=1, channels=2)
    steps = translate(rx, SdpParams(multicast_ip="239.69.1.1", source_ip="10.0.0.2",
                                    port=5004, channels=2))
    assert [s["required"] for s in steps] == [False, False, True, True]


def test_flow_id_from_name():
    assert dante.flow_id_from_name("Neutrik2IN2OUT-2 : 16") == 16
    assert dante.flow_id_from_name("AVIO-USBC : 3") == 3
    assert dante.flow_id_from_name("Dante TX 239.69.55.55") is None
    assert dante.flow_id_from_name("") is None


def test_aes67_prefix_parse():
    # A real 0x1100 response (AVIO): setting 0x8060 points at `ef 42 00 00`.
    resp = bytes.fromhex(
        "2809009c00df11000001191902010001820400708205007402100010021100100000821800"
        "008219830100788302007c8306008003100010031100100303000280210084000000f08060"
        "0094002200010063000300000064000000650222138c021200308321009800000066021400"
        "10000f4240000f4240000f424000a7875f000f424000000000000000000000000000000000"
        "ef420000001e8480")
    assert dante.parse_aes67_prefix(resp) == 66
    # the same device with setting 0x8321 at 3 ms instead of 2 ms: the last
    # bytes differ, the prefix is still found (not so until v1.24.1)
    assert dante.parse_aes67_prefix(resp[:-4] + bytes.fromhex("002dc6c0")) == 66
    # the write command and its echo carry the same list
    assert dante.parse_aes67_prefix(bytes.fromhex("2809001400e211010001010180600010ef450000")) is None
    assert dante.parse_aes67_prefix(b"\x00" * 20) is None
    assert dante.parse_aes67_prefix(b"") is None




def test_classic_flow_create_mono_and_second_flow(monkeypatch):
    """Byte-exact with Dante Controller on a Neutrik NA2 (1ch2ch.pcapng): a mono
    flow of channel 1 with id 16, then a mono flow of channel 2 with id 15."""
    mono1 = bytes.fromhex("2801004404602201000001010010820400100006000000000000000000010001"
                          "003c0001002880210a000000000000000030000000000000000300000802138c"
                          "ef45649d")
    mono2 = bytes.fromhex("28010044046722010000010100100000000f0006000000000000000000010001"
                          "003c0002002880210a000000000000000030000000000000000300000802138c"
                          "ef459e22")
    ours1 = dante.build_create_tx_flow_classic([1], "239.69.100.157", 5004, 16, 0x0460)
    # @14 is a leftover of the controller's buffer in this capture (0000 in the others)
    assert ours1 == mono1[:14] + b"\x00\x00" + mono1[16:]
    assert dante.build_create_tx_flow_classic([2], "239.69.158.34", 5004, 15, 0x0467) == mono2
    with pytest.raises(ValueError):
        dante.build_create_tx_flow_classic([1, 2, 3], "239.69.1.1")

    # the gateway picks the id like the controller: highest free one from 16 down
    flows = {}
    monkeypatch.setattr(dante, "list_flows", lambda ip, max_slots=32, timeout=0.5: flows)
    assert dante.free_classic_flow_id("10.0.0.2") == 16
    flows.update({16: "v=0"})
    assert dante.free_classic_flow_id("10.0.0.2") == 15
    flows.update({i: "v=0" for i in range(1, 16)})
    assert dante.free_classic_flow_id("10.0.0.2") is None

    sent = []

    def fake_send(ip, pkt, timeout=2.0):
        sent.append(pkt)
        return bytes.fromhex("2801001004672201000100010000000f")
    monkeypatch.setattr(dante, "send", fake_send)
    # a Neutrik answers the AES67 flow query with an error stub: classic command
    monkeypatch.setattr(dante, "_send_to", lambda ip, port, pkt, timeout:
                        bytes.fromhex("2809000a00952600" "0030"))
    assert dante.aes67_flow_capacity("10.0.0.2") is None
    assert dante.create_tx_flow("10.0.0.2", [2], "239.69.1.1") == (False, "no-slot")
    assert sent == []                                                # no slot: nothing sent
    flows.clear()
    flows[16] = "v=0"                                                # one flow exists
    assert dante.create_tx_flow("10.0.0.2", [2], "239.69.1.1") == (True, "classic")
    create = sent[-1]
    assert create[6:8].hex() == "2201" and create[16:18].hex() == "000f"       # id 15
    assert create[30:32].hex() == "0001" and create[34:36].hex() == "0002"     # mono, channel 2
    assert dante.create_tx_flow("10.0.0.2", [1, 2, 3], "239.69.1.1") == (False, "classic-channels")
    assert set(dante.CREATE_REFUSED) == {"no-slot", "classic-channels"}


def test_aes67_flow_gets_a_free_flow_id(monkeypatch):
    """The AES67 create carries the flow id as well (@28). All captures have 2
    there — the device's first flow each time — and sending 2 again replaced
    the existing flow (seen on a Glensound Divine and an AVIO). The gateway
    takes the highest free id within the capacity the device reports."""
    # answers of a Glensound Divine to the flow query: no flow / two flows
    empty = bytes.fromhex("28090016009626000001000000000000020000000000")
    monkeypatch.setattr(dante, "_send_to", lambda ip, port, pkt, timeout: empty)
    assert dante.aes67_flow_capacity("10.0.0.3") == 2
    flows = {}
    monkeypatch.setattr(dante, "list_flows", lambda ip, max_slots=32, timeout=0.5: flows)
    sent = []
    monkeypatch.setattr(dante, "send", lambda ip, pkt, timeout=2.0: sent.append(pkt)
                        or bytes.fromhex("2809009405462601" "0001" + "00" * 138))
    assert dante.free_aes67_flow_id("10.0.0.3") == 2
    assert dante.create_tx_flow("10.0.0.3", [1, 2], "239.69.1.1") == (True, "aes67")
    assert sent[-1][6:8].hex() == "2601" and sent[-1][28:30].hex() == "0002"
    flows[2] = "v=0"                                   # the first flow is there
    assert dante.create_tx_flow("10.0.0.3", [3, 4], "239.69.1.2") == (True, "aes67")
    assert sent[-1][28:30].hex() == "0001"             # next to it, not in its place
    flows[1] = "v=0"
    before = len(sent)
    assert dante.create_tx_flow("10.0.0.3", [1], "239.69.1.3") == (False, "no-slot")
    assert len(sent) == before                         # full: nothing sent
    # more than two channels are fine with this command
    flows.clear()
    assert dante.create_tx_flow("10.0.0.3", [1, 2, 3, 4], "239.69.1.4") == (True, "aes67")
    assert sent[-1][94:96].hex() == "0004"
    # no answer to the query at all: unknown device, nothing to go by
    monkeypatch.setattr(dante, "_send_to", lambda ip, port, pkt, timeout: None)
    assert dante.aes67_flow_capacity("10.0.0.9") is None


def test_aes67_flow_create_one_to_four_channels_matches_captures():
    """0x2601 as Dante Controller sends it: 1 and 2 channels (AVIO), 3 and 4
    (Glensound Divine, 3ch4ch.pcapng). Bytes @12:14 differ between the two
    sessions (0000 / 0001) independently of the channel count."""
    three = bytes.fromhex(
        "28090074053c2601000000000001000001010014162c00000000000300020000000000060000"
        "00000000000000000000000000000000000000000000000000000a1600000000000000030000"
        "0000000000000000040c0100006c0000060800030001000200030000020000300802138cef42"
        "3344")
    four = bytes.fromhex(
        "2809007805462601000000000001000001010014162d00000000000300020000000000060000"
        "00000000000000000000000000000000000000000000000000000a1700000000000000030000"
        "0000000000000000040d01000070000007090004000100020003000400000200003000000802"
        "138cef427366")
    for capture, channels, mcast in ((three, [1, 2, 3], "239.66.51.68"),
                                     (four, [1, 2, 3, 4], "239.66.115.102")):
        ours = bytearray(dante.build_create_tx_flow(channels, mcast, 5004,
                                                    int.from_bytes(capture[4:6], "big")))
        ours[12:14] = capture[12:14]
        assert bytes(ours) == capture
    assert dante.build_create_tx_flow([1], "239.69.236.153", 5004, 0x0125) == dante.TPL_2601_1CH
    assert dante.build_create_tx_flow([1, 2], "239.69.236.153", 5004, 0x0137) == dante.TPL_2601_2CH
    # channels need not be consecutive; up to 8 per flow
    pick = dante.build_create_tx_flow([1, 4], "239.69.1.1")
    assert pick[94:100].hex() == "000200010004"
    eight = dante.build_create_tx_flow(range(1, 9), "239.69.1.1")
    assert len(eight) == 128 and eight[2:4] == (128).to_bytes(2, "big") and eight[94:96].hex() == "0008"
    with pytest.raises(ValueError):
        dante.build_create_tx_flow(range(1, 10), "239.69.1.1")
    with pytest.raises(ValueError):
        dante.build_create_tx_flow([], "239.69.1.1")


# Dante Controller subscribing to an 8-channel stream (Dante3.pcapng, SDP
# L24/48000/8): @52:54 is 8 whichever Dante channel is the target.
MAP_8CH_TO_DANTE_2 = bytes.fromhex(
    "28090070%s320100000101001000000000420200000000000000000001000000"
    "0000680000000000000000000300400000000000080060000000000000000010"
    "00000bc0a80164000000000001e2400000000000000000000000000000000000"
    "020002000003000802138cef010101" % "0020")


def test_map_carries_the_channel_count_of_the_stream():
    assert dante.build_map_channel("192.168.1.100", "239.1.1.1", 5004, 3, 2, 0x20,
                                   stream_channels=8) == MAP_8CH_TO_DANTE_2

    def maps(sdp_channels, rx_channels=2):
        rx = ReceiverMap("RX", "10.0.0.1", 1, rx_channels)
        sdp = parse_aes67_sdp(SDP.replace("L24/48000/2", "L24/48000" + sdp_channels))
        return [bytes.fromhex(s["hex"]) for s in translate(rx, sdp) if s["required"]]

    assert "L24/48000/2" in SDP
    for text, count, used in (("/1", 1, 1), ("", 1, 1), ("/2", 2, 2), ("/8", 8, 2)):
        pkts = maps(text)
        assert len(pkts) == used
        assert all(p[52:54] == count.to_bytes(2, "big") for p in pkts)


def test_mono_stream_clears_the_rest_of_a_stereo_receiver(monkeypatch):
    # otherwise Dante channel 2 keeps playing the stream that was there before
    rx = ReceiverMap("RX", "10.0.0.1", 3, 2)
    sdp = SdpParams(multicast_ip="239.69.1.1", source_ip="10.0.0.2", channels=1)
    sent = []

    def answer(ip, pkt, **kw):
        sent.append(pkt)
        return pkt[:8] + b"\x00\x01"

    monkeypatch.setattr(dante, "send", answer)
    steps = translate(rx, sdp, send=True)
    assert [s["step"] for s in steps] == [
        "clear dante-ch 4 (stream has 1 ch)", "bind -> dante-ch 3",
        "map stream-ch 1 -> dante-ch 3"]
    assert all(s["ack"] for s in steps)
    assert [p[6:8].hex() for p in sent] == ["3014", "3410", "3201"]


def test_transport_params_do_not_tell_the_channel_count():
    from legacy2nmos.translate import params_to_sdp
    two_legs = [{"multicast_ip": "239.69.1.1"}, {"multicast_ip": "239.69.1.2"}]
    assert params_to_sdp(two_legs[:1], 2).channels == 2
    assert params_to_sdp(two_legs, 1).channels == 1


def test_map_writes_sdp_session_id_like_dante_controller():
    # Dante Controller capture (8ch.pcapng, 10.237.9.102 -> .101): the 0x3201
    # map carries the SDP o= session id 3065504972800 at @74:80.
    sdp = parse_aes67_sdp(
        "v=0\no=- 3065504972800 3065504972800 IN IP4 10.237.17.100\n"
        "s=Matrox4\nm=audio 5004 RTP/AVP 97\nc=IN IP4 239.111.0.5/128\n"
        "a=source-filter: incl IN IP4 239.111.0.5 10.237.17.100\n"
        "a=rtpmap:97 L24/48000/8\na=ptime:1\n")
    assert sdp.session_id == 3065504972800
    assert sdp.source_ip == "10.237.17.100" and sdp.channels == 8
    pkt = dante.build_map_channel(sdp.source_ip, sdp.multicast_ip, sdp.port,
                                  1, 1, 0x26, stream_channels=sdp.channels,
                                  session_id=sdp.session_id)
    assert pkt[74:80].hex() == "02c9be55c000"
    assert pkt[52:54] == b"\x00\x08" and pkt[102] == 1
    assert int.from_bytes(pkt[96:98], "big") == 1
    assert pkt[108:112] == bytes([239, 111, 0, 5])
    # without a session id the old template value stays (no behaviour change)
    old = dante.build_map_channel(sdp.source_ip, sdp.multicast_ip, sdp.port,
                                  1, 1, 0x26, stream_channels=8)
    assert old[74:80] == dante.TPL_3201[74:80]


# ---- channel map: which stream channel each Dante channel takes ----

def _maps(rx, sdp):
    """(stream channel, Dante channel) of every 0x3201 the translation sends."""
    return [(p[102], int.from_bytes(p[96:98], "big"))
            for p in (bytes.fromhex(s["hex"]) for s in translate(rx, sdp)) if len(p) == 112]


def test_left_and_right_speaker_take_one_channel_each():
    """Two loudspeakers on one stereo stream: each has one Dante channel, the
    left takes stream channel 1, the right stream channel 2."""
    sdp = SdpParams(multicast_ip="239.69.1.1", source_ip="10.0.0.2", port=5004, channels=2)
    left = ReceiverMap("L", "10.0.0.11", 1, channels=1)
    right = ReceiverMap("R", "10.0.0.12", 1, channels=1, stream_channels=[2])
    assert _maps(left, sdp) == [(1, 1)]
    assert _maps(right, sdp) == [(2, 1)]
    # the map says the stream has two channels, although one is taken
    pkt = bytes.fromhex([s for s in translate(right, sdp) if s["required"]][0]["hex"])
    assert pkt == dante.build_map_channel("10.0.0.2", "239.69.1.1", 5004, 2, 1, 0x2A,
                                          stream_channels=2)


def test_channel_map_swaps_skips_and_clears():
    sdp = SdpParams(multicast_ip="239.69.1.1", source_ip="10.0.0.2", port=5004, channels=8)
    rx = ReceiverMap("RX", "10.0.0.11", 3, channels=4, stream_channels=[7, 8, 0, 1])
    assert rx.sources() == [7, 8, 0, 1]
    assert _maps(rx, sdp) == [(7, 3), (8, 4), (1, 6)]
    steps = translate(rx, sdp)
    assert steps[0]["step"] == "clear dante-ch 5 (no stream channel)" and not steps[0]["required"]
    # a stream with fewer channels: what it does not have is cleared
    steps = translate(rx, SdpParams(multicast_ip="239.69.1.1", source_ip="10.0.0.2",
                                    port=5004, channels=2))
    assert [s["step"] for s in steps if s["step"].startswith("clear")] == [
        "clear dante-ch 3 (stream has 2 ch)", "clear dante-ch 4 (stream has 2 ch)",
        "clear dante-ch 5 (no stream channel)"]
    # no map: in order, as before
    assert ReceiverMap("RX", "10.0.0.11", 3, channels=3).sources() == [1, 2, 3]
    assert ReceiverMap("RX", "10.0.0.11", 3, channels=3, stream_channels=[2]).sources() == [2, 2, 3]


def test_channel_map_is_checked():
    from legacy2nmos.translate import check_stream_channels
    assert check_stream_channels([2, 1], 2) == [2, 1]
    assert check_stream_channels([1, 2], 2) == []          # the default is stored as none
    assert check_stream_channels([], 2) == []
    for bad in ([1], [1, 2, 3], [1, -1], [1, "2"], [1, 2.0], [True, 1], [1, 65], "1,2", None):
        with pytest.raises(ValueError):
            check_stream_channels(bad, 2)
