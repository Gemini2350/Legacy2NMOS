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
    # Byte-exact against rx_stereo #100 except the flow-level @52:54 field.
    pkt = dante.build_map_channel("192.168.1.100", "239.1.1.1", 5004,
                                  stream_channel=1, dante_channel=1, txid=0x2a)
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
        dante.build_create_tx_flow([1, 2, 3], "239.69.1.1")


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
    # Tail of a real 0x1100 response with prefix 69.
    resp = bytes.fromhex("00" * 148)[:-12] + bytes.fromhex("00000000ef450000001e8480")
    assert dante.parse_aes67_prefix(resp) == 69
    assert dante.parse_aes67_prefix(b"\x00" * 20) is None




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
        if pkt[6:8].hex() == "2601":
            return bytes.fromhex("2809000a01252601" "0030")          # Neutrik: no AES67 command
        return bytes.fromhex("2801001004672201000100010000000f")
    monkeypatch.setattr(dante, "send", fake_send)
    assert dante.create_tx_flow("10.0.0.2", [2], "239.69.1.1") == (False, "classic-no-slot")
    assert [p[6:8].hex() for p in sent] == ["2601"]                  # no slot: nothing sent
    flows.clear()
    flows[16] = "v=0"                                                # one flow exists
    assert dante.create_tx_flow("10.0.0.2", [2], "239.69.1.1") == (True, "classic")
    create = sent[-1]
    assert create[6:8].hex() == "2201" and create[16:18].hex() == "000f"       # id 15
    assert create[30:32].hex() == "0001" and create[34:36].hex() == "0002"     # mono, channel 2
    assert set(dante.CREATE_REFUSED) == {"classic-no-slot"}


def test_aes67_flow_command_probe(monkeypatch):
    answers = {"avio": bytes.fromhex("2809001600952600" "0001" + "00" * 12),
               "neutrik": bytes.fromhex("2809000a00952600" "0030"), "off": None}
    monkeypatch.setattr(dante, "_send_to", lambda ip, port, pkt, timeout: answers[ip])
    assert dante.takes_aes67_flow_commands("avio") is True
    assert dante.takes_aes67_flow_commands("neutrik") is False
    assert dante.takes_aes67_flow_commands("off") is None
